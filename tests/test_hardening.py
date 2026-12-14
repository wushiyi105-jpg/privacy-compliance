"""PC-R1/R2 硬化负例：确认重放、派生字段、阶段与实时配置。"""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from privacy_compliance.domain.ai_settings import SettingsStore, clear_key, effective_config
from privacy_compliance.domain.analysis import CaseValidationError, sha256_value
from privacy_compliance.domain.engine import (
    confirm_bundle,
    review_case,
    run_agent_review,
)
from privacy_compliance.domain.facts import build_draft
from privacy_compliance.domain.plan import PlanError
from privacy_compliance.domain.store import AssessmentStore
from tests.conftest import build_review


def _agent_plan(review: dict[str, Any], *, include_failure: bool = False) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    if include_failure:
        steps.append(
            {
                "action": "tool",
                "tool": "finding_detail",
                "args": {"finding_id": "F-NOT-EXIST"},
                "reason": "先触发一个可复现的参数失败",
            }
        )
    steps.extend(
        [
            {"action": "tool", "tool": "privacy_profile", "args": {}, "reason": "先看整体"},
            {
                "action": "tool",
                "tool": "finding_detail",
                "args": {"finding_id": "F-G01"},
                "reason": "核对首条缺口",
            },
            {"action": "final", "output": review, "reason": "证据齐"},
        ]
    )
    return steps


def _agent_decide(review: dict[str, Any], *, include_failure: bool = False):
    steps = _agent_plan(review, include_failure=include_failure)

    def decide(state: dict[str, Any], trace: list[dict[str, Any]]) -> dict[str, Any]:
        return copy.deepcopy(steps.pop(0))

    return decide


def test_base_request_hash_tampered_rejected(
    sample_case: dict[str, Any], synthetic_model, isolated_db
) -> None:
    draft = build_draft(sample_case)
    review = build_review(draft)
    synthetic_model(json.dumps(review, ensure_ascii=False))
    bundle = review_case(sample_case)
    bundle["model_run"]["request_sha256"] = "0" * 64
    with pytest.raises(Exception, match="request_sha256"):
        confirm_bundle(sample_case, bundle, AssessmentStore(isolated_db))


def test_agent_stage_downgrade_rejected(
    sample_case: dict[str, Any], isolated_db
) -> None:
    draft = build_draft(sample_case)
    review = build_review(draft)
    bundle = run_agent_review(sample_case, _agent_decide(review))
    bundle["stage"] = "base"
    bundle["bundle_version"] = "0.2"
    bundle.pop("plan")
    bundle.pop("capabilities")
    bundle.pop("explanation")
    with pytest.raises(CaseValidationError):
        confirm_bundle(sample_case, bundle, AssessmentStore(isolated_db))


def test_agent_observation_body_tamper_rejected(
    sample_case: dict[str, Any], isolated_db
) -> None:
    draft = build_draft(sample_case)
    review = build_review(draft)
    bundle = run_agent_review(sample_case, _agent_decide(review))
    changed = copy.deepcopy(bundle)
    step = changed["plan"]["trace"][0]
    step["observation"]["case_id"] = "X"
    step["observation_sha256"] = sha256_value(step["observation"])
    with pytest.raises(Exception, match="observation body"):
        confirm_bundle(sample_case, changed, AssessmentStore(isolated_db))


def test_agent_final_other_output_rejected(
    sample_case: dict[str, Any], isolated_db
) -> None:
    draft = build_draft(sample_case)
    review = build_review(draft)
    changed = copy.deepcopy(review)
    changed["summary"] += "这是另一份合法但不同的模型稿。"
    from privacy_compliance.domain.model import validate_model_output

    alternate = validate_model_output(changed, draft)
    bundle = run_agent_review(sample_case, _agent_decide(review))
    bundle["plan"]["trace"][-1]["output"] = alternate
    with pytest.raises(Exception, match="final output"):
        confirm_bundle(sample_case, bundle, AssessmentStore(isolated_db))


def test_agent_capabilities_tamper_rejected(
    sample_case: dict[str, Any], isolated_db
) -> None:
    review = build_review(build_draft(sample_case))
    bundle = run_agent_review(sample_case, _agent_decide(review))
    bundle["capabilities"]["planning"]["step_limit"] = 99
    with pytest.raises(Exception, match="capabilities"):
        confirm_bundle(sample_case, bundle, AssessmentStore(isolated_db))


def test_edit_before_tamper_rejected(
    sample_case: dict[str, Any], isolated_db
) -> None:
    from privacy_compliance.domain.engine import apply_action_edits

    review = build_review(build_draft(sample_case))
    bundle = run_agent_review(sample_case, _agent_decide(review))
    edited = apply_action_edits(
        bundle,
        {"1": "由法务牵头，补齐该项制度文本与执行记录，明确责任岗位和办理时限，"
        "完成后留存可复核证据并接受内部复评。"},
    )
    edited["action_edit_log"][0]["before"] = "被篡改的原稿"
    with pytest.raises(Exception, match="before"):
        confirm_bundle(sample_case, edited, AssessmentStore(isolated_db))


def test_agent_edits_replay_and_log(
    sample_case: dict[str, Any], isolated_db
) -> None:
    from privacy_compliance.domain.engine import apply_action_edits

    review = build_review(build_draft(sample_case))
    bundle = run_agent_review(sample_case, _agent_decide(review))
    edited = apply_action_edits(
        bundle,
        {"1": "由法务牵头，补齐该项制度文本与执行记录，明确责任岗位和办理时限，"
        "完成后留存可复核证据并接受内部复评。"},
    )
    record = confirm_bundle(sample_case, edited, AssessmentStore(isolated_db))
    assert record["edited"] is True
    assert record["action_edit_log"][0]["before"] == bundle["model_output"]["actions"][0]["detail"]
    assert record["final_output_sha256"] != record["model_output_sha256"]


def test_client_findings_and_evidence_are_ignored(
    sample_case: dict[str, Any], isolated_db
) -> None:
    review = build_review(build_draft(sample_case))
    bundle = run_agent_review(sample_case, _agent_decide(review))
    bundle["findings"] = []
    bundle["evidence"] = []
    bundle["source_refs"] = []
    record = confirm_bundle(sample_case, bundle, AssessmentStore(isolated_db))
    draft = build_draft(sample_case)
    assert record["findings"] == draft["findings"]
    assert record["evidence"] == draft["evidence"]
    assert record["source_refs"] == draft["source_refs"]


def test_final_before_tool_is_rejected(sample_case: dict[str, Any]) -> None:
    draft = build_draft(sample_case)
    review = build_review(draft)

    def decide(state: Any, trace: Any) -> dict[str, Any]:
        return {"action": "final", "output": review, "reason": "直接收口"}

    with pytest.raises(PlanError):
        run_agent_review(sample_case, decide)


def test_realtime_config_env_override_and_clear(isolated_db, monkeypatch) -> None:
    store = SettingsStore(isolated_db)
    store.save("http://app-model.local/v1", "app-model", "app-key")
    assert effective_config()["sources"] == {
        "base_url": "app",
        "model": "app",
        "key": "app",
        "timeout": "none",
    }
    for key, value in {
        "LLM_BASE_URL": "http://env-model.local/v1",
        "LLM_MODEL": "env-model",
        "LLM_API_KEY": "env-key",
        "LLM_TIMEOUT": "9",
    }.items():
        monkeypatch.setenv(key, value)
    config = effective_config()
    assert config["base_url"] == "http://env-model.local/v1"
    assert config["model"] == "env-model"
    assert config["api_key"] == "env-key"
    assert config["timeout"] == "9.0"
    assert config["env_fields"] == [
        "LLM_BASE_URL",
        "LLM_MODEL",
        "LLM_API_KEY",
        "LLM_TIMEOUT",
    ]
    clear_key()
    assert effective_config()["api_key"] == "env-key"
    for key in ("LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY", "LLM_TIMEOUT"):
        monkeypatch.delenv(key, raising=False)
    with pytest.raises(Exception, match="未配置"):
        effective_config()
