"""阶段 C：先查后写整改清单、确认时重放工具结果与七页路由。"""

from __future__ import annotations

import copy
from typing import Any

import pytest
from fastapi.testclient import TestClient
from fixture_model import good_output, load_sample

from privacy_compliance.domain.engine import confirm_bundle, run_agent_review
from privacy_compliance.domain.store import AssessmentStore
from privacy_compliance.iface.web import app


def _decide(review: dict[str, Any]) -> Any:
    steps = [
        {"action": "tool", "tool": "privacy_profile", "args": {}, "reason": "先看整体基线"},
        {
            "action": "tool",
            "tool": "finding_detail",
            "args": {"finding_id": "F-G01"},
            "reason": "核对首条缺口",
        },
        {"action": "final", "output": review, "reason": "证据已齐"},
    ]

    def decide(state: dict[str, Any], trace: list[dict[str, Any]]) -> dict[str, Any]:
        return copy.deepcopy(steps.pop(0))

    return decide


@pytest.fixture()
def case() -> dict[str, Any]:
    return load_sample()


def test_agent_runs_three_steps_two_tools(case: dict[str, Any], monkeypatch) -> None:
    monkeypatch.setenv("PRIVACY_COMPLIANCE_DB", "privacy-agent-test.db")
    monkeypatch.setenv("LLM_MODEL", "synthetic")
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("LLM_API_KEY", "synthetic-key")
    from privacy_compliance.domain.facts import build_draft

    draft = build_draft(case)
    bundle = run_agent_review(case, _decide(good_output(draft["model_input"])))
    assert bundle["stage"] == "agent"
    assert bundle["plan"]["summary"]["step_count"] == 3
    assert bundle["plan"]["summary"]["tool_calls"] == 2
    assert bundle["capabilities"]["planning"]["step_limit"] == 5


def test_agent_rejects_final_first(case: dict[str, Any], monkeypatch) -> None:
    from privacy_compliance.domain.facts import build_draft
    from privacy_compliance.domain.plan import PlanError

    monkeypatch.setenv("LLM_MODEL", "synthetic")
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("LLM_API_KEY", "synthetic-key")
    draft = build_draft(case)

    def decide(state: Any, trace: Any) -> dict[str, Any]:
        return {"action": "final", "output": good_output(draft["model_input"])}

    with pytest.raises(PlanError):
        run_agent_review(case, decide)


def test_confirm_replays_observation_and_rejects_tamper(
    case: dict[str, Any], tmp_path, monkeypatch
) -> None:
    from privacy_compliance.domain.facts import build_draft

    monkeypatch.setenv("PRIVACY_COMPLIANCE_DB", str(tmp_path / "confirm.db"))
    monkeypatch.setenv("LLM_MODEL", "synthetic")
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("LLM_API_KEY", "synthetic-key")
    draft = build_draft(case)
    bundle = run_agent_review(case, _decide(good_output(draft["model_input"])))
    store = AssessmentStore(path=tmp_path / "confirm.db")
    record = confirm_bundle(case, bundle, store)
    assert record["review"]["summary"]

    tampered = copy.deepcopy(bundle)
    for step in tampered["plan"]["trace"]:
        if step.get("action") == "tool" and step.get("ok"):
            step["observation_sha256"] = "0" * 64
            break
    with pytest.raises(Exception):  # noqa: B017
        confirm_bundle(case, tampered, store)


def test_seven_pages_return_200() -> None:
    client = TestClient(app)
    for path in ("/", "/app", "/records", "/assistant", "/settings/ai", "/help"):
        assert client.get(path).status_code == 200
    assert client.get("/api/assessments/not-a-real-id").status_code == 404
