"""模型输出门禁：等级、流集合、顺序、覆盖与措辞。"""

from __future__ import annotations

import copy
import json

import pytest
from fixture_model import good_output, load_sample

from privacy_compliance.domain.analysis import CaseValidationError
from privacy_compliance.domain.facts import build_draft
from privacy_compliance.domain.model import (
    ModelOutputError,
    validate_action_edits,
    validate_model_output,
)


def draft() -> dict:
    return build_draft(load_sample())


def output() -> dict:
    return copy.deepcopy(good_output(draft()["model_input"]))


def renumber(actions: list[dict]) -> list[dict]:
    for index, action in enumerate(actions, start=1):
        action["step_no"] = index
    return actions


def test_good_output_passes_all_gates() -> None:
    checked = validate_model_output(output(), draft())
    assert checked["summary"]
    assert len(checked["risk_notes"]) == len(draft()["hard_facts"]["findings"])
    assert 5 <= len(checked["actions"]) <= 12
    assert 3 <= len(checked["wordings"]) <= 6


def test_severity_must_equal_program_baseline() -> None:
    payload = output()
    target = next(row for row in payload["risk_notes"] if row["severity"] == "高")
    target["severity"] = "低"
    with pytest.raises(ModelOutputError) as exc:
        validate_model_output(payload, draft())
    assert "程序基线" in str(exc.value)


def test_flow_ids_must_match_finding_scope() -> None:
    payload = output()
    note = next(row for row in payload["risk_notes"] if row["flow_ids"])
    note["flow_ids"] = ["F-06"]
    with pytest.raises(ModelOutputError) as exc:
        validate_model_output(payload, draft())
    assert "流集合" in str(exc.value)


def test_every_finding_needs_a_note() -> None:
    payload = output()
    payload["risk_notes"].pop()
    with pytest.raises(ModelOutputError) as exc:
        validate_model_output(payload, draft())
    assert "risk_notes" in str(exc.value)


def test_tier_order_is_enforced() -> None:
    payload = output()
    actions = payload["actions"]
    actions[0], actions[-1] = actions[-1], actions[0]
    payload["actions"] = renumber(actions)
    with pytest.raises(ModelOutputError) as exc:
        validate_model_output(payload, draft())
    assert "优先级顺序" in str(exc.value)


def test_dependency_order_is_enforced() -> None:
    payload = output()
    actions = payload["actions"]
    actions[0], actions[1] = actions[1], actions[0]
    payload["actions"] = renumber(actions)
    with pytest.raises(ModelOutputError) as exc:
        validate_model_output(payload, draft())
    assert "依赖" in str(exc.value)


def test_blocking_and_missing_findings_must_be_covered() -> None:
    payload = output()
    target = draft()["hard_facts"]["blocking_finding_ids"][0]
    payload["actions"] = renumber(
        [
            action
            for action in payload["actions"]
            if target not in action["finding_ids"]
        ]
    )
    with pytest.raises(ModelOutputError) as exc:
        validate_model_output(payload, draft())
    assert "未被行动覆盖" in str(exc.value)


def test_banned_wording_is_rejected() -> None:
    payload = output()
    payload["wordings"][0]["text"] = "本项整改完成后即可实现零风险，不需要再保留任何执行记录。" * 2
    with pytest.raises(ModelOutputError) as exc:
        validate_model_output(payload, draft())
    assert "零风险" in str(exc.value)


def test_numbers_must_come_from_facts() -> None:
    payload = output()
    payload["summary"] = payload["summary"][:60] + "涉及 9999 名主体。" + payload["summary"][60:]
    with pytest.raises(ModelOutputError) as exc:
        validate_model_output(payload, draft())
    assert "9999" in str(exc.value)


def test_action_edit_is_revalidated() -> None:
    base = draft()
    checked = validate_model_output(output(), base)
    detail = (
        "由数据保护负责人牵头补齐敏感信息单独同意的文本、告知说明与签署留痕，"
        "完成复核后再开放相关处理活动。"
    )
    edited = validate_action_edits({"1": detail}, checked, base)
    assert edited["actions"][0]["detail"].startswith("由数据保护负责人")
    with pytest.raises((ModelOutputError, CaseValidationError)):
        validate_action_edits({"1": "太短"}, checked, base)
    with pytest.raises(CaseValidationError):
        unknown = "不存在的步骤改写内容需要足够长以通过长度门禁。"
        validate_action_edits({"99": unknown}, checked, base)


def test_output_must_be_json_object() -> None:
    with pytest.raises(ModelOutputError):
        validate_model_output(json.loads("[]"), draft())
