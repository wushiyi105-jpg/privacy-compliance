"""自查闭环：硬事实 → 模型批注与行动 → 行动改写 → 确认保存 → 导出。"""

from __future__ import annotations

import copy
import json
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from privacy_compliance import __version__
from privacy_compliance.domain.analysis import (
    ARTIFACT_KIND,
    MODEL_TASK,
    CaseValidationError,
    sha256_value,
)
from privacy_compliance.domain.facts import build_draft, load_case
from privacy_compliance.domain.model import (
    ModelConfigError,
    ModelOutputError,
    _endpoint,
    base_request_sha256,
    chat_json,
    model_config,
    model_status,
    planner_messages,
    run_model,
    validate_action_edits,
    validate_model_output,
)
from privacy_compliance.domain.plan import (
    explain_trace,
    plan_summary,
    planner_request_sha256,
    run_plan,
    validate_plan,
)
from privacy_compliance.domain.render import render_markdown
from privacy_compliance.domain.store import AssessmentStore
from privacy_compliance.domain.tools import TOOL_STEP_LIMIT, TOOL_VERSION

Runner = Callable[[dict[str, Any]], tuple[dict[str, Any], dict[str, Any]]]


def canonical_digest(case: dict[str, Any]) -> str:
    return sha256_value(case)


def make_assessment_bundle(case: dict[str, Any]) -> dict[str, Any]:
    draft = build_draft(case)
    facts = draft["hard_facts"]
    return {
        "status": "facts_ready",
        "case_id": draft["case_id"],
        "artifact_kind": ARTIFACT_KIND,
        "model_task": MODEL_TASK,
        "input_sha256": draft["input_sha256"],
        "hard_facts_sha256": draft["hard_facts_sha256"],
        "hard_fact_summary": {
            "conclusion": facts["conclusion"],
            "risk_score": facts["risk"]["score"],
            "risk_band": facts["risk"]["band"],
            "coverage_ratio": facts["coverage"]["ratio"],
            "applicable_count": facts["applicable_count"],
            "satisfied_count": facts["satisfied_count"],
            "findings_total": facts["counts"]["findings_total"],
            "high": facts["counts"]["high"],
            "medium": facts["counts"]["medium"],
            "low": facts["counts"]["low"],
            "blocking_finding_ids": facts["blocking_finding_ids"],
            "order_constraints": len(facts["order_constraints"]),
        },
        "hard_facts": facts,
        "findings": draft["findings"],
        "evidence": draft["evidence"],
        "source_refs": draft["source_refs"],
        "model_status": model_status(),
        "notice": draft["notice"],
    }


def _reviewed_base_bundle(
    case: dict[str, Any], review: dict[str, Any], run: dict[str, Any]
) -> dict[str, Any]:
    bundle = make_assessment_bundle(case)
    draft = build_draft(case)
    model_sha = sha256_value(review)
    bundle.update(
        {
            "status": "reviewed",
            "stage": "base",
            "bundle_version": "0.2",
            "case": copy.deepcopy(case),
            "draft": draft,
            "model_input": draft["model_input"],
            "model_output_sha256": model_sha,
            "final_output_sha256": model_sha,
            "edited": False,
            "action_edit_log": [],
            "model_output": json.loads(json.dumps(review, ensure_ascii=False)),
            "review": review,
            "model_run": run,
        }
    )
    return bundle


def review_case(case: dict[str, Any], runner: Runner | None = None) -> dict[str, Any]:
    draft = build_draft(case)
    runner = runner or run_model
    review, run = runner(draft)
    return _reviewed_base_bundle(case, review, run)


def request_host(config: dict[str, str]) -> str:
    from urllib.parse import urlparse

    return urlparse(_endpoint(config["base_url"])).netloc


def _agent_capabilities(
    review: dict[str, Any], trace: list[dict[str, Any]], summary: dict[str, Any]
) -> dict[str, Any]:
    return {
        "judgement": {
            "where": "risk_notes 覆盖全部待整改条目，等级与流集合等于程序基线",
            "evidence": "findings + checks + blocking_finding_ids",
        },
        "explanation": {
            "where": "explanation 逐步说明查了什么、看到什么",
            "step_count": len(trace),
        },
        "generation": {
            "where": "summary + risk_notes + actions + wordings 中文成文",
            "points": len(review["actions"]),
            "channels": sorted({item["channel"] for item in review["wordings"]}),
        },
        "planning": {
            "where": "run_plan 的 tool-or-final 协议",
            "tool_version": TOOL_VERSION,
            "step_limit": TOOL_STEP_LIMIT,
            "tool_calls": summary["tool_calls"],
        },
    }


def run_agent_review(case: dict[str, Any], decide: Any = None) -> dict[str, Any]:
    """运行时模型先查只读工具，再写风险说明与整改行动。"""
    draft = build_draft(case)
    if decide is None:
        config = model_config()

        def decide(state: dict[str, Any], trace: list[dict[str, Any]]) -> dict[str, Any]:
            return chat_json(planner_messages(draft, state), config=config)

    else:
        config = {
            "model": "synthetic",
            "base_url": "http://127.0.0.1",
            "api_key": "",
            "timeout": 10,
        }
    review, trace = run_plan(draft, case, decide)
    summary = plan_summary(trace)
    summary["output_sha256"] = sha256_value(review)
    capabilities = _agent_capabilities(review, trace, summary)
    model_run = {
        "run_id": str(uuid.uuid4()),
        "provider": "openai-compatible",
        "model": config["model"],
        "host": request_host(config),
        "temperature": 0,
        "response_format": "json_object",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "request_sha256": planner_request_sha256(draft, case),
        "output_sha256": summary["output_sha256"],
        "status": "validated",
        "stage": "agent",
        "decisions": len(trace),
    }
    return {
        "bundle_version": "0.3",
        "stage": "agent",
        "status": "review_ready",
        "artifact_kind": ARTIFACT_KIND,
        "model_task": MODEL_TASK,
        "case": copy.deepcopy(case),
        "draft": draft,
        "review": review,
        "model_output": copy.deepcopy(review),
        "model_output_sha256": summary["output_sha256"],
        "final_output_sha256": summary["output_sha256"],
        "edited": False,
        "action_edit_log": [],
        "explanation": explain_trace(trace),
        "plan": {"trace": trace, "summary": summary},
        "capabilities": capabilities,
        "model_run": model_run,
        "input_sha256": draft["input_sha256"],
        "hard_facts_sha256": draft["hard_facts_sha256"],
        "findings": draft["findings"],
        "evidence": draft["evidence"],
        "source_refs": draft["source_refs"],
        "notice": (
            "这是待确认的数据处理整改行动清单；文字可按组织口径微调，"
            "仍需通过等级、顺序、覆盖与数字门禁后才能确认保存。"
        ),
    }


def apply_action_edits(bundle: dict[str, Any], edits: dict[str, str]) -> dict[str, Any]:
    if bundle.get("status") not in {"reviewed", "review_ready"}:
        raise CaseValidationError("只有已复核的清单才能改写行动")
    draft = bundle.get("draft")
    if not isinstance(draft, dict):
        raise CaseValidationError("bundle 缺少可信 draft，不能改写行动")
    updated = validate_action_edits(edits, bundle["model_output"], draft)
    validate_model_output(updated, draft)
    log = list(bundle.get("action_edit_log") or [])
    before = {
        str(action["step_no"]): action["detail"]
        for action in bundle["model_output"]["actions"]
    }
    for key, text in edits.items():
        log.append({"step_no": int(key), "before": before[key], "after": text.strip()})
    patched = json.loads(json.dumps(bundle, ensure_ascii=False))
    patched["review"] = updated
    patched["edited"] = True
    patched["action_edit_log"] = log
    patched["edit_log"] = log
    patched["final_output_sha256"] = sha256_value(updated)
    return patched


def _resolve_assessment_id(
    bundle: dict[str, Any],
    store: AssessmentStore,
    case_id: str,
    input_sha256: str,
    final_sha256: str,
    stage: str,
) -> str:
    existing = bundle.get("assessment_id")
    if isinstance(existing, str) and existing:
        return existing
    record = store.find(case_id, input_sha256, final_sha256, stage)
    if record:
        return str(record["assessment_id"])
    return str(uuid.uuid4())


def _validate_model_run(run: Any) -> dict[str, Any]:
    if not isinstance(run, dict):
        raise ModelOutputError("model_run 必须是对象")
    for field in ("run_id", "provider", "model", "request_sha256", "output_sha256", "status"):
        if not isinstance(run.get(field), str) or not run[field].strip():
            raise ModelOutputError(f"model_run.{field} 必须是非空字符串")
    if run["status"] != "validated":
        raise ModelOutputError("model_run.status 必须是 validated")
    return run


def _apply_edit_log(
    model_review: dict[str, Any], log: Any, draft: dict[str, Any]
) -> dict[str, Any]:
    if not isinstance(log, list):
        raise CaseValidationError("action_edit_log 必须是数组")
    reconstructed = copy.deepcopy(model_review)
    actions = {str(item["step_no"]): item for item in reconstructed["actions"]}
    for index, entry in enumerate(log):
        if not isinstance(entry, dict) or set(entry) != {"step_no", "before", "after"}:
            raise CaseValidationError(f"edit_log[{index}] 字段必须只有 step_no/before/after")
        step_no = entry["step_no"]
        if isinstance(step_no, bool):
            raise CaseValidationError(f"edit_log[{index}].step_no 非法")
        action = actions.get(str(step_no))
        if action is None:
            raise CaseValidationError(f"edit_log[{index}] 引用了未知步骤 {step_no}")
        if action["detail"] != entry["before"]:
            raise CaseValidationError(f"edit_log[{index}] before 与模型原稿不一致")
        if not isinstance(entry["after"], str) or not entry["after"].strip():
            raise CaseValidationError(f"edit_log[{index}] after 必须是非空字符串")
        action["detail"] = entry["after"]
    return validate_model_output(reconstructed, draft)


def confirm_bundle(
    case: dict[str, Any],
    bundle: dict[str, Any],
    store: AssessmentStore | None = None,
) -> dict[str, Any]:
    if not isinstance(bundle, dict):
        raise CaseValidationError("bundle 必须是对象")
    if bundle.get("status") not in {"reviewed", "review_ready"}:
        raise CaseValidationError("bundle 尚未复核，不能确认")
    draft = build_draft(case)
    if draft["input_sha256"] != bundle.get("input_sha256"):
        raise CaseValidationError("输入哈希不一致，数据流在自查后被修改")
    if draft["hard_facts_sha256"] != bundle.get("hard_facts_sha256"):
        raise CaseValidationError("硬事实哈希不一致，检查基线在复核后被修改")
    if bundle.get("draft") != draft:
        raise CaseValidationError("bundle draft 与重建 draft 不一致")
    if bundle.get("artifact_kind") != ARTIFACT_KIND or bundle.get("model_task") != MODEL_TASK:
        raise CaseValidationError("artifact_kind 或 model_task 不一致")
    if "case" in bundle and bundle["case"] != case:
        raise CaseValidationError("bundle case 与确认输入不一致")

    run = _validate_model_run(bundle.get("model_run"))
    model_output = bundle.get("model_output")
    if not isinstance(model_output, dict):
        raise ModelOutputError("缺少模型原始输出，不能确认")
    model_review = validate_model_output(model_output, draft)
    model_sha = sha256_value(model_review)
    if run["output_sha256"] != model_sha:
        raise ModelOutputError("模型输出哈希与调用记录不一致")
    if bundle.get("model_output_sha256") not in (None, model_sha):
        raise ModelOutputError("bundle.model_output_sha256 与模型输出不一致")

    stage = bundle.get("stage")
    version = bundle.get("bundle_version")
    if stage is None:
        stage = "agent" if "plan" in bundle else "base"
        version = "0.3" if stage == "agent" else "0.2"
    run_stage = run.get("stage")
    if stage == "base":
        if version != "0.2":
            raise CaseValidationError("base bundle bundle_version must be 0.2")
        if run_stage not in (None, "base"):
            raise CaseValidationError("base bundle must not carry agent model_run")
        for field in ("plan", "capabilities", "explanation"):
            if field in bundle:
                raise CaseValidationError(f"base bundle must not carry {field}")
        if run["request_sha256"] != base_request_sha256(draft, run["model"]):
            raise CaseValidationError("model_run.request_sha256 does not match base request")
        plan_doc = None
    elif stage == "agent":
        if version != "0.3":
            raise CaseValidationError("agent bundle bundle_version must be 0.3")
        if run_stage != "agent":
            raise CaseValidationError("agent bundle model_run.stage must be agent")
        plan_doc = bundle.get("plan")
        if not isinstance(plan_doc, dict) or not isinstance(plan_doc.get("trace"), list):
            raise CaseValidationError("agent bundle must carry plan.trace")
        try:
            validate_plan(plan_doc["trace"], model_review, draft, case)
        except Exception as exc:  # noqa: BLE001
            raise CaseValidationError(f"plan validation failed: {exc}") from exc
        expected_summary = plan_summary(plan_doc["trace"])
        expected_summary["output_sha256"] = model_sha
        if plan_doc.get("summary") != expected_summary:
            raise CaseValidationError("plan summary does not match the trusted trace")
        expected_capabilities = _agent_capabilities(
            model_review, plan_doc["trace"], expected_summary
        )
        if bundle.get("capabilities") != expected_capabilities:
            raise CaseValidationError("capabilities do not match the trusted trace")
        if bundle.get("explanation") != explain_trace(plan_doc["trace"]):
            raise CaseValidationError("explanation does not match the trusted trace")
        if run.get("decisions") != len(plan_doc["trace"]):
            raise CaseValidationError("model_run.decisions does not match trace length")
        if run["request_sha256"] != planner_request_sha256(draft, case):
            raise CaseValidationError("model_run.request_sha256 does not match planner request")
    else:
        raise CaseValidationError("bundle.stage must be base or agent")

    log = bundle.get("action_edit_log") or bundle.get("edit_log") or []
    edited = bool(bundle.get("edited"))
    if edited != bool(log):
        raise CaseValidationError("edited 与 action_edit_log 不一致")
    final_review = _apply_edit_log(model_review, log, draft) if log else model_review
    final_sha = sha256_value(final_review)
    if bundle.get("final_output_sha256") != final_sha:
        raise ModelOutputError("确认版本哈希与内容不一致")
    if not isinstance(bundle.get("review"), dict) or sha256_value(bundle["review"]) != final_sha:
        raise ModelOutputError("bundle.review 与确认版本不一致")

    store = store or AssessmentStore()
    record = {
        "assessment_id": _resolve_assessment_id(
            bundle, store, draft["case_id"], draft["input_sha256"], final_sha, stage
        ),
        "case_id": draft["case_id"],
        "status": "confirmed",
        "artifact_kind": ARTIFACT_KIND,
        "model_task": MODEL_TASK,
        "version": __version__,
        "stage": stage,
        "input_sha256": draft["input_sha256"],
        "hard_facts_sha256": draft["hard_facts_sha256"],
        "model_output_sha256": model_sha,
        "final_output_sha256": final_sha,
        "edited": edited,
        "edit_log": list(log),
        "action_edit_log": list(log),
        "model_run": run,
        "review": final_review,
        "model_output": model_review,
        "hard_facts": draft["hard_facts"],
        "findings": draft["findings"],
        "evidence": draft["evidence"],
        "source_refs": draft["source_refs"],
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    if plan_doc is not None:
        record["plan"] = plan_doc
        record["capabilities"] = bundle.get("capabilities", {})
        record["explanation"] = str(bundle.get("explanation", ""))
    return store.save(record)


def export_record(record: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if fmt == "md":
        return render_markdown(record)
    raise CaseValidationError(f"未知导出格式：{fmt}")


__all__ = [
    "ModelConfigError",
    "ModelOutputError",
    "apply_action_edits",
    "canonical_digest",
    "confirm_bundle",
    "export_record",
    "load_case",
    "make_assessment_bundle",
    "review_case",
    "run_agent_review",
]
