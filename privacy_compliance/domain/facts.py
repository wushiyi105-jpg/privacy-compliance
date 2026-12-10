"""硬事实装配：数据流、检查项结果、证据与模型输入边界。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from privacy_compliance.domain.analysis import (
    ARTIFACT_KIND,
    MODEL_TASK,
    REMEDIATION_WINDOWS,
    CaseValidationError,
    canonical_digest,
    sha256_value,
    source_refs,
    validate_case,
)
from privacy_compliance.domain.checks import (
    build_conclusion,
    build_findings,
    build_risk,
    evaluate_case,
    order_constraints,
)


def load_case(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise CaseValidationError("case 根节点必须是 JSON 对象")
    return data


def _flow_view(flow: dict[str, Any]) -> dict[str, Any]:
    return {
        "flow_id": flow["flow_id"],
        "name": flow["name"],
        "purpose": flow["purpose"],
        "subjects": list(flow["subjects"]),
        "data_categories": [
            {
                "name": item["name"],
                "sensitive": item["sensitive"],
                "children": item["children"],
            }
            for item in flow["data_categories"]
        ],
        "legal_basis": flow["legal_basis"],
        "retention_months": flow.get("retention_months"),
        "storage_region": flow["storage_region"],
        "cross_border": bool(flow.get("cross_border")),
        "recipients": [
            {
                "name": item["name"],
                "type": item["type"],
                "region": item["region"],
            }
            for item in flow.get("recipients", [])
        ],
        "flags": sorted(
            key
            for key in (
                "consent",
                "separate_consent",
                "guardian_consent",
                "minimal_necessary",
                "automated_decision",
                "opt_out",
                "marketing",
                "public_disclosure",
                "employee_monitoring",
                "pia_done",
                "encryption",
                "access_control",
                "access_log",
            )
            if flow.get(key)
        ),
        "scale": flow.get("scale", 0),
    }


def _evidence(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for result in results:
        for index, unit in enumerate(result["units"], start=1):
            rows.append(
                {
                    "evidence_id": f"E-{result['check_id']}-{index:02d}",
                    "check_id": result["check_id"],
                    "label": unit["label"],
                    "flow_id": unit["flow_id"],
                    "satisfied": unit["satisfied"],
                }
            )
    return rows


def _checks_view(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for result in results:
        gaps = [unit for unit in result["units"] if not unit["satisfied"]]
        rows.append(
            {
                "check_id": result["check_id"],
                "title": result["title"],
                "group": result["group"],
                "law": result["law"],
                "obligation": result["obligation"],
                "status": result["status"],
                "severity": result["severity"],
                "blocking": result["blocking"],
                "tier": result["tier"],
                "gaps": [
                    {
                        "label": unit["label"],
                        "flow_id": unit["flow_id"],
                    }
                    for unit in gaps
                ],
            }
        )
    return rows


def build_draft(case: dict[str, Any]) -> dict[str, Any]:
    validate_case(case)
    org = case["org"]
    flows = case["flows"]
    results = evaluate_case(case)
    findings = build_findings(results)
    risk = build_risk(findings)
    conclusion = build_conclusion(risk, risk["score"])
    applicable = len(results)
    satisfied = sum(1 for row in results if row["status"] == "已具备")
    ratio = round(satisfied / applicable, 3) if applicable else 0.0

    facts = {
        "title": case["title"].strip(),
        "as_of": case["assessment_date"].strip(),
        "org": {
            "name": org["name"].strip(),
            "industry": org["industry"].strip(),
            "jurisdictions": list(org["jurisdictions"]),
            "data_subjects_count": org["data_subjects_count"],
            "employees": org["employees"],
            "dpo_appointed": org["dpo_appointed"],
        },
        "flow_count": len(flows),
        "flows_summary": [
            {
                "flow_id": flow["flow_id"],
                "name": flow["name"],
                "purpose": flow["purpose"],
                "subjects": list(flow["subjects"]),
                "sensitive": any(
                    item["sensitive"] for item in flow["data_categories"]
                ),
                "cross_border": bool(flow.get("cross_border")),
                "retention_months": flow.get("retention_months"),
            }
            for flow in flows
        ],
        "applicable_count": applicable,
        "satisfied_count": satisfied,
        "coverage": {"ratio": ratio, "satisfied": satisfied, "applicable": applicable},
        "status_counts": {
            "已具备": satisfied,
            "部分": sum(1 for row in results if row["status"] == "部分"),
            "缺失": sum(1 for row in results if row["status"] == "缺失"),
        },
        "checks": _checks_view(results),
        "findings": findings,
        "counts": {
            "findings_total": len(findings),
            "high": risk["high"],
            "medium": risk["medium"],
            "low": risk["low"],
            "blocking": risk["blocking"],
        },
        "risk": risk,
        "conclusion": conclusion,
        "priority_tiers": {
            tier: [
                finding["finding_id"]
                for finding in findings
                if finding["tier"] == tier
            ]
            for tier in ("P1", "P2", "P3")
        },
        "order_constraints": order_constraints(findings),
        "remediation_windows_days": list(REMEDIATION_WINDOWS),
        "blocking_finding_ids": [
            finding["finding_id"] for finding in findings if finding["blocking"]
        ],
    }

    model_input = {
        "org": facts["org"],
        "flows": [_flow_view(flow) for flow in flows],
        "checks": facts["checks"],
        "findings": findings,
        "counts": facts["counts"],
        "risk": facts["risk"],
        "conclusion": conclusion,
        "priority_tiers": facts["priority_tiers"],
        "order_constraints": facts["order_constraints"],
        "remediation_windows_days": facts["remediation_windows_days"],
    }

    return {
        "case_id": case["case_id"].strip(),
        "title": facts["title"],
        "artifact_kind": ARTIFACT_KIND,
        "model_task": MODEL_TASK,
        "input_sha256": canonical_digest(case),
        "hard_facts_sha256": sha256_value(facts),
        "hard_facts": facts,
        "model_input": model_input,
        "findings": findings,
        "evidence": _evidence(results),
        "source_refs": source_refs(case),
        "notice": (
            "适用检查项、状态、等级、风险分与整改顺序约束均由程序算定；"
            "模型只能在给定事实内写风险点、行动与话术，并经门禁与人工确认。"
        ),
    }
