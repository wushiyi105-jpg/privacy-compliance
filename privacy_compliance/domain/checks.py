"""检查项适用判定、证据单元评估与整改优先级计算。"""

from __future__ import annotations

from datetime import date
from typing import Any

from privacy_compliance.domain.analysis import (
    BLOCKING_PENALTY,
    CHECK_BY_ID,
    CHECK_ITEMS,
    DEPENDENCIES,
    MISSING_PENALTY,
    PARTIAL_PENALTY,
    SEVERITY_DOWNGRADE,
)

STATUS_OK = "已具备"
STATUS_PARTIAL = "部分"
STATUS_MISSING = "缺失"


def has_sensitive(flow: dict[str, Any]) -> bool:
    return any(item["sensitive"] for item in flow["data_categories"])


def has_children(flow: dict[str, Any]) -> bool:
    return any(item["children"] for item in flow["data_categories"])


def has_recipient(flow: dict[str, Any], kind: str) -> bool:
    return any(item["type"] == kind for item in flow.get("recipients", []))


def is_cross_border(flow: dict[str, Any]) -> bool:
    return bool(flow.get("cross_border")) or has_recipient(flow, "境外接收方")


def month_gap(earlier: date | None, later: date) -> int | None:
    if earlier is None:
        return None
    months = (later.year - earlier.year) * 12 + (later.month - earlier.month)
    if later.day < earlier.day:
        months -= 1
    return months


def _unit(
    unit_id: str,
    label: str,
    satisfied: bool,
    flow_id: str | None = None,
) -> dict[str, Any]:
    return {
        "unit_id": unit_id,
        "label": label,
        "satisfied": bool(satisfied),
        "flow_id": flow_id,
    }


def _policy_for(check_id: str, policies: list[dict[str, Any]]) -> dict[str, Any] | None:
    for policy in policies:
        if check_id in policy.get("covers", []):
            return policy
    return None


def _policy_units(
    check_id: str,
    policies: list[dict[str, Any]],
    as_of: date,
    max_months: int,
) -> list[dict[str, Any]]:
    policy = _policy_for(check_id, policies)
    present = bool(policy and policy.get("present"))
    fresh = bool(
        policy
        and policy.get("present")
        and (month_gap(policy.get("_effective"), as_of) or 0) <= max_months
    )
    return [
        _unit(f"{check_id}-present", "存在公开发布的文本", present),
        _unit(f"{check_id}-fresh", f"文本在 {max_months} 个月内更新", fresh),
    ]


def _flow_units(
    flows: list[dict[str, Any]],
    predicate: Any,
    attr: str,
    label: str,
) -> list[dict[str, Any]]:
    units = []
    for flow in flows:
        if not predicate(flow):
            continue
        units.append(
            _unit(
                f"{flow['flow_id']}-{attr}",
                f"{flow['name']}：{label}",
                bool(flow.get(attr)),
                flow["flow_id"],
            )
        )
    return units


def _recipient_units(
    flows: list[dict[str, Any]],
    kind: str,
    attr: str,
    label: str,
) -> list[dict[str, Any]]:
    units = []
    for flow in flows:
        for recipient in flow.get("recipients", []):
            if recipient["type"] != kind:
                continue
            unit_id = f"{flow['flow_id']}-{recipient['recipient_id']}-{attr}"
            units.append(
                _unit(
                    unit_id,
                    f"{flow['name']}：{recipient['name']} {label}",
                    bool(recipient.get(attr)),
                    flow["flow_id"],
                )
            )
    return units


def _applicable_ids(org: dict[str, Any], flows: list[dict[str, Any]]) -> list[str]:
    ids: set[str] = set()
    jurisdictions = set(org["jurisdictions"])
    sensitive = [flow for flow in flows if has_sensitive(flow)]
    cross = [flow for flow in flows if is_cross_border(flow)]
    marketing = [flow for flow in flows if flow.get("marketing")]
    automated = [flow for flow in flows if flow.get("automated_decision")]
    public = [flow for flow in flows if flow.get("public_disclosure")]
    monitored = [flow for flow in flows if flow.get("employee_monitoring")]
    candidates = [flow for flow in flows if "求职者" in flow["subjects"]]
    consent = [flow for flow in flows if flow["legal_basis"] == "同意"]
    contract = [flow for flow in flows if flow["legal_basis"] in ("合同", "法定义务")]
    children = [flow for flow in flows if has_children(flow)]
    entrusted = [flow for flow in flows if has_recipient(flow, "受托方")]
    shared = [flow for flow in flows if has_recipient(flow, "共享第三方")]

    ids.update({"G01", "G03", "G04", "D01", "D07", "S03", "R01", "R02", "R04"})
    if org["data_subjects_count"] >= 1_000_000:
        ids.add("G02")
    if consent:
        ids.add("L01")
    if sensitive:
        ids.update({"L02", "S01"})
    if children:
        ids.add("L03")
    if contract:
        ids.add("L04")
    if entrusted:
        ids.add("D02")
    if shared:
        ids.add("D03")
    if cross:
        ids.add("D04")
        if "中国大陆" in jurisdictions:
            ids.add("M01")
    if automated:
        ids.add("D05")
    if marketing:
        ids.add("D06")
    if public:
        ids.add("D08")
    if sensitive or any(flow.get("scale", 0) >= 10_000 for flow in flows):
        ids.add("S02")
    if sensitive or cross or automated or public:
        ids.add("S04")
    if "欧盟" in jurisdictions:
        ids.add("R03")
    if monitored:
        ids.add("E01")
    if candidates:
        ids.add("E02")
    return [item["id"] for item in CHECK_ITEMS if item["id"] in ids]


def _units_for(
    check_id: str,
    org: dict[str, Any],
    flows: list[dict[str, Any]],
    policies: list[dict[str, Any]],
    as_of: date,
) -> list[dict[str, Any]]:
    if check_id == "G01":
        return _policy_units("G01", policies, as_of, 24)
    if check_id == "G02":
        return [
            _unit(
                "G02-dpo",
                "已书面指定个人信息保护负责人并公开联系方式",
                org["dpo_appointed"],
            )
        ]
    if check_id == "G03":
        return _policy_units("G03", policies, as_of, 12)
    if check_id == "G04":
        return [
            _unit("G04-ropa", "维护个人信息处理活动记录", org["ropa_maintained"])
        ]
    if check_id == "L01":
        return _flow_units(
            flows,
            lambda flow: flow["legal_basis"] == "同意",
            "consent",
            "已取得自愿明确的同意",
        )
    if check_id == "L02":
        return _flow_units(
            flows,
            lambda flow: has_sensitive(flow),
            "separate_consent",
            "敏感信息已取得单独同意",
        )
    if check_id == "L03":
        return _flow_units(flows, has_children, "guardian_consent", "已取得监护人同意")
    if check_id == "L04":
        return _flow_units(
            flows,
            lambda flow: flow["legal_basis"] in ("合同", "法定义务"),
            "basis_documented",
            "已留存合同或法定义务依据",
        )
    if check_id == "D01":
        return _flow_units(flows, lambda flow: True, "minimal_necessary", "收集范围符合最小必要")
    if check_id == "D02":
        return _recipient_units(flows, "受托方", "contract_signed", "已签署委托处理协议")
    if check_id == "D03":
        return _recipient_units(flows, "共享第三方", "listed", "已列入对外共享清单")
    if check_id == "D04":
        units = []
        for flow in flows:
            if not is_cross_border(flow):
                continue
            mechanism = flow.get("transfer_mechanism")
            units.append(
                _unit(
                    f"{flow['flow_id']}-mechanism",
                    f"{flow['name']}：已选择法定出境路径",
                    mechanism in ("安全评估", "标准合同", "认证"),
                    flow["flow_id"],
                )
            )
        return units
    if check_id == "D05":
        units = []
        for flow in flows:
            if not flow.get("automated_decision"):
                continue
            units.append(
                _unit(
                    f"{flow['flow_id']}-notice",
                    f"{flow['name']}：已告知自动化决策逻辑与影响",
                    flow.get("automated_notice"),
                    flow["flow_id"],
                )
            )
            units.append(
                _unit(
                    f"{flow['flow_id']}-optout",
                    f"{flow['name']}：提供拒绝仅靠自动化决策的选项",
                    flow.get("opt_out"),
                    flow["flow_id"],
                )
            )
        return units
    if check_id == "D06":
        return _flow_units(
            flows, lambda flow: flow.get("marketing"), "opt_out", "已提供便捷退订"
        )
    if check_id == "D07":
        units = []
        for flow in flows:
            months = flow.get("retention_months")
            units.append(
                _unit(
                    f"{flow['flow_id']}-retention",
                    f"{flow['name']}：保存期限不超过 36 个月",
                    months is not None and months <= 36,
                    flow["flow_id"],
                )
            )
        return units
    if check_id == "D08":
        return _flow_units(
            flows,
            lambda flow: flow.get("public_disclosure"),
            "disclosure_review",
            "公开披露前已完成审查",
        )
    if check_id == "S01":
        units = []
        for flow in flows:
            if not has_sensitive(flow):
                continue
            units.append(
                _unit(
                    f"{flow['flow_id']}-encryption",
                    f"{flow['name']}：敏感信息加密存储与传输",
                    flow.get("encryption"),
                    flow["flow_id"],
                )
            )
            units.append(
                _unit(
                    f"{flow['flow_id']}-access",
                    f"{flow['name']}：按角色控制访问权限",
                    flow.get("access_control"),
                    flow["flow_id"],
                )
            )
        return units
    if check_id == "S02":
        units = []
        for flow in flows:
            if not has_sensitive(flow) and flow.get("scale", 0) < 10_000:
                continue
            units.append(
                _unit(
                    f"{flow['flow_id']}-audit",
                    f"{flow['name']}：访问与导出操作留痕",
                    flow.get("access_log"),
                    flow["flow_id"],
                )
            )
        return units
    if check_id == "S03":
        drill = org.get("_drill")
        fresh = drill is not None and (month_gap(drill, as_of) or 0) <= 12
        return [
            _unit("S03-plan", "已建立个人信息安全事件应急预案", org["incident_plan"]),
            _unit("S03-drill", "近 12 个月完成一次事件演练", fresh),
        ]
    if check_id == "S04":
        triggers = (
            has_sensitive,
            is_cross_border,
            lambda flow: bool(flow.get("automated_decision")),
            lambda flow: bool(flow.get("public_disclosure")),
        )
        units = []
        for flow in flows:
            if not any(check(flow) for check in triggers):
                continue
            units.append(
                _unit(
                    f"{flow['flow_id']}-pia",
                    f"{flow['name']}：事前完成个人信息保护影响评估",
                    flow.get("pia_done"),
                    flow["flow_id"],
                )
            )
        return units
    if check_id == "R01":
        days = org.get("dsr_response_days")
        return [
            _unit("R01-channel", "已公开查阅复制申请渠道", org["dsr_channel"]),
            _unit(
                "R01-sla",
                "答复时限不超过 15 日",
                days is not None and days <= 15,
            ),
        ]
    if check_id == "R02":
        return [
            _unit("R02-process", "已建立更正与删除处理流程", org["deletion_process"])
        ]
    if check_id == "R03":
        return [
            _unit("R03-format", "可按通用可机读格式提供数据副本", org["portability_format"])
        ]
    if check_id == "R04":
        return [
            _unit("R04-channel", "已公开投诉举报渠道", org["complaint_channel"])
        ]
    if check_id == "M01":
        units = []
        for flow in flows:
            if not is_cross_border(flow):
                continue
            units.append(
                _unit(
                    f"{flow['flow_id']}-filing",
                    f"{flow['name']}：已完成评估申报或标准合同备案",
                    flow.get("filing_done"),
                    flow["flow_id"],
                )
            )
        return units
    if check_id == "E01":
        return _flow_units(
            flows,
            lambda flow: flow.get("employee_monitoring"),
            "monitoring_notice",
            "已事前告知监控范围与目的",
        )
    if check_id == "E02":
        units = []
        for flow in flows:
            if "求职者" not in flow["subjects"]:
                continue
            months = flow.get("retention_months")
            units.append(
                _unit(
                    f"{flow['flow_id']}-recruit",
                    f"{flow['name']}：未录用简历留存不超过 24 个月",
                    months is not None and months <= 24,
                    flow["flow_id"],
                )
            )
        return units
    raise ValueError(f"未知检查项：{check_id}")


def _status(units: list[dict[str, Any]]) -> str:
    satisfied = sum(1 for unit in units if unit["satisfied"])
    if satisfied == len(units):
        return STATUS_OK
    if satisfied == 0:
        return STATUS_MISSING
    return STATUS_PARTIAL


def _severity(base: str, status: str) -> str | None:
    if status == STATUS_OK:
        return None
    if status == STATUS_MISSING:
        return base
    return SEVERITY_DOWNGRADE[base]


def _tier(severity: str | None, blocking: bool) -> str | None:
    if severity is None:
        return None
    if blocking or severity == "高":
        return "P1"
    return "P2" if severity == "中" else "P3"


def evaluate_case(case: dict[str, Any]) -> list[dict[str, Any]]:
    org = dict(case["org"])
    org["_drill"] = _parse_date(org.get("incident_drill_date"))
    as_of = _parse_date(case["assessment_date"])
    policies = []
    for policy in case["policies"]:
        row = dict(policy)
        row["_effective"] = _parse_date(policy.get("effective_date"))
        policies.append(row)
    flows = case["flows"]
    results = []
    for check_id in _applicable_ids(org, flows):
        item = CHECK_BY_ID[check_id]
        units = _units_for(check_id, org, flows, policies, as_of)
        if not units:
            continue
        status = _status(units)
        severity = _severity(item["base"], status)
        blocking = bool(item["blocking"]) and status == STATUS_MISSING
        results.append(
            {
                "check_id": check_id,
                "group": item["group"],
                "title": item["title"],
                "law": item["law"],
                "obligation": item["obligation"],
                "status": status,
                "severity": severity,
                "blocking": blocking,
                "tier": _tier(severity, blocking),
                "units": units,
            }
        )
    return results


def _parse_date(value: Any) -> date | None:
    if value in (None, ""):
        return None
    return date.fromisoformat(value)


def _propagate_tiers(findings: list[dict[str, Any]]) -> None:
    """前置检查项必须与它解锁的高优先级项同级，避免顺序约束自相矛盾。"""
    rank = {"P1": 1, "P2": 2, "P3": 3}
    by_check = {finding["check_id"]: finding for finding in findings}
    for _ in range(len(DEPENDENCIES) + 1):
        changed = False
        for before, after in DEPENDENCIES:
            left = by_check.get(before)
            right = by_check.get(after)
            if not left or not right:
                continue
            if rank[left["tier"]] > rank[right["tier"]]:
                left["tier"] = right["tier"]
                changed = True
        if not changed:
            break


def build_findings(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings = []
    for row in results:
        if row["status"] == "已具备":
            continue
        gaps = [unit for unit in row["units"] if not unit["satisfied"]]
        findings.append(
            {
                "finding_id": f"F-{row['check_id']}",
                "check_id": row["check_id"],
                "group": row["group"],
                "title": row["title"],
                "law": row["law"],
                "obligation": row["obligation"],
                "status": row["status"],
                "severity": row["severity"],
                "blocking": row["blocking"],
                "tier": row["tier"],
                "evidence_ids": [unit["unit_id"] for unit in gaps],
                "evidence_labels": [unit["label"] for unit in gaps],
                "flow_ids": sorted(
                    {unit["flow_id"] for unit in gaps if unit["flow_id"]}
                ),
            }
        )
    _propagate_tiers(findings)
    return findings


def build_risk(findings: list[dict[str, Any]]) -> dict[str, Any]:
    deduction = 0
    for finding in findings:
        table = MISSING_PENALTY if finding["status"] == "缺失" else PARTIAL_PENALTY
        deduction += table[finding["severity"]]
        if finding["blocking"]:
            deduction += BLOCKING_PENALTY
    score = max(0, 100 - deduction)
    if score >= 80:
        band = "低"
    elif score >= 55:
        band = "中"
    else:
        band = "高"
    return {
        "score": score,
        "band": band,
        "deduction": deduction,
        "high": sum(1 for row in findings if row["severity"] == "高"),
        "medium": sum(1 for row in findings if row["severity"] == "中"),
        "low": sum(1 for row in findings if row["severity"] == "低"),
        "blocking": sum(1 for row in findings if row["blocking"]),
    }


def build_conclusion(risk: dict[str, Any], score: int) -> str:
    if risk["blocking"] >= 2 or risk["high"] >= 3:
        return "不具备，需专项整改"
    if score < 80 or risk["high"] >= 1 or risk["blocking"] >= 1:
        return "需整改后复评"
    return "基本符合"


def order_constraints(findings: list[dict[str, Any]]) -> list[dict[str, str]]:
    open_ids = {finding["check_id"] for finding in findings}
    return [
        {"before": before, "after": after}
        for before, after in DEPENDENCIES
        if before in open_ids and after in open_ids
    ]
