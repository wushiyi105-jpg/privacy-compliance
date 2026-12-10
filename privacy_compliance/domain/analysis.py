"""隐私合规自查的规则底座：检查项书目、输入契约与稳定摘要。"""

from __future__ import annotations

import hashlib
import json
from datetime import date
from typing import Any

ARTIFACT_KIND = "数据处理整改行动清单"
MODEL_TASK = "根据数据流识别适用检查项和整改顺序"

SEVERITIES = ("高", "中", "低")
OWNERS = ("数据保护负责人", "业务部门", "IT", "法务", "人力")
CHANNELS = ("内部制度", "用户告知", "员工通知", "供应商函")
LEGAL_BASES = ("同意", "合同", "法定义务", "公共利益", "其他")
TRANSFER_MECHANISMS = ("安全评估", "标准合同", "认证", "未确定")
RECIPIENT_TYPES = ("受托方", "共享第三方", "境外接收方")
REMEDIATION_WINDOWS = (7, 15, 30, 60, 90)
JURISDICTIONS = ("中国大陆", "欧盟", "其他")

CHECK_ITEMS: list[dict[str, Any]] = [
    {
        "id": "G01",
        "group": "治理基础",
        "title": "隐私政策与告知文本",
        "law": "个保法/GDPR",
        "base": "高",
        "blocking": False,
        "obligation": "以显著方式、清晰易懂的语言告知处理目的、方式、种类与保存期限。",
    },
    {
        "id": "G02",
        "group": "治理基础",
        "title": "个人信息保护负责人",
        "law": "个保法",
        "base": "高",
        "blocking": True,
        "obligation": "处理个人信息达到规定数量的处理者应指定负责人并公开联系方式。",
    },
    {
        "id": "G03",
        "group": "治理基础",
        "title": "员工隐私培训",
        "law": "个保法/GDPR",
        "base": "中",
        "blocking": False,
        "obligation": "对处理个人信息的岗位人员开展定期培训并留存记录。",
    },
    {
        "id": "G04",
        "group": "治理基础",
        "title": "处理活动记录（ROPA）",
        "law": "个保法/GDPR",
        "base": "中",
        "blocking": False,
        "obligation": "记录处理目的、类别、接收方、保存期限与安全措施。",
    },
    {
        "id": "L01",
        "group": "合法性基础",
        "title": "同意机制",
        "law": "个保法/GDPR",
        "base": "高",
        "blocking": False,
        "obligation": "基于同意的处理须自愿、明确作出，并可随时撤回。",
    },
    {
        "id": "L02",
        "group": "合法性基础",
        "title": "敏感个人信息单独同意",
        "law": "个保法",
        "base": "高",
        "blocking": True,
        "obligation": "处理敏感个人信息应取得单独同意并告知必要性与影响。",
    },
    {
        "id": "L03",
        "group": "合法性基础",
        "title": "未成年人监护人同意",
        "law": "个保法",
        "base": "高",
        "blocking": True,
        "obligation": "处理不满十四周岁未成年人信息须取得监护人单独同意。",
    },
    {
        "id": "L04",
        "group": "合法性基础",
        "title": "合同与法定义务基础",
        "law": "个保法/GDPR",
        "base": "中",
        "blocking": False,
        "obligation": "以合同或法定义务为基础的处理须留存依据文件与范围说明。",
    },
    {
        "id": "D01",
        "group": "数据流控制",
        "title": "最小必要收集",
        "law": "个保法/GDPR",
        "base": "中",
        "blocking": False,
        "obligation": "收集范围限于实现处理目的的最小种类与最短频次。",
    },
    {
        "id": "D02",
        "group": "数据流控制",
        "title": "委托处理协议",
        "law": "个保法/GDPR",
        "base": "高",
        "blocking": True,
        "obligation": "委托处理须订立协议，明确处理目的、期限、方式与安全义务。",
    },
    {
        "id": "D03",
        "group": "数据流控制",
        "title": "第三方共享清单",
        "law": "个保法/GDPR",
        "base": "高",
        "blocking": False,
        "obligation": "向第三方提供个人信息须告知接收方名称、联系方式与处理目的。",
    },
    {
        "id": "D04",
        "group": "数据流控制",
        "title": "跨境传输路径",
        "law": "个保法/GDPR",
        "base": "高",
        "blocking": True,
        "obligation": "出境须选择安全评估、标准合同或认证等法定路径之一。",
    },
    {
        "id": "D05",
        "group": "数据流控制",
        "title": "自动化决策告知与拒绝",
        "law": "个保法/GDPR",
        "base": "高",
        "blocking": False,
        "obligation": "自动化决策须告知逻辑与影响，并提供不针对个人特征的选项。",
    },
    {
        "id": "D06",
        "group": "数据流控制",
        "title": "营销推送与退订",
        "law": "个保法/GDPR",
        "base": "中",
        "blocking": False,
        "obligation": "营销推送须取得同意并提供便捷退订方式。",
    },
    {
        "id": "D07",
        "group": "数据流控制",
        "title": "保存期限与删除",
        "law": "个保法/GDPR",
        "base": "中",
        "blocking": False,
        "obligation": "保存期限应为实现目的所必需的最短时间，到期删除或匿名化。",
    },
    {
        "id": "D08",
        "group": "数据流控制",
        "title": "公开披露审查",
        "law": "个保法",
        "base": "高",
        "blocking": True,
        "obligation": "公开个人信息须单独同意并履行事前审查与去标识化评估。",
    },
    {
        "id": "S01",
        "group": "安全措施",
        "title": "加密与访问控制",
        "law": "个保法/GDPR",
        "base": "高",
        "blocking": True,
        "obligation": "敏感信息须加密存储与传输，并按角色控制访问权限。",
    },
    {
        "id": "S02",
        "group": "安全措施",
        "title": "操作审计日志",
        "law": "个保法/GDPR",
        "base": "中",
        "blocking": False,
        "obligation": "对个人信息访问、导出、删除等操作留痕并可追溯。",
    },
    {
        "id": "S03",
        "group": "安全措施",
        "title": "安全事件响应与通报",
        "law": "个保法/GDPR",
        "base": "高",
        "blocking": True,
        "obligation": "建立事件预案、定期演练，并在规定时限内通报与告知。",
    },
    {
        "id": "S04",
        "group": "安全措施",
        "title": "个人信息保护影响评估",
        "law": "个保法/GDPR",
        "base": "高",
        "blocking": True,
        "obligation": "敏感信息、跨境、自动化决策等场景须事前完成影响评估。",
    },
    {
        "id": "R01",
        "group": "权利响应",
        "title": "查阅复制请求响应",
        "law": "个保法/GDPR",
        "base": "中",
        "blocking": False,
        "obligation": "提供便捷的查阅复制渠道，并在法定期限内答复。",
    },
    {
        "id": "R02",
        "group": "权利响应",
        "title": "更正与删除流程",
        "law": "个保法/GDPR",
        "base": "中",
        "blocking": False,
        "obligation": "建立更正、补充与删除的处理流程并留痕。",
    },
    {
        "id": "R03",
        "group": "权利响应",
        "title": "数据可携带",
        "law": "GDPR",
        "base": "中",
        "blocking": False,
        "obligation": "以结构化、通用、可机读格式提供个人数据副本。",
    },
    {
        "id": "R04",
        "group": "权利响应",
        "title": "投诉与举报渠道",
        "law": "个保法/GDPR",
        "base": "低",
        "blocking": False,
        "obligation": "公开投诉举报渠道，并建立受理与反馈记录。",
    },
    {
        "id": "M01",
        "group": "监管申报",
        "title": "出境备案与申报",
        "law": "个保法",
        "base": "高",
        "blocking": True,
        "obligation": "按选定出境路径完成安全评估申报或标准合同备案。",
    },
    {
        "id": "E01",
        "group": "员工数据",
        "title": "员工监控告知",
        "law": "个保法",
        "base": "中",
        "blocking": False,
        "obligation": "办公场所监控、行为审计须事前告知并说明必要性。",
    },
    {
        "id": "E02",
        "group": "员工数据",
        "title": "招聘数据留存",
        "law": "个保法",
        "base": "低",
        "blocking": False,
        "obligation": "未录用者信息应在合理期限后删除，最长不超过两年。",
    },
]

CHECK_BY_ID = {item["id"]: item for item in CHECK_ITEMS}

# 前项必须先于后项完成：告知先于同意，评估先于出境，负责人先于事件响应。
DEPENDENCIES: list[tuple[str, str]] = [
    ("G01", "L01"),
    ("G01", "L02"),
    ("G01", "L03"),
    ("G01", "D05"),
    ("G01", "D06"),
    ("G02", "S03"),
    ("G02", "R01"),
    ("G02", "R04"),
    ("G04", "D02"),
    ("G04", "D03"),
    ("G04", "S02"),
    ("D02", "D03"),
    ("S04", "D04"),
    ("S04", "M01"),
    ("S04", "D05"),
    ("D04", "M01"),
    ("D07", "R02"),
    ("S01", "S02"),
]

SEVERITY_DOWNGRADE = {"高": "中", "中": "低", "低": "低"}
MISSING_PENALTY = {"高": 14, "中": 7, "低": 3}
PARTIAL_PENALTY = {"高": 7, "中": 4, "低": 2}
BLOCKING_PENALTY = 6


class CaseValidationError(ValueError):
    """输入数据缺少必需事实或字段非法。"""


def squash(text: str) -> str:
    return "".join(text.split())


def sha256_value(value: Any) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CaseValidationError(f"{field} 必须是非空字符串")
    return value.strip()


def _bool(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise CaseValidationError(f"{field} 必须是布尔值")
    return value


def _int(value: Any, field: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CaseValidationError(f"{field} 必须是整数")
    if value < minimum:
        raise CaseValidationError(f"{field} 不能小于 {minimum}")
    return value


def _date(value: Any, field: str) -> date:
    raw = _text(value, field)
    try:
        return date.fromisoformat(raw)
    except ValueError as exc:
        raise CaseValidationError(f"{field} 必须是 YYYY-MM-DD 日期") from exc


def _optional_date(value: Any, field: str) -> date | None:
    if value in (None, ""):
        return None
    return _date(value, field)


def _optional_int(value: Any, field: str) -> int | None:
    if value is None:
        return None
    return _int(value, field, 0)


def _validate_org(org: Any) -> None:
    if not isinstance(org, dict):
        raise CaseValidationError("org 必须是对象")
    for field in ("name", "industry"):
        _text(org.get(field), f"org.{field}")
    jurisdictions = org.get("jurisdictions")
    if not isinstance(jurisdictions, list) or not jurisdictions:
        raise CaseValidationError("org.jurisdictions 必须是非空数组")
    for index, item in enumerate(jurisdictions):
        if item not in JURISDICTIONS:
            raise CaseValidationError(
                f"org.jurisdictions[{index}] 必须是 {'/'.join(JURISDICTIONS)}"
            )
    _int(org.get("data_subjects_count"), "org.data_subjects_count")
    _int(org.get("employees"), "org.employees")
    for field in (
        "dpo_appointed",
        "ropa_maintained",
        "incident_plan",
        "dsr_channel",
        "deletion_process",
        "portability_format",
        "complaint_channel",
    ):
        _bool(org.get(field), f"org.{field}")
    _optional_date(org.get("incident_drill_date"), "org.incident_drill_date")
    _optional_date(org.get("training_date"), "org.training_date")
    _optional_int(org.get("dsr_response_days"), "org.dsr_response_days")


def _validate_category(category: Any, field: str) -> None:
    if not isinstance(category, dict):
        raise CaseValidationError(f"{field} 必须是对象")
    _text(category.get("name"), f"{field}.name")
    for flag in ("personal", "sensitive", "children"):
        _bool(category.get(flag), f"{field}.{flag}")


def _validate_recipient(recipient: Any, field: str) -> None:
    if not isinstance(recipient, dict):
        raise CaseValidationError(f"{field} 必须是对象")
    _text(recipient.get("recipient_id"), f"{field}.recipient_id")
    _text(recipient.get("name"), f"{field}.name")
    if recipient.get("type") not in RECIPIENT_TYPES:
        raise CaseValidationError(f"{field}.type 必须是 {'/'.join(RECIPIENT_TYPES)}")
    _text(recipient.get("region"), f"{field}.region")
    _bool(recipient.get("contract_signed"), f"{field}.contract_signed")
    _bool(recipient.get("listed"), f"{field}.listed")


def _validate_flow(flow: Any, index: int) -> None:
    field = f"flows[{index}]"
    if not isinstance(flow, dict):
        raise CaseValidationError(f"{field} 必须是对象")
    for key in ("flow_id", "name", "purpose"):
        _text(flow.get(key), f"{field}.{key}")
    subjects = flow.get("subjects")
    if not isinstance(subjects, list) or not subjects:
        raise CaseValidationError(f"{field}.subjects 必须是非空数组")
    for item in subjects:
        _text(item, f"{field}.subjects[]")
    categories = flow.get("data_categories")
    if not isinstance(categories, list) or not categories:
        raise CaseValidationError(f"{field}.data_categories 必须是非空数组")
    for cat_index, category in enumerate(categories):
        _validate_category(category, f"{field}.data_categories[{cat_index}]")
    if flow.get("legal_basis") not in LEGAL_BASES:
        raise CaseValidationError(f"{field}.legal_basis 必须是 {'/'.join(LEGAL_BASES)}")
    for key in (
        "consent",
        "separate_consent",
        "guardian_consent",
        "basis_documented",
        "minimal_necessary",
        "cross_border",
        "automated_decision",
        "automated_notice",
        "opt_out",
        "marketing",
        "public_disclosure",
        "disclosure_review",
        "employee_monitoring",
        "monitoring_notice",
        "pia_done",
        "encryption",
        "access_control",
        "access_log",
        "filing_done",
    ):
        _bool(flow.get(key), f"{field}.{key}")
    _text(flow.get("storage_region"), f"{field}.storage_region")
    _optional_int(flow.get("retention_months"), f"{field}.retention_months")
    _int(flow.get("scale"), f"{field}.scale")
    mechanism = flow.get("transfer_mechanism")
    if mechanism not in (None,) + TRANSFER_MECHANISMS:
        raise CaseValidationError(
            f"{field}.transfer_mechanism 必须是 {'/'.join(TRANSFER_MECHANISMS)} 或 null"
        )
    recipients = flow.get("recipients", [])
    if not isinstance(recipients, list):
        raise CaseValidationError(f"{field}.recipients 必须是数组")
    for rec_index, recipient in enumerate(recipients):
        _validate_recipient(recipient, f"{field}.recipients[{rec_index}]")


def _validate_policies(policies: Any) -> None:
    if not isinstance(policies, list) or not policies:
        raise CaseValidationError("policies 必须是非空数组")
    for index, policy in enumerate(policies):
        field = f"policies[{index}]"
        if not isinstance(policy, dict):
            raise CaseValidationError(f"{field} 必须是对象")
        _text(policy.get("doc_id"), f"{field}.doc_id")
        _text(policy.get("name"), f"{field}.name")
        _bool(policy.get("present"), f"{field}.present")
        _optional_date(policy.get("effective_date"), f"{field}.effective_date")
        covers = policy.get("covers")
        if not isinstance(covers, list):
            raise CaseValidationError(f"{field}.covers 必须是数组")
        for cover in covers:
            if cover not in CHECK_BY_ID:
                raise CaseValidationError(f"{field}.covers 引用了未知检查项 {cover}")


def validate_case(case: dict[str, Any]) -> None:
    if not isinstance(case, dict):
        raise CaseValidationError("case 根节点必须是对象")
    for field in ("case_id", "title", "assessment_date", "context"):
        _text(case.get(field), field)
    _date(case.get("assessment_date"), "assessment_date")
    if not isinstance(case.get("synthetic"), bool):
        raise CaseValidationError("synthetic 必须是布尔值")
    _validate_org(case.get("org"))
    flows = case.get("flows")
    if not isinstance(flows, list) or not flows:
        raise CaseValidationError("flows 必须是非空数组")
    seen: set[str] = set()
    for index, flow in enumerate(flows):
        _validate_flow(flow, index)
        flow_id = flow["flow_id"].strip()
        if flow_id in seen:
            raise CaseValidationError(f"flows[{index}].flow_id 重复：{flow_id}")
        seen.add(flow_id)
    _validate_policies(case.get("policies"))
    sources = case.get("sources")
    if not isinstance(sources, list) or not sources:
        raise CaseValidationError("sources 必须是非空数组")
    for index, source in enumerate(sources):
        if not isinstance(source, dict):
            raise CaseValidationError(f"sources[{index}] 必须是对象")
        _text(source.get("name"), f"sources[{index}].name")
        _text(source.get("version"), f"sources[{index}].version")


def source_refs(case: dict[str, Any]) -> list[dict[str, str]]:
    return [
        {"name": item["name"].strip(), "version": item["version"].strip()}
        for item in case["sources"]
    ]


def canonical_digest(case: dict[str, Any]) -> str:
    return sha256_value(case)
