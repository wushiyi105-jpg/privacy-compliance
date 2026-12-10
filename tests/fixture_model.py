"""合成模型输出的公共构造器：测试与本地冒烟共用，不依赖 pytest。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_PATH = ROOT / "examples" / "privacy-compliance-case.json"
PROMPT_PREFIX = "以下是程序算定的自查事实，请按系统要求输出 JSON：\n"

RISK_POINT = (
    "该检查项在现有数据流中缺少可复核的执行证据，义务要求与留存记录之间存在断点，"
    "需要补齐制度文本、办理痕迹与责任岗位。"
)
EXPOSURE = (
    "影响覆盖相关个人信息主体，一旦被投诉或监督检查将难以举证已履行告知与保护义务，"
    "可能带来限期整改与处罚风险。"
)
DETAIL = (
    "由{owner}牵头，围绕{title}补齐制度文本与执行记录，明确责任岗位和办理时限，"
    "完成后留存可复核证据并接受内部复评。"
)
WORDING = (
    "我们将补充完善该项制度与执行记录，明确责任岗位与办理时限，完成后留存可核查材料，"
    "并接受内部复核与后续抽查。"
)
CHANNEL_CYCLE = ("内部制度", "用户告知", "员工通知", "供应商函")
OWNER_CYCLE = ("数据保护负责人", "业务部门", "IT", "法务", "人力")


def load_sample() -> dict[str, Any]:
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


def ordered_findings(model_input: dict[str, Any]) -> list[dict[str, Any]]:
    """按优先级与依赖关系排出可执行的整改顺序。"""
    findings = model_input["findings"]
    by_check = {row["check_id"]: row for row in findings}
    edges = [
        (edge["before"], edge["after"])
        for edge in model_input["order_constraints"]
        if edge["before"] in by_check and edge["after"] in by_check
    ]
    rank = {"P1": 1, "P2": 2, "P3": 3}
    position = {row["check_id"]: index for index, row in enumerate(findings)}
    incoming = {check_id: set() for check_id in by_check}
    for before, after in edges:
        incoming[after].add(before)
    done: list[str] = []
    ordered: list[dict[str, Any]] = []
    while len(done) < len(by_check):
        ready = [
            check_id
            for check_id in by_check
            if check_id not in done and incoming[check_id].issubset(set(done))
        ]
        if not ready:
            ready = [check_id for check_id in by_check if check_id not in done]
        pick = min(ready, key=lambda cid: (rank[by_check[cid]["tier"]], position[cid]))
        done.append(pick)
        ordered.append(by_check[pick])
    return ordered


def _chunks(rows: list[dict[str, Any]], size: int = 3) -> list[list[dict[str, Any]]]:
    groups: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    for row in rows:
        if current and row["tier"] != current[0]["tier"]:
            groups.append(current)
            current = []
        current.append(row)
        if len(current) == size:
            groups.append(current)
            current = []
    if current:
        groups.append(current)
    return groups


def good_output(model_input: dict[str, Any]) -> dict[str, Any]:
    """按给定事实造一份能通过全部门禁的模型输出。"""
    findings = model_input["findings"]
    ordered = ordered_findings(model_input)
    notes = [
        {
            "finding_id": row["finding_id"],
            "severity": row["severity"],
            "flow_ids": list(row["flow_ids"]),
            "risk_point": f"{row['title']}缺少可复核的证据，义务要求与留存记录之间存在断点，"
            "需补齐制度文本与办理痕迹。",
            "exposure": EXPOSURE,
        }
        for row in findings
    ]
    windows = model_input["remediation_windows_days"]
    due_by_tier = {"P1": windows[1], "P2": windows[2], "P3": windows[3]}
    actions = []
    for index, group in enumerate(_chunks(ordered), start=1):
        first = group[0]
        owner = OWNER_CYCLE[(index - 1) % len(OWNER_CYCLE)]
        actions.append(
            {
                "step_no": index,
                "check_id": first["check_id"],
                "finding_ids": [row["finding_id"] for row in group],
                "title": f"{first['title']}整改",
                "detail": DETAIL.format(owner=owner, title=first["title"]),
                "owner": owner,
                "due_days": due_by_tier[first["tier"]],
            }
        )
    wordings = [
        {
            "finding_id": row["finding_id"],
            "channel": CHANNEL_CYCLE[(index - 1) % len(CHANNEL_CYCLE)],
            "text": WORDING,
        }
        for index, row in enumerate(ordered[:5], start=1)
    ]
    counts = model_input["counts"]
    risk = model_input["risk"]
    return {
        "summary": (
            f"本次自查共梳理 {counts['findings_total']} 条风险条目，"
            f"其中高 {counts['high']} 条、中 {counts['medium']} 条、低 {counts['low']} 条，"
            f"阻断 {counts['blocking']} 条，风险得分 {risk['score']}，"
            f"结论为{model_input['conclusion']}。程序已完成适用检查项与整改顺序判定，"
            "模型仅补充风险点、行动与话术；建议先处置阻断项及其前置条件，"
            "再按 P1 至 P3 推进整改并复评。"
        ),
        "risk_notes": notes,
        "actions": actions,
        "wordings": wordings,
    }
