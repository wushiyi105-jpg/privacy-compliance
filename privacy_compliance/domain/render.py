"""Markdown 导出：数据处理整改行动清单。"""

from __future__ import annotations

from typing import Any


def _table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return lines


def render_markdown(record: dict[str, Any]) -> str:
    facts = record["hard_facts"]
    review = record["review"]
    risk = facts["risk"]
    lines: list[str] = []
    lines.append(f"# {facts['title']}｜数据处理整改行动清单")
    lines.append("")
    lines.append(f"- 自查编号：`{record['assessment_id']}`")
    lines.append(f"- 自查基准日：{facts['as_of']}")
    lines.append(f"- 组织：{facts['org']['name']}（{facts['org']['industry']}）")
    lines.append(f"- 版本：{record['version']}")
    lines.append("")

    lines.append("## 一、结论摘要")
    lines.append("")
    lines.append(review["summary"])
    lines.append("")
    lines.append(
        f"- 体检结论：**{facts['conclusion']}**｜风险等级：{risk['band']}"
        f"（{risk['score']} 分）"
    )
    lines.append(
        f"- 适用检查项 {facts['applicable_count']} 项，已具备 {facts['satisfied_count']} 项，"
        f"覆盖率 {facts['coverage']['ratio'] * 100:.1f}%"
    )
    lines.append(
        f"- 风险条目 {facts['counts']['findings_total']} 条：高 {facts['counts']['high']}、"
        f"中 {facts['counts']['medium']}、低 {facts['counts']['low']}，"
        f"阻断 {facts['counts']['blocking']} 条"
    )
    lines.append("")

    lines.append("## 二、自查范围与数据流")
    lines.append("")
    lines.append(f"- 法域：{'、'.join(facts['org']['jurisdictions'])}")
    lines.append(
        f"- 个人信息主体数量：{facts['org']['data_subjects_count']}；"
        f"员工 {facts['org']['employees']} 人"
    )
    lines.append(f"- 数据流 {facts['flow_count']} 条")
    lines.append("")
    flow_rows = [
        [
            row["flow_id"],
            row["name"],
            "、".join(row["subjects"]),
            "是" if row["sensitive"] else "否",
            "是" if row["cross_border"] else "否",
            row["retention_months"] if row["retention_months"] is not None else "未约定",
        ]
        for row in facts["flows_summary"]
    ]
    lines.extend(
        _table(["编号", "数据流", "主体", "敏感信息", "跨境", "保存月数"], flow_rows)
    )
    lines.append("")

    lines.append("## 三、适用检查项总览")
    lines.append("")
    overview_rows = [
        [
            row["check_id"],
            row["group"],
            row["title"],
            row["status"],
            row["severity"] or "—",
            "是" if row["blocking"] else "否",
        ]
        for row in facts["checks"]
    ]
    lines.extend(_table(["编号", "分组", "检查项", "状态", "等级", "阻断"], overview_rows))
    lines.append("")

    lines.append("## 四、检查结果明细")
    lines.append("")
    for row in facts["checks"]:
        if row["status"] == "已具备":
            continue
        lines.append(f"### {row['check_id']} {row['title']}（{row['status']}）")
        lines.append("")
        lines.append(f"- 适用依据：{row['law']}｜义务要点：{row['obligation']}")
        for gap in row["gaps"]:
            suffix = f"（{gap['flow_id']}）" if gap["flow_id"] else ""
            lines.append(f"- 缺口：{gap['label']}{suffix}")
        lines.append("")

    lines.append("## 五、整改优先级与顺序约束")
    lines.append("")
    tier_names = {"P1": "P1 立即整改", "P2": "P2 限期整改", "P3": "P3 计划整改"}
    for tier in ("P1", "P2", "P3"):
        ids = facts["priority_tiers"][tier]
        lines.append(f"- {tier_names[tier]}：{('、'.join(ids) if ids else '无')}")
    lines.append("")
    if facts["order_constraints"]:
        pairs = [f"{edge['before']} → {edge['after']}" for edge in facts["order_constraints"]]
        lines.append("程序约束的先后关系：" + "；".join(pairs))
    else:
        lines.append("程序未发现跨检查项的强制先后关系。")
    lines.append("")

    lines.append("## 六、整改行动清单")
    lines.append("")
    action_rows = [
        [
            action["step_no"],
            action["check_id"],
            action["title"],
            action["owner"],
            f"{action['due_days']} 天",
            "、".join(action["finding_ids"]),
        ]
        for action in review["actions"]
    ]
    lines.extend(_table(["步骤", "检查项", "动作", "责任方", "时限", "覆盖条目"], action_rows))
    lines.append("")
    for action in review["actions"]:
        lines.append(f"{action['step_no']}. **{action['title']}**：{action['detail']}")
    lines.append("")

    lines.append("## 七、逐条风险说明")
    lines.append("")
    note_rows = [
        [
            note["finding_id"],
            note["severity"],
            "、".join(note["flow_ids"]) if note["flow_ids"] else "组织级",
            note["risk_point"],
            note["exposure"],
        ]
        for note in review["risk_notes"]
    ]
    lines.extend(_table(["条目", "等级", "涉及数据流", "风险点", "影响范围"], note_rows))
    lines.append("")

    lines.append("## 八、整改话术")
    lines.append("")
    wording_rows = [
        [item["finding_id"], item["channel"], item["text"]] for item in review["wordings"]
    ]
    lines.extend(_table(["条目", "使用场景", "话术"], wording_rows))
    lines.append("")

    lines.append("## 九、程序与模型分工")
    lines.append("")
    lines.append("- 程序负责：数据流关口识别、检查项适用判定、证据单元核对、状态与等级、"
                 "风险分与结论、整改优先级与依赖顺序约束、门禁与确认哈希。")
    lines.append("- 模型负责：在给定事实内定位具体风险点、撰写整改动作与沟通话术，"
                 "不得改写等级、顺序与结论。")
    lines.append(f"- 模型调用：{record['model_run']['model']}｜"
                 f"{record['model_run'].get('decisions', '-')} 次决策｜"
                 f"状态 {record['model_run']['status']}")
    lines.append(f"- 是否人工改写：{'是' if record['edited'] else '否'}"
                 f"（{len(record['edit_log'])} 处）")
    lines.append("")

    lines.append("## 十、摘要与边界")
    lines.append("")
    lines.append(f"- 输入摘要：`{record['input_sha256']}`")
    lines.append(f"- 硬事实摘要：`{record['hard_facts_sha256']}`")
    lines.append(f"- 模型输出摘要：`{record['model_output_sha256']}`")
    lines.append(f"- 确认版摘要：`{record['final_output_sha256']}`")
    lines.append("- 来源：")
    for source in record["source_refs"]:
        lines.append(f"  - {source['name']}（{source['version']}）")
    lines.append("")
    lines.append(
        "本清单为内部合规自查与整改准备材料，依据提供的数据流与制度事实生成；"
        "不构成法律意见，也不能替代监管认定。"
    )
    lines.append("")
    return "\n".join(lines)
