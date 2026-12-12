"""运行时模型调用与输出门禁：检查项、等级、顺序与措辞都由程序把关。"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any

from privacy_compliance.domain.analysis import (
    CHANNELS,
    OWNERS,
    SEVERITIES,
    CaseValidationError,
    sha256_value,
)

DEFAULT_TIMEOUT = 60.0
ENDPOINT_PATH = "/chat/completions"
PROMPT_PREFIX = "以下是程序算定的自查事实，请按系统要求输出 JSON：\n"

REQUIRED_KEYS = {"summary", "risk_notes", "actions", "wordings"}
RISK_NOTE_KEYS = {"finding_id", "severity", "flow_ids", "risk_point", "exposure"}
ACTION_KEYS = {"step_no", "check_id", "finding_ids", "title", "detail", "owner", "due_days"}
WORDING_KEYS = {"finding_id", "channel", "text"}

BANNED_PHRASES = (
    "零风险",
    "绝对安全",
    "保证合规",
    "100%合规",
    "完全合规",
    "免于处罚",
    "不会被罚",
    "监管认可",
    "已通过认证",
    "彻底解决",
    "法律意见",
    "包过",
    "绝不泄露",
    "伪造",
    "倒签",
    "补签日期",
    "删除日志",
    "销毁记录",
)

NUMBER_RE = re.compile(r"(?<![A-Za-z0-9])(\d+(?:\.\d+)?)")
THOUSANDS_RE = re.compile(r"(?<=\d),(?=\d{3}(?!\d))")

SUMMARY_MIN, SUMMARY_MAX = 80, 500
RISK_POINT_MIN, RISK_POINT_MAX = 25, 140
EXPOSURE_MIN, EXPOSURE_MAX = 20, 120
TITLE_MIN, TITLE_MAX = 8, 50
DETAIL_MIN, DETAIL_MAX = 30, 200
WORDING_MIN, WORDING_MAX = 40, 300
ACTIONS_MIN, ACTIONS_MAX = 5, 12
WORDINGS_MIN, WORDINGS_MAX = 3, 6


class ModelConfigError(RuntimeError):
    """运行时模型未配置或配置非法。"""


class ModelCallError(RuntimeError):
    """模型端点不可用或响应外壳异常。"""


class ModelOutputError(ValueError):
    """模型输出未通过门禁。"""


def _float_env(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ModelConfigError(f"环境变量 {name} 必须是数字") from exc
    if value <= 0:
        raise ModelConfigError(f"环境变量 {name} 必须大于 0")
    return value


def model_config() -> dict[str, Any]:
    base_url = (os.getenv("LLM_BASE_URL") or "").strip().rstrip("/")
    model = (os.getenv("LLM_MODEL") or "").strip()
    api_key = (os.getenv("LLM_API_KEY") or "").strip()
    pairs = (("LLM_BASE_URL", base_url), ("LLM_MODEL", model), ("LLM_API_KEY", api_key))
    missing = [name for name, value in pairs if not value]
    if missing:
        raise ModelConfigError(f"运行时模型未配置：缺少 {', '.join(missing)}")
    if not base_url.startswith(("http://", "https://")):
        raise ModelConfigError("LLM_BASE_URL 必须以 http:// 或 https:// 开头")
    return {
        "base_url": base_url,
        "model": model,
        "api_key": api_key,
        "timeout": _float_env("LLM_TIMEOUT", DEFAULT_TIMEOUT),
    }


def model_status() -> dict[str, Any]:
    try:
        config = model_config()
    except ModelConfigError as exc:
        return {"configured": False, "model": None, "host": None, "reason": str(exc)}
    parsed = urllib.parse.urlparse(config["base_url"])
    return {
        "configured": True,
        "model": config["model"],
        "host": parsed.hostname,
        "reason": None,
    }


def _system_prompt() -> str:
    owners = "、".join(OWNERS)
    channels = "、".join(CHANNELS)
    severities = "、".join(SEVERITIES)
    return (
        "你是一名隐私合规自查助手，服务对象是中小企业。"
        "程序已经完成数据流关口识别、检查项适用判定、状态与等级、风险分和整改顺序约束，"
        "你只能在给定事实内写风险点、整改行动与沟通话术。\n"
        "任务：根据数据流定位具体风险点，并给出可执行的整改行动清单与整改顺序。\n"
        "硬性要求：\n"
        "1. 只输出一个 JSON 对象，键必须只有 summary、risk_notes、actions、wordings。\n"
        f"2. summary：{SUMMARY_MIN}-{SUMMARY_MAX} 字，说明数据流范围、适用检查项数量、"
        "缺失与阻断情况、整改结论，不得承诺合规或免除处罚。\n"
        "3. risk_notes：逐条一条，覆盖全部风险条目，字段 finding_id、severity、"
        f"flow_ids、risk_point、exposure；severity 必须原样照抄给定等级（{severities}）；"
        "flow_ids 必须与该条目给定的数据流编号集合完全一致（无流级证据时给空数组）；"
        f"risk_point {RISK_POINT_MIN}-{RISK_POINT_MAX} 字说明具体风险点，"
        f"exposure {EXPOSURE_MIN}-{EXPOSURE_MAX} 字说明影响范围。\n"
        f"4. actions：{ACTIONS_MIN}-{ACTIONS_MAX} 条整改步骤，字段 step_no、check_id、"
        "finding_ids、title、detail、owner、due_days；step_no 从 1 连续递增；"
        "check_id 必须是给定的未达标检查项；finding_ids 是非空数组且引用给定条目；"
        f"title {TITLE_MIN}-{TITLE_MAX} 字，detail {DETAIL_MIN}-{DETAIL_MAX} 字，"
        f"owner 只能是 {owners}，due_days 只能取给定的整改窗口天数。\n"
        "  顺序规则：P1 必须全部排在 P2 之前，P2 必须全部排在 P3 之前；"
        "order_constraints 中每条 before 的步骤必须早于 after；"
        "全部阻断、高等级与缺失条目必须至少被一条行动覆盖。\n"
        f"5. wordings：{WORDINGS_MIN}-{WORDINGS_MAX} 条整改话术，字段 finding_id、"
        f"channel、text；channel 只能是 {channels}，text {WORDING_MIN}-{WORDING_MAX} 字，"
        "给出可直接使用的告知或制度表述。\n"
        "6. 文中出现的任何数字都必须来自给定事实，不得自行推算新数字。\n"
        "7. 禁止承诺、越权与伪造表述：不得说零风险、绝对安全、保证合规、"
        "已通过认证、免于处罚，不得建议伪造或倒签记录。\n"
        "8. 输出仅供内部整改准备，不构成法律意见。"
    )


def build_prompt(draft: dict[str, Any]) -> list[dict[str, str]]:
    payload = json.dumps(draft["model_input"], ensure_ascii=False, sort_keys=True)
    return [
        {"role": "system", "content": _system_prompt()},
        {"role": "user", "content": PROMPT_PREFIX + payload},
    ]


def _collect_numbers(value: Any, out: set[str]) -> None:
    if isinstance(value, bool) or value is None:
        return
    if isinstance(value, (int, float)):
        out.add(str(value))
        out.add(f"{float(value):.2f}")
        if float(value).is_integer():
            out.add(str(int(value)))
        return
    if isinstance(value, str):
        for match in NUMBER_RE.findall(value):
            out.add(match)
        return
    if isinstance(value, dict):
        for item in value.values():
            _collect_numbers(item, out)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _collect_numbers(item, out)


def allowed_numbers(draft: dict[str, Any]) -> set[str]:
    numbers: set[str] = set()
    _collect_numbers(draft["model_input"], numbers)
    return numbers


def _check_text(text: Any, field: str, low: int, high: int, numbers: set[str]) -> str:
    if not isinstance(text, str) or not text.strip():
        raise ModelOutputError(f"{field} 必须是非空字符串")
    text = text.strip()
    size = len(text)
    if size < low or size > high:
        raise ModelOutputError(f"{field} 长度必须为 {low}-{high} 字，实际 {size} 字")
    for phrase in BANNED_PHRASES:
        if phrase in text:
            raise ModelOutputError(f"{field} 不能出现「{phrase}」这类表述")
    for token in NUMBER_RE.findall(THOUSANDS_RE.sub("", text)):
        if token not in numbers:
            raise ModelOutputError(f"{field} 出现事实中不存在的数字「{token}」")
    return text


def _expect_object(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ModelOutputError(f"{field} 必须是对象")
    return value


def _expect_list(value: Any, field: str) -> list[Any]:
    if not isinstance(value, list):
        raise ModelOutputError(f"{field} 必须是数组")
    return value


def _tier_of(draft: dict[str, Any], check_id: str) -> str:
    for finding in draft["hard_facts"]["findings"]:
        if finding["check_id"] == check_id:
            return finding["tier"]
    raise ModelOutputError(f"check_id {check_id} 不是未达标检查项")


def validate_model_output(output: Any, draft: dict[str, Any]) -> dict[str, Any]:
    findings = draft["hard_facts"]["findings"]
    baseline = {row["finding_id"]: row for row in findings}
    flow_ids = {flow["flow_id"] for flow in draft["model_input"]["flows"]}
    numbers = allowed_numbers(draft)

    output = _expect_object(output, "模型输出")
    if set(output) != REQUIRED_KEYS:
        raise ModelOutputError(
            f"模型输出键必须只有 {sorted(REQUIRED_KEYS)}，实际 {sorted(output)}"
        )
    summary = _check_text(output["summary"], "summary", SUMMARY_MIN, SUMMARY_MAX, numbers)

    notes = _expect_list(output["risk_notes"], "risk_notes")
    if len(notes) != len(findings):
        raise ModelOutputError(f"risk_notes 应为 {len(findings)} 条，实际 {len(notes)} 条")
    seen: set[str] = set()
    normalized_notes: list[dict[str, Any]] = []
    for index, entry in enumerate(notes):
        entry = _expect_object(entry, f"risk_notes[{index}]")
        if set(entry) != RISK_NOTE_KEYS:
            raise ModelOutputError(f"risk_notes[{index}] 字段必须只有 {sorted(RISK_NOTE_KEYS)}")
        finding_id = entry["finding_id"]
        if finding_id not in baseline:
            raise ModelOutputError(f"risk_notes[{index}] 引用了不存在的条目 {finding_id}")
        if finding_id in seen:
            raise ModelOutputError(f"risk_notes[{index}] 重复说明条目 {finding_id}")
        seen.add(finding_id)
        expected = baseline[finding_id]["severity"]
        if entry["severity"] != expected:
            raise ModelOutputError(
                f"risk_notes[{index}] 的等级必须等于程序基线 {expected}，"
                f"实际 {entry['severity']}"
            )
        declared = entry["flow_ids"]
        if not isinstance(declared, list):
            raise ModelOutputError(f"risk_notes[{index}].flow_ids 必须是数组")
        for flow_id in declared:
            if flow_id not in flow_ids:
                raise ModelOutputError(f"risk_notes[{index}] 引用了未知数据流 {flow_id}")
        if set(declared) != set(baseline[finding_id]["flow_ids"]):
            raise ModelOutputError(
                f"risk_notes[{index}].flow_ids 必须等于该条目的流集合 "
                f"{sorted(baseline[finding_id]['flow_ids'])}"
            )
        risk_point = _check_text(
            entry["risk_point"],
            f"risk_notes[{index}].risk_point",
            RISK_POINT_MIN,
            RISK_POINT_MAX,
            numbers,
        )
        exposure = _check_text(
            entry["exposure"],
            f"risk_notes[{index}].exposure",
            EXPOSURE_MIN,
            EXPOSURE_MAX,
            numbers,
        )
        normalized_notes.append(
            {
                "finding_id": finding_id,
                "severity": entry["severity"],
                "flow_ids": list(declared),
                "risk_point": risk_point,
                "exposure": exposure,
            }
        )

    known_checks = {row["check_id"] for row in findings}
    actions = _expect_list(output["actions"], "actions")
    if not ACTIONS_MIN <= len(actions) <= ACTIONS_MAX:
        raise ModelOutputError(
            f"actions 必须为 {ACTIONS_MIN}-{ACTIONS_MAX} 条，实际 {len(actions)} 条"
        )
    normalized_actions: list[dict[str, Any]] = []
    tier_rank = {"P1": 1, "P2": 2, "P3": 3}
    last_rank = 0
    for index, entry in enumerate(actions, start=1):
        entry = _expect_object(entry, f"actions[{index}]")
        if set(entry) != ACTION_KEYS:
            raise ModelOutputError(f"actions[{index}] 字段必须只有 {sorted(ACTION_KEYS)}")
        if entry["step_no"] != index:
            raise ModelOutputError(f"actions[{index}].step_no 必须是连续的 {index}")
        check_id = entry["check_id"]
        if check_id not in known_checks:
            raise ModelOutputError(f"actions[{index}].check_id 不是未达标检查项：{check_id}")
        rank = tier_rank[_tier_of(draft, check_id)]
        if rank < last_rank:
            raise ModelOutputError(
                f"actions[{index}] 违反优先级顺序：P1 必须早于 P2、P2 必须早于 P3"
            )
        last_rank = rank
        related = entry["finding_ids"]
        if not isinstance(related, list) or not related:
            raise ModelOutputError(f"actions[{index}].finding_ids 必须是非空数组")
        for ref in related:
            if ref not in baseline:
                raise ModelOutputError(f"actions[{index}].finding_ids 引用了未知条目 {ref}")
        if len(set(related)) != len(related):
            raise ModelOutputError(f"actions[{index}].finding_ids 存在重复条目")
        owner = entry["owner"]
        if owner not in OWNERS:
            raise ModelOutputError(f"actions[{index}].owner 必须在 {'/'.join(OWNERS)} 之中")
        due_days = entry["due_days"]
        windows = draft["hard_facts"]["remediation_windows_days"]
        if isinstance(due_days, bool) or due_days not in windows:
            raise ModelOutputError(
                f"actions[{index}].due_days 只能取 {windows} 之一，实际 {due_days}"
            )
        title = _check_text(
            entry["title"], f"actions[{index}].title", TITLE_MIN, TITLE_MAX, numbers
        )
        detail = _check_text(
            entry["detail"], f"actions[{index}].detail", DETAIL_MIN, DETAIL_MAX, numbers
        )
        normalized_actions.append(
            {
                "step_no": index,
                "check_id": check_id,
                "finding_ids": list(related),
                "title": title,
                "detail": detail,
                "owner": owner,
                "due_days": due_days,
            }
        )

    positions: dict[str, int] = {}
    for action in normalized_actions:
        positions.setdefault(action["check_id"], action["step_no"])
    for edge in draft["hard_facts"]["order_constraints"]:
        before = positions.get(edge["before"])
        after = positions.get(edge["after"])
        if before is not None and after is not None and before >= after:
            raise ModelOutputError(
                f"整改顺序违反依赖：{edge['before']} 必须先于 {edge['after']} 完成"
            )

    referenced = {ref for action in normalized_actions for ref in action["finding_ids"]}
    must_cover = [
        row["finding_id"]
        for row in findings
        if row["blocking"] or row["severity"] == "高" or row["status"] == "缺失"
    ]
    missing = [finding_id for finding_id in must_cover if finding_id not in referenced]
    if missing:
        raise ModelOutputError(f"阻断、高等级或缺失条目未被行动覆盖：{', '.join(missing)}")

    wordings = _expect_list(output["wordings"], "wordings")
    if not WORDINGS_MIN <= len(wordings) <= WORDINGS_MAX:
        raise ModelOutputError(
            f"wordings 必须为 {WORDINGS_MIN}-{WORDINGS_MAX} 条，实际 {len(wordings)} 条"
        )
    normalized_wordings: list[dict[str, Any]] = []
    for index, entry in enumerate(wordings, start=1):
        entry = _expect_object(entry, f"wordings[{index}]")
        if set(entry) != WORDING_KEYS:
            raise ModelOutputError(f"wordings[{index}] 字段必须只有 {sorted(WORDING_KEYS)}")
        finding_id = entry["finding_id"]
        if finding_id not in baseline:
            raise ModelOutputError(f"wordings[{index}] 引用了不存在的条目 {finding_id}")
        channel = entry["channel"]
        if channel not in CHANNELS:
            raise ModelOutputError(
                f"wordings[{index}].channel 必须在 {'/'.join(CHANNELS)} 之中"
            )
        text = _check_text(
            entry["text"], f"wordings[{index}].text", WORDING_MIN, WORDING_MAX, numbers
        )
        normalized_wordings.append(
            {"finding_id": finding_id, "channel": channel, "text": text}
        )

    return {
        "summary": summary,
        "risk_notes": normalized_notes,
        "actions": normalized_actions,
        "wordings": normalized_wordings,
    }


def _parse_content(raw: str) -> Any:
    text = raw.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[-1] if "\n" in text else ""
        if text.rstrip().endswith("```"):
            text = text.rstrip()[: -3]
        text = text.strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ModelOutputError(f"模型输出不是合法 JSON：{exc}") from exc


def run_model(draft: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    config = model_config()
    prompt = build_prompt(draft)
    body = {
        "model": config["model"],
        "messages": prompt,
        "temperature": 0,
        "response_format": {"type": "json_object"},
    }
    payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
    url = config["base_url"] + ENDPOINT_PATH
    request = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {config['api_key']}",
        },
        method="POST",
    )
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=config["timeout"]) as response:  # noqa: S310
            raw = response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        raise ModelCallError(f"模型端点返回 HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ModelCallError(f"模型端点不可用：{exc}") from exc
    elapsed_ms = int((time.monotonic() - started) * 1000)

    try:
        envelope = json.loads(raw)
        content = envelope["choices"][0]["message"]["content"]
    except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
        raise ModelCallError("模型响应外壳异常，缺少 choices[0].message.content") from exc
    if not isinstance(content, str):
        raise ModelCallError("模型响应 content 不是字符串")

    parsed = _parse_content(content)
    review = validate_model_output(parsed, draft)
    run = {
        "run_id": str(uuid.uuid4()),
        "provider": "openai-compatible",
        "model": config["model"],
        "host": urllib.parse.urlparse(config["base_url"]).hostname,
        "endpoint_path": ENDPOINT_PATH,
        "temperature": 0,
        "response_format": "json_object",
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "elapsed_ms": elapsed_ms,
        "request_sha256": sha256_value(prompt),
        "output_sha256": sha256_value(review),
        "status": "validated",
    }
    return review, run


def validate_action_edits(
    edits: dict[str, str],
    review: dict[str, Any],
    draft: dict[str, Any],
) -> dict[str, Any]:
    """只允许改写 action.detail，改完必须重跑同一套门禁。"""
    if not edits:
        raise CaseValidationError("没有可应用的改写")
    known = {str(action["step_no"]): action for action in review["actions"]}
    unknown = [key for key in edits if key not in known]
    if unknown:
        raise CaseValidationError(f"未知的步骤编号：{', '.join(sorted(unknown))}")
    patched = json.loads(json.dumps(review, ensure_ascii=False))
    for action in patched["actions"]:
        key = str(action["step_no"])
        if key in edits:
            action["detail"] = edits[key]
    return validate_model_output(patched, draft)


PLANNER_SYSTEM = (
    "你是隐私合规整改的规划器。每一轮只能输出一个 JSON 决策："
    '{"action":"tool","tool":"工具名","args":{...},"reason":"为什么查"} 或 '
    '{"action":"final","output":{...},"reason":"为什么可收口"}。'
    "只读工具返回程序已算好的检查项、数据流、证据与来源，不得改写事实、不得下调等级或优先级。"
    "最多 5 轮；给出 final 前必须至少成功调用一次工具；工具报错时改查其他工具。"
    "final 的 output 必须严格符合：summary（30-260 字）、risk_notes（每个 finding 一条，"
    "severity 等于程序等级，flow_ids 等于该条目的流集合，"
    "risk_point 说明风险机理，exposure 说明后果）、"
    "actions（3-8 条，step_no 连续，check_id 必须是未达标项，"
    "按 P1→P2→P3 排序，finding_ids 非空并覆盖阻断/高/缺失条目，"
    "owner 合法，due_days 取程序允许窗口）、"
    "wordings（3-6 条，channel 合法，text 是该条目的整改告知或用户沟通措辞）。"
    "禁止承诺监管结果、禁止伪造法条；数字逐字来自事实。只输出 JSON。"
)


def _endpoint(base_url: str) -> str:
    base = base_url.rstrip("/")
    return base if base.endswith("/chat/completions") else f"{base}/chat/completions"


def chat_json(
    messages: list[dict[str, str]],
    *,
    config: dict[str, str] | None = None,
    retries: int = 0,
) -> dict[str, Any]:
    config = config or model_config()
    payload = {
        "model": config["model"],
        "messages": messages,
        "temperature": 0,
        "response_format": {"type": "json_object"},
    }
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if config["api_key"]:
        headers["Authorization"] = f"Bearer {config['api_key']}"
    endpoint = _endpoint(config["base_url"])
    attempts = retries + 1
    for attempt in range(attempts):
        request = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=float(config["timeout"])) as response:
                raw = response.read()
            break
        except urllib.error.HTTPError as exc:
            raise ModelCallError(f"模型接口返回 HTTP 错误：{exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if attempt + 1 >= attempts:
                raise ModelCallError(f"模型接口网络错误：{exc}") from exc
            time.sleep(0.5 * (attempt + 1))
    try:
        envelope = json.loads(raw.decode("utf-8"))
        content = envelope["choices"][0]["message"]["content"]
    except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
        raise ModelCallError("模型响应外壳不合法") from exc
    if not isinstance(content, str):
        raise ModelCallError("模型消息体必须是 JSON 字符串")
    try:
        parsed = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ModelOutputError(f"模型输出不是合法 JSON：{exc}") from exc
    if not isinstance(parsed, dict):
        raise ModelOutputError("模型输出必须是 JSON 对象")
    return parsed


def probe_model() -> dict[str, Any]:
    config = model_config()
    started = time.monotonic()
    try:
        chat_json(
            [{"role": "user", "content": "只回复 {\"status\":\"ok\"} 的 JSON。"}],
            config=config,
        )
    except (ModelCallError, ModelOutputError) as exc:
        return {"status": "failed", "detail": str(exc), "model": config["model"]}
    return {
        "status": "ok",
        "model": config["model"],
        "host": urllib.parse.urlparse(config["base_url"]).netloc,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
    }


def _trace_view(trace: list[dict[str, Any]]) -> list[dict[str, Any]]:
    view = []
    for item in trace[-4:]:
        observation = item.get("observation")
        if isinstance(observation, dict):
            text = json.dumps(observation, ensure_ascii=False, separators=(",", ":"))
            if len(text) > 1600:
                observation = {"truncated": text[:1600]}
        view.append(
            {
                "step": item.get("step"),
                "action": item.get("action"),
                "tool": item.get("tool"),
                "args": item.get("args"),
                "reason": item.get("reason"),
                "ok": item.get("ok"),
                "error": item.get("error"),
                "observation": observation,
                "observation_sha256": item.get("observation_sha256"),
            }
        )
    return view


def planner_messages(draft: dict[str, Any], state: dict[str, Any]) -> list[dict[str, str]]:
    payload = {
        "task": draft["model_task"],
        "artifact_kind": draft["artifact_kind"],
        "counts": draft["hard_facts"]["counts"],
        "risk": draft["hard_facts"]["risk"],
        "status_counts": draft["hard_facts"]["status_counts"],
        "priority_tiers": draft["hard_facts"]["priority_tiers"],
        "unmet_checks": [
            {
                "check_id": item["check_id"],
                "title": item["title"],
                "status": item["status"],
                "severity": item["severity"],
                "tier": item["tier"],
                "blocking": item["blocking"],
            }
            for item in draft["hard_facts"]["checks"]
            if item["status"] != "达标"
        ],
        "flows": [
            {"flow_id": flow["flow_id"], "name": flow["name"], "sensitive": flow.get("sensitive")}
            for flow in draft["model_input"]["flows"]
        ],
        "findings": draft["findings"],
        "step": state["step"],
        "tools": state["tools"],
        "trace": _trace_view(state["trace"]),
    }
    return [
        {"role": "system", "content": PLANNER_SYSTEM},
        {"role": "user", "content": json.dumps(payload, ensure_ascii=False, separators=(",", ":"))},
    ]
