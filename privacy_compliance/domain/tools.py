"""只读工具：隐私检查项、数据流、证据、政策与来源。"""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Callable
from typing import Any

TOOL_VERSION = "1.0"
TOOL_STEP_LIMIT = 5


class ToolError(ValueError):
    """工具名、参数或选择不合法。"""


class ToolNotFoundError(ToolError):
    """工具未注册。"""


class ToolArgumentError(ToolError):
    """参数不符合工具契约。"""


def _sha(value: Any) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _require_str(args: dict[str, Any], key: str) -> str:
    if key not in args:
        raise ToolArgumentError(f"missing argument: {key}")
    value = args[key]
    if not isinstance(value, str) or not value.strip():
        raise ToolArgumentError(f"argument {key} must be a non-empty string")
    return value.strip()


def _require_one(args: dict[str, Any], keys: tuple[str, ...]) -> None:
    extra = [key for key in args if key not in keys]
    if extra:
        raise ToolArgumentError(f"unexpected arguments: {sorted(extra)}")


class ToolRegistry:
    def __init__(self, draft: dict[str, Any], case: dict[str, Any]) -> None:
        self.draft = draft
        self.case = case
        self.facts = draft["hard_facts"]
        self._tools: dict[str, tuple[str, Callable[[dict[str, Any]], dict[str, Any]]]] = {
            "privacy_profile": (
                "组织与自查概况：主体、行业、法域、人数、数据主体量、检查项总数、未达标数、风险分与阻断数",
                self._privacy_profile,
            ),
            "flow_detail": (
                "按 F 编号读取数据流：名称、目的、主体、数据类型、敏感/跨境/留存与涉及检查项",
                self._flow_detail,
            ),
            "check_detail": (
                "按 G 编号读取检查项：分组、法律依据、义务、状态、等级、优先级、缺口与关联流",
                self._check_detail,
            ),
            "finding_detail": (
                "按 F-G 编号读取待整改条目：分组、状态、等级、阻断、优先级、证据与关联流",
                self._finding_detail,
            ),
            "policy_detail": (
                "按 POL 编号读取制度文档：名称、是否存在、生效日与覆盖检查项",
                self._policy_detail,
            ),
            "evidence_lookup": (
                "按 E 编号读取证据：所属检查项、标签、数据流与是否满足",
                self._evidence_lookup,
            ),
            "source_lookup": (
                "按 S 序号读取口径来源名称、版本与生效日",
                self._source_lookup,
            ),
        }

    @property
    def names(self) -> list[str]:
        return sorted(self._tools)

    def describe(self) -> list[dict[str, Any]]:
        return [
            {"name": name, "description": desc}
            for name, (desc, _) in sorted(self._tools.items())
        ]

    def call(self, name: Any, args: Any) -> dict[str, Any]:
        if not isinstance(name, str) or name not in self._tools:
            raise ToolNotFoundError(f"unknown tool: {name!r}")
        if not isinstance(args, dict):
            raise ToolArgumentError("arguments must be an object")
        _, handler = self._tools[name]
        observation = handler(copy.deepcopy(args))
        return {
            "tool": name,
            "args": copy.deepcopy(args),
            "observation": copy.deepcopy(observation),
            "observation_sha256": _sha(observation),
        }

    def _privacy_profile(self, args: dict[str, Any]) -> dict[str, Any]:
        _require_one(args, ())
        facts = self.facts
        return {
            "case_id": self.draft["case_id"],
            "title": facts["title"],
            "as_of": facts["as_of"],
            "org": facts["org"],
            "flow_count": facts["flow_count"],
            "applicable_count": facts["applicable_count"],
            "satisfied_count": facts["satisfied_count"],
            "coverage": facts["coverage"],
            "status_counts": facts["status_counts"],
            "risk": facts["risk"],
            "blocking_finding_ids": facts["blocking_finding_ids"],
        }

    def _flow_detail(self, args: dict[str, Any]) -> dict[str, Any]:
        flow_id = _require_str(args, "flow_id")
        _require_one(args, ("flow_id",))
        for flow in self.draft["model_input"]["flows"]:
            if flow["flow_id"] == flow_id:
                return {
                    "flow_id": flow["flow_id"],
                    "name": flow["name"],
                    "purpose": flow["purpose"],
                    "subjects": flow["subjects"],
                    "data_categories": flow["data_categories"],
                    "sensitive": flow.get("sensitive"),
                    "cross_border": flow.get("cross_border"),
                    "retention_months": flow.get("retention_months"),
                    "check_ids": flow.get("check_ids", []),
                }
        raise ToolArgumentError(f"unknown flow: {flow_id}")

    def _check_detail(self, args: dict[str, Any]) -> dict[str, Any]:
        check_id = _require_str(args, "check_id")
        _require_one(args, ("check_id",))
        for check in self.facts["checks"]:
            if check["check_id"] == check_id:
                return {
                    "check_id": check["check_id"],
                    "title": check["title"],
                    "group": check["group"],
                    "law": check["law"],
                    "obligation": check["obligation"],
                    "status": check["status"],
                    "severity": check["severity"],
                    "blocking": check["blocking"],
                    "tier": check["tier"],
                    "gaps": check["gaps"],
                }
        raise ToolArgumentError(f"unknown check: {check_id}")

    def _finding_detail(self, args: dict[str, Any]) -> dict[str, Any]:
        finding_id = _require_str(args, "finding_id")
        _require_one(args, ("finding_id",))
        for item in self.facts["findings"]:
            if item["finding_id"] == finding_id:
                return {
                    "finding_id": item["finding_id"],
                    "check_id": item["check_id"],
                    "group": item["group"],
                    "title": item["title"],
                    "status": item["status"],
                    "severity": item["severity"],
                    "blocking": item["blocking"],
                    "tier": item["tier"],
                    "evidence_ids": item["evidence_ids"],
                    "flow_ids": item["flow_ids"],
                }
        raise ToolArgumentError(f"unknown finding: {finding_id}")

    def _policy_detail(self, args: dict[str, Any]) -> dict[str, Any]:
        doc_id = _require_str(args, "doc_id")
        _require_one(args, ("doc_id",))
        for policy in self.case.get("policies", []):
            if policy["doc_id"] == doc_id:
                return dict(policy)
        raise ToolArgumentError(f"unknown policy: {doc_id}")

    def _evidence_lookup(self, args: dict[str, Any]) -> dict[str, Any]:
        evidence_id = _require_str(args, "evidence_id")
        _require_one(args, ("evidence_id",))
        for item in self.draft["evidence"]:
            if item["evidence_id"] == evidence_id:
                return dict(item)
        raise ToolArgumentError(f"unknown evidence id: {evidence_id}")

    def _source_lookup(self, args: dict[str, Any]) -> dict[str, Any]:
        index = _require_str(args, "source_id")
        _require_one(args, ("source_id",))
        if not index.startswith("S") or not index[1:].isdigit():
            raise ToolArgumentError("source_id must look like S1")
        position = int(index[1:]) - 1
        sources = self.facts["source_refs"]
        if position < 0 or position >= len(sources):
            raise ToolArgumentError(f"unknown source: {index}")
        source = sources[position]
        return {"source_id": index, **source}
