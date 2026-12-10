"""端到端流程：合成端点复核、改写、确认幂等、导出与 Web 工作台。"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest
from conftest import SAMPLE_PATH, load_sample
from fastapi.testclient import TestClient

from privacy_compliance.domain.analysis import CaseValidationError
from privacy_compliance.domain.engine import (
    apply_action_edits,
    confirm_bundle,
    export_record,
    make_assessment_bundle,
    review_case,
)
from privacy_compliance.domain.model import ModelOutputError
from privacy_compliance.domain.store import AssessmentStore
from privacy_compliance.iface.web import app as web_app

client = TestClient(web_app)

EDITED_TEXT = (
    "由数据保护负责人牵头补齐敏感信息单独同意的文本、告知说明与签署留痕，"
    "完成复核后再开放相关处理活动。"
)


def _configure(monkeypatch: pytest.MonkeyPatch, base_url: str) -> None:
    monkeypatch.setenv("LLM_BASE_URL", base_url)
    monkeypatch.setenv("LLM_MODEL", "synthetic-gate-model")
    monkeypatch.setenv("LLM_API_KEY", "synthetic-key")


def _unconfigure(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY"):
        monkeypatch.delenv(name, raising=False)


def _evidence(bundle: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    facts = record["hard_facts"]
    return {
        "tool": "privacy_compliance",
        "transport": "synthetic-http-local",
        "model": bundle["model_run"]["model"],
        "model_run_status": bundle["model_run"]["status"],
        "http_requests": 1,
        "input_sha256": record["input_sha256"],
        "hard_facts_sha256": record["hard_facts_sha256"],
        "model_output_sha256": record["model_output_sha256"],
        "final_output_sha256": record["final_output_sha256"],
        "edited": record["edited"],
        "edit_count": len(record["edit_log"]),
        "conclusion": facts["conclusion"],
        "risk_score": facts["risk"]["score"],
        "risk_band": facts["risk"]["band"],
        "coverage_ratio": facts["coverage"]["ratio"],
        "applicable_count": facts["applicable_count"],
        "findings_total": facts["counts"]["findings_total"],
        "high": facts["counts"]["high"],
        "medium": facts["counts"]["medium"],
        "low": facts["counts"]["low"],
        "blocking": facts["counts"]["blocking"],
        "order_constraints": len(facts["order_constraints"]),
        "actions_total": len(record["review"]["actions"]),
        "wordings_total": len(record["review"]["wordings"]),
    }


def test_review_then_edit_confirm_and_export(
    monkeypatch: pytest.MonkeyPatch,
    synthetic_http: dict[str, Any],
    tmp_path: Path,
) -> None:
    _configure(monkeypatch, synthetic_http["base_url"])
    case = load_sample()
    bundle = review_case(case)
    assert bundle["status"] == "reviewed"
    assert bundle["model_run"]["status"] == "validated"
    assert bundle["model_run"]["model"] == "synthetic-gate-model"
    assert len(synthetic_http["calls"]) == 1
    assert bundle["final_output_sha256"] == bundle["model_output_sha256"]
    assert len(bundle["review"]["risk_notes"]) == len(bundle["hard_facts"]["findings"])

    edited = apply_action_edits(
        bundle,
        {"1": EDITED_TEXT},
    )
    assert edited["edited"] is True
    assert edited["final_output_sha256"] != edited["model_output_sha256"]
    assert edited["action_edit_log"][0]["step_no"] == 1

    store = AssessmentStore(tmp_path / "flow.db")
    record = confirm_bundle(case, edited, store)
    again = confirm_bundle(case, edited, store)
    assert again["assessment_id"] == record["assessment_id"]
    assert store.count() == 1
    assert record["version"] == "0.2.0"

    markdown = export_record(record, "md")
    assert "数据处理整改行动清单" in markdown
    assert "## 五、整改优先级与顺序约束" in markdown
    assert "## 六、整改行动清单" in markdown
    assert "## 八、整改话术" in markdown
    payload = json.loads(export_record(record, "json"))
    assert payload["assessment_id"] == record["assessment_id"]

    evidence_path = os.getenv("PRIVACY_COMPLIANCE_SYNTHETIC_EVIDENCE")
    if evidence_path:
        Path(evidence_path).write_text(
            json.dumps(_evidence(bundle, record), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )


def test_confirmed_record_cannot_be_reused_after_input_change(
    monkeypatch: pytest.MonkeyPatch,
    synthetic_http: dict[str, Any],
    tmp_path: Path,
) -> None:
    _configure(monkeypatch, synthetic_http["base_url"])
    case = load_sample()
    bundle = review_case(case)
    tampered = json.loads(json.dumps(case, ensure_ascii=False))
    tampered["flows"][1]["separate_consent"] = True
    with pytest.raises(CaseValidationError) as exc:
        confirm_bundle(tampered, bundle, AssessmentStore(tmp_path / "tamper.db"))
    assert "哈希" in str(exc.value)


def test_model_output_edit_cannot_bypass_gates(
    monkeypatch: pytest.MonkeyPatch,
    synthetic_http: dict[str, Any],
) -> None:
    _configure(monkeypatch, synthetic_http["base_url"])
    bundle = review_case(load_sample())
    bundle["model_output"]["risk_notes"][0]["severity"] = "低"
    with pytest.raises(ModelOutputError):
        apply_action_edits(bundle, {"1": EDITED_TEXT})


def test_web_health_sample_and_intake(monkeypatch: pytest.MonkeyPatch) -> None:
    _unconfigure(monkeypatch)
    assert client.get("/healthz").json()["status"] == "ok"
    page = client.get("/")
    assert page.status_code == 200
    assert "数据处理整改行动清单" in page.text
    assert "确认并保存" in page.text
    sample = client.get("/api/sample").json()
    assert sample["synthetic"] is True
    assert client.get("/api/model-status").json()["configured"] is False
    intake = client.post("/api/intake", json=sample)
    assert intake.status_code == 200
    assert intake.json()["status"] == "facts_ready"
    bad = json.loads(json.dumps(sample, ensure_ascii=False))
    bad["flows"] = []
    assert client.post("/api/intake", json=bad).status_code == 422


def test_web_review_fails_loudly_without_model(monkeypatch: pytest.MonkeyPatch) -> None:
    _unconfigure(monkeypatch)
    sample = client.get("/api/sample").json()
    response = client.post("/api/review", json={"case": sample})
    assert response.status_code == 503
    assert "未配置" in response.json()["detail"]


def test_web_full_loop_with_synthetic_endpoint(
    monkeypatch: pytest.MonkeyPatch,
    synthetic_http: dict[str, Any],
    tmp_path: Path,
) -> None:
    _configure(monkeypatch, synthetic_http["base_url"])
    monkeypatch.setenv("PRIVACY_COMPLIANCE_DB", str(tmp_path / "web.db"))
    sample = client.get("/api/sample").json()
    reviewed = client.post("/api/review", json={"case": sample})
    assert reviewed.status_code == 200, reviewed.text
    bundle = reviewed.json()
    assert bundle["status"] == "reviewed"

    edited = client.post(
        "/api/review/edit",
        json={
            "bundle": bundle,
            "edits": {"1": EDITED_TEXT},
        },
    )
    assert edited.status_code == 200, edited.text
    bundle = edited.json()

    confirmed = client.post("/api/confirm", json={"case": sample, "bundle": bundle})
    assert confirmed.status_code == 200, confirmed.text
    record = confirmed.json()
    assessment_id = record["assessment_id"]
    assert client.get(f"/api/assessments/{assessment_id}").status_code == 200
    md = client.get(f"/api/assessments/{assessment_id}/export.md")
    assert md.status_code == 200
    assert "整改行动清单" in md.text
    assert client.get(f"/api/assessments/{assessment_id}/export.json").status_code == 200
    assert client.get("/api/assessments/not-exist").status_code == 404


def test_bundle_without_model_reports_status(monkeypatch: pytest.MonkeyPatch) -> None:
    _unconfigure(monkeypatch)
    bundle = make_assessment_bundle(load_sample())
    assert bundle["status"] == "facts_ready"
    assert bundle["model_status"]["configured"] is False
    assert bundle["hard_fact_summary"]["conclusion"] == "不具备，需专项整改"
    assert SAMPLE_PATH.exists()
