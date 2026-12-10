"""输入契约与基础事实测试。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from privacy_compliance.domain.analysis import CaseValidationError, canonical_digest
from privacy_compliance.domain.engine import make_assessment_bundle
from privacy_compliance.iface.cli import app
from privacy_compliance.iface.web import app as web_app

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_PATH = ROOT / "examples" / "privacy-compliance-case.json"
runner = CliRunner()
client = TestClient(web_app)


def sample() -> dict[str, Any]:
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


def test_sample_is_synthetic_and_complete() -> None:
    case = sample()
    assert case["case_id"] == "privacy-compliance-synthetic-001"
    assert case["synthetic"] is True
    assert len(case["flows"]) >= 8
    assert case["sources"]


def test_bundle_exposes_hard_facts_and_blocking_items() -> None:
    bundle = make_assessment_bundle(sample())
    facts = bundle["hard_facts"]
    assert bundle["status"] == "facts_ready"
    assert bundle["artifact_kind"] == "数据处理整改行动清单"
    assert facts["applicable_count"] >= 20
    assert 0 < facts["coverage"]["ratio"] <= 1
    assert facts["blocking_finding_ids"]
    assert facts["conclusion"] in ("不具备，需专项整改", "需整改后复评")
    check_ids = {row["check_id"] for row in facts["checks"]}
    assert {"G02", "L02", "D04", "S04", "M01"} <= check_ids
    assert len(bundle["input_sha256"]) == 64


def test_missing_sources_is_rejected() -> None:
    case = sample()
    case["sources"] = []
    with pytest.raises(CaseValidationError) as exc:
        make_assessment_bundle(case)
    assert "sources" in str(exc.value)


def test_duplicate_flow_id_is_rejected() -> None:
    case = sample()
    case["flows"][1]["flow_id"] = case["flows"][0]["flow_id"]
    with pytest.raises(CaseValidationError) as exc:
        make_assessment_bundle(case)
    assert "重复" in str(exc.value)


def test_digest_is_stable() -> None:
    case = sample()
    assert canonical_digest(case) == canonical_digest(sample())


def test_cli_writes_facts(tmp_path: Path) -> None:
    out = tmp_path / "facts.json"
    result = runner.invoke(app, ["intake", "--input", str(SAMPLE_PATH), "--out", str(out)])
    assert result.exit_code == 0, result.output
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["status"] == "facts_ready"
    assert payload["hard_fact_summary"]["findings_total"] == len(payload["findings"])


def test_web_intake_rejects_empty_flows() -> None:
    case = sample()
    case["flows"] = []
    response = client.post("/api/intake", json=case)
    assert response.status_code == 422
    assert "flows" in response.json()["detail"]
