"""FastAPI 七页工作台：隐私合规整改清单。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from privacy_compliance import __version__
from privacy_compliance.domain.ai_settings import (
    clear_key,
    probe_saved,
    save_settings,
    settings_view,
)
from privacy_compliance.domain.analysis import CaseValidationError
from privacy_compliance.domain.engine import (
    ModelConfigError,
    ModelOutputError,
    apply_action_edits,
    confirm_bundle,
    export_record,
    make_assessment_bundle,
    review_case,
    run_agent_review,
)
from privacy_compliance.domain.model import ModelCallError, model_status
from privacy_compliance.domain.store import AssessmentStore

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_PATH = ROOT.parent / "examples" / "privacy-compliance-case.json"

app = FastAPI(title="隐私合规整改", version=__version__)
templates = Jinja2Templates(directory=str(ROOT / "templates"))
JSON_BODY = Body(...)
store = AssessmentStore()
app.mount("/static", StaticFiles(directory=str(ROOT / "static")), name="static")


def page(request: Request, name: str, context: dict[str, Any]) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name=name,
        context={
            "title": "隐私合规整改",
            "difference": "按数据流定位检查项，按依赖排整改顺序",
            "model_task": "根据数据流识别适用检查项和整改顺序",
            "artifact": "数据处理整改行动清单",
            "version": __version__,
            "active": context.pop("active", ""),
            **context,
        },
    )


@app.get("/", response_class=HTMLResponse)
def index(request: Request) -> HTMLResponse:
    return page(request, "landing.html", {})


@app.get("/app", response_class=HTMLResponse)
def app_home(request: Request) -> HTMLResponse:
    return page(request, "app_home.html", {"active": "app"})


@app.get("/records", response_class=HTMLResponse)
def records_page(request: Request) -> HTMLResponse:
    return page(request, "records.html", {"active": "records"})


@app.get("/records/{assessment_id}", response_class=HTMLResponse)
def record_page(request: Request, assessment_id: str) -> HTMLResponse:
    record = store.get(assessment_id)
    if not record:
        raise HTTPException(status_code=404, detail="未找到自查单")
    return page(request, "record_detail.html", {"active": "records", "record": record})


@app.get("/assistant", response_class=HTMLResponse)
def assistant_page(request: Request) -> HTMLResponse:
    return page(request, "assistant.html", {"active": "assistant"})


@app.get("/settings/ai", response_class=HTMLResponse)
def settings_ai(request: Request) -> HTMLResponse:
    return page(request, "settings_ai.html", {"active": "settings", "view": settings_view()})


@app.get("/help", response_class=HTMLResponse)
def help_page(request: Request) -> HTMLResponse:
    return page(request, "help.html", {"active": "help"})


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.get("/api/sample")
def sample() -> dict[str, Any]:
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


@app.get("/api/model-status")
def api_model_status() -> dict[str, Any]:
    return model_status()


@app.post("/api/intake")
def api_intake(case: dict[str, Any] = JSON_BODY) -> dict[str, Any]:
    try:
        return make_assessment_bundle(case)
    except CaseValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/agent")
def api_agent(case: dict[str, Any] = JSON_BODY) -> dict[str, Any]:
    try:
        return run_agent_review(case)
    except CaseValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ModelConfigError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ModelCallError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except (ModelOutputError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/review")
def api_review(payload: dict[str, Any] = JSON_BODY) -> dict[str, Any]:
    case = payload.get("case") if isinstance(payload.get("case"), dict) else payload
    try:
        return review_case(case)
    except ModelConfigError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ModelCallError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except (ModelOutputError, CaseValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/review/edit")
def api_review_edit(payload: dict[str, Any] = JSON_BODY) -> dict[str, Any]:
    bundle = payload.get("bundle")
    edits = payload.get("edits")
    if not isinstance(bundle, dict) or not isinstance(edits, dict):
        raise HTTPException(status_code=422, detail="需要 bundle 对象与 edits 对象")
    try:
        return apply_action_edits(bundle, {str(k): str(v) for k, v in edits.items()})
    except (ModelOutputError, CaseValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/confirm")
def api_confirm(payload: dict[str, Any] = JSON_BODY) -> dict[str, Any]:
    case = payload.get("case")
    bundle = payload.get("bundle") or payload
    if not isinstance(case, dict) or not isinstance(bundle, dict):
        raise HTTPException(status_code=422, detail="需要 case 与 bundle 对象")
    try:
        edits = payload.get("action_edits") or payload.get("edits") or {}
        if bundle.get("status") in {"reviewed", "review_ready"} and edits:
            return confirm_bundle(case, apply_action_edits(bundle, edits), store)
        return confirm_bundle(case, bundle, store)
    except (ModelOutputError, CaseValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/stats")
def api_stats() -> dict[str, Any]:
    records = store.list()
    return {
        "records": len(records),
        "agent_records": sum(
            1 for item in records if item.get("model_run", {}).get("status") == "validated"
        ),
    }


@app.get("/api/assessments")
def api_assessments() -> list[dict[str, Any]]:
    return [
        {
            "assessment_id": item["assessment_id"],
            "case_id": item["case_id"],
            "title": item.get("hard_facts", {}).get("title", ""),
            "created_at": item.get("created_at"),
            "risk_score": item.get("hard_facts", {}).get("risk", {}).get("score"),
            "findings_total": item.get("hard_facts", {}).get("counts", {}).get("findings_total"),
        }
        for item in store.list()
    ]


@app.get("/settings/ai/view")
def settings_view_api() -> dict[str, Any]:
    return settings_view()


@app.post("/settings/ai")
def settings_save(payload: dict[str, Any] = JSON_BODY) -> dict[str, Any]:
    base_url = payload.get("base_url")
    model = payload.get("model")
    if not isinstance(base_url, str) or not isinstance(model, str):
        raise HTTPException(status_code=422, detail="base_url 与 model 必须是字符串")
    api_key = payload.get("api_key")
    if api_key is not None and not isinstance(api_key, str):
        raise HTTPException(status_code=422, detail="api_key 必须是字符串")
    try:
        return save_settings(base_url, model, api_key)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.delete("/settings/ai/key")
def settings_clear() -> dict[str, Any]:
    return clear_key()


@app.post("/settings/ai/probe")
def settings_probe() -> dict[str, Any]:
    try:
        return probe_saved()
    except (ModelConfigError, ModelCallError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.get("/api/assessments/{assessment_id}")
def api_assessment_get(assessment_id: str) -> dict[str, Any]:
    record = store.get(assessment_id)
    if not record:
        raise HTTPException(status_code=404, detail="未找到自查单")
    return record


@app.get("/export.json", response_class=PlainTextResponse)
def export_json(assessment_id: str) -> PlainTextResponse:
    record = store.get(assessment_id)
    if not record:
        raise HTTPException(status_code=404, detail="未找到自查单")
    return PlainTextResponse(export_record(record, "json"), media_type="application/json")


@app.get("/export.md", response_class=PlainTextResponse)
def export_md(assessment_id: str) -> PlainTextResponse:
    record = store.get(assessment_id)
    if not record:
        raise HTTPException(status_code=404, detail="未找到自查单")
    return PlainTextResponse(export_record(record, "md"), media_type="text/markdown")


@app.get("/api/assessments/{assessment_id}/export.json", response_class=PlainTextResponse)
def api_export_json(assessment_id: str) -> PlainTextResponse:
    return export_json(assessment_id)


@app.get("/api/assessments/{assessment_id}/export.md", response_class=PlainTextResponse)
def api_export_md(assessment_id: str) -> PlainTextResponse:
    return export_md(assessment_id)
