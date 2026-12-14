"""合成运行时模型端点：不依赖真实 Key，也不把桩当成语言模型。"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from fixture_model import PROMPT_PREFIX, SAMPLE_PATH, good_output, load_sample

from privacy_compliance.domain.analysis import sha256_value
from privacy_compliance.domain.model import base_request_sha256, validate_model_output


class _Handler(BaseHTTPRequestHandler):
    calls: list[dict[str, Any]] = []

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        body = json.loads(raw or b"{}")
        _Handler.calls.append(body)
        content = body["messages"][1]["content"]
        model_input = json.loads(content.split(PROMPT_PREFIX, 1)[-1])
        output = good_output(model_input)
        envelope = {
            "id": "synthetic-1",
            "object": "chat.completion",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(output, ensure_ascii=False),
                    },
                    "finish_reason": "stop",
                }
            ],
        }
        data = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args: Any) -> None:
        return


@pytest.fixture
def synthetic_http() -> Iterator[dict[str, Any]]:
    _Handler.calls = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    yield {"base_url": f"http://{host}:{port}/v1", "calls": _Handler.calls}
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


@pytest.fixture
def sample_case() -> dict[str, Any]:
    return load_sample()


@pytest.fixture
def isolated_db(tmp_path, monkeypatch) -> Path:
    db = tmp_path / "assessments.db"
    monkeypatch.setenv("PRIVACY_COMPLIANCE_DB", str(db))
    for key in ("LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY", "LLM_TIMEOUT"):
        monkeypatch.delenv(key, raising=False)
    return db


def build_review(draft: dict[str, Any]) -> dict[str, Any]:
    return validate_model_output(good_output(draft["model_input"]), draft)


def build_model_run(review: dict[str, Any], draft: dict[str, Any]) -> dict[str, Any]:
    return {
        "run_id": "synthetic-run-0001",
        "provider": "openai-compatible",
        "model": "synthetic-privacy",
        "host": "127.0.0.1",
        "endpoint_path": "/chat/completions",
        "temperature": 0,
        "response_format": "json_object",
        "created_at": "2026-12-10T11:00:00+00:00",
        "elapsed_ms": 14,
        "request_sha256": base_request_sha256(draft, "synthetic-privacy"),
        "output_sha256": sha256_value(review),
        "status": "validated",
        "stage": "base",
    }


class SyntheticModel:
    """本地合成 OpenAI 兼容端点，只回放预置内容，不访问外网。"""

    def __init__(
        self,
        content: str,
        *,
        status: int = 200,
        envelope: bool = True,
        queue: list[dict[str, Any]] | None = None,
    ) -> None:
        self.content = content
        self.status = status
        self.envelope = envelope
        self.queue: list[dict[str, Any]] = list(queue or [])
        self.requests: list[dict[str, Any]] = []
        self.authorization: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b"{}"
                outer.authorization.append(self.headers.get("Authorization", ""))
                try:
                    outer.requests.append(json.loads(raw.decode("utf-8")))
                except json.JSONDecodeError:
                    outer.requests.append({"raw": raw.decode("utf-8", "replace")})
                if outer.status != 200:
                    self.send_response(outer.status)
                    self.end_headers()
                    self.wfile.write(b"{}")
                    return
                if outer.queue:
                    content = json.dumps(outer.queue.pop(0), ensure_ascii=False)
                elif outer.envelope:
                    content = outer.content
                else:
                    content = None
                body = {"choices": [{"message": {"role": "assistant", "content": content}}]}
                payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args: Any) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}/v1"

    def __enter__(self) -> SyntheticModel:
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def synthetic_model(monkeypatch):
    servers: list[SyntheticModel] = []

    def _start(
        content: str,
        *,
        status: int = 200,
        envelope: bool = True,
        queue: list[dict[str, Any]] | None = None,
    ) -> SyntheticModel:
        server = SyntheticModel(
            content, status=status, envelope=envelope, queue=queue
        ).__enter__()
        servers.append(server)
        monkeypatch.setenv("LLM_BASE_URL", server.base_url)
        monkeypatch.setenv("LLM_MODEL", "synthetic-privacy")
        monkeypatch.setenv("LLM_API_KEY", "synthetic-not-a-real-key")
        monkeypatch.setenv("LLM_TIMEOUT", "5")
        return server

    yield _start

    for server in servers:
        server.__exit__()


__all__ = [
    "SAMPLE_PATH",
    "build_model_run",
    "build_review",
    "good_output",
    "load_sample",
    "synthetic_http",
]
