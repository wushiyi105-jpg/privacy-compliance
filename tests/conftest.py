"""合成运行时模型端点：不依赖真实 Key，也不把桩当成语言模型。"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from fixture_model import PROMPT_PREFIX, SAMPLE_PATH, good_output, load_sample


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


__all__ = ["SAMPLE_PATH", "good_output", "load_sample", "synthetic_http"]
