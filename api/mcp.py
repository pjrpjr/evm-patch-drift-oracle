"""Vercel Python serverless entrypoint exposing Streamable HTTP MCP + HTTP 402 x402 on /mcp and /x402/*."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler
from pathlib import Path
import sys

_ROOT = str(Path(__file__).resolve().parent.parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from evm_drift_mcp import handle_http_mcp_request


class handler(BaseHTTPRequestHandler):
    """Vercel serverless HTTP handler delegating to pure-stdlib evm_drift_mcp."""

    def _dispatch(self) -> None:
        length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(min(max(length, 0), 2 * 1024 * 1024)) if length > 0 else b""
        req_headers = {k: v for k, v in self.headers.items()}
        status, resp_headers, payload = handle_http_mcp_request(
            self.command, self.path, body, headers=req_headers
        )
        self.send_response(status)
        for key, value in resp_headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    do_GET = _dispatch
    do_POST = _dispatch
    do_OPTIONS = _dispatch

    def log_message(self, format: str, *args: object) -> None:
        return
