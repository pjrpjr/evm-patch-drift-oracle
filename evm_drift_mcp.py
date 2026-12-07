#!/usr/bin/env python3
"""Zero-dependency Python 3 stdlib MCP server (stdio + Streamable HTTP /mcp + HTTP 402 x402).

Exposes 7 EVM patch-drift, proxy safety, pre-tx security evidence, RFC 9116 disclosure lookup,
and Base Mainnet USDC x402 verification tools.
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sys
from typing import Any, BinaryIO, Callable, Dict, List, Mapping, Optional, Sequence

import evm_patch_drift_oracle as oracle
import evm_security_evidence as evidence

__version__ = "2.0.1"
SERVER_NAME = "evm-patch-drift-oracle"
REGISTRY_NAME = "io.github.pjrpjr/evm-patch-drift-oracle"
MCP_PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26")

_REPO_URL = "https://github.com/pjrpjr/evm-patch-drift-oracle"
_WEBSITE_URL = "https://pjrpjr.github.io/evm-patch-drift-oracle/"
_DEFAULT_READONLY_LOCAL_HINTS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}
_NETWORK_READONLY_HINTS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": True,
}

TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "inspect_patch_drift",
        "description": (
            "Inspect live EVM contract bytecode, resolve EIP-1967/1822/Beacon/Zeppelin/EIP-1167 proxies, "
            "verify UUPS proxiableUUID(), run read-only view probes, cross-check Sourcify v2 source bytecode, "
            "and emit canonical SHA-256 capture evidence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "address": {"type": "string", "description": "Target 20-byte 0x-prefixed EVM contract address."},
                "chain": {
                    "type": "string",
                    "default": "ethereum",
                    "description": "Target chain (ethereum, arbitrum, base, optimism, bsc, polygon, avalanche, gnosis).",
                },
                "view_probes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Up to 8 read-only ABI function signatures (e.g. 'owner()', 'paused()').",
                },
                "include_tsa": {"type": "boolean", "default": False, "description": "Attach optional FreeTSA RFC 3161 timestamp."},
                "repo_expectation": {"type": "object", "description": "Optional GitHub repo bytecode/version expectation guard."},
            },
            "required": ["address"],
            "additionalProperties": False,
        },
        "annotations": dict(_NETWORK_READONLY_HINTS),
    },
    {
        "name": "list_protocol_presets",
        "description": "List all built-in live multi-chain DeFi protocol contract presets supported by inspect_preset_drift.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": dict(_DEFAULT_READONLY_LOCAL_HINTS),
    },
    {
        "name": "inspect_preset_drift",
        "description": "Batch-inspect all live contracts in a built-in DeFi protocol preset and summarize proxy/drift status.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "preset": {"type": "string", "description": "Preset key from list_protocol_presets (e.g. aave_v4_eth, oneinch_aqua_eth)."},
                "include_tsa": {"type": "boolean", "default": False},
            },
            "required": ["preset"],
            "additionalProperties": False,
        },
        "annotations": dict(_NETWORK_READONLY_HINTS),
    },
    {
        "name": "pre_tx_security_evidence",
        "description": (
            "Full Pre-Tx / Pre-Audit Security Evidence Organ combining proxy/bytecode drift inspection, "
            "Routescan source cross-check, optional RFC 9116 security.txt disclosure lookup, unified risk grade "
            "(GREEN/AMBER/RED), and Base USDC x402 settlement metadata."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "address": {"type": "string", "description": "Target 20-byte EVM contract address."},
                "chain": {"type": "string", "default": "ethereum"},
                "domain": {"type": "string", "description": "Optional public HTTPS protocol domain for RFC 9116 security.txt lookup."},
                "view_probes": {"type": "array", "items": {"type": "string"}},
                "include_routescan": {"type": "boolean", "default": True},
                "include_tsa": {"type": "boolean", "default": False},
            },
            "required": ["address"],
            "additionalProperties": False,
        },
        "annotations": dict(_NETWORK_READONLY_HINTS),
    },
    {
        "name": "verify_drift_receipt",
        "description": "Deterministically verify capture_sha256 and evidence_sha256 integrity of an evidence JSON report offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "report": {"type": "object", "description": "JSON report produced by inspect_patch_drift or pre_tx_security_evidence."},
                "expected_sha256": {"type": "string", "description": "Optional 64-char hex digest to assert against."},
            },
            "required": ["report"],
            "additionalProperties": False,
        },
        "annotations": dict(_DEFAULT_READONLY_LOCAL_HINTS),
    },
    {
        "name": "verify_base_usdc_x402",
        "description": (
            "Verify an irreversible Base Mainnet USDC (eip155:8453) ERC-20 Transfer receipt to the recipient wallet "
            "via Base public RPC eth_getTransactionReceipt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tx_hash": {"type": "string", "description": "0x-prefixed 64-hex-char Base mainnet transaction hash."},
                "expected_recipient": {"type": "string", "default": evidence.DEFAULT_X402_RECIPIENT},
                "min_amount_micros": {"type": "integer", "default": evidence.DEFAULT_X402_PRICE_MICROS, "minimum": 1},
            },
            "required": ["tx_hash"],
            "additionalProperties": False,
        },
        "annotations": dict(_NETWORK_READONLY_HINTS),
    },
    {
        "name": "resolve_security_contact",
        "description": "Resolve RFC 9116 /.well-known/security.txt disclosure contacts, PGP keys, and bounty policy URLs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Public HTTPS protocol domain (e.g. 1inch.io, lido.fi, pendle.finance)."}
            },
            "required": ["domain"],
            "additionalProperties": False,
        },
        "annotations": dict(_NETWORK_READONLY_HINTS),
    },
]

_TOOL_NAMES = {t["name"] for t in TOOL_DEFINITIONS}
_CONSUMED_X402_TX_HASHES: set[str] = set()
_MAX_CONSUMED_CACHE = 4096


def _dispatch_tool(name: str, arguments: Mapping[str, Any]) -> Dict[str, Any]:
    if name not in _TOOL_NAMES:
        raise KeyError(name)
    if name == "list_protocol_presets":
        return oracle.list_protocol_presets()
    if name == "inspect_patch_drift":
        return oracle.inspect_patch_drift(
            str(arguments.get("address") or ""),
            chain=str(arguments.get("chain") or "ethereum"),
            view_probes=list(arguments["view_probes"]) if arguments.get("view_probes") is not None else None,
            include_tsa=bool(arguments.get("include_tsa", False)),
            repo_expectation=dict(arguments["repo_expectation"]) if isinstance(arguments.get("repo_expectation"), Mapping) else None,
        )
    if name == "inspect_preset_drift":
        return oracle.inspect_preset_drift(
            str(arguments.get("preset") or ""),
            include_tsa=bool(arguments.get("include_tsa", False)),
        )
    if name == "pre_tx_security_evidence":
        return evidence.build_pre_tx_security_evidence(
            str(arguments.get("address") or ""),
            chain=str(arguments.get("chain") or "ethereum"),
            domain=str(arguments["domain"]) if arguments.get("domain") is not None else None,
            view_probes=list(arguments["view_probes"]) if arguments.get("view_probes") is not None else None,
            include_routescan=bool(arguments.get("include_routescan", True)),
            include_tsa=bool(arguments.get("include_tsa", False)),
        )
    if name == "verify_drift_receipt":
        return evidence.verify_drift_receipt(
            arguments.get("report") or {},
            expected_sha256=str(arguments["expected_sha256"]) if arguments.get("expected_sha256") is not None else None,
        )
    if name == "verify_base_usdc_x402":
        return evidence.verify_base_usdc_x402(
            str(arguments.get("tx_hash") or ""),
            expected_recipient=str(arguments.get("expected_recipient") or evidence.DEFAULT_X402_RECIPIENT),
            min_amount_micros=int(arguments.get("min_amount_micros") or evidence.DEFAULT_X402_PRICE_MICROS),
        )
    if name == "resolve_security_contact":
        return evidence.resolve_security_contact(str(arguments.get("domain") or ""))
    raise KeyError(name)


def _rpc_error(req_id: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _rpc_result(req_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def handle_jsonrpc_message(
    msg: Any,
    *,
    dispatcher: Optional[Callable[[str, Mapping[str, Any]], Dict[str, Any]]] = None,
) -> Optional[Dict[str, Any]]:
    """Process one JSON-RPC 2.0 MCP message and return response dict or None for notifications."""
    if not isinstance(msg, Mapping):
        return _rpc_error(None, -32600, "Invalid Request: expected JSON object.")
    if msg.get("jsonrpc") != "2.0":
        return _rpc_error(msg.get("id"), -32600, "Invalid Request: 'jsonrpc' must be '2.0'.")
    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return _rpc_error(msg.get("id"), -32600, "Invalid Request: missing string 'method'.")

    has_id = "id" in msg
    req_id = msg.get("id")
    params = msg.get("params")
    if params is None:
        params = {}
    if not has_id or method.startswith("notifications/"):
        return None

    if method == "initialize":
        requested = params.get("protocolVersion") if isinstance(params, Mapping) else None
        negotiated = requested if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS else MCP_PROTOCOL_VERSION
        return _rpc_result(
            req_id,
            {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
                "instructions": (
                    "Pure-stdlib EVM proxy resolver, Sourcify v2 + Routescan patch-drift oracle, RFC 9116 disclosure lookup, "
                    "and Base Mainnet USDC x402 pre-tx security evidence server."
                ),
            },
        )
    if method == "ping":
        return _rpc_result(req_id, {})
    if method == "prompts/list":
        return _rpc_result(req_id, {"prompts": []})
    if method == "resources/list":
        return _rpc_result(req_id, {"resources": []})
    if method == "resources/templates/list":
        return _rpc_result(req_id, {"resourceTemplates": []})
    if method == "tools/list":
        return _rpc_result(req_id, {"tools": TOOL_DEFINITIONS})
    if method == "tools/call":
        if not isinstance(params, Mapping):
            return _rpc_error(req_id, -32602, "Invalid params: expected object.")
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return _rpc_error(req_id, -32602, "Invalid params: missing tool 'name'.")
        tool_args = params.get("arguments")
        if tool_args is None:
            tool_args = {}
        if not isinstance(tool_args, Mapping):
            return _rpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object.")
        fn = dispatcher or _dispatch_tool
        try:
            payload = fn(tool_name, tool_args)
        except KeyError:
            return _rpc_error(req_id, -32602, f"Invalid params: unknown tool '{tool_name}'.")
        except Exception as exc:
            return _rpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc), "tool": tool_name}, ensure_ascii=False)}],
                    "isError": True,
                },
            )
        return _rpc_result(
            req_id,
            {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                "isError": False,
            },
        )
    return _rpc_error(req_id, -32601, f"Method not found: '{method}'.")


def _write_message(out: BinaryIO, payload: Mapping[str, Any], *, framed: bool) -> None:
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framed:
        header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        out.write(header + body)
    else:
        out.write(body + b"\n")
    out.flush()


def serve_stdio(stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    """Serve MCP JSON-RPC 2.0 over stdio (newline-delimited + Content-Length auto-detect)."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer

    while True:
        raw_line = in_stream.readline()
        if not raw_line:
            break
        stripped = raw_line.strip()
        if not stripped:
            continue

        framed = False
        if stripped.lower().startswith(b"content-length:"):
            framed = True
            try:
                content_len = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                _write_message(out_stream, _rpc_error(None, -32700, "Parse error: invalid Content-Length header."), framed=False)
                continue
            while True:
                hdr = in_stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            raw_body = in_stream.read(content_len)
            if not raw_body:
                break
        else:
            raw_body = stripped

        try:
            msg = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            _write_message(out_stream, _rpc_error(None, -32700, f"Parse error: {exc}"), framed=framed)
            continue

        resp = handle_jsonrpc_message(msg)
        if resp is not None:
            _write_message(out_stream, resp, framed=framed)
    return 0


def _handle_x402_paid_request(
    clean_path: str,
    raw_body: bytes,
    headers: Mapping[str, str],
    base_headers: Dict[str, str],
    *,
    payment_verifier: Optional[Callable[[str], Dict[str, Any]]] = None,
    evidence_builder: Optional[Callable[[Mapping[str, Any]], Dict[str, Any]]] = None,
    consumed_hashes: Optional[set[str]] = None,
) -> tuple[int, Dict[str, str], bytes]:
    hdr_lower = {str(k).lower(): str(v) for k, v in headers.items()}
    tx_hash = (hdr_lower.get("x-base-tx-hash") or "").strip().lower()
    if not tx_hash and raw_body:
        try:
            parsed_preview = json.loads(raw_body.decode("utf-8"))
            if isinstance(parsed_preview, Mapping) and parsed_preview.get("payment_tx_hash"):
                tx_hash = str(parsed_preview.get("payment_tx_hash") or "").strip().lower()
        except Exception:
            pass

    if not tx_hash:
        challenge = evidence.build_x402_challenge(resource_path=clean_path)
        hdrs = dict(base_headers)
        hdrs["Content-Type"] = "application/json; charset=utf-8"
        hdrs["X-Payment-Required"] = json.dumps(challenge["accepts"][0], separators=(",", ":"))
        return 402, hdrs, json.dumps(challenge, ensure_ascii=False, indent=2).encode("utf-8")

    cache = consumed_hashes if consumed_hashes is not None else _CONSUMED_X402_TX_HASHES
    if tx_hash in cache:
        hdrs = dict(base_headers)
        hdrs["Content-Type"] = "application/json; charset=utf-8"
        return 409, hdrs, json.dumps({"error": "x402_tx_hash_already_consumed", "tx_hash": tx_hash}).encode("utf-8")

    try:
        verifier = payment_verifier or evidence.verify_base_usdc_x402
        p_res = verifier(tx_hash)
    except Exception as exc:
        hdrs = dict(base_headers)
        hdrs["Content-Type"] = "application/json; charset=utf-8"
        return 402, hdrs, json.dumps({"error": "invalid_payment_proof", "detail": str(exc)}).encode("utf-8")

    if not p_res.get("verified"):
        challenge = evidence.build_x402_challenge(resource_path=clean_path)
        challenge["payment_verification"] = p_res
        hdrs = dict(base_headers)
        hdrs["Content-Type"] = "application/json; charset=utf-8"
        return 402, hdrs, json.dumps(challenge, ensure_ascii=False, indent=2).encode("utf-8")

    try:
        args = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        if not isinstance(args, Mapping):
            raise ValueError("Expected JSON object payload.")
    except Exception as exc:
        hdrs = dict(base_headers)
        hdrs["Content-Type"] = "application/json; charset=utf-8"
        return 400, hdrs, json.dumps({"error": f"Invalid JSON body: {exc}"}).encode("utf-8")

    if len(cache) >= _MAX_CONSUMED_CACHE:
        cache.clear()
    cache.add(tx_hash)

    try:
        out = evidence_builder(args) if evidence_builder else _dispatch_tool("pre_tx_security_evidence", args)
        out["x402_payment_verified"] = p_res
    except Exception as exc:
        hdrs = dict(base_headers)
        hdrs["Content-Type"] = "application/json; charset=utf-8"
        return 400, hdrs, json.dumps({"error": str(exc), "x402_payment_verified": p_res}).encode("utf-8")

    hdrs = dict(base_headers)
    hdrs["Content-Type"] = "application/json; charset=utf-8"
    return 200, hdrs, json.dumps(out, ensure_ascii=False, indent=2).encode("utf-8")


def handle_http_mcp_request(
    method: str,
    path: str,
    raw_body: bytes = b"",
    *,
    headers: Optional[Mapping[str, str]] = None,
    dispatcher: Optional[Callable[[str, Mapping[str, Any]], Dict[str, Any]]] = None,
    payment_verifier: Optional[Callable[[str], Dict[str, Any]]] = None,
    evidence_builder: Optional[Callable[[Mapping[str, Any]], Dict[str, Any]]] = None,
    consumed_hashes: Optional[set[str]] = None,
) -> tuple[int, Dict[str, str], bytes]:
    """Pure-stdlib Streamable HTTP MCP + HTTP 402 x402 handler (shared by --http and Vercel api/mcp.py)."""
    base_headers: Dict[str, str] = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Authorization, X-Base-Tx-Hash",
        "X-Evm-Patch-Drift-Oracle-Version": __version__,
    }
    upper_method = (method or "GET").upper()
    clean_path = (path or "/").split("?", 1)[0]

    if upper_method == "OPTIONS":
        return 204, base_headers, b""

    if upper_method == "GET":
        discovery = {
            "name": SERVER_NAME,
            "registry_name": REGISTRY_NAME,
            "version": __version__,
            "status": "ok",
            "transport": "streamable-http",
            "endpoint": "/mcp",
            "x402_paid_endpoint": "/x402/pre-tx-security-evidence",
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "supportedProtocolVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
            "tools_count": len(TOOL_DEFINITIONS),
            "tools": [t["name"] for t in TOOL_DEFINITIONS],
            "repository": _REPO_URL,
            "website": _WEBSITE_URL,
            "x402": evidence.build_x402_challenge(resource_path="/x402/pre-tx-security-evidence")["accepts"][0],
            "path": clean_path,
        }
        hdrs = dict(base_headers)
        hdrs["Content-Type"] = "application/json; charset=utf-8"
        hdrs["Cache-Control"] = "public, max-age=60"
        return 200, hdrs, json.dumps(discovery, ensure_ascii=False, indent=2).encode("utf-8")

    if upper_method != "POST":
        hdrs = dict(base_headers)
        hdrs["Content-Type"] = "application/json; charset=utf-8"
        return 405, hdrs, json.dumps({"error": "Method not allowed; use POST /mcp or POST /x402/pre-tx-security-evidence."}).encode("utf-8")

    if clean_path.startswith("/x402"):
        return _handle_x402_paid_request(
            clean_path,
            raw_body,
            headers or {},
            base_headers,
            payment_verifier=payment_verifier,
            evidence_builder=evidence_builder,
            consumed_hashes=consumed_hashes,
        )

    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        hdrs = dict(base_headers)
        hdrs["Content-Type"] = "application/json; charset=utf-8"
        return 400, hdrs, json.dumps(_rpc_error(None, -32700, f"Parse error: {exc}"), ensure_ascii=False).encode("utf-8")

    hdrs = dict(base_headers)
    hdrs["Content-Type"] = "application/json; charset=utf-8"
    hdrs["Mcp-Protocol-Version"] = MCP_PROTOCOL_VERSION

    if isinstance(parsed, list):
        if not parsed:
            return 400, hdrs, json.dumps(_rpc_error(None, -32600, "Invalid Request: empty batch."), ensure_ascii=False).encode("utf-8")
        responses = [r for r in (handle_jsonrpc_message(item, dispatcher=dispatcher) for item in parsed) if r is not None]
        if not responses:
            return 202, base_headers, b""
        return 200, hdrs, json.dumps(responses, ensure_ascii=False).encode("utf-8")

    resp = handle_jsonrpc_message(parsed, dispatcher=dispatcher)
    if resp is None:
        return 202, base_headers, b""
    return 200, hdrs, json.dumps(resp, ensure_ascii=False).encode("utf-8")


def serve_http(host: str = "127.0.0.1", port: int = 8080) -> int:
    """Serve Streamable HTTP MCP + x402 Base USDC endpoint over pure Python 3 stdlib http.server."""

    class _MCPHTTPHandler(BaseHTTPRequestHandler):
        def _dispatch(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(min(max(length, 0), 2 * 1024 * 1024)) if length > 0 else b""
            req_headers = {k: v for k, v in self.headers.items()}
            status, resp_headers, payload = handle_http_mcp_request(
                self.command, self.path, body, headers=req_headers
            )
            self.send_response(status)
            for k, v in resp_headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if payload:
                self.wfile.write(payload)

        do_GET = _dispatch
        do_POST = _dispatch
        do_OPTIONS = _dispatch

        def log_message(self, format: str, *args: Any) -> None:
            return

    httpd = ThreadingHTTPServer((host, port), _MCPHTTPHandler)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint supporting stdio (default), --http PORT, --list-tools, and --version."""
    parser = argparse.ArgumentParser(
        prog=SERVER_NAME,
        description=(
            "Zero-dependency Python 3 stdlib MCP & HTTP 402 x402 server for live EVM proxy resolution, "
            "Sourcify v2 + Routescan patch-drift detection, and RFC 9116 security.txt disclosure."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--list-tools", action="store_true", help="Print MCP tool definitions as JSON and exit.")
    parser.add_argument("--http", metavar="PORT", type=int, default=None, help="Serve Streamable HTTP MCP + x402 on PORT.")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"), help="Bind host for --http (default: 127.0.0.1).")
    args = parser.parse_args(argv)

    if args.list_tools:
        print(json.dumps({"server": SERVER_NAME, "version": __version__, "tools": TOOL_DEFINITIONS}, indent=2))
        return 0
    if args.http is not None:
        return serve_http(host=args.host, port=args.http)
    env_port = os.environ.get("PORT", "").strip()
    if env_port and os.environ.get("EVM_DRIFT_FORCE_HTTP", "").strip() == "1":
        return serve_http(host=os.environ.get("HOST", "0.0.0.0"), port=int(env_port))
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
