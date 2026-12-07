#!/usr/bin/env python3
"""Strict contract tests for evm_drift_mcp, evm_security_evidence, HTTP 402 Base USDC x402,
Official MCP Registry server.json, Glama, Smithery, Vercel, Render, and Dockerfile manifests.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler
import io
import json
from pathlib import Path
import re
import sys
import unittest

import evm_drift_mcp as mcp
import evm_patch_drift_oracle as oracle
import evm_security_evidence as ev

ROOT = Path(__file__).resolve().parent
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")


def _make_fake_rpc(impl_addr: str = "0x" + "aa" * 20):
    def fake_rpc(_url: str, method: str, params: list[object], _timeout: int) -> object:
        if method == "eth_blockNumber":
            return "0x100"
        if method == "eth_getCode":
            return "0x60806040"
        if method == "eth_getStorageAt":
            if params[1] == oracle.EIP1967_SLOTS["implementation"]:
                return "0x" + "0" * 24 + impl_addr[2:]
            return "0x" + "0" * 64
        if method == "eth_call":
            return "0x" + "0" * 24 + oracle.EIP1967_SLOTS["implementation"][-40:]
        raise AssertionError((method, params))

    return fake_rpc


class TestSecurityEvidenceAndX402(unittest.TestCase):
    def test_pre_tx_evidence_routescan_crosscheck_and_receipt_tamper_detection(self) -> None:
        fake_rpc = _make_fake_rpc("0x" + "bb" * 20)

        def fake_http(url: str, _timeout: int) -> tuple[int, str]:
            if "api.routescan.io" in url:
                return 200, json.dumps(
                    {
                        "status": "1",
                        "result": [
                            {
                                "SourceCode": "pragma solidity ^0.8.30; contract Demo {}",
                                "ContractName": "DemoVault",
                                "CompilerVersion": "v0.8.30",
                            }
                        ],
                    }
                )
            if url == "https://protocol.example/.well-known/security.txt":
                return 200, "Contact: mailto:sec@protocol.example\nPolicy: https://protocol.example/bounty\n"
            return 404, ""

        report = ev.build_pre_tx_security_evidence(
            "0x" + "11" * 20,
            chain="avalanche",
            domain="protocol.example",
            rpc_caller=fake_rpc,
            sourcify_v2_checker=lambda _cid, _addr, _t: {"http_status": 404, "status": "not_verified"},
            http_getter=fake_http,
        )
        self.assertEqual(report["risk_grade"], "AMBER")
        self.assertIn("sourcify_not_verified_routescan_verified", report["warnings"])
        self.assertTrue(report["routescan_crosscheck"]["verified"])
        self.assertTrue(report["security_contact"]["found"])
        self.assertEqual(report["security_contact"]["contacts"], ["mailto:sec@protocol.example"])

        ver_ok = ev.verify_drift_receipt(report)
        self.assertTrue(ver_ok["valid"])
        ver_match = ev.verify_drift_receipt(report, expected_sha256=report["evidence_sha256"])
        self.assertTrue(ver_match["valid"])

        tampered = dict(report)
        tampered["risk_grade"] = "GREEN"
        ver_bad = ev.verify_drift_receipt(tampered)
        self.assertFalse(ver_bad["valid"])
        self.assertEqual(ver_bad["reason"], "evidence_sha256_mismatch")

    def test_security_contact_blocks_ssrf_domains(self) -> None:
        for bad in ["127.0.0.1", "http://example.com", "localhost", "169.254.169.254", "svc.internal"]:
            with self.assertRaises(ValueError):
                ev.resolve_security_contact(bad)

    def test_verify_base_usdc_x402_decodes_transfer_and_rejects_short_or_reverted(self) -> None:
        tx_hash = "0x" + "ab" * 32
        payer = "0x" + "12" * 20
        recip_padded = "0x" + "0" * 24 + ev.DEFAULT_X402_RECIPIENT[2:].lower()
        payer_padded = "0x" + "0" * 24 + payer[2:]

        def ok_fetcher(_tx: str, _t: int) -> dict[str, object]:
            return {
                "status": "0x1",
                "blockNumber": "0x10",
                "logs": [
                    {
                        "address": ev.BASE_USDC_CONTRACT,
                        "topics": [ev.ERC20_TRANSFER_TOPIC0, payer_padded, recip_padded],
                        "data": hex(250_000),
                        "logIndex": "0x0",
                    }
                ],
            }

        ok_res = ev.verify_base_usdc_x402(tx_hash, receipt_fetcher=ok_fetcher)
        self.assertTrue(ok_res["verified"])
        self.assertEqual(ok_res["amount_micros"], 250_000)
        self.assertEqual(ok_res["to"], ev.DEFAULT_X402_RECIPIENT.lower())

        short_res = ev.verify_base_usdc_x402(
            tx_hash,
            min_amount_micros=500_000,
            receipt_fetcher=ok_fetcher,
        )
        self.assertFalse(short_res["verified"])
        self.assertEqual(short_res["reason"], "no_matching_base_usdc_transfer")

        rev_res = ev.verify_base_usdc_x402(
            tx_hash,
            receipt_fetcher=lambda _tx, _t: {"status": "0x0", "logs": []},
        )
        self.assertFalse(rev_res["verified"])
        self.assertEqual(rev_res["reason"], "transaction_reverted")


class TestMCPAndHTTP402Gateway(unittest.TestCase):
    def test_mcp_initialize_tools_list_and_stdio_framing(self) -> None:
        init = mcp.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}
        )
        assert init is not None
        self.assertEqual(init["result"]["serverInfo"]["name"], "evm-patch-drift-oracle")
        self.assertEqual(init["result"]["serverInfo"]["version"], mcp.__version__)

        tools_msg = mcp.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert tools_msg is not None
        tools = tools_msg["result"]["tools"]
        self.assertEqual(len(tools), 7)
        self.assertEqual([t["name"] for t in tools], [
            "inspect_patch_drift",
            "list_protocol_presets",
            "inspect_preset_drift",
            "pre_tx_security_evidence",
            "verify_drift_receipt",
            "verify_base_usdc_x402",
            "resolve_security_contact",
        ])

        notif = mcp.handle_jsonrpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertIsNone(notif)

        req_payload = json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_protocol_presets", "arguments": {}}}).encode("utf-8")
        framed_in = io.BytesIO(f"Content-Length: {len(req_payload)}\r\n\r\n".encode("ascii") + req_payload)
        framed_out = io.BytesIO()
        self.assertEqual(mcp.serve_stdio(framed_in, framed_out), 0)
        raw_resp = framed_out.getvalue().decode("utf-8")
        self.assertIn("Content-Length:", raw_resp)
        self.assertIn("oneinch_aqua_eth", raw_resp)
        self.assertIn("multipli_avax", raw_resp)

    def test_http_402_x402_challenge_settlement_and_replay_protection(self) -> None:
        st_get, _, b_get = mcp.handle_http_mcp_request("GET", "/health")
        self.assertEqual(st_get, 200)
        disc = json.loads(b_get.decode("utf-8"))
        self.assertEqual(disc["tools_count"], 7)
        self.assertEqual(disc["x402"]["payTo"], ev.DEFAULT_X402_RECIPIENT.lower())

        req_body = json.dumps({"address": "0x" + "11" * 20, "chain": "ethereum"}).encode("utf-8")
        st_402, h_402, b_402 = mcp.handle_http_mcp_request("POST", "/x402/pre-tx-security-evidence", req_body)
        self.assertEqual(st_402, 402)
        self.assertIn("X-Payment-Required", h_402)
        chal = json.loads(b_402.decode("utf-8"))
        self.assertEqual(chal["accepts"][0]["maxAmountRequired"], str(ev.DEFAULT_X402_PRICE_MICROS))

        seen: set[str] = set()
        tx_hash = "0x" + "cd" * 32
        st_200, _, b_200 = mcp.handle_http_mcp_request(
            "POST",
            "/x402/pre-tx-security-evidence",
            req_body,
            headers={"X-Base-Tx-Hash": tx_hash},
            payment_verifier=lambda tx: {"verified": True, "tx_hash": tx, "amount_micros": 180_000},
            evidence_builder=lambda _args: {"ok": True, "risk_grade": "GREEN"},
            consumed_hashes=seen,
        )
        self.assertEqual(st_200, 200)
        res_200 = json.loads(b_200.decode("utf-8"))
        self.assertTrue(res_200["x402_payment_verified"]["verified"])

        st_409, _, _ = mcp.handle_http_mcp_request(
            "POST",
            "/x402/pre-tx-security-evidence",
            req_body,
            headers={"X-Base-Tx-Hash": tx_hash},
            payment_verifier=lambda tx: {"verified": True, "tx_hash": tx},
            evidence_builder=lambda _args: {"ok": True},
            consumed_hashes=seen,
        )
        self.assertEqual(st_409, 409)

    def test_vercel_api_mcp_entrypoint(self) -> None:
        import api.mcp as vercel_mcp

        self.assertTrue(issubclass(vercel_mcp.handler, BaseHTTPRequestHandler))
        self.assertIs(vercel_mcp.handle_http_mcp_request, mcp.handle_http_mcp_request)


class TestRegistryAndManifests(unittest.TestCase):
    def test_server_json_glama_smithery_docker_pyproject_parity(self) -> None:
        server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
        self.assertEqual(server["$schema"], "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json")
        self.assertEqual(server["name"], "io.github.pjrpjr/evm-patch-drift-oracle")
        self.assertLessEqual(len(server["description"]), 100)
        self.assertRegex(server["version"], SEMVER_RE)
        self.assertEqual(server["version"], mcp.__version__)
        self.assertEqual(server["repository"]["id"], "1486384359")
        self.assertEqual(server["packages"][0]["identifier"], f"ghcr.io/pjrpjr/evm-patch-drift-oracle:{mcp.__version__}")
        meta = server["_meta"]["io.modelcontextprotocol.registry/publisher-provided"]
        self.assertEqual(meta["tools_count"], len(mcp.TOOL_DEFINITIONS))
        self.assertEqual(meta["tools"], [t["name"] for t in mcp.TOOL_DEFINITIONS])

        glama = json.loads((ROOT / "glama.json").read_text(encoding="utf-8"))
        self.assertEqual(glama["$schema"], "https://glama.ai/mcp/schemas/server.json")
        self.assertIn("pjrpjr", glama["maintainers"])

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("https://glama.ai/mcp/servers/pjrpjr/evm-patch-drift-oracle", readme)
        self.assertIn("https://glama.ai/mcp/servers/pjrpjr/evm-patch-drift-oracle/badges/score.svg", readme)

        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn('LABEL io.modelcontextprotocol.server.name="io.github.pjrpjr/evm-patch-drift-oracle"', dockerfile)
        self.assertIn("evm_drift_mcp.py", dockerfile)

        docs_html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertLess(len(docs_html.encode("utf-8")), 50 * 1024)
        self.assertEqual(oracle.list_protocol_presets()["preset_count"], 18)


if __name__ == "__main__":
    unittest.main()
