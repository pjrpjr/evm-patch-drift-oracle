import re
import unittest
import evm_patch_drift_oracle as mod
import evm_patch_drift_hand as hand


class TestEVMPatchDriftOracle(unittest.TestCase):
    def test_keccak_selectors_match_solidity_abi(self):
        self.assertEqual(mod.function_selector("transfer(address,uint256)"), "0xa9059cbb")
        self.assertEqual(mod.function_selector("balanceOf(address)"), "0x70a08231")
        self.assertEqual(mod.function_selector("totalSupply()"), "0x18160ddd")
        self.assertEqual(mod.function_selector("implementation()"), "0x5c60da1b")

    def test_build_view_call_with_args(self):
        sig, sel, data = mod.build_view_call("rewardTokens(uint256):0")
        self.assertEqual(sig, "rewardTokens(uint256)")
        self.assertEqual(len(sel), 10)
        self.assertEqual(len(data), 10 + 64)
        self.assertTrue(data.endswith("0" * 64))

        _, _, data_addr = mod.build_view_call(
            "balanceOf(address):0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
        )
        self.assertEqual(len(data_addr), 10 + 64)
        self.assertTrue(data_addr.endswith("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"))

    def test_rejects_ssrf_or_too_many_probes(self):
        with self.assertRaises(ValueError):
            mod.inspect_patch_drift("0x" + "1" * 40, chain="http://169.254.169.254")
        with self.assertRaises(ValueError):
            mod.inspect_patch_drift("0x" + "1" * 40, view_probes=[f"f{i}()" for i in range(9)])

    def test_eip1167_and_view_probe_mock(self):
        clone = "0x363d3d373d3d3d363d73" + ("ab" * 20) + "5af43d82803e903d91602b57fd5bf3"
        ff_sel = mod.function_selector("feeFloor()")
        pf_sel = mod.function_selector("pendingFee()")

        def fake_rpc(_url, method, params, _timeout):
            if method == "eth_blockNumber":
                return "0x10"
            if method == "eth_getCode":
                return clone if params[0] == "0x" + "11" * 20 else "0x60806040"
            if method == "eth_getStorageAt":
                return "0x" + "0" * 64
            if method == "eth_call":
                d = params[0]["data"]
                if d == ff_sel:
                    raise RuntimeError("JSON-RPC eth_call error: error code 3: execution reverted")
                if d == pf_sel:
                    return "0x" + (957).to_bytes(32, "big").hex()
            raise AssertionError((method, params))

        out = mod.inspect_patch_drift(
            "0x" + "11" * 20,
            chain="arbitrum",
            view_probes=["feeFloor()", "pendingFee()"],
            include_tsa=True,
            rpc_caller=fake_rpc,
            sourcify_v2_checker=lambda cid, addr, t: {"http_status": 200, "status": "exact_match", "contract_name": "Mock"},
            tsa_requester=lambda h: {"ok": True, "digest_sha256": h},
        )
        self.assertEqual(out["proxy_standard"], "eip1167")
        self.assertEqual(out["resolved_implementation"], "0x" + "ab" * 20)
        self.assertTrue(out["view_probes"][0]["reverted"])
        self.assertEqual(out["view_probes"][1]["decoded_uint256"], "957")
        self.assertEqual(out["tsa_receipt"]["digest_sha256"], out["capture_sha256"])

    def test_beacon_resolution(self):
        beacon_addr = "0x" + "22" * 20
        impl_addr = "0x" + "33" * 20

        def fake_rpc(_url, method, params, _timeout):
            if method == "eth_blockNumber":
                return "0x20"
            if method == "eth_getCode":
                return "0x6001"
            if method == "eth_getStorageAt":
                return ("0x" + "0" * 24 + beacon_addr[2:]) if params[1] == mod.EIP1967_SLOTS["beacon"] else ("0x" + "0" * 64)
            if method == "eth_call" and params[0]["to"] == beacon_addr:
                return "0x" + "0" * 24 + impl_addr[2:]
            raise AssertionError((method, params))

        out = mod.inspect_patch_drift(
            "0x" + "44" * 20,
            chain="bsc",
            include_tsa=False,
            rpc_caller=fake_rpc,
            sourcify_v2_checker=lambda cid, addr, t: {"http_status": 404, "status": "not_verified"},
        )
        self.assertEqual(out["proxy_standard"], "eip1967_beacon")
        self.assertEqual(out["resolved_implementation"], impl_addr)
        self.assertEqual(out["chain_id"], 56)

    def test_protocol_presets_catalog_integrity(self):
        cat = mod.list_protocol_presets()
        self.assertGreaterEqual(cat["preset_count"], 14)
        for pname, pmeta in cat["presets"].items():
            self.assertGreaterEqual(pmeta["target_count"], 2, pname)
            for t in pmeta["targets"]:
                self.assertIn(t["chain"], mod.CHAIN_CONFIG)
                self.assertRegex(t["address"], r"^0x[0-9a-fA-F]{40}$")
                for spec in t["view_probes"]:
                    mod.build_view_call(spec)

    def test_inspect_preset_drift_and_hand_dispatch(self):
        def fake_rpc(_url, method, _params, _timeout):
            if method == "eth_blockNumber":
                return "0x30"
            if method == "eth_getCode":
                return "0x60806040"
            if method == "eth_getStorageAt":
                return "0x" + "0" * 64
            if method == "eth_call":
                return "0x" + (42).to_bytes(32, "big").hex()
            raise AssertionError(method)

        out = mod.inspect_preset_drift(
            "aave_v3_eth",
            include_tsa=True,
            rpc_caller=fake_rpc,
            sourcify_v2_checker=lambda cid, addr, t: {"http_status": 200, "status": "match"},
            tsa_requester=lambda h: {"ok": True, "digest_sha256": h},
        )
        self.assertEqual(out["schema_version"], "evm_patch_drift_oracle.preset.v1")
        self.assertEqual(out["preset"], "aave_v3_eth")
        self.assertEqual(out["target_count"], 2)
        self.assertEqual(out["tsa_receipt"]["digest_sha256"], out["capture_sha256"])

        with self.assertRaises(ValueError):
            mod.inspect_preset_drift("nonexistent_preset_xyz")

        res_list = hand.handle({"action": "list_presets"})
        self.assertEqual(res_list["transport"], "racknerd_us_direct")
        self.assertIn("veda_flagship_eth", res_list["preset_names"])
        self.assertIn("cap_cusd_eth", res_list["preset_names"])
        self.assertIn("aero_metadex03_base", res_list["preset_names"])


if __name__ == "__main__":
    unittest.main()
