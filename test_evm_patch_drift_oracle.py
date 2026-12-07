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
        self.assertEqual(out["summary"]["verified_count"], 2)
        self.assertEqual(out["summary"]["false_positive_risk_count"], 0)

    def test_eip_storage_slots_match_keccak256_derivations(self):
        def eip1967_slot(label: bytes) -> str:
            val = int.from_bytes(mod.keccak256(label), "big") - 1
            return "0x" + val.to_bytes(32, "big").hex()

        self.assertEqual(mod.EIP1967_SLOTS["implementation"], eip1967_slot(b"eip1967.proxy.implementation"))
        self.assertEqual(mod.EIP1967_SLOTS["admin"], eip1967_slot(b"eip1967.proxy.admin"))
        self.assertEqual(mod.EIP1967_SLOTS["beacon"], eip1967_slot(b"eip1967.proxy.beacon"))
        self.assertEqual(mod.ERC1822_SLOTS["proxiable"], "0x" + mod.keccak256(b"PROXIABLE").hex())
        self.assertEqual(
            mod.ZEPPELIN_SLOTS["implementation"],
            "0x" + mod.keccak256(b"org.zeppelinos.proxy.implementation").hex(),
        )
        self.assertEqual(
            mod.ZEPPELIN_SLOTS["admin"],
            "0x" + mod.keccak256(b"org.zeppelinos.proxy.admin").hex(),
        )

    def test_rpc_readonly_and_ssrf_defense_in_depth(self):
        with self.assertRaises(ValueError):
            mod._default_rpc_call("http://169.254.169.254/latest/meta-data", "eth_blockNumber", [])
        with self.assertRaises(ValueError):
            mod._default_rpc_call(
                mod.CHAIN_CONFIG["ethereum"]["rpc_url"], "eth_sendRawTransaction", ["0x00"]
            )
        with self.assertRaises(ValueError):
            mod._default_rpc_call(
                mod.CHAIN_CONFIG["ethereum"]["rpc_url"], "debug_traceTransaction", ["0x" + "0" * 64]
            )

    def test_cbor_metadata_stripper_and_evm_opcode_selector_walker(self):
        pending_sel = mod.function_selector("pendingFee()")[2:]
        fee_floor_sel = mod.function_selector("feeFloor()")[2:]
        erc1155_sel = mod.function_selector("balanceOf(address,uint256)")[2:]  # 00fdd58e
        self.assertTrue(erc1155_sel.startswith("00"))

        # Construct realistic bytecode containing:
        # - real PUSH4 pendingFee()
        # - real PUSH3 balanceOf(address,uint256) (leading-zero optimized)
        # - PUSH32 immediate payload containing bytes 63 + feeFloor selector (MUST NOT be detected as opcode!)
        # - Solidity CBOR metadata containing 63 + feeFloor selector (MUST NOT be detected as opcode!)
        fake_push32_payload = ("63" + fee_floor_sel).ljust(64, "0")
        exec_hex = (
            "6080604052"
            + "63" + pending_sel + "14"
            + "62" + erc1155_sel[2:] + "14"
            + "7f" + fake_push32_payload
            + "00"
        )
        cbor_body = b"\xa2\x64ipfs\x58\x22" + bytes.fromhex("63" + fee_floor_sel) + (b"\x11" * 29) + b"\x64solc\x43\x00\x08\x1a"
        cbor_tail = cbor_body + len(cbor_body).to_bytes(2, "big")
        full_code = "0x" + exec_hex + cbor_tail.hex()

        stripped_exec, stripped_meta = mod.strip_cbor_metadata(bytes.fromhex(full_code[2:]))
        self.assertEqual(stripped_exec, bytes.fromhex(exec_hex))
        self.assertEqual(stripped_meta, cbor_tail)

        sels = mod.extract_bytecode_selectors(full_code)
        self.assertIn("0x" + pending_sel, sels)
        self.assertIn("0x" + erc1155_sel, sels)
        self.assertNotIn("0x" + fee_floor_sel, sels)

        # Verify ABI tuple canonicalization matches Solidity selector hashing
        abi = [
            {
                "type": "function",
                "name": "swap",
                "inputs": [
                    {
                        "type": "tuple",
                        "components": [
                            {"type": "address", "name": "token"},
                            {"type": "uint256", "name": "amount"},
                        ],
                    },
                    {"type": "uint256[]", "name": "fees"},
                ],
            }
        ]
        cnt, abi_sels = mod._extract_abi_selectors(abi)
        self.assertEqual(cnt, 1)
        self.assertEqual(abi_sels, [mod.function_selector("swap((address,uint256),uint256[])")])

    def test_dirty_slots_conflicting_slots_and_empty_code_anomalies(self):
        target = "0x" + "10" * 20
        impl = "0x" + "20" * 20
        beacon = "0x" + "30" * 20

        # Dirty upper 12 bytes in EIP-1967 implementation slot must NOT resolve as an address
        def fake_rpc_dirty(_url, method, params, _timeout):
            if method == "eth_blockNumber":
                return "0x100"
            if method == "eth_getCode":
                return "0x"
            if method == "eth_getStorageAt":
                if params[1] == mod.EIP1967_SLOTS["implementation"]:
                    return "0xdeadbeef" + "0" * 16 + impl[2:]
                return "0x" + "0" * 64
            raise AssertionError((method, params))

        out_dirty = mod.inspect_patch_drift(
            target,
            chain="ethereum",
            include_tsa=False,
            rpc_caller=fake_rpc_dirty,
            sourcify_v2_checker=lambda cid, addr, t: {"http_status": 404, "status": "not_verified"},
        )
        self.assertEqual(out_dirty["proxy_standard"], "none")
        self.assertEqual(out_dirty["resolved_implementation"], mod._ZERO_ADDRESS)
        self.assertIn("dirty_eip1967_implementation_slot", out_dirty["proxy_anomalies"])
        self.assertIn("target_no_code", out_dirty["proxy_anomalies"])
        self.assertEqual(out_dirty["bytecode_drift"]["verification_verdict"], "no_onchain_code")

        # Conflicting EIP-1967 implementation + beacon slots + empty impl code
        def fake_rpc_conflict(_url, method, params, _timeout):
            if method == "eth_blockNumber":
                return "0x101"
            if method == "eth_getCode":
                return "0x6080" if params[0] in (target, beacon) else "0x"
            if method == "eth_getStorageAt":
                if params[1] == mod.EIP1967_SLOTS["implementation"]:
                    return "0x" + "0" * 24 + impl[2:]
                if params[1] == mod.EIP1967_SLOTS["beacon"]:
                    return "0x" + "0" * 24 + beacon[2:]
                return "0x" + "0" * 64
            if method == "eth_call" and params[0]["to"] == beacon:
                return "0x" + "0" * 24 + impl[2:]
            raise AssertionError((method, params))

        out_conf = mod.inspect_patch_drift(
            target,
            chain="ethereum",
            include_tsa=False,
            rpc_caller=fake_rpc_conflict,
            sourcify_v2_checker=lambda cid, addr, t: {"http_status": 404, "status": "not_verified"},
        )
        self.assertIn("conflicting_proxy_slots", out_conf["proxy_anomalies"])
        self.assertIn("implementation_no_code", out_conf["proxy_anomalies"])
        self.assertEqual(out_conf["bytecode_drift"]["verification_verdict"], "no_onchain_code")

    def test_eip1967_uups_erc1822_uups_and_guard_checks(self):
        proxy = "0x" + "a1" * 20
        impl = "0x" + "b2" * 20
        uuid_sel = mod.function_selector("proxiableUUID()")
        impl_code = "0x608060405263" + uuid_sel[2:] + "146000"

        # 1. Valid OZ EIP-1967 UUPS with active notDelegated guard
        def fake_rpc_uups_ok(_url, method, params, _timeout):
            if method == "eth_blockNumber":
                return "0x200"
            if method == "eth_getCode":
                return impl_code if params[0] == impl else "0x60806040"
            if method == "eth_getStorageAt":
                if params[1] == mod.EIP1967_SLOTS["implementation"]:
                    return "0x" + "0" * 24 + impl[2:]
                return "0x" + "0" * 64
            if method == "eth_call":
                if params[0]["to"] == impl and params[0]["data"] == uuid_sel:
                    return mod.EIP1967_SLOTS["implementation"]
                if params[0]["to"] == proxy and params[0]["data"] == uuid_sel:
                    raise RuntimeError("JSON-RPC eth_call error: {'code': 3, 'message': 'execution reverted', 'data': '0xe07c8dba'}")
            raise AssertionError((method, params))

        out_ok = mod.inspect_patch_drift(
            proxy,
            chain="ethereum",
            include_tsa=False,
            rpc_caller=fake_rpc_uups_ok,
            sourcify_v2_checker=lambda cid, addr, t: {
                "http_status": 200,
                "status": "exact_match",
                "contract_name": "CapToken" if addr == impl else "ERC1967Proxy",
                "onchain_bytecode_sha256": mod._code_metrics(impl_code if addr == impl else "0x60806040")["bytecode_sha256"],
            },
        )
        self.assertEqual(out_ok["proxy_standard"], "eip1967_uups")
        self.assertTrue(out_ok["uups_verification"]["is_uups"])
        self.assertTrue(out_ok["uups_verification"]["slot_matches"])
        self.assertTrue(out_ok["uups_verification"]["proxy_not_delegated_guard"])
        self.assertEqual(out_ok["proxy_anomalies"], [])
        self.assertEqual(out_ok["bytecode_drift"]["verification_verdict"], "verified_exact_bytecode")

        # 2. UUPS missing notDelegated guard on proxy
        def fake_rpc_uups_no_guard(_url, method, params, _timeout):
            if method == "eth_call" and params[0]["to"] == proxy and params[0]["data"] == uuid_sel:
                return mod.EIP1967_SLOTS["implementation"]
            return fake_rpc_uups_ok(_url, method, params, _timeout)

        out_noguard = mod.inspect_patch_drift(
            proxy,
            chain="ethereum",
            include_tsa=False,
            rpc_caller=fake_rpc_uups_no_guard,
            sourcify_v2_checker=lambda cid, addr, t: {"http_status": 404, "status": "not_verified"},
        )
        self.assertEqual(out_noguard["proxy_standard"], "eip1967_uups")
        self.assertFalse(out_noguard["uups_verification"]["proxy_not_delegated_guard"])
        self.assertIn("uups_proxy_missing_not_delegated_guard", out_noguard["proxy_anomalies"])

        # 3. UUPS proxiableUUID() slot mismatch (EIP-1967 proxy with legacy ERC-1822 UUID)
        def fake_rpc_uups_mismatch(_url, method, params, _timeout):
            if method == "eth_call" and params[0]["to"] == impl and params[0]["data"] == uuid_sel:
                return mod.ERC1822_SLOTS["proxiable"]
            return fake_rpc_uups_ok(_url, method, params, _timeout)

        out_mm = mod.inspect_patch_drift(
            proxy,
            chain="ethereum",
            include_tsa=False,
            rpc_caller=fake_rpc_uups_mismatch,
            sourcify_v2_checker=lambda cid, addr, t: {"http_status": 404, "status": "not_verified"},
        )
        self.assertEqual(out_mm["proxy_standard"], "eip1967")
        self.assertFalse(out_mm["uups_verification"]["is_uups"])
        self.assertFalse(out_mm["uups_verification"]["slot_matches"])
        self.assertIn("uups_proxiable_uuid_mismatch", out_mm["proxy_anomalies"])

        # 4. Legacy ERC-1822 PROXIABLE slot resolution
        def fake_rpc_erc1822(_url, method, params, _timeout):
            if method == "eth_blockNumber":
                return "0x201"
            if method == "eth_getCode":
                return impl_code if params[0] == impl else "0x60806040"
            if method == "eth_getStorageAt":
                if params[1] == mod.ERC1822_SLOTS["proxiable"]:
                    return "0x" + "0" * 24 + impl[2:]
                return "0x" + "0" * 64
            if method == "eth_call":
                if params[0]["to"] == impl and params[0]["data"] == uuid_sel:
                    return mod.ERC1822_SLOTS["proxiable"]
                if params[0]["to"] == proxy and params[0]["data"] == uuid_sel:
                    raise RuntimeError("execution reverted")
            raise AssertionError((method, params))

        out_1822 = mod.inspect_patch_drift(
            proxy,
            chain="optimism",
            include_tsa=False,
            rpc_caller=fake_rpc_erc1822,
            sourcify_v2_checker=lambda cid, addr, t: {"http_status": 404, "status": "not_verified"},
        )
        self.assertEqual(out_1822["proxy_standard"], "erc1822_uups")
        self.assertEqual(out_1822["resolved_implementation"], impl)
        self.assertTrue(out_1822["uups_verification"]["is_uups"])
        self.assertTrue(out_1822["uups_verification"]["slot_matches"])

    def test_beacon_failure_and_beacon_bytecode_drift_hardening(self):
        proxy = "0x" + "c1" * 20
        beacon = "0x" + "c2" * 20
        impl = "0x" + "c3" * 20

        # Unresolved beacon (implementation() reverts) MUST stay proxy_standard="eip1967_beacon"
        def fake_rpc_broken_beacon(_url, method, params, _timeout):
            if method == "eth_blockNumber":
                return "0x300"
            if method == "eth_getCode":
                return "0x6080" if params[0] == proxy else "0x"
            if method == "eth_getStorageAt":
                if params[1] == mod.EIP1967_SLOTS["beacon"]:
                    return "0x" + "0" * 24 + beacon[2:]
                return "0x" + "0" * 64
            if method == "eth_call" and params[0]["to"] == beacon:
                raise RuntimeError("execution reverted")
            raise AssertionError((method, params))

        out_broken = mod.inspect_patch_drift(
            proxy,
            chain="ethereum",
            include_tsa=False,
            rpc_caller=fake_rpc_broken_beacon,
            sourcify_v2_checker=lambda cid, addr, t: {"http_status": 404, "status": "not_verified"},
        )
        self.assertEqual(out_broken["proxy_standard"], "eip1967_beacon")
        self.assertTrue(out_broken["is_proxy"])
        self.assertEqual(out_broken["resolved_implementation"], mod._ZERO_ADDRESS)
        self.assertIn("beacon_no_code", out_broken["proxy_anomalies"])
        self.assertIn("beacon_implementation_call_failed", out_broken["proxy_anomalies"])
        self.assertEqual(out_broken["bytecode_drift"]["verification_verdict"], "unresolved_proxy_implementation")
        self.assertTrue(out_broken["repo_drift_guard"]["false_positive_risk"])

        # Beacon bytecode drift vs Sourcify v2 onchain_bytecode_sha256
        def fake_rpc_beacon_drift(_url, method, params, _timeout):
            if method == "eth_blockNumber":
                return "0x301"
            if method == "eth_getCode":
                return "0x60806040"
            if method == "eth_getStorageAt":
                if params[1] == mod.EIP1967_SLOTS["beacon"]:
                    return "0x" + "0" * 24 + beacon[2:]
                return "0x" + "0" * 64
            if method == "eth_call" and params[0]["to"] == beacon:
                return "0x" + "0" * 24 + impl[2:]
            raise AssertionError((method, params))

        out_bdrift = mod.inspect_patch_drift(
            proxy,
            chain="ethereum",
            include_tsa=False,
            rpc_caller=fake_rpc_beacon_drift,
            sourcify_v2_checker=lambda cid, addr, t: {
                "http_status": 200,
                "status": "exact_match",
                "onchain_bytecode_sha256": ("f" * 64) if addr == beacon else mod._code_metrics("0x60806040")["bytecode_sha256"],
            },
        )
        self.assertFalse(out_bdrift["beacon_resolution"]["beacon_rpc_matches_sourcify_onchain"])
        self.assertIn("beacon_bytecode_drift_detected", out_bdrift["proxy_anomalies"])

    def test_eip1167_leading_zero_chained_forwarding_and_cycle_guard(self):
        # Leading-zero optimized clone (2 leading zero bytes -> PUSH18 = 0x71, jumpdest 0x29)
        vanity_impl = "0x0000" + "de" * 18
        vanity_clone = "0x363d3d373d3d3d363d71" + ("de" * 18) + "5af43d82803e903d91602957fd5bf3"
        self.assertEqual(mod._parse_eip1167(vanity_clone), vanity_impl)

        # Chained EIP-1967 -> EIP-1167 clone -> final impl
        proxy = "0x" + "d1" * 20
        mid_clone_addr = "0x" + "d2" * 20
        final_impl = "0x" + "d3" * 20
        mid_clone_code = "0x363d3d373d3d3d363d73" + final_impl[2:] + "5af43d82803e903d91602b57fd5bf3"

        def fake_rpc_chain(_url, method, params, _timeout):
            if method == "eth_blockNumber":
                return "0x400"
            if method == "eth_getCode":
                if params[0] == mid_clone_addr:
                    return mid_clone_code
                return "0x60806040"
            if method == "eth_getStorageAt":
                if params[1] == mod.EIP1967_SLOTS["implementation"]:
                    return "0x" + "0" * 24 + mid_clone_addr[2:]
                return "0x" + "0" * 64
            if method == "eth_call":
                raise RuntimeError("execution reverted")
            raise AssertionError((method, params))

        out_chain = mod.inspect_patch_drift(
            proxy,
            chain="base",
            include_tsa=False,
            rpc_caller=fake_rpc_chain,
            sourcify_v2_checker=lambda cid, addr, t: {"http_status": 404, "status": "not_verified"},
        )
        self.assertEqual(out_chain["resolved_implementation"], final_impl)
        self.assertEqual(len(out_chain["proxy_resolution_chain"]), 2)
        self.assertEqual(out_chain["proxy_resolution_chain"][1]["standard"], "eip1167")

        # Cycle detection: clone A -> clone B -> clone A
        addr_a = "0x" + "e1" * 20
        addr_b = "0x" + "e2" * 20
        clone_to_b = "0x363d3d373d3d3d363d73" + addr_b[2:] + "5af43d82803e903d91602b57fd5bf3"
        clone_to_a = "0x363d3d373d3d3d363d73" + addr_a[2:] + "5af43d82803e903d91602b57fd5bf3"

        def fake_rpc_cycle(_url, method, params, _timeout):
            if method == "eth_blockNumber":
                return "0x401"
            if method == "eth_getCode":
                return clone_to_b if params[0] == addr_a else clone_to_a
            if method == "eth_getStorageAt":
                return "0x" + "0" * 64
            raise AssertionError((method, params))

        out_cycle = mod.inspect_patch_drift(
            addr_a,
            chain="arbitrum",
            include_tsa=False,
            rpc_caller=fake_rpc_cycle,
            sourcify_v2_checker=lambda cid, addr, t: {"http_status": 404, "status": "not_verified"},
        )
        self.assertIn("proxy_resolution_cycle", out_cycle["proxy_anomalies"])

    def test_sourcify_v2_bytecode_drift_and_proxy_resolution_crosscheck(self):
        proxy = "0x" + "f1" * 20
        impl = "0x" + "f2" * 20
        stale_impl = "0x" + "f3" * 20
        live_impl_code = "0x60806040526318160ddd146000"

        def fake_rpc(_url, method, params, _timeout):
            if method == "eth_blockNumber":
                return "0x500"
            if method == "eth_getCode":
                return live_impl_code if params[0] == impl else "0x60806040"
            if method == "eth_getStorageAt":
                if params[1] == mod.EIP1967_SLOTS["implementation"]:
                    return "0x" + "0" * 24 + impl[2:]
                return "0x" + "0" * 64
            if method == "eth_call":
                raise RuntimeError("execution reverted")
            raise AssertionError((method, params))

        # Live RPC bytecode disagrees with Sourcify onchain_bytecode_sha256, and Sourcify proxyResolution is stale
        def fake_s2(_cid, addr, _timeout):
            if addr == proxy:
                return {
                    "http_status": 200,
                    "status": "exact_match",
                    "contract_name": "TransparentUpgradeableProxy",
                    "onchain_bytecode_sha256": "0" * 64,
                    "proxy_resolution": {
                        "is_proxy": True,
                        "proxy_type": "EIP1967Proxy",
                        "implementations": [{"address": stale_impl, "name": "OldImpl"}],
                    },
                }
            return {
                "http_status": 200,
                "status": "exact_match",
                "match_id": "99999",
                "contract_name": "MetamorphicImpl",
                "onchain_bytecode_sha256": "a" * 64,
                "recompiled_bytecode_sha256": "a" * 64,
                "transformation_counts": {},
            }

        out = mod.inspect_patch_drift(
            proxy,
            chain="ethereum",
            include_tsa=False,
            rpc_caller=fake_rpc,
            sourcify_v2_checker=fake_s2,
        )
        self.assertEqual(out["bytecode_drift"]["verification_verdict"], "bytecode_drift_detected")
        self.assertFalse(out["bytecode_drift"]["rpc_matches_sourcify_onchain"])
        self.assertFalse(out["bytecode_drift"]["proxy_rpc_matches_sourcify_onchain"])
        self.assertIn("sourcify_proxy_resolution_mismatch", out["proxy_anomalies"])
        self.assertIn("proxy_bytecode_drift_detected", out["proxy_anomalies"])
        self.assertEqual(out["repo_drift_guard"]["status"], "UNDEPLOYED_REPO_DRIFT")
        self.assertTrue(out["repo_drift_guard"]["false_positive_risk"])
        self.assertIn("rpc_sourcify_bytecode_mismatch", out["repo_drift_guard"]["reason_codes"])

    def test_scar_harvest_arb01_undeployed_repo_commit_false_positive_guard(self):
        """Regression test for SCAR-HARVEST-ARB01 (undeployed repo commit false positives).

        Mirrors live Arbitrum HarvestArbEulerStrategy (0x539e...ca6b -> 0x3bc5...9093):
        - pendingFee() and investedUnderlyingBalance() are deployed in live bytecode & Sourcify ABI.
        - feeFloor() exists only in an undeployed repo commit (absent from bytecode & ABI, reverts on eth_call).
        - adminOnlyView() is deployed in bytecode & ABI, yet reverts on eth_call (must NOT trigger false drift).
        """
        proxy = "0x539e399478f31cc330e769bcb8d54c2ce249ca6b"
        impl = "0x3bc5c6d591cee9c23369fce48f38ed7c6dfc9093"
        pending_sel = mod.function_selector("pendingFee()")
        inv_sel = mod.function_selector("investedUnderlyingBalance()")
        admin_sel = mod.function_selector("adminOnlyView()")
        fee_floor_sel = mod.function_selector("feeFloor()")

        cbor_body = b"\xa2\x64ipfs\x58\x22" + (b"\x22" * 34) + b"\x64solc\x43\x00\x08\x1a"
        cbor_tail = cbor_body + len(cbor_body).to_bytes(2, "big")
        impl_exec_hex = (
            "6080604052"
            + "63" + pending_sel[2:] + "14"
            + "63" + inv_sel[2:] + "14"
            + "63" + admin_sel[2:] + "14"
            + "00"
        )
        impl_code_hex = "0x" + impl_exec_hex + cbor_tail.hex()
        proxy_code_hex = "0x608060405200"
        impl_metrics = mod._code_metrics(impl_code_hex)
        proxy_metrics = mod._code_metrics(proxy_code_hex)

        def fake_rpc(_url, method, params, _timeout):
            if method == "eth_blockNumber":
                return "0x1fa6c0d8"
            if method == "eth_getCode":
                return impl_code_hex if params[0] == impl else proxy_code_hex
            if method == "eth_getStorageAt":
                if params[1] == mod.EIP1967_SLOTS["implementation"]:
                    return "0x" + "0" * 24 + impl[2:]
                return "0x" + "0" * 64
            if method == "eth_call":
                to_addr = params[0]["to"]
                data = params[0]["data"]
                if to_addr == impl and data == mod.function_selector("proxiableUUID()"):
                    raise RuntimeError("JSON-RPC eth_call error: {'code': 3, 'message': 'execution reverted', 'data': '0x'}")
                if to_addr == proxy and data == pending_sel:
                    return "0x" + (957).to_bytes(32, "big").hex()
                if to_addr == proxy and data == inv_sel:
                    return "0x" + (274415388).to_bytes(32, "big").hex()
                if to_addr == proxy and data in (fee_floor_sel, admin_sel):
                    raise RuntimeError("JSON-RPC eth_call error: {'code': 3, 'message': 'execution reverted', 'data': '0x'}")
            raise AssertionError((method, params))

        def fake_s2(_cid, addr, _timeout):
            if addr == proxy:
                return {
                    "http_status": 200,
                    "status": "exact_match",
                    "contract_name": "StrategyProxy",
                    "onchain_bytecode_sha256": proxy_metrics["bytecode_sha256"],
                    "proxy_resolution": {
                        "is_proxy": True,
                        "proxy_type": "EIP1967Proxy",
                        "implementations": [{"address": impl, "name": "EulerLendStrategyMainnet_TF_USDC"}],
                    },
                }
            return {
                "http_status": 200,
                "status": "exact_match",
                "match_id": "32153448",
                "contract_name": "EulerLendStrategyMainnet_TF_USDC",
                "onchain_bytecode_sha256": impl_metrics["bytecode_sha256"],
                "recompiled_bytecode_sha256": impl_metrics["bytecode_sha256"],
                "recompiled_code_without_metadata_sha256": impl_metrics["code_without_metadata_sha256"],
                "transformation_counts": {},
                "abi_function_count": 3,
                "abi_function_selectors": sorted([pending_sel, inv_sel, admin_sel]),
            }

        # Scenario A: Automatic probe drift detection on undeployed feeFloor()
        out_auto = mod.inspect_patch_drift(
            proxy,
            chain="arbitrum",
            view_probes=["pendingFee()", "feeFloor()", "investedUnderlyingBalance()"],
            include_tsa=False,
            rpc_caller=fake_rpc,
            sourcify_v2_checker=fake_s2,
        )
        self.assertEqual(out_auto["proxy_standard"], "eip1967")
        self.assertEqual(out_auto["bytecode_drift"]["verification_verdict"], "verified_exact_bytecode")
        self.assertEqual(out_auto["view_probes"][0]["probe_classification"], "live_verified")
        self.assertEqual(out_auto["view_probes"][1]["probe_classification"], "undeployed_selector")
        self.assertFalse(out_auto["view_probes"][1]["selector_in_effective_bytecode"])
        self.assertFalse(out_auto["view_probes"][1]["selector_in_sourcify_abi"])
        self.assertEqual(out_auto["repo_drift_guard"]["guard_id"], "SCAR-HARVEST-ARB01")
        self.assertEqual(out_auto["repo_drift_guard"]["status"], "PROBE_DRIFT_DETECTED")
        self.assertTrue(out_auto["repo_drift_guard"]["false_positive_risk"])
        self.assertEqual(out_auto["repo_drift_guard"]["missing_selectors"][0]["selector"], fee_floor_sel)

        # Scenario B: Explicit undeployed repo commit expectation -> UNDEPLOYED_REPO_DRIFT
        out_repo_drift = mod.inspect_patch_drift(
            proxy,
            chain="arbitrum",
            include_tsa=False,
            repo_expectation={
                "commit_ref": "harvest-strategy-arbitrum@undeployed-head",
                "expected_contract_name": "EulerLendStrategyV2",
                "expected_bytecode_sha256": "9" * 64,
                "expected_selectors": ["pendingFee()", "feeFloor()"],
            },
            rpc_caller=fake_rpc,
            sourcify_v2_checker=fake_s2,
        )
        guard_b = out_repo_drift["repo_drift_guard"]
        self.assertEqual(guard_b["status"], "UNDEPLOYED_REPO_DRIFT")
        self.assertTrue(guard_b["false_positive_risk"])
        self.assertEqual(guard_b["commit_ref"], "harvest-strategy-arbitrum@undeployed-head")
        self.assertIn("expected_contract_name_mismatch", guard_b["reason_codes"])
        self.assertIn("expected_bytecode_sha256_mismatch", guard_b["reason_codes"])
        self.assertIn("selector_absent_in_deployed_bytecode", guard_b["reason_codes"])
        self.assertIn("selector_absent_in_sourcify_abi", guard_b["reason_codes"])

        # Scenario C: Reverted probe on EXISTING selector + matching repo expectation -> NO false positive
        out_match = mod.inspect_patch_drift(
            proxy,
            chain="arbitrum",
            view_probes=["pendingFee()", "adminOnlyView()"],
            include_tsa=False,
            repo_expectation={
                "commit_ref": "harvest-strategy-arbitrum@deployed-commit",
                "expected_implementation": impl,
                "expected_contract_name": "EulerLendStrategyMainnet_TF_USDC",
                "expected_code_without_metadata_sha256": impl_metrics["code_without_metadata_sha256"],
                "expected_selectors": ["pendingFee()", "investedUnderlyingBalance()"],
                "forbidden_selectors": ["feeFloor()"],
            },
            rpc_caller=fake_rpc,
            sourcify_v2_checker=fake_s2,
        )
        self.assertEqual(out_match["view_probes"][1]["probe_classification"], "reverted_existing_selector")
        self.assertTrue(out_match["view_probes"][1]["selector_in_effective_bytecode"])
        self.assertEqual(out_match["repo_drift_guard"]["status"], "MATCH_CONFIRMED")
        self.assertFalse(out_match["repo_drift_guard"]["false_positive_risk"])
        self.assertEqual(out_match["repo_drift_guard"]["mismatches"], [])

        # Scenario D: Forbidden selector IS present on-chain (stale repo commit missed live patch)
        out_forbidden = mod.inspect_patch_drift(
            proxy,
            chain="arbitrum",
            include_tsa=False,
            repo_expectation={"forbidden_selectors": ["pendingFee()"]},
            rpc_caller=fake_rpc,
            sourcify_v2_checker=fake_s2,
        )
        self.assertEqual(out_forbidden["repo_drift_guard"]["status"], "UNDEPLOYED_REPO_DRIFT")
        self.assertTrue(out_forbidden["repo_drift_guard"]["false_positive_risk"])
        self.assertIn("forbidden_selector_present_onchain", out_forbidden["repo_drift_guard"]["reason_codes"])

    def test_hand_dispatch_passes_repo_expectation(self):
        captured = {}
        orig = mod.inspect_patch_drift

        def stub_inspect(address, **kwargs):
            captured["address"] = address
            captured.update(kwargs)
            return {"ok": True, "address": address}

        mod.inspect_patch_drift = stub_inspect
        try:
            res = hand.handle(
                {
                    "address": "0x539e399478f31cc330E769BcB8D54C2CE249Ca6B",
                    "chain": "arbitrum",
                    "view_probes": ["pendingFee()", "feeFloor()"],
                    "include_tsa": False,
                    "repo_expectation": {"expected_selectors": ["feeFloor()"]},
                }
            )
        finally:
            mod.inspect_patch_drift = orig
        self.assertEqual(res["transport"], "racknerd_us_direct")
        self.assertEqual(captured["chain"], "arbitrum")
        self.assertEqual(captured["repo_expectation"], {"expected_selectors": ["feeFloor()"]})

    def test_sourcify_untracked_proxy_detection_and_cli_repo_expectation_flags(self):
        target = "0xae7ab96520de3a18e5e111b5eaab095312d7fe84"
        aragon_impl = "0x028271e30a695c0527a0c50ca30603fed004cdb0"

        def fake_rpc(_url, method, _params, _timeout):
            if method == "eth_blockNumber":
                return "0x600"
            if method == "eth_getCode":
                return "0x60806040"
            if method == "eth_getStorageAt":
                return "0x" + "0" * 64
            raise AssertionError(method)

        out = mod.inspect_patch_drift(
            target,
            chain="ethereum",
            include_tsa=False,
            rpc_caller=fake_rpc,
            sourcify_v2_checker=lambda cid, addr, t: {
                "http_status": 200,
                "status": "match",
                "contract_name": "AppProxyUpgradeable",
                "onchain_bytecode_sha256": mod._code_metrics("0x60806040")["bytecode_sha256"],
                "proxy_resolution": {
                    "is_proxy": True,
                    "proxy_type": "AragonAppProxy",
                    "implementations": [{"address": aragon_impl, "name": "Lido"}],
                },
            },
        )
        self.assertEqual(out["proxy_standard"], "none")
        self.assertIn("sourcify_detected_untracked_proxy", out["proxy_anomalies"])

        # CLI flag parsing forwards repo_expectation cleanly
        captured = {}
        orig = mod.inspect_patch_drift

        def stub_inspect(address, **kwargs):
            captured["address"] = address
            captured.update(kwargs)
            return {"ok": True}

        mod.inspect_patch_drift = stub_inspect
        try:
            import io
            from contextlib import redirect_stdout

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = mod.main(
                    [
                        "--chain",
                        "arbitrum",
                        "--address",
                        "0x539e399478f31cc330E769BcB8D54C2CE249Ca6B",
                        "--commit-ref",
                        "harvest@HEAD",
                        "--expect-selector",
                        "feeFloor()",
                        "--expect-selector",
                        "transfer(address,uint256)",
                        "--forbid-selector",
                        "0xdeadbeef",
                        "--expect-contract-name",
                        "EulerLendStrategy",
                        "--no-tsa",
                    ]
                )
        finally:
            mod.inspect_patch_drift = orig
        self.assertEqual(rc, 0)
        self.assertEqual(captured["repo_expectation"]["commit_ref"], "harvest@HEAD")
        self.assertEqual(
            captured["repo_expectation"]["expected_selectors"],
            ["feeFloor()", "transfer(address,uint256)"],
        )
        self.assertEqual(captured["repo_expectation"]["forbidden_selectors"], ["0xdeadbeef"])
        self.assertEqual(captured["repo_expectation"]["expected_contract_name"], "EulerLendStrategy")

    def test_repo_expectation_validation_errors(self):
        with self.assertRaises(ValueError):
            mod._normalize_selector_spec("not a valid sig")
        with self.assertRaises(ValueError):
            mod._normalize_sha256_hex("0x1234")
        self.assertEqual(
            mod._normalize_selector_spec("transfer(address, uint256)"),
            ("transfer(address,uint256)", "0xa9059cbb"),
        )


if __name__ == "__main__":
    unittest.main()
