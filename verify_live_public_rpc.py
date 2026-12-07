"""Read-only live public RPC & Sourcify v2 verification harness for evm-patch-drift-oracle.

Verifies EIP-1967, EIP-1967 Beacon, EIP-1967 UUPS, Sourcify v2 bytecode drift,
and the SCAR-HARVEST-ARB01 undeployed-repo-commit guard against live public RPCs.
Strictly read-only (zero state changes, zero transactions, zero exploit PoCs).
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from typing import Any, Dict, List

import evm_patch_drift_oracle as oracle


def run_live_checks(timeout: int = 15) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    # 1. Arbitrum EIP-1967 + SCAR-HARVEST-ARB01 automatic & explicit undeployed-commit guard
    harvest_auto = oracle.inspect_patch_drift(
        "0x539e399478f31cc330E769BcB8D54C2CE249Ca6B",
        chain="arbitrum",
        view_probes=["pendingFee()", "feeFloor()", "investedUnderlyingBalance()"],
        include_tsa=False,
        timeout=timeout,
    )
    harvest_explicit = oracle.inspect_patch_drift(
        "0x539e399478f31cc330E769BcB8D54C2CE249Ca6B",
        chain="arbitrum",
        view_probes=["pendingFee()", "feeFloor()"],
        include_tsa=False,
        timeout=timeout,
        repo_expectation={
            "commit_ref": "SCAR-HARVEST-ARB01:undeployed-repo-commit-check",
            "expected_selectors": ["pendingFee()", "feeFloor()"],
        },
    )
    checks.append(
        {
            "name": "arbitrum_eip1967_scar_harvest_arb01_auto",
            "chain": "arbitrum",
            "block_number": harvest_auto["block_number"],
            "address": harvest_auto["address"],
            "resolved_implementation": harvest_auto["resolved_implementation"],
            "proxy_standard": harvest_auto["proxy_standard"],
            "verification_verdict": harvest_auto["bytecode_drift"]["verification_verdict"],
            "rpc_matches_sourcify_onchain": harvest_auto["bytecode_drift"]["rpc_matches_sourcify_onchain"],
            "guard_status": harvest_auto["repo_drift_guard"]["status"],
            "false_positive_risk": harvest_auto["repo_drift_guard"]["false_positive_risk"],
            "capture_sha256": harvest_auto["capture_sha256"],
            "passed": (
                harvest_auto["proxy_standard"] == "eip1967"
                and harvest_auto["bytecode_drift"]["verification_verdict"] == "verified_exact_bytecode"
                and harvest_auto["bytecode_drift"]["rpc_matches_sourcify_onchain"] is True
                and harvest_auto["view_probes"][0]["probe_classification"] == "live_verified"
                and harvest_auto["view_probes"][1]["probe_classification"] == "undeployed_selector"
                and harvest_auto["repo_drift_guard"]["status"] == "PROBE_DRIFT_DETECTED"
                and harvest_auto["repo_drift_guard"]["false_positive_risk"] is True
            ),
        }
    )
    checks.append(
        {
            "name": "arbitrum_scar_harvest_arb01_explicit_repo_expectation",
            "chain": "arbitrum",
            "block_number": harvest_explicit["block_number"],
            "address": harvest_explicit["address"],
            "resolved_implementation": harvest_explicit["resolved_implementation"],
            "guard_status": harvest_explicit["repo_drift_guard"]["status"],
            "false_positive_risk": harvest_explicit["repo_drift_guard"]["false_positive_risk"],
            "reason_codes": harvest_explicit["repo_drift_guard"]["reason_codes"],
            "capture_sha256": harvest_explicit["capture_sha256"],
            "passed": (
                harvest_explicit["repo_drift_guard"]["status"] == "UNDEPLOYED_REPO_DRIFT"
                and harvest_explicit["repo_drift_guard"]["false_positive_risk"] is True
                and "selector_absent_in_deployed_bytecode" in harvest_explicit["repo_drift_guard"]["reason_codes"]
                and "selector_absent_in_sourcify_abi" in harvest_explicit["repo_drift_guard"]["reason_codes"]
            ),
        }
    )

    # 2. Ethereum EIP-1967 UUPS (StakedCap & CapUSD)
    staked_cap = oracle.inspect_patch_drift(
        "0x88887bE419578051FF9F4eb6C858A951921D8888",
        chain="ethereum",
        view_probes=["totalSupply()", "totalAssets()", "asset()"],
        include_tsa=False,
        timeout=timeout,
    )
    checks.append(
        {
            "name": "ethereum_eip1967_uups_staked_cap",
            "chain": "ethereum",
            "block_number": staked_cap["block_number"],
            "address": staked_cap["address"],
            "resolved_implementation": staked_cap["resolved_implementation"],
            "proxy_standard": staked_cap["proxy_standard"],
            "uups_is_uups": staked_cap["uups_verification"]["is_uups"],
            "uups_not_delegated_guard": staked_cap["uups_verification"]["proxy_not_delegated_guard"],
            "verification_verdict": staked_cap["bytecode_drift"]["verification_verdict"],
            "rpc_matches_sourcify_onchain": staked_cap["bytecode_drift"]["rpc_matches_sourcify_onchain"],
            "capture_sha256": staked_cap["capture_sha256"],
            "passed": (
                staked_cap["proxy_standard"] == "eip1967_uups"
                and staked_cap["uups_verification"]["is_uups"] is True
                and staked_cap["uups_verification"]["slot_matches"] is True
                and staked_cap["uups_verification"]["proxy_not_delegated_guard"] is True
                and staked_cap["bytecode_drift"]["rpc_matches_sourcify_onchain"] is True
                and staked_cap["repo_drift_guard"]["false_positive_risk"] is False
            ),
        }
    )

    # 3. Ethereum EIP-1967 BeaconProxy (EigenLayer WETH Strategy BeaconProxy)
    eigen_beacon = oracle.inspect_patch_drift(
        "0xa553a8198e0692b4393ac2f64bd2e42a2061c1c5",
        chain="ethereum",
        view_probes=["underlyingToken()", "totalShares()"],
        include_tsa=False,
        timeout=timeout,
    )
    br = eigen_beacon["beacon_resolution"] or {}
    checks.append(
        {
            "name": "ethereum_eip1967_beacon_eigenlayer_weth",
            "chain": "ethereum",
            "block_number": eigen_beacon["block_number"],
            "address": eigen_beacon["address"],
            "beacon_address": br.get("beacon_address"),
            "resolved_implementation": eigen_beacon["resolved_implementation"],
            "proxy_standard": eigen_beacon["proxy_standard"],
            "beacon_rpc_matches_sourcify_onchain": br.get("beacon_rpc_matches_sourcify_onchain"),
            "verification_verdict": eigen_beacon["bytecode_drift"]["verification_verdict"],
            "rpc_matches_sourcify_onchain": eigen_beacon["bytecode_drift"]["rpc_matches_sourcify_onchain"],
            "capture_sha256": eigen_beacon["capture_sha256"],
            "passed": (
                eigen_beacon["proxy_standard"] == "eip1967_beacon"
                and br.get("implementation_call_ok") is True
                and br.get("beacon_rpc_matches_sourcify_onchain") is True
                and eigen_beacon["bytecode_drift"]["verification_verdict"] == "verified_exact_bytecode"
                and eigen_beacon["bytecode_drift"]["rpc_matches_sourcify_onchain"] is True
                and eigen_beacon["repo_drift_guard"]["false_positive_risk"] is False
            ),
        }
    )

    # 4. Ethereum EIP-1967 Partial Match with Immutables (Aave V3 PoolProxy)
    aave_v3 = oracle.inspect_patch_drift(
        "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2",
        chain="ethereum",
        view_probes=["ADDRESSES_PROVIDER()", "FLASHLOAN_PREMIUM_TOTAL()"],
        include_tsa=False,
        timeout=timeout,
    )
    checks.append(
        {
            "name": "ethereum_eip1967_partial_match_aave_v3",
            "chain": "ethereum",
            "block_number": aave_v3["block_number"],
            "address": aave_v3["address"],
            "resolved_implementation": aave_v3["resolved_implementation"],
            "proxy_standard": aave_v3["proxy_standard"],
            "verification_verdict": aave_v3["bytecode_drift"]["verification_verdict"],
            "rpc_matches_sourcify_onchain": aave_v3["bytecode_drift"]["rpc_matches_sourcify_onchain"],
            "transformation_counts": aave_v3["bytecode_drift"]["transformation_counts"],
            "capture_sha256": aave_v3["capture_sha256"],
            "passed": (
                aave_v3["proxy_standard"] == "eip1967"
                and aave_v3["bytecode_drift"]["rpc_matches_sourcify_onchain"] is True
                and aave_v3["bytecode_drift"]["verification_verdict"]
                in ("verified_exact_bytecode", "verified_partial_match")
                and aave_v3["repo_drift_guard"]["false_positive_risk"] is False
            ),
        }
    )

    # 5. Base L2 EIP-1967 (Yearn V3 Moonwell USDC Strategy)
    yearn_base = oracle.inspect_patch_drift(
        "0x945df73d55557ea23c0c35cd350d8de3b745287e",
        chain="base",
        view_probes=["totalAssets()", "totalSupply()", "isShutdown()", "management()"],
        include_tsa=False,
        timeout=timeout,
    )
    checks.append(
        {
            "name": "base_eip1967_yearn_moonwell_usdc",
            "chain": "base",
            "block_number": yearn_base["block_number"],
            "address": yearn_base["address"],
            "resolved_implementation": yearn_base["resolved_implementation"],
            "proxy_standard": yearn_base["proxy_standard"],
            "verification_verdict": yearn_base["bytecode_drift"]["verification_verdict"],
            "rpc_matches_sourcify_onchain": yearn_base["bytecode_drift"]["rpc_matches_sourcify_onchain"],
            "capture_sha256": yearn_base["capture_sha256"],
            "passed": (
                yearn_base["proxy_standard"] == "eip1967"
                and yearn_base["bytecode_drift"]["verification_verdict"] == "verified_exact_bytecode"
                and yearn_base["bytecode_drift"]["rpc_matches_sourcify_onchain"] is True
                and yearn_base["repo_drift_guard"]["false_positive_risk"] is False
            ),
        }
    )

    passed_count = sum(1 for c in checks if c["passed"])
    bundle: Dict[str, Any] = {
        "schema_version": "evm_patch_drift_oracle.live_verification.v1",
        "checked_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "checks_passed": passed_count,
        "checks_total": len(checks),
        "all_passed": passed_count == len(checks),
        "checks": checks,
    }
    bundle_sha256 = hashlib.sha256(
        json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    bundle["receipts_bundle_sha256"] = bundle_sha256
    return bundle


def main() -> int:
    bundle = run_live_checks()
    print(json.dumps(bundle, indent=2, sort_keys=True))
    return 0 if bundle["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
