# HANDOFF — MAINLINE-M04-EVM-PATCH-DRIFT

- **Git Branch**: `cloud/mainline-m04-evm-patch-drift`
- **Repo**: `https://github.com/pjrpjr/evm-patch-drift-oracle.git`
- **Verdict**: `PASS_VERIFIED` (zero external dependencies, strictly read-only, zero exploit PoCs)

## Files Changed
- `evm_patch_drift_oracle.py`:
  - Hardened read-only RPC guard (`_ALLOWED_RPC_URLS` + `_ALLOWED_RPC_METHODS` allowlists, single transient HTTP 429/5xx retry).
  - Hardened EIP-1967 / Beacon / UUPS (`eip1967_uups` via `proxiableUUID()` + proxy `notDelegated` guard, legacy `erc1822_uups` `PROXIABLE` slot, beacon code/Sourcify/call-failure preservation, strict 32-byte dirty-slot rejection, leading-zero EIP-1167 + bounded multi-hop cycle guard, Sourcify `proxyResolution` cross-check).
  - Hardened Sourcify v2 bytecode drift verification (`verify_sourcify_bytecode_drift`, `match_id`, `runtimeBytecode.onchainBytecode`/`recompiledBytecode` SHA-256 cross-check, CBOR metadata stripping, `transformation_counts`, canonical tuple ABI selector hashing).
  - Added pure-stdlib EVM `PUSH4`/`PUSH3` opcode selector walker + `SCAR-HARVEST-ARB01` undeployed-repo-commit false-positive guard (`repo_drift_guard`, `probe_classification`, CLI `--expect-*`/`--forbid-selector`/`--commit-ref`, preset `summary`).
- `evm_patch_drift_hand.py`: Forward optional `repo_expectation` dict into `inspect_patch_drift`.
- `test_evm_patch_drift_oracle.py`: Expanded from 7 to 19 deterministic offline unit & SCAR-HARVEST-ARB01 regression tests.
- `verify_live_public_rpc.py`: Standalone strictly read-only live RPC + Sourcify v2 verification harness across Ethereum, Arbitrum, and Base.
- `README.md`: Updated feature summary, SCAR-HARVEST-ARB01 CLI example, and test instructions.
- `SOTA_SCOREBOARD.json` & `HANDOFF.md`: Done-proof metrics and handoff.

## Exact Passing Verification Commands
```bash
# Offline deterministic unit + regression tests (19/19 PASS, 0 skipped)
python3 -m unittest discover -v

# Live read-only public RPC + Sourcify v2 verification (6/6 PASS)
python3 verify_live_public_rpc.py
```

## Measured Results
- **Offline Unit & Regression Suite**: `19/19 PASS` in `0.135s` (`0` skipped, `0` errors).
- **Live Read-Only Public RPC + Sourcify v2 Checks**: `6/6 PASS` (`receipts_bundle_sha256`: `a94b1d1835593bbf96b4a20e2f1ec19c9936761c62d3a450490b675b40cb736f`):
  - Arbitrum block `531024204`/`531024210`: `HarvestArbEulerStrategy` (`eip1967`, `verified_exact_bytecode`), `feeFloor()` (`0xa2656c73`) caught as `undeployed_selector` -> `PROBE_DRIFT_DETECTED` (auto) & `UNDEPLOYED_REPO_DRIFT` (explicit `SCAR-HARVEST-ARB01`).
  - Ethereum block `26576611`: `StakedCap` (`eip1967_uups`, `is_uups=true`, `proxy_not_delegated_guard=true`, `verified_exact_bytecode`); EigenLayer WETH `BeaconProxy` (`eip1967_beacon`, `beacon_rpc_matches_sourcify_onchain=true`, `verified_exact_bytecode`); `AaveV3PoolProxy` (`eip1967`, `verified_partial_match`, `33` immutable transformations).
  - Base block `67176719`: `YearnMoonwellUSDC` (`eip1967`, `verified_exact_bytecode`, `false_positive_risk=false`).

## Wave+1 Follow-Up (Owning Foreman: `ambition-fast-cash`)
1. Deploy the hardened `evm_patch_drift_oracle.py` + `evm_patch_drift_hand.py` to the hosted `causal-bazaar` x402 card (`evm_patch_drift_oracle_live`) exposing `repo_expectation` and `repo_drift_guard` to paid agent callers.
2. Extend read-only proxy telemetry to resolve Aragon `AppProxyUpgradeable` (e.g. `LidoStETH`), Gnosis Safe (`masterCopy()`), and EIP-2535 Diamond facets (`facets()`), plus optional `ProxyAdmin.owner()` governance metadata.
3. Add a lightweight batch `--check-all-presets` health probe with rate-limit pacing for scheduled drift monitoring.
