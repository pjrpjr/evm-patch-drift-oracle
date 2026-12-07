# evm-patch-drift-oracle

Zero-dependency pure-Python stdlib EVM forensic inspector for live proxy upgrade detection, Sourcify v2 source matching, Keccak-256 read-only `eth_call` probes, and 14 curated mainnet/L2 DeFi protocol watchlists.

Built to help auditors and security agents verify deployed mainnet/L2 implementation bytecode against source commits before trusting stale repository snapshots.

## Features

- **Pure stdlib Keccak-256 & ABI encoder**: Zero third-party Python dependencies required (`eth_abi`, `web3.py` not needed).
- **8-Chain Fixed PublicNode Allowlist**: `ethereum`, `arbitrum`, `base`, `optimism`, `bsc`, `polygon`, `avalanche`, and `gnosis` (strict chain-key allowlist prevents SSRF).
- **Multi-Standard Proxy Resolution**: Automatically resolves `eip1967` (`implementation` / `admin`), `eip1967_uups` (`proxiableUUID()` + proxy `notDelegated` guard), `eip1967_beacon` (with beacon bytecode & Sourcify verification), `erc1822_uups` (`PROXIABLE` slot), `zeppelin_os`, and `eip1167` minimal proxy clones (including leading-zero-optimized clones and bounded multi-hop forwarding with cycle/dirty-slot anomaly guards).
- **Sourcify v2 Bytecode Drift Verification**: Fetches exact/partial compilation metadata (`contract_name`, `match_id`, runtime `transformations`, verified ABI selectors, and `proxyResolution`) and cross-checks live RPC `eth_getCode` SHA-256 and CBOR-stripped code digests against Sourcify v2 `runtimeBytecode`.
- **SCAR-HARVEST-ARB01 Undeployed-Repo-Commit Guard**: Pure-stdlib EVM `PUSH4`/`PUSH3` opcode selector walker + Sourcify v2 ABI + live `eth_call` classification distinguishes undeployed repo selectors (`undeployed_selector`) from reverted live selectors (`reverted_existing_selector`) to block stale/undeployed repo commit false positives.
- **14 Curated L1/L2 DeFi Watchlist Presets**: Batch verification across live flagship contracts with summary rollups and SHA-256 forensic capture digests.

## Quickstart

```bash
# List all 14 curated protocol watchlists
python3 evm_patch_drift_oracle.py --list-presets

# Inspect a curated protocol preset (e.g. Cap Ethereum or Aerodrome Base)
python3 evm_patch_drift_oracle.py --preset cap_cusd_eth --no-tsa
python3 evm_patch_drift_oracle.py --preset aero_metadex03_base --no-tsa

# Inspect a single contract with read-only view probes
python3 evm_patch_drift_oracle.py \
  --chain ethereum \
  --address 0x88887bE419578051FF9F4eb6C858A951921D8888 \
  --probe "totalSupply()" \
  --probe "totalAssets()" \
  --no-tsa

# Guard against undeployed repo commit false positives (SCAR-HARVEST-ARB01)
python3 evm_patch_drift_oracle.py \
  --chain arbitrum \
  --address 0x539e399478f31cc330E769BcB8D54C2CE249Ca6B \
  --probe "pendingFee()" \
  --probe "feeFloor()" \
  --expect-selector "feeFloor()" \
  --commit-ref "SCAR-HARVEST-ARB01" \
  --no-tsa
```

## Curated Protocol Presets (`14`)

| Preset | Category | Chain(s) | Contracts |
| :--- | :--- | :--- | :---: |
| `aave_v3_eth` | `lending` | `ethereum` | 2 |
| `aave_v4_eth` | `lending` | `ethereum` | 2 |
| `compound_v3_eth` | `lending` | `ethereum` | 2 |
| `morpho_blue_eth` | `lending` | `ethereum` | 2 |
| `lido_core_eth` | `liquid_staking` | `ethereum` | 2 |
| `eigenlayer_eth` | `restaking` | `ethereum` | 2 |
| `pendle_eth` | `yield_trading` | `ethereum` | 2 |
| `veda_flagship_eth` | `vaults` | `ethereum` | 3 |
| `harvest_arb_live` | `yield_aggregator` | `arbitrum` | 2 |
| `yearn_yrobotreasury_eth` | `treasury_governance` | `ethereum` | 5 |
| `yearn_base_strategies` | `yield_aggregator` | `base` | 3 |
| `aero_metadex03_base` | `dex_ve` | `base` | 4 |
| `cap_cusd_eth` | `stablecoin_credit` | `ethereum` | 4 |
| `midas_mtbill_eth` | `rwa_tokenized_tbill` | `ethereum` | 4 |

## Hosted x402 Agent Endpoint

A live hosted instance with FreeTSA RFC 3161 cryptographic timestamps is available to AI agents and Pay-Per-Call (`$0.05` Base USDC via x402) workflows as `evm_patch_drift_oracle_live` through [causal-bazaar](https://github.com/pjrpjr/causal-bazaar):

- Gateway & catalog: `https://store-v2.206.189.67.53.sslip.io`
- Card ID: `evm_patch_drift_oracle_live`

## Testing

```bash
# Offline deterministic unit & SCAR-HARVEST-ARB01 regression tests
python3 -m unittest discover -v

# Optional live read-only public RPC + Sourcify v2 verification (Ethereum, Arbitrum, Base)
python3 verify_live_public_rpc.py
```
