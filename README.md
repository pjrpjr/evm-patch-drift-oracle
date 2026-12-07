# evm-patch-drift-oracle

[![pjrpjr/evm-patch-drift-oracle MCP server](https://glama.ai/mcp/servers/pjrpjr/evm-patch-drift-oracle/badges/score.svg)](https://glama.ai/mcp/servers/pjrpjr/evm-patch-drift-oracle)

Pure-stdlib Python 3 (`>=3.10`, zero external dependencies) **MCP Server (stdio + Streamable HTTP `/mcp`)**, **HTTP `402` Base Mainnet USDC x402 Evidence Organ**, **EVM proxy resolver**, and **Sourcify v2 + Routescan patch-drift oracle**.

Built to eliminate two chronic Web3 security & operational failure modes:
1. **Unverified Proxy / Drift Blind Spots**: Resolves EIP-1967, UUPS (`proxiableUUID()` + `notDelegated` guard), Beacon (`beacon.implementation()`), EIP-1822, OpenZeppelin Legacy, and EIP-1167 clones across 8 EVM chains, strips trailing Solidity CBOR metadata before comparing bytecode against Sourcify v2 + Routescan, and flags storage-slot/admin anomalies.
2. **Ad-Hoc Pre-Tx / Pre-Audit Evidence**: Emits canonical SHA-256 captured evidence (`pre_tx_security_evidence`), resolves RFC 9116 `/.well-known/security.txt` disclosure channels, and verifies direct Base Mainnet USDC x402 settlements (`eip155:8453`, recipient `0x3A12566500467fa34987BB54791E450680Aa4d7B`).

---

## Try on Glama

You can explore **`evm-patch-drift-oracle`** directly on [Glama MCP Servers](https://glama.ai/mcp/servers/pjrpjr/evm-patch-drift-oracle):

- Browse all 7 EVM security & verification tools and schemas at [https://glama.ai/mcp/servers/pjrpjr/evm-patch-drift-oracle](https://glama.ai/mcp/servers/pjrpjr/evm-patch-drift-oracle)
- Test tool contracts interactively using [Glama MCP Inspector](https://glama.ai/mcp/inspector)

[![pjrpjr/evm-patch-drift-oracle MCP server](https://glama.ai/mcp/servers/pjrpjr/evm-patch-drift-oracle/badges/score.svg)](https://glama.ai/mcp/servers/pjrpjr/evm-patch-drift-oracle)

---

## Quickstart (MCP Clients)

### 1. Run via `uvx` (zero manual setup)
```json
{
  "mcpServers": {
    "evm-patch-drift-oracle": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/pjrpjr/evm-patch-drift-oracle",
        "evm-patch-drift-oracle"
      ]
    }
  }
}
```

### 2. Connect Live Remote Streamable HTTP & HTTP 402 x402 Endpoint
- **Streamable HTTP `/mcp`**: `https://evm-patch-drift-oracle.onrender.com/mcp`
- **Discovery `/health`**: `https://evm-patch-drift-oracle.onrender.com/health`
- **Paid x402 Organ ($0.18 Base USDC -> `...4d7B`)**: `https://evm-patch-drift-oracle.onrender.com/x402/pre-tx-security-evidence`

### 3. Run via GHCR OCI Container
```bash
docker run -i --rm ghcr.io/pjrpjr/evm-patch-drift-oracle:2.0.1
```

### 4. Run Local Streamable HTTP MCP + x402 Server
```bash
python3 evm_drift_mcp.py --http 8080
# Discovery & Base USDC x402 info: GET http://127.0.0.1:8080/health
# MCP JSON-RPC 2.0:               POST http://127.0.0.1:8080/mcp
# Paid x402 endpoint ($0.18 USDC): POST http://127.0.0.1:8080/x402/pre-tx-security-evidence
```

---

## Exposed MCP Tools (7)

| Tool | Description |
|---|---|
| `inspect_patch_drift` | Resolve EVM proxies, check UUPS `proxiableUUID()`, run up to 8 read-only `view_probes`, cross-check Sourcify v2 runtime/recompiled bytecode, and emit `capture_sha256`. |
| `list_protocol_presets` | List 18 built-in multi-chain DeFi presets (`aave_v3_eth`, `aave_v4_eth`, `oneinch_aqua_eth`, `oneinch_aqua_base`, `multipli_avax`, `ample_base`, `compound_v3_eth`, `morpho_blue_eth`, `lido_core_eth`, `eigenlayer_eth`, `pendle_eth`, `veda_flagship_eth`, `harvest_arb_live`, `yearn_yrobotreasury_eth`, `yearn_base_strategies`, `aero_metadex03_base`, `cap_cusd_eth`, `midas_mtbill_eth`). |
| `inspect_preset_drift` | Batch-inspect all live contracts inside a protocol preset. |
| `pre_tx_security_evidence` | Unified Pre-Tx Security Evidence Organ: drift check + Routescan cross-check + optional RFC 9116 `security.txt` lookup + `GREEN`/`AMBER`/`RED` risk grade + `evidence_sha256`. |
| `verify_drift_receipt` | Deterministic offline `capture_sha256` / `evidence_sha256` tamper-verification. |
| `verify_base_usdc_x402` | Verify a Base Mainnet USDC (`0x833589fcd6edb6e08f4c7c32d4f71b54bda02913`) Transfer log via public Base RPC `eth_getTransactionReceipt`. |
| `resolve_security_contact` | SSRF-guarded RFC 9116 `/.well-known/security.txt` disclosure & PGP key lookup. |

---

## Direct CLI Usage (Backwards Compatible)

```bash
python3 evm_patch_drift_oracle.py --preset oneinch_aqua_eth --no-tsa
python3 evm_patch_drift_oracle.py --chain arbitrum --address 0x539e399478f31cc330E769BcB8D54C2CE249Ca6B --probe "pendingFee()" --probe "feeFloor()" --no-tsa
python3 verify_live_public_rpc.py
python3 -W error::ResourceWarning -m unittest discover -s . -p "test_*.py" -v
```

---

## Security Guarantees

- **Zero External Dependencies**: Pure Python 3.10+ standard library (embedded Keccak-256, ABI codec, HTTP/JSON-RPC, strict SSRF protection).
- **Read-Only RPC Allowlist**: Only `eth_blockNumber`, `eth_getCode`, `eth_getStorageAt`, `eth_call`, and Base `eth_getTransactionReceipt` on allowlisted HTTPS RPC URLs.
- **MIT Licensed**: See [`LICENSE`](LICENSE).
