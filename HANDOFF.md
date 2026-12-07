# HANDOFF — evm-patch-drift-oracle v2.0.0

- **Version**: `2.0.0` (`io.github.pjrpjr/evm-patch-drift-oracle`)
- **Zero Dependencies**: Pure Python 3.10+ stdlib (`evm_patch_drift_oracle.py`, `evm_protocol_presets.py`, `evm_patch_drift_hand.py`, `evm_security_evidence.py`, `evm_drift_mcp.py`, `api/mcp.py`).
- **Transports**:
  - `stdio` JSON-RPC 2.0 (newline-delimited + `Content-Length`) via `evm-patch-drift-oracle` / `Dockerfile`
  - Streamable HTTP `/mcp` + discovery (`/` `/health` `/.well-known/mcp.json`) + HTTP `402` x402 endpoint `/x402/pre-tx-security-evidence` (`$0.18 USDC` on Base Mainnet `eip155:8453`, recipient `0x3A12566500467fa34987BB54791E450680Aa4d7B`)
- **Tool Count**: 7 MCP tools (`inspect_patch_drift`, `list_protocol_presets`, `inspect_preset_drift`, `pre_tx_security_evidence`, `verify_drift_receipt`, `verify_base_usdc_x402`, `resolve_security_contact`) and 18 live DeFi presets (`oneinch_aqua_eth`, `oneinch_aqua_base`, `multipli_avax`, `ample_base` + 14 core DeFi presets).
- **Verification**: `python3 -W error::ResourceWarning -m unittest discover -s . -p "test_*.py" -v` (26/26 OK) + RackNerd live Ethereum/Base/Avalanche RPC & Routescan & RFC 9116 `1inch.io` `security.txt` checks passing.
