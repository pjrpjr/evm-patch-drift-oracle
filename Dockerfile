FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/pjrpjr/evm-patch-drift-oracle"
LABEL org.opencontainers.image.description="Zero-dependency pure Python 3 stdlib MCP & x402 server for EVM proxy resolution, Sourcify v2 + Routescan drift detection, and pre-tx security evidence."
LABEL org.opencontainers.image.licenses="MIT"
LABEL io.modelcontextprotocol.server.name="io.github.pjrpjr/evm-patch-drift-oracle"

WORKDIR /app
COPY evm_patch_drift_oracle.py evm_protocol_presets.py evm_patch_drift_hand.py evm_security_evidence.py evm_drift_mcp.py /app/

ENTRYPOINT ["python3", "/app/evm_drift_mcp.py"]
