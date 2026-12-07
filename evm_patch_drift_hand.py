"""Paid Multi-Chain EVM Proxy, Sourcify v2 & Patch-Drift Forensic Oracle Hand."""
from __future__ import annotations

from typing import Any, Dict, Iterable, Optional
import evm_patch_drift_oracle


def handle(inputs: Dict[str, Any]) -> Dict[str, Any]:
    action = str(inputs.get("action") or "").strip().lower()
    if action == "list_presets":
        out = evm_patch_drift_oracle.list_protocol_presets()
        out["transport"] = "racknerd_us_direct"
        return out

    include_tsa = bool(inputs.get("include_tsa", True))
    preset = str(inputs.get("preset") or "").strip()
    if preset:
        out = evm_patch_drift_oracle.inspect_preset_drift(
            preset, include_tsa=include_tsa, timeout=12
        )
        out["transport"] = "racknerd_us_direct"
        return out

    addr = str(inputs.get("address") or inputs.get("contract") or "").strip()
    chain = str(inputs.get("chain") or "ethereum").strip().lower()
    raw_probes = inputs.get("view_probes")
    probes: Optional[Iterable[str]] = raw_probes if isinstance(raw_probes, list) else None
    raw_expectation = inputs.get("repo_expectation")
    repo_expectation: Optional[Dict[str, Any]] = raw_expectation if isinstance(raw_expectation, dict) else None
    out = evm_patch_drift_oracle.inspect_patch_drift(
        addr,
        chain=chain,
        view_probes=probes,
        include_tsa=include_tsa,
        timeout=12,
        repo_expectation=repo_expectation,
    )
    out["transport"] = "racknerd_us_direct"
    return out
