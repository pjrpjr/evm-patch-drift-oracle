#!/usr/bin/env python3
"""Pre-tx / pre-audit EVM security evidence engine, Routescan cross-checker,
RFC 9116 security.txt contact resolver, and Base USDC x402 settlement verifier.

Zero third-party dependencies (pure Python 3 stdlib >= 3.10).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import re
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Mapping, Optional

import evm_patch_drift_oracle as oracle

VERSION = "2.0.1"

BASE_CHAIN_ID = 8453
BASE_USDC_CONTRACT = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
DEFAULT_X402_RECIPIENT = "0x3A12566500467fa34987BB54791E450680Aa4d7B"
DEFAULT_X402_PRICE_MICROS = 180_000  # $0.18 USDC (6 decimals)
ERC20_TRANSFER_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

_TX_HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,63}$")
_USER_AGENT = f"evm-patch-drift-oracle/{VERSION}"
_ROUTESCAN_API_TEMPLATE = (
    "https://api.routescan.io/v2/network/mainnet/evm/{chain_id}/etherscan/api"
    "?module=contract&action=getsourcecode&address={address}"
)


def _canonical_sha256(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _validate_public_domain(raw_domain: str) -> str:
    """Validate and normalize an HTTPS domain while blocking localhost/IP/SSRF inputs."""
    dom = str(raw_domain or "").strip().lower()
    if dom.startswith("https://"):
        dom = dom[len("https://") :]
    elif dom.startswith("http://"):
        raise ValueError("Only public HTTPS domains are permitted (got http://).")
    dom = dom.split("/", 1)[0].split(":", 1)[0].strip()
    if not dom or dom in {"localhost"} or dom.endswith(".local") or dom.endswith(".internal"):
        raise ValueError(f"Unsafe or non-public domain rejected: {raw_domain!r}")
    try:
        ipaddress.ip_address(dom)
        raise ValueError(f"Direct IP hosts rejected for SSRF protection: {raw_domain!r}")
    except ValueError as exc:
        if "Direct IP hosts rejected" in str(exc):
            raise
    if not _DOMAIN_RE.match(dom):
        raise ValueError(f"Invalid domain format: {raw_domain!r}")
    return dom


def _default_https_get(url: str, timeout: int = 10) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"Accept": "application/json, text/plain;q=0.9", "User-Agent": _USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            body = resp.read(4 * 1024 * 1024).decode("utf-8", errors="replace")
            return status, body
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(64 * 1024).decode("utf-8", errors="replace")
        finally:
            exc.close()
        return int(exc.code), body


def verify_routescan_source(
    chain_id: int,
    address: str,
    *,
    timeout: int = 10,
    http_getter: Optional[Callable[[str, int], tuple[int, str]]] = None,
) -> Dict[str, Any]:
    """Cross-check contract verification on Routescan Etherscan-compatible v2 API."""
    addr = oracle.normalize_address(address)
    cid = int(chain_id)
    if cid <= 0:
        raise ValueError(f"Invalid chain_id: {chain_id!r}")
    url = _ROUTESCAN_API_TEMPLATE.format(chain_id=cid, address=addr)
    getter = http_getter or _default_https_get
    try:
        status, text = getter(url, timeout)
    except Exception as exc:
        return {"http_status": None, "verified": False, "error": str(exc), "source_url": url}

    try:
        parsed = json.loads(text) if text else {}
    except Exception as exc:
        return {"http_status": status, "verified": False, "error": f"invalid_json: {exc}", "source_url": url}

    results = parsed.get("result") if isinstance(parsed, dict) else None
    row = results[0] if isinstance(results, list) and results and isinstance(results[0], dict) else {}
    src = str(row.get("SourceCode") or "")
    contract_name = str(row.get("ContractName") or "")
    verified = bool(src.strip() and contract_name.strip())
    return {
        "http_status": status,
        "verified": verified,
        "contract_name": contract_name or None,
        "compiler_version": row.get("CompilerVersion") or None,
        "proxy_flag": row.get("Proxy") or None,
        "implementation": row.get("Implementation") or None,
        "source_sha256": hashlib.sha256(src.encode("utf-8")).hexdigest() if src else None,
        "source_url": url,
    }


def resolve_security_contact(
    domain: str,
    *,
    timeout: int = 10,
    http_getter: Optional[Callable[[str, int], tuple[int, str]]] = None,
) -> Dict[str, Any]:
    """Fetch and parse RFC 9116 /.well-known/security.txt (and fallback /security.txt)."""
    dom = _validate_public_domain(domain)
    getter = http_getter or _default_https_get
    candidates = [
        f"https://{dom}/.well-known/security.txt",
        f"https://{dom}/security.txt",
    ]
    fetched_url: Optional[str] = None
    raw_text = ""
    last_status: Optional[int] = None
    last_error: Optional[str] = None

    for url in candidates:
        try:
            status, body = getter(url, timeout)
            last_status = status
            if status == 200 and body.strip() and "<html" not in body[:256].lower():
                fetched_url = url
                raw_text = body
                break
        except Exception as exc:
            last_error = str(exc)

    contacts: List[str] = []
    encryption: List[str] = []
    policies: List[str] = []
    expires: Optional[str] = None
    preferred_languages: List[str] = []

    for line in raw_text.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#") or ":" not in clean:
            continue
        field, val = clean.split(":", 1)
        fkey = field.strip().lower()
        fval = val.strip()
        if fkey == "contact" and fval:
            contacts.append(fval)
        elif fkey == "encryption" and fval:
            encryption.append(fval)
        elif fkey == "policy" and fval:
            policies.append(fval)
        elif fkey == "expires" and fval:
            expires = fval
        elif fkey == "preferred-languages" and fval:
            preferred_languages = [x.strip() for x in fval.split(",") if x.strip()]

    found = bool(fetched_url and (contacts or policies or encryption))
    return {
        "schema_version": "rfc9116_security_txt.v1",
        "domain": dom,
        "found": found,
        "source_url": fetched_url,
        "last_http_status": last_status,
        "error": last_error if not found else None,
        "contacts": contacts,
        "encryption": encryption,
        "policies": policies,
        "preferred_languages": preferred_languages,
        "expires": expires,
        "content_sha256": hashlib.sha256(raw_text.encode("utf-8")).hexdigest() if raw_text else None,
    }


def _default_base_receipt_rpc(tx_hash: str, timeout: int = 10) -> Any:
    """Call read-only eth_getTransactionReceipt on allowlisted Base Mainnet RPC."""
    rpc_url = str(oracle.CHAIN_CONFIG["base"]["rpc_url"])
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionReceipt", "params": [tx_hash]}
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": _USER_AGENT},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read(1024 * 1024).decode("utf-8", errors="replace"))
    if isinstance(data, dict) and data.get("error"):
        raise RuntimeError(f"Base RPC error: {data['error']}")
    return data.get("result") if isinstance(data, dict) else None


def verify_base_usdc_x402(
    tx_hash: str,
    *,
    expected_recipient: str = DEFAULT_X402_RECIPIENT,
    min_amount_micros: int = DEFAULT_X402_PRICE_MICROS,
    timeout: int = 10,
    receipt_fetcher: Optional[Callable[[str, int], Any]] = None,
) -> Dict[str, Any]:
    """Verify an irreversible Base Mainnet USDC Transfer log matching recipient & amount."""
    clean_hash = str(tx_hash or "").strip().lower()
    if not _TX_HASH_RE.match(clean_hash):
        raise ValueError(f"Invalid transaction hash (expected 0x + 64 hex chars): {tx_hash!r}")
    recipient = oracle.normalize_address(expected_recipient)
    min_micros = int(min_amount_micros)
    if min_micros <= 0:
        raise ValueError(f"min_amount_micros must be positive, got {min_amount_micros!r}")

    fetcher = receipt_fetcher or _default_base_receipt_rpc
    receipt = fetcher(clean_hash, timeout)
    if not isinstance(receipt, dict):
        return {
            "verified": False,
            "reason": "receipt_not_found",
            "tx_hash": clean_hash,
            "network": f"eip155:{BASE_CHAIN_ID}",
            "expected_recipient": recipient,
            "min_amount_micros": min_micros,
        }

    tx_status = str(receipt.get("status") or "").lower()
    if tx_status != "0x1":
        return {
            "verified": False,
            "reason": "transaction_reverted",
            "tx_status": tx_status,
            "tx_hash": clean_hash,
            "network": f"eip155:{BASE_CHAIN_ID}",
        }

    matched: List[Dict[str, Any]] = []
    for log in receipt.get("logs") or []:
        if not isinstance(log, dict):
            continue
        log_addr = str(log.get("address") or "").strip().lower()
        topics = [str(t).strip().lower() for t in (log.get("topics") or [])]
        if log_addr != BASE_USDC_CONTRACT or len(topics) < 3 or topics[0] != ERC20_TRANSFER_TOPIC0:
            continue
        if len(topics[1]) != 66 or len(topics[2]) != 66:
            continue
        from_addr = "0x" + topics[1][-40:]
        to_addr = "0x" + topics[2][-40:]
        raw_data = str(log.get("data") or "0x0").strip().lower()
        try:
            amount_micros = int(raw_data, 16)
        except ValueError:
            continue
        if to_addr == recipient and amount_micros >= min_micros:
            matched.append(
                {
                    "from": from_addr,
                    "to": to_addr,
                    "amount_micros": amount_micros,
                    "amount_usdc": f"{amount_micros / 1_000_000:.6f}",
                    "log_index": log.get("logIndex"),
                }
            )

    block_hex = str(receipt.get("blockNumber") or "0x0")
    try:
        block_num = int(block_hex, 16)
    except ValueError:
        block_num = None

    if not matched:
        return {
            "verified": False,
            "reason": "no_matching_base_usdc_transfer",
            "tx_hash": clean_hash,
            "block_number": block_num,
            "network": f"eip155:{BASE_CHAIN_ID}",
            "usdc_contract": BASE_USDC_CONTRACT,
            "expected_recipient": recipient,
            "min_amount_micros": min_micros,
        }

    best = max(matched, key=lambda item: int(item["amount_micros"]))
    return {
        "verified": True,
        "reason": "base_usdc_transfer_confirmed",
        "tx_hash": clean_hash,
        "block_number": block_num,
        "network": f"eip155:{BASE_CHAIN_ID}",
        "usdc_contract": BASE_USDC_CONTRACT,
        "from": best["from"],
        "to": best["to"],
        "amount_micros": best["amount_micros"],
        "amount_usdc": best["amount_usdc"],
        "matched_log_count": len(matched),
    }


def build_x402_challenge(
    *,
    resource_path: str = "/x402/pre-tx-security-evidence",
    price_micros: int = DEFAULT_X402_PRICE_MICROS,
    recipient: str = DEFAULT_X402_RECIPIENT,
) -> Dict[str, Any]:
    """Build a standard Base Mainnet USDC x402 Payment-Required payload."""
    clean_recipient = oracle.normalize_address(recipient)
    micros = int(price_micros)
    return {
        "x402Version": 1,
        "error": "Payment Required: settle Base mainnet USDC to recipient and pass X-Base-Tx-Hash header.",
        "accepts": [
            {
                "scheme": "exact",
                "network": f"eip155:{BASE_CHAIN_ID}",
                "chainName": "base",
                "maxAmountRequired": str(micros),
                "priceUsd": f"{micros / 1_000_000:.2f}",
                "resource": resource_path,
                "description": "Pre-Tx EVM Patch-Drift, Proxy Safety, Routescan Cross-Check & RFC 9116 Security Evidence",
                "mimeType": "application/json",
                "payTo": clean_recipient,
                "asset": BASE_USDC_CONTRACT,
                "maxTimeoutSeconds": 300,
                "extra": {"name": "USD Coin", "version": "2", "txHashHeader": "X-Base-Tx-Hash"},
            }
        ],
    }


def verify_drift_receipt(
    report: Mapping[str, Any],
    *,
    expected_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify capture_sha256 / evidence_sha256 formatting and optional expected hash match."""
    if not isinstance(report, Mapping):
        raise ValueError("report must be a JSON object.")
    evidence_sha = str(report.get("evidence_sha256") or "").strip().lower()
    capture_sha = str(report.get("capture_sha256") or "").strip().lower()
    drift_obj = report.get("drift_report")
    if not capture_sha and isinstance(drift_obj, Mapping):
        capture_sha = str(drift_obj.get("capture_sha256") or "").strip().lower()

    active_sha = evidence_sha or capture_sha
    if not active_sha or not _SHA256_RE.match(active_sha):
        return {
            "valid": False,
            "reason": "missing_or_malformed_sha256",
            "evidence_sha256": evidence_sha or None,
            "capture_sha256": capture_sha or None,
        }

    recomputed_evidence: Optional[str] = None
    if evidence_sha and isinstance(drift_obj, Mapping):
        material = {
            "schema_version": report.get("schema_version"),
            "chain": report.get("chain"),
            "address": report.get("address"),
            "drift_capture_sha256": drift_obj.get("capture_sha256"),
            "risk_grade": report.get("risk_grade"),
            "blocking_reasons": report.get("blocking_reasons"),
            "routescan_crosscheck": report.get("routescan_crosscheck"),
            "security_contact": report.get("security_contact"),
        }
        recomputed_evidence = _canonical_sha256(material)
        if recomputed_evidence != evidence_sha:
            return {
                "valid": False,
                "reason": "evidence_sha256_mismatch",
                "recorded_sha256": evidence_sha,
                "recomputed_sha256": recomputed_evidence,
            }

    expected_clean = str(expected_sha256 or "").strip().lower()
    if expected_clean and expected_clean != active_sha:
        return {
            "valid": False,
            "reason": "expected_sha256_mismatch",
            "active_sha256": active_sha,
            "expected_sha256": expected_clean,
        }

    return {
        "valid": True,
        "reason": "verified",
        "active_sha256": active_sha,
        "capture_sha256": capture_sha or None,
        "evidence_sha256": evidence_sha or None,
        "recomputed_evidence_sha256": recomputed_evidence,
    }


def _assess_risk(
    drift: Mapping[str, Any],
    routescan: Optional[Mapping[str, Any]],
) -> tuple[str, List[str], List[str]]:
    blocking: List[str] = []
    warnings: List[str] = []

    anomalies = [str(x) for x in (drift.get("proxy_anomalies") or [])]
    bd = drift.get("bytecode_drift") if isinstance(drift.get("bytecode_drift"), Mapping) else {}
    verdict = str(bd.get("verification_verdict") or "")

    critical_anoms = {
        "proxy_self_referential",
        "proxy_resolution_cycle",
        "proxy_hop_limit_exceeded",
        "implementation_no_code",
        "uups_proxy_missing_not_delegated_guard",
        "uups_proxiable_uuid_mismatch",
        "sourcify_proxy_resolution_mismatch",
    }
    for anom in anomalies:
        if anom in critical_anoms:
            blocking.append(anom)
        else:
            warnings.append(anom)

    if verdict in {"bytecode_drift_detected", "no_onchain_code", "unresolved_proxy_implementation"}:
        blocking.append(verdict)
    elif verdict in {"unverified_on_sourcify", "sourcify_unavailable", "verified_metadata_only"}:
        if routescan and routescan.get("verified"):
            warnings.append("sourcify_not_verified_routescan_verified")
        else:
            warnings.append(verdict)

    repo_guard = drift.get("repo_drift_guard") if isinstance(drift.get("repo_drift_guard"), Mapping) else {}
    if repo_guard.get("drift_detected"):
        blocking.append("repo_bytecode_drift")

    reverted_probes = [
        p.get("signature")
        for p in (drift.get("view_probes") or [])
        if isinstance(p, Mapping) and p.get("reverted")
    ]
    if reverted_probes:
        warnings.append(f"reverted_view_probes:{','.join(str(x) for x in reverted_probes)}")

    if blocking:
        return "RED", blocking, warnings
    if warnings:
        return "AMBER", blocking, warnings
    return "GREEN", blocking, warnings


def build_pre_tx_security_evidence(
    address: str,
    *,
    chain: str = "ethereum",
    domain: Optional[str] = None,
    view_probes: Optional[List[str]] = None,
    include_routescan: bool = True,
    include_tsa: bool = False,
    repo_expectation: Optional[Dict[str, Any]] = None,
    timeout: int = 10,
    rpc_caller: Optional[Callable[[str, str, list[Any], int], Any]] = None,
    sourcify_v2_checker: Optional[Callable[[int, str, int], Dict[str, Any]]] = None,
    tsa_requester: Optional[Callable[[str], Dict[str, Any]]] = None,
    http_getter: Optional[Callable[[str, int], tuple[int, str]]] = None,
) -> Dict[str, Any]:
    """Run full pre-tx / pre-audit EVM security & drift evidence pipeline."""
    drift = oracle.inspect_patch_drift(
        address,
        chain=chain,
        view_probes=view_probes,
        include_tsa=include_tsa,
        timeout=timeout,
        repo_expectation=repo_expectation,
        rpc_caller=rpc_caller,
        sourcify_v2_checker=sourcify_v2_checker,
        tsa_requester=tsa_requester,
    )

    eff_target = str((drift.get("bytecode_drift") or {}).get("effective_target") or drift["address"])
    eff_verdict = str((drift.get("bytecode_drift") or {}).get("verification_verdict") or "")
    routescan: Optional[Dict[str, Any]] = None
    if include_routescan and eff_verdict not in {"verified_exact_bytecode", "verified_partial_match"}:
        routescan = verify_routescan_source(
            int(drift["chain_id"]),
            eff_target,
            timeout=timeout,
            http_getter=http_getter,
        )

    contact: Optional[Dict[str, Any]] = None
    if domain and str(domain).strip():
        contact = resolve_security_contact(str(domain), timeout=timeout, http_getter=http_getter)

    risk_grade, blocking_reasons, warnings = _assess_risk(drift, routescan)
    schema_ver = "evm_pre_tx_security_evidence.v1"
    evidence_sha256 = _canonical_sha256(
        {
            "schema_version": schema_ver,
            "chain": drift["chain"],
            "address": drift["address"],
            "drift_capture_sha256": drift["capture_sha256"],
            "risk_grade": risk_grade,
            "blocking_reasons": blocking_reasons,
            "routescan_crosscheck": routescan,
            "security_contact": contact,
        }
    )

    return {
        "schema_version": schema_ver,
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "chain": drift["chain"],
        "chain_id": drift["chain_id"],
        "address": drift["address"],
        "effective_target": eff_target,
        "proxy_standard": drift["proxy_standard"],
        "risk_grade": risk_grade,
        "blocking_reasons": blocking_reasons,
        "warnings": warnings,
        "routescan_crosscheck": routescan,
        "security_contact": contact,
        "drift_report": drift,
        "capture_sha256": drift["capture_sha256"],
        "evidence_sha256": evidence_sha256,
        "x402_settlement": {
            "network": f"eip155:{BASE_CHAIN_ID}",
            "asset": BASE_USDC_CONTRACT,
            "recipient": DEFAULT_X402_RECIPIENT,
            "price_micros": DEFAULT_X402_PRICE_MICROS,
            "price_usdc": f"{DEFAULT_X402_PRICE_MICROS / 1_000_000:.2f}",
        },
    }
