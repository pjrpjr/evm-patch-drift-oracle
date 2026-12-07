"""Pure-stdlib SSRF-hardened EVM Proxy, Sourcify v2 & Patch-Drift Forensic Oracle."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

import evm_protocol_presets

import os

_tsa_dir = os.environ.get("TSA_MODULE_DIR", "").strip()
if _tsa_dir and _tsa_dir not in sys.path:
    sys.path.insert(0, _tsa_dir)
try:
    from radar import request_freetsa_timestamp  # type: ignore[import-not-found]
except Exception:
    request_freetsa_timestamp = None  # type: ignore[assignment]

_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HEX32_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_SIG_RE = re.compile(r"^([a-zA-Z_][a-zA-Z0-9_]*)\(([a-zA-Z0-9_,]*)\)(?::(.*))?$")
_EIP1167_RE = re.compile(
    r"^0x363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$"
)
_USER_AGENT = "CausalBazaar-EVMPatchDriftOracle/2.0"
_ZERO_ADDRESS = "0x" + "0" * 40
_MAX_PROBES = 8

CHAIN_CONFIG: Dict[str, Dict[str, Any]] = {
    "ethereum": {"chain_id": 1, "rpc_url": "https://ethereum-rpc.publicnode.com"},
    "arbitrum": {"chain_id": 42161, "rpc_url": "https://arbitrum-one-rpc.publicnode.com"},
    "base": {"chain_id": 8453, "rpc_url": "https://base-rpc.publicnode.com"},
    "optimism": {"chain_id": 10, "rpc_url": "https://optimism-rpc.publicnode.com"},
    "bsc": {"chain_id": 56, "rpc_url": "https://bsc-rpc.publicnode.com"},
    "polygon": {"chain_id": 137, "rpc_url": "https://polygon-bor-rpc.publicnode.com"},
    "avalanche": {"chain_id": 43114, "rpc_url": "https://avalanche-c-chain-rpc.publicnode.com"},
    "gnosis": {"chain_id": 100, "rpc_url": "https://gnosis-rpc.publicnode.com"},
}

EIP1967_SLOTS: Dict[str, str] = {
    "implementation": "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
    "admin": "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
    "beacon": "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
}

ZEPPELIN_SLOTS: Dict[str, str] = {
    "implementation": "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3",
    "admin": "0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b",
}

# --- Pure-stdlib Keccak-256 (0x01 domain separator per Ethereum) ---
_MASK64 = (1 << 64) - 1
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]


def _rol64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f1600(state: List[int]) -> None:
    for rc in _RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        for y in range(5):
            for x in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for y in range(5):
            for x in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol64(state[x + 5 * y], _ROT[x][y])
        for y in range(5):
            for x in range(5):
                idx = x + 5 * y
                state[idx] = b[idx] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y])
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Compute Ethereum Keccak-256 digest using pure Python stdlib."""
    rate = 136  # 1088 bits
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off : off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
        _keccak_f1600(state)
    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def function_selector(signature: str) -> str:
    """Return 0x-prefixed 4-byte Keccak-256 Solidity selector."""
    return "0x" + keccak256(signature.encode("utf-8"))[:4].hex()


def normalize_address(raw: str) -> str:
    addr = str(raw or "").strip()
    if not _ADDR_RE.match(addr):
        raise ValueError(f"Invalid EVM 20-byte hex address: {addr!r}")
    return addr.lower()


def _slot_to_address(slot_hex: str) -> str:
    raw = str(slot_hex or "").strip().lower()
    if not raw.startswith("0x"):
        return _ZERO_ADDRESS
    body = raw[2:].rjust(64, "0")[-40:]
    return "0x" + body if re.match(r"^[0-9a-f]{40}$", body) else _ZERO_ADDRESS


def _parse_eip1167(code_hex: str) -> Optional[str]:
    m = _EIP1167_RE.match(str(code_hex or "").strip().lower())
    return ("0x" + m.group(1)) if m else None


def _encode_arg(typ: str, raw: str) -> bytes:
    t = typ.strip()
    val = raw.strip()
    if t == "uint256":
        n = int(val, 16) if val.lower().startswith("0x") else int(val, 10)
        if n < 0 or n >= (1 << 256):
            raise ValueError(f"uint256 out of bounds: {val!r}")
        return n.to_bytes(32, "big")
    if t == "address":
        addr = normalize_address(val)
        return bytes(12) + bytes.fromhex(addr[2:])
    if t == "bool":
        low = val.lower()
        if low not in ("true", "false", "1", "0"):
            raise ValueError(f"Invalid bool arg: {val!r}")
        return (1 if low in ("true", "1") else 0).to_bytes(32, "big")
    if t == "bytes32":
        if not _HEX32_RE.match(val):
            raise ValueError(f"Invalid bytes32 arg: {val!r}")
        return bytes.fromhex(val[2:])
    raise ValueError(f"Unsupported view probe arg type: {t!r}")


def build_view_call(spec: str) -> Tuple[str, str, str]:
    """Parse 'fn(types):arg1,arg2' into (canonical_sig, selector_hex, calldata_hex)."""
    m = _SIG_RE.match(str(spec or "").strip())
    if not m:
        raise ValueError(f"Invalid view probe signature: {spec!r}")
    fn_name, raw_types, raw_args = m.group(1), m.group(2), m.group(3)
    types = [t.strip() for t in raw_types.split(",") if t.strip()] if raw_types else []
    args = [a.strip() for a in raw_args.split(",")] if (raw_args is not None and raw_args != "") else []
    if len(types) != len(args):
        raise ValueError(f"View probe arg count mismatch for {spec!r}")
    canonical = f"{fn_name}({','.join(types)})"
    sel = function_selector(canonical)
    encoded = b"".join(_encode_arg(t, a) for t, a in zip(types, args))
    return canonical, sel, sel + encoded.hex()


def _decode_word(raw_hex: str) -> Dict[str, Any]:
    s = str(raw_hex or "0x").strip().lower()
    if not s.startswith("0x") or len(s) <= 2 or (len(s) - 2) % 2 != 0:
        return {"raw_hex": s, "return_bytes": 0}
    buf = bytes.fromhex(s[2:])
    out: Dict[str, Any] = {"raw_hex": s, "return_bytes": len(buf)}
    if len(buf) == 32:
        word = int.from_bytes(buf, "big")
        out["decoded_uint256"] = str(word)
        if word in (0, 1):
            out["decoded_bool"] = bool(word)
        if buf[:12] == bytes(12):
            out["decoded_address"] = "0x" + buf[12:].hex()
    return out


def _default_rpc_call(rpc_url: str, method: str, params: list[Any], timeout: int = 12) -> Any:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(
        rpc_url, data=body, headers={"Content-Type": "application/json", "User-Agent": _USER_AGENT}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read(2_000_000).decode("utf-8", errors="replace"))
    if "error" in data and data["error"] is not None:
        raise RuntimeError(f"JSON-RPC {method} error: {data['error']}")
    return data.get("result")


def _default_sourcify_v2(chain_id: int, address: str, timeout: int = 12) -> Dict[str, Any]:
    url = f"https://sourcify.dev/server/v2/contract/{chain_id}/{address}?fields=compilation"
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": _USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            d = json.loads(resp.read(524_288).decode("utf-8", errors="replace"))
            comp = d.get("compilation") if isinstance(d.get("compilation"), dict) else {}
            return {
                "http_status": resp.status,
                "status": str(d.get("match") or "unknown"),
                "creation_match": d.get("creationMatch"),
                "runtime_match": d.get("runtimeMatch"),
                "verified_at": d.get("verifiedAt"),
                "contract_name": comp.get("name"),
                "fully_qualified_name": comp.get("fullyQualifiedName"),
                "compiler_version": comp.get("compilerVersion"),
                "language": comp.get("language"),
            }
    except urllib.error.HTTPError as exc:
        return {"http_status": exc.code, "status": "not_verified" if exc.code == 404 else "http_error"}
    except Exception as exc:
        return {"http_status": 0, "status": "unavailable", "error": str(exc)[:120]}


def _code_metrics(code_hex: str) -> Dict[str, Any]:
    raw = str(code_hex or "0x").strip().lower()
    if raw == "0x" or len(raw) <= 2:
        return {"has_code": False, "bytecode_bytes": 0, "bytecode_sha256": ""}
    byte_buf = bytes.fromhex(raw[2:])
    return {
        "has_code": len(byte_buf) > 0,
        "bytecode_bytes": len(byte_buf),
        "bytecode_sha256": hashlib.sha256(byte_buf).hexdigest(),
    }


def _safe_eth_call(
    call_rpc: Callable[[str, str, list[Any], int], Any],
    rpc_url: str,
    to_addr: str,
    data_hex: str,
    timeout: int,
) -> Tuple[bool, str, str]:
    try:
        res = str(call_rpc(rpc_url, "eth_call", [{"to": to_addr, "data": data_hex}, "latest"], timeout) or "0x")
        return True, res, ""
    except Exception as exc:
        return False, "", str(exc)[:160]


def inspect_patch_drift(
    address: str,
    *,
    chain: str = "ethereum",
    view_probes: Optional[Iterable[str]] = None,
    include_tsa: bool = True,
    timeout: int = 12,
    rpc_caller: Optional[Callable[[str, str, list[Any], int], Any]] = None,
    sourcify_v2_checker: Optional[Callable[[int, str, int], Dict[str, Any]]] = None,
    tsa_requester: Optional[Callable[[str], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Verify multi-standard proxy resolution, Sourcify v2 source metadata, and read-only view probes."""
    chain_key = str(chain or "ethereum").strip().lower()
    if chain_key not in CHAIN_CONFIG:
        raise ValueError(f"Unsupported chain {chain_key!r}; allowed: {', '.join(sorted(CHAIN_CONFIG))}")
    cfg = CHAIN_CONFIG[chain_key]
    rpc_url = str(cfg["rpc_url"])
    chain_id = int(cfg["chain_id"])
    target = normalize_address(address)

    probes = [str(x).strip() for x in (view_probes or []) if str(x).strip()]
    if len(probes) > _MAX_PROBES:
        raise ValueError(f"Too many view_probes ({len(probes)}); max is {_MAX_PROBES}")

    call_rpc = rpc_caller or _default_rpc_call
    check_s2 = sourcify_v2_checker or _default_sourcify_v2

    block_hex = str(call_rpc(rpc_url, "eth_blockNumber", [], timeout) or "0x0")
    block_number = int(block_hex, 16) if block_hex.startswith("0x") else 0

    proxy_raw_code = str(call_rpc(rpc_url, "eth_getCode", [target, "latest"], timeout) or "0x")
    proxy_code = _code_metrics(proxy_raw_code)

    slots: Dict[str, str] = {
        k: _slot_to_address(str(call_rpc(rpc_url, "eth_getStorageAt", [target, v, "latest"], timeout) or "0x0"))
        for k, v in EIP1967_SLOTS.items()
    }
    beacon_impl = _ZERO_ADDRESS
    if slots["beacon"] != _ZERO_ADDRESS:
        ok_b, raw_b, _ = _safe_eth_call(call_rpc, rpc_url, slots["beacon"], function_selector("implementation()"), timeout)
        if ok_b:
            beacon_impl = _decode_word(raw_b).get("decoded_address", _ZERO_ADDRESS)

    zeppelin_slots: Dict[str, str] = {}
    if slots["implementation"] == _ZERO_ADDRESS and beacon_impl == _ZERO_ADDRESS:
        zeppelin_slots = {
            k: _slot_to_address(str(call_rpc(rpc_url, "eth_getStorageAt", [target, v, "latest"], timeout) or "0x0"))
            for k, v in ZEPPELIN_SLOTS.items()
        }

    eip1167_target = _parse_eip1167(proxy_raw_code)
    if slots["implementation"] != _ZERO_ADDRESS:
        proxy_standard, impl_addr = "eip1967", slots["implementation"]
    elif beacon_impl != _ZERO_ADDRESS:
        proxy_standard, impl_addr = "eip1967_beacon", beacon_impl
    elif zeppelin_slots.get("implementation", _ZERO_ADDRESS) != _ZERO_ADDRESS:
        proxy_standard, impl_addr = "zeppelin_os", zeppelin_slots["implementation"]
    elif eip1167_target:
        proxy_standard, impl_addr = "eip1167", eip1167_target
    else:
        proxy_standard, impl_addr = "none", _ZERO_ADDRESS

    proxy_sourcify_v2 = check_s2(chain_id, target, timeout)
    impl_code: Optional[Dict[str, Any]] = None
    impl_sourcify_v2: Optional[Dict[str, Any]] = None
    if impl_addr != _ZERO_ADDRESS:
        impl_code = _code_metrics(str(call_rpc(rpc_url, "eth_getCode", [impl_addr, "latest"], timeout) or "0x"))
        impl_sourcify_v2 = check_s2(chain_id, impl_addr, timeout)

    probe_results: List[Dict[str, Any]] = []
    for p_spec in probes:
        canonical, sel, calldata = build_view_call(p_spec)
        ok_p, raw_p, err_p = _safe_eth_call(call_rpc, rpc_url, target, calldata, timeout)
        entry: Dict[str, Any] = {"spec": p_spec, "canonical_sig": canonical, "selector": sel, "ok": ok_p}
        if ok_p:
            entry["reverted"] = False
            entry.update(_decode_word(raw_p))
        else:
            entry["reverted"] = ("revert" in err_p.lower()) or ("error code 3" in err_p.lower())
            entry["error"] = err_p
        probe_results.append(entry)

    receipt: Dict[str, Any] = {
        "schema_version": "evm_patch_drift_oracle.v2",
        "chain": chain_key,
        "chain_id": chain_id,
        "address": target,
        "block_number": block_number,
        "proxy_standard": proxy_standard,
        "is_proxy": proxy_standard != "none",
        "resolved_implementation": impl_addr,
        "proxy_code": proxy_code,
        "eip1967_slots": {**slots, "beacon_implementation": beacon_impl},
        "zeppelin_slots": zeppelin_slots,
        "proxy_sourcify_v2": proxy_sourcify_v2,
        "implementation_code": impl_code,
        "implementation_sourcify_v2": impl_sourcify_v2,
        "view_probes": probe_results,
        "queried_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    capture_sha256 = hashlib.sha256(
        json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    receipt["capture_sha256"] = capture_sha256

    if include_tsa:
        req_tsa = tsa_requester or request_freetsa_timestamp
        if req_tsa is not None:
            try:
                receipt["tsa_receipt"] = req_tsa(capture_sha256)
            except Exception as exc:
                receipt["tsa_receipt"] = {"ok": False, "error": str(exc)[:120]}
    return receipt


def list_protocol_presets() -> Dict[str, Any]:
    """Return curated L1/L2 protocol watchlist presets supported by inspect_preset_drift."""
    presets: Dict[str, Any] = {}
    for name, cfg in evm_protocol_presets.PROTOCOL_PRESETS.items():
        targets = cfg.get("targets") or []
        presets[name] = {
            "category": cfg.get("category", "defi"),
            "description": cfg.get("description", ""),
            "target_count": len(targets),
            "targets": list(targets),
        }
    return {
        "schema_version": "evm_patch_drift_oracle.presets.v1",
        "preset_count": len(presets),
        "preset_names": sorted(presets),
        "presets": presets,
    }


def inspect_preset_drift(
    preset_name: str,
    *,
    include_tsa: bool = True,
    timeout: int = 12,
    rpc_caller: Optional[Callable[[str, str, list[Any], int], Any]] = None,
    sourcify_v2_checker: Optional[Callable[[int, str, int], Dict[str, Any]]] = None,
    tsa_requester: Optional[Callable[[str], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Run live multi-target proxy, Sourcify v2 & view-probe verification for a named protocol preset."""
    key = str(preset_name or "").strip().lower()
    cfg = evm_protocol_presets.PROTOCOL_PRESETS.get(key)
    if cfg is None:
        allowed = ", ".join(sorted(evm_protocol_presets.PROTOCOL_PRESETS))
        raise ValueError(f"Unknown preset {preset_name!r}; allowed: {allowed}")

    raw_targets = list(cfg.get("targets") or [])

    def _run_one(entry: Dict[str, Any]) -> Dict[str, Any]:
        out = inspect_patch_drift(
            entry["address"],
            chain=entry["chain"],
            view_probes=entry.get("view_probes"),
            include_tsa=False,
            timeout=timeout,
            rpc_caller=rpc_caller,
            sourcify_v2_checker=sourcify_v2_checker,
        )
        out["label"] = entry.get("label", entry["address"])
        return out

    workers = max(1, min(4, len(raw_targets)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(_run_one, raw_targets))

    receipt: Dict[str, Any] = {
        "schema_version": "evm_patch_drift_oracle.preset.v1",
        "preset": key,
        "category": cfg.get("category", "defi"),
        "description": cfg.get("description", ""),
        "target_count": len(results),
        "targets": results,
        "queried_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    capture_sha256 = hashlib.sha256(
        json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    receipt["capture_sha256"] = capture_sha256

    if include_tsa:
        req_tsa = tsa_requester or request_freetsa_timestamp
        if req_tsa is not None:
            try:
                receipt["tsa_receipt"] = req_tsa(capture_sha256)
            except Exception as exc:
                receipt["tsa_receipt"] = {"ok": False, "error": str(exc)[:120]}
    return receipt


def main(argv: Optional[List[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description="Inspect live EVM proxy slots, Sourcify v2 metadata, and read-only view probes."
    )
    parser.add_argument("--list-presets", action="store_true", help="List all curated protocol presets")
    parser.add_argument("--preset", help="Run inspection across a curated protocol preset")
    parser.add_argument("--chain", default="ethereum", choices=sorted(CHAIN_CONFIG), help="Target EVM chain")
    parser.add_argument("--address", help="Target 20-byte contract address")
    parser.add_argument("--probe", action="append", default=[], help="Read-only view probe (e.g. totalSupply())")
    parser.add_argument("--no-tsa", action="store_true", help="Disable optional FreeTSA RFC 3161 request")
    args = parser.parse_args(argv)

    if args.list_presets:
        res = list_protocol_presets()
    elif args.preset:
        res = inspect_preset_drift(args.preset, include_tsa=not args.no_tsa)
    elif args.address:
        res = inspect_patch_drift(
            args.address,
            chain=args.chain,
            view_probes=args.probe,
            include_tsa=not args.no_tsa,
        )
    else:
        parser.error("Provide --list-presets, --preset <name>, or --address <0x...>")
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
