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
_SELECTOR_HEX_RE = re.compile(r"^0x[0-9a-fA-F]{8}$")
_SHA256_HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{64}$")
_SIG_RE = re.compile(r"^([a-zA-Z_][a-zA-Z0-9_]*)\(([a-zA-Z0-9_,()]*)\)(?::(.*))?$")
_EIP1167_RE = re.compile(
    r"^0x363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$"
)
_USER_AGENT = "CausalBazaar-EVMPatchDriftOracle/2.1"
_ZERO_ADDRESS = "0x" + "0" * 40
_MAX_PROBES = 8
_MAX_PROXY_HOPS = 3
_MAX_EXPECTED_SELECTORS = 16
_CBOR_METADATA_MARKERS = (b"solc", b"ipfs", b"bzzr", b"vyper", b"experimental")
_RETRYABLE_HTTP_CODES = frozenset({429, 502, 503, 504})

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

_ALLOWED_RPC_URLS = frozenset(str(v["rpc_url"]) for v in CHAIN_CONFIG.values())
_ALLOWED_RPC_METHODS = frozenset({"eth_blockNumber", "eth_getCode", "eth_getStorageAt", "eth_call"})

EIP1967_SLOTS: Dict[str, str] = {
    "implementation": "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
    "admin": "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
    "beacon": "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
}

ERC1822_SLOTS: Dict[str, str] = {
    "proxiable": "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7",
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


def _parse_slot_address(slot_hex: str) -> Tuple[str, bool]:
    """Parse a 32-byte storage word into (address, is_dirty).

    Dedicated address slots (EIP-1967, ERC-1822, ZeppelinOS) must have zeroed
    upper 12 bytes. Arbitrary 32-byte values with non-zero upper bytes or invalid
    hex return (_ZERO_ADDRESS, True) so non-address storage is never misread as
    an implementation or beacon address.
    """
    raw = str(slot_hex or "").strip().lower()
    if not raw or raw in ("0x", "0x0"):
        return _ZERO_ADDRESS, False
    if not raw.startswith("0x"):
        return _ZERO_ADDRESS, True
    body = raw[2:]
    if not body or len(body) > 64 or not re.fullmatch(r"[0-9a-f]+", body):
        return _ZERO_ADDRESS, True
    padded = body.rjust(64, "0")
    if padded[:24] != "0" * 24:
        return _ZERO_ADDRESS, True
    return "0x" + padded[24:], False


def _slot_to_address(slot_hex: str) -> str:
    addr, _dirty = _parse_slot_address(slot_hex)
    return addr


def _parse_eip1167(code_hex: str) -> Optional[str]:
    """Parse standard 45-byte EIP-1167 and leading-zero-optimized minimal proxy clones."""
    raw = str(code_hex or "").strip().lower()
    m = _EIP1167_RE.match(raw)
    if m:
        return "0x" + m.group(1)
    if not raw.startswith("0x363d3d373d3d3d363d") or not raw.endswith("57fd5bf3"):
        return None
    if (len(raw) - 2) % 2 != 0:
        return None
    try:
        buf = bytes.fromhex(raw[2:])
    except ValueError:
        return None
    if len(buf) < 26 or len(buf) > 45:
        return None
    push_op = buf[9]
    if not (0x60 <= push_op <= 0x73):
        return None
    addr_len = push_op - 0x5F
    if len(buf) != 9 + 1 + addr_len + 10 + 1 + 4:
        return None
    mid_start = 10 + addr_len
    if buf[mid_start : mid_start + 10] != bytes.fromhex("5af43d82803e903d9160"):
        return None
    expected_jumpdest = 0x2B - (20 - addr_len)
    if buf[mid_start + 10] != expected_jumpdest:
        return None
    addr_bytes = bytes(20 - addr_len) + buf[10 : 10 + addr_len]
    return "0x" + addr_bytes.hex()


def strip_cbor_metadata(code_bytes: bytes) -> Tuple[bytes, bytes]:
    """Split trailing Solidity/Vyper CBOR auxdata from runtime bytecode when present."""
    if len(code_bytes) < 4:
        return code_bytes, b""
    meta_len = int.from_bytes(code_bytes[-2:], "big")
    if meta_len == 0 or meta_len > 512 or meta_len > len(code_bytes) - 2:
        return code_bytes, b""
    meta_start = len(code_bytes) - 2 - meta_len
    meta_body = code_bytes[meta_start : len(code_bytes) - 2]
    if not (0xA0 <= meta_body[0] <= 0xBF):
        return code_bytes, b""
    if not any(marker in meta_body for marker in _CBOR_METADATA_MARKERS):
        return code_bytes, b""
    return code_bytes[:meta_start], code_bytes[meta_start:]


def extract_bytecode_selectors(code_hex: str) -> set[str]:
    """Walk EVM runtime opcodes (skipping PUSH immediates & CBOR metadata) for 4-byte selectors."""
    raw = str(code_hex or "0x").strip().lower()
    if not raw.startswith("0x") or len(raw) <= 2 or (len(raw) - 2) % 2 != 0:
        return set()
    try:
        code_bytes = bytes.fromhex(raw[2:])
    except ValueError:
        return set()
    exec_bytes, _ = strip_cbor_metadata(code_bytes)
    selectors: set[str] = set()
    i = 0
    n = len(exec_bytes)
    while i < n:
        op = exec_bytes[i]
        if 0x60 <= op <= 0x7F:
            push_len = op - 0x5F
            if op == 0x63 and i + 5 <= n:
                selectors.add("0x" + exec_bytes[i + 1 : i + 5].hex())
            elif op == 0x62 and i + 4 <= n:
                selectors.add("0x00" + exec_bytes[i + 1 : i + 4].hex())
            i += 1 + push_len
        else:
            i += 1
    return selectors


def _abi_param_type(param: Dict[str, Any]) -> str:
    typ = str(param.get("type") or "").strip()
    if typ.startswith("tuple"):
        suffix = typ[len("tuple") :]
        comps = param.get("components") or []
        inner = ",".join(_abi_param_type(c) for c in comps if isinstance(c, dict))
        return f"({inner}){suffix}"
    return typ


def _extract_abi_selectors(abi: Any) -> Tuple[int, List[str]]:
    if not isinstance(abi, list):
        return 0, []
    sels: set[str] = set()
    fn_count = 0
    for item in abi:
        if not isinstance(item, dict) or item.get("type") != "function":
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        fn_count += 1
        inputs = item.get("inputs") or []
        arg_types = ",".join(_abi_param_type(inp) for inp in inputs if isinstance(inp, dict))
        sels.add(function_selector(f"{name}({arg_types})"))
    return fn_count, sorted(sels)


_FUNC_SIG_RE = re.compile(r"^([a-zA-Z_][a-zA-Z0-9_]*)\(([a-zA-Z0-9_,()\[\]\s]*)\)$")


def _normalize_selector_spec(spec: str) -> Tuple[str, str]:
    """Normalize a Solidity function signature (with or without args) or 0x4byte selector."""
    raw = str(spec or "").strip()
    if not raw:
        raise ValueError("Empty selector specification")
    if _SELECTOR_HEX_RE.match(raw):
        sel = raw.lower()
        return sel, sel
    sig_part = raw.split(":", 1)[0].strip()
    m = _FUNC_SIG_RE.match(sig_part)
    if not m:
        raise ValueError(f"Invalid selector specification: {spec!r}")
    fn_name = m.group(1)
    clean_types = re.sub(r"\s+", "", m.group(2))
    canonical = f"{fn_name}({clean_types})"
    return canonical, function_selector(canonical)


def _normalize_sha256_hex(raw: str) -> str:
    val = str(raw or "").strip().lower()
    if not _SHA256_HEX_RE.match(val):
        raise ValueError(f"Invalid SHA-256 hex digest: {raw!r}")
    return val[2:] if val.startswith("0x") else val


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
    if rpc_url not in _ALLOWED_RPC_URLS:
        raise ValueError(f"Disallowed RPC URL (SSRF guard): {rpc_url!r}")
    if method not in _ALLOWED_RPC_METHODS:
        raise ValueError(f"Disallowed non-read-only RPC method: {method!r}")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    last_exc: Optional[Exception] = None
    for attempt in range(2):
        req = urllib.request.Request(
            rpc_url, data=body, headers={"Content-Type": "application/json", "User-Agent": _USER_AGENT}, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read(2_000_000).decode("utf-8", errors="replace"))
            break
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code in _RETRYABLE_HTTP_CODES and attempt == 0:
                time.sleep(0.35)
                continue
            raise
    else:
        assert last_exc is not None
        raise last_exc
    if not isinstance(data, dict):
        raise RuntimeError(f"Malformed JSON-RPC response for {method}")
    if "error" in data and data["error"] is not None:
        raise RuntimeError(f"JSON-RPC {method} error: {data['error']}")
    return data.get("result")


def _summarize_transformations(transformations: Any) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    if not isinstance(transformations, list):
        return counts
    for item in transformations:
        if isinstance(item, dict):
            reason = str(item.get("reason") or item.get("type") or "unknown")
            counts[reason] = counts.get(reason, 0) + 1
    return dict(sorted(counts.items()))


def _normalize_sourcify_proxy_resolution(raw_pr: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(raw_pr, dict):
        return None
    impls: List[Dict[str, Optional[str]]] = []
    for entry in raw_pr.get("implementations") or []:
        if not isinstance(entry, dict):
            continue
        raw_addr = str(entry.get("address") or "").strip()
        if _ADDR_RE.match(raw_addr):
            impls.append(
                {
                    "address": raw_addr.lower(),
                    "name": str(entry.get("name")) if entry.get("name") is not None else None,
                }
            )
    return {
        "is_proxy": bool(raw_pr.get("isProxy")),
        "proxy_type": raw_pr.get("proxyType"),
        "implementations": impls,
    }


def _default_sourcify_v2(chain_id: int, address: str, timeout: int = 12) -> Dict[str, Any]:
    fields = (
        "compilation,abi,proxyResolution,"
        "runtimeBytecode.onchainBytecode,runtimeBytecode.recompiledBytecode,"
        "runtimeBytecode.transformations,runtimeBytecode.cborAuxdata"
    )
    url = f"https://sourcify.dev/server/v2/contract/{chain_id}/{address}?fields={fields}"
    for attempt in range(2):
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": _USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                d = json.loads(resp.read(2_000_000).decode("utf-8", errors="replace"))
                comp = d.get("compilation") if isinstance(d.get("compilation"), dict) else {}
                rb = d.get("runtimeBytecode") if isinstance(d.get("runtimeBytecode"), dict) else {}
                onchain_metrics = _code_metrics(str(rb.get("onchainBytecode") or "0x"))
                recompiled_metrics = _code_metrics(str(rb.get("recompiledBytecode") or "0x"))
                abi_fn_count, abi_selectors = _extract_abi_selectors(d.get("abi"))
                out: Dict[str, Any] = {
                    "http_status": resp.status,
                    "status": str(d.get("match") or "unknown"),
                    "match_id": d.get("matchId"),
                    "creation_match": d.get("creationMatch"),
                    "runtime_match": d.get("runtimeMatch"),
                    "verified_at": d.get("verifiedAt"),
                    "contract_name": comp.get("name"),
                    "fully_qualified_name": comp.get("fullyQualifiedName"),
                    "compiler_version": comp.get("compilerVersion"),
                    "language": comp.get("language"),
                    "transformation_counts": _summarize_transformations(rb.get("transformations")),
                    "abi_function_count": abi_fn_count,
                    "abi_function_selectors": abi_selectors,
                    "proxy_resolution": _normalize_sourcify_proxy_resolution(d.get("proxyResolution")),
                }
                if onchain_metrics["has_code"]:
                    out["onchain_bytecode_bytes"] = onchain_metrics["bytecode_bytes"]
                    out["onchain_bytecode_sha256"] = onchain_metrics["bytecode_sha256"]
                    out["onchain_code_without_metadata_sha256"] = onchain_metrics["code_without_metadata_sha256"]
                if recompiled_metrics["has_code"]:
                    out["recompiled_bytecode_bytes"] = recompiled_metrics["bytecode_bytes"]
                    out["recompiled_bytecode_sha256"] = recompiled_metrics["bytecode_sha256"]
                    out["recompiled_code_without_metadata_sha256"] = recompiled_metrics["code_without_metadata_sha256"]
                return out
        except urllib.error.HTTPError as exc:
            if exc.code in _RETRYABLE_HTTP_CODES and attempt == 0:
                time.sleep(0.35)
                continue
            return {"http_status": exc.code, "status": "not_verified" if exc.code == 404 else "http_error"}
        except Exception as exc:
            return {"http_status": 0, "status": "unavailable", "error": str(exc)[:120]}
    return {"http_status": 0, "status": "unavailable"}


def _code_metrics(code_hex: str) -> Dict[str, Any]:
    raw = str(code_hex or "0x").strip().lower()
    if not raw.startswith("0x") or raw == "0x" or len(raw) <= 2 or (len(raw) - 2) % 2 != 0:
        return {
            "has_code": False,
            "bytecode_bytes": 0,
            "bytecode_sha256": "",
            "code_without_metadata_bytes": 0,
            "code_without_metadata_sha256": "",
            "cbor_metadata_bytes": 0,
        }
    try:
        byte_buf = bytes.fromhex(raw[2:])
    except ValueError:
        return {
            "has_code": False,
            "bytecode_bytes": 0,
            "bytecode_sha256": "",
            "code_without_metadata_bytes": 0,
            "code_without_metadata_sha256": "",
            "cbor_metadata_bytes": 0,
        }
    exec_buf, meta_buf = strip_cbor_metadata(byte_buf)
    return {
        "has_code": len(byte_buf) > 0,
        "bytecode_bytes": len(byte_buf),
        "bytecode_sha256": hashlib.sha256(byte_buf).hexdigest(),
        "code_without_metadata_bytes": len(exec_buf),
        "code_without_metadata_sha256": hashlib.sha256(exec_buf).hexdigest() if exec_buf else "",
        "cbor_metadata_bytes": len(meta_buf),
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


def verify_sourcify_bytecode_drift(
    effective_target: str,
    effective_role: str,
    effective_code: Optional[Dict[str, Any]],
    effective_sourcify: Optional[Dict[str, Any]],
    *,
    proxy_code: Optional[Dict[str, Any]] = None,
    proxy_sourcify: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Cross-verify live RPC runtime bytecode digests against Sourcify v2 runtimeBytecode metadata."""
    s2 = effective_sourcify if isinstance(effective_sourcify, dict) else {}
    code = effective_code if isinstance(effective_code, dict) else {}
    rpc_has_code = bool(code.get("has_code"))
    rpc_sha = str(code.get("bytecode_sha256") or "")
    rpc_code_only_sha = str(code.get("code_without_metadata_sha256") or "")
    s2_status = str(s2.get("status") or "unknown")
    s2_onchain_sha = str(s2.get("onchain_bytecode_sha256") or "") or None
    s2_recomp_sha = str(s2.get("recompiled_bytecode_sha256") or "") or None
    s2_recomp_code_only_sha = str(s2.get("recompiled_code_without_metadata_sha256") or "") or None
    tx_counts = s2.get("transformation_counts") if isinstance(s2.get("transformation_counts"), dict) else {}

    rpc_matches_onchain: Optional[bool] = None
    if rpc_has_code and s2_onchain_sha:
        rpc_matches_onchain = rpc_sha == s2_onchain_sha

    rpc_matches_recomp_exact: Optional[bool] = None
    if rpc_has_code and s2_recomp_sha:
        rpc_matches_recomp_exact = rpc_sha == s2_recomp_sha

    rpc_matches_recomp_code_only: Optional[bool] = None
    if rpc_has_code and rpc_code_only_sha and s2_recomp_code_only_sha:
        rpc_matches_recomp_code_only = rpc_code_only_sha == s2_recomp_code_only_sha

    proxy_rpc_matches_s2: Optional[bool] = None
    if isinstance(proxy_code, dict) and isinstance(proxy_sourcify, dict):
        p_rpc_sha = str(proxy_code.get("bytecode_sha256") or "")
        p_s2_sha = str(proxy_sourcify.get("onchain_bytecode_sha256") or "")
        if p_rpc_sha and p_s2_sha:
            proxy_rpc_matches_s2 = p_rpc_sha == p_s2_sha

    if effective_role == "proxy_unresolved":
        verdict = "unresolved_proxy_implementation"
    elif not rpc_has_code:
        verdict = "no_onchain_code"
    elif rpc_matches_onchain is False:
        verdict = "bytecode_drift_detected"
    elif s2_status == "exact_match":
        verdict = "verified_exact_bytecode" if rpc_matches_onchain is True else "verified_metadata_only"
    elif s2_status in ("match", "partial_match"):
        verdict = "verified_partial_match" if rpc_matches_onchain is True else "verified_metadata_only"
    elif s2_status == "not_verified":
        verdict = "unverified_on_sourcify"
    else:
        verdict = "sourcify_unavailable"

    return {
        "effective_target": effective_target,
        "effective_role": effective_role,
        "rpc_bytecode_sha256": rpc_sha,
        "rpc_code_without_metadata_sha256": rpc_code_only_sha,
        "sourcify_status": s2_status,
        "sourcify_match_id": s2.get("match_id"),
        "sourcify_onchain_sha256": s2_onchain_sha,
        "sourcify_recompiled_sha256": s2_recomp_sha,
        "rpc_matches_sourcify_onchain": rpc_matches_onchain,
        "rpc_matches_sourcify_recompiled_exact": rpc_matches_recomp_exact,
        "rpc_matches_sourcify_recompiled_code_only": rpc_matches_recomp_code_only,
        "proxy_rpc_matches_sourcify_onchain": proxy_rpc_matches_s2,
        "transformation_counts": tx_counts,
        "verification_verdict": verdict,
    }


def _evaluate_repo_drift_guard(
    *,
    is_proxy: bool,
    resolved_implementation: str,
    effective_code: Optional[Dict[str, Any]],
    effective_sourcify: Optional[Dict[str, Any]],
    effective_selectors: set[str],
    proxy_selectors: set[str],
    probe_results: List[Dict[str, Any]],
    bytecode_drift: Dict[str, Any],
    repo_expectation: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluate SCAR-HARVEST-ARB01 undeployed-repo-commit false-positive risk."""
    exp = repo_expectation if isinstance(repo_expectation, dict) else {}
    commit_ref = str(exp.get("commit_ref") or "").strip() or None
    s2 = effective_sourcify if isinstance(effective_sourcify, dict) else {}
    abi_sels_raw = s2.get("abi_function_selectors")
    abi_sels: Optional[set[str]] = set(abi_sels_raw) if isinstance(abi_sels_raw, list) and abi_sels_raw else None
    code = effective_code if isinstance(effective_code, dict) else {}
    has_code = bool(code.get("has_code"))

    mismatches: List[Dict[str, Any]] = []
    reason_codes: List[str] = []
    missing_selectors: List[Dict[str, Any]] = []
    present_forbidden_selectors: List[Dict[str, Any]] = []

    def _add_reason(code_name: str) -> None:
        if code_name not in reason_codes:
            reason_codes.append(code_name)

    if bytecode_drift.get("verification_verdict") == "bytecode_drift_detected":
        _add_reason("rpc_sourcify_bytecode_mismatch")
        mismatches.append(
            {
                "kind": "rpc_sourcify_bytecode_mismatch",
                "rpc_sha256": bytecode_drift.get("rpc_bytecode_sha256"),
                "sourcify_onchain_sha256": bytecode_drift.get("sourcify_onchain_sha256"),
            }
        )

    if bytecode_drift.get("verification_verdict") == "unresolved_proxy_implementation":
        _add_reason("unresolved_proxy_implementation")
        mismatches.append({"kind": "unresolved_proxy_implementation"})

    if not has_code:
        _add_reason("no_onchain_code")

    has_explicit_expectation = False

    if exp.get("expected_implementation"):
        has_explicit_expectation = True
        want_impl = normalize_address(str(exp["expected_implementation"]))
        actual_impl = resolved_implementation if is_proxy else bytecode_drift.get("effective_target", _ZERO_ADDRESS)
        if actual_impl != want_impl:
            _add_reason("expected_implementation_mismatch")
            mismatches.append(
                {
                    "kind": "expected_implementation_mismatch",
                    "expected": want_impl,
                    "actual": actual_impl,
                }
            )

    if exp.get("expected_bytecode_sha256"):
        has_explicit_expectation = True
        want_sha = _normalize_sha256_hex(str(exp["expected_bytecode_sha256"]))
        actual_sha = str(code.get("bytecode_sha256") or "")
        if actual_sha != want_sha:
            _add_reason("expected_bytecode_sha256_mismatch")
            mismatches.append(
                {
                    "kind": "expected_bytecode_sha256_mismatch",
                    "expected": want_sha,
                    "actual": actual_sha,
                }
            )

    if exp.get("expected_code_without_metadata_sha256"):
        has_explicit_expectation = True
        want_code_sha = _normalize_sha256_hex(str(exp["expected_code_without_metadata_sha256"]))
        actual_code_sha = str(code.get("code_without_metadata_sha256") or "")
        if actual_code_sha != want_code_sha:
            _add_reason("expected_code_without_metadata_sha256_mismatch")
            mismatches.append(
                {
                    "kind": "expected_code_without_metadata_sha256_mismatch",
                    "expected": want_code_sha,
                    "actual": actual_code_sha,
                }
            )

    if exp.get("expected_contract_name"):
        has_explicit_expectation = True
        want_name = str(exp["expected_contract_name"]).strip()
        actual_name = s2.get("contract_name")
        if actual_name != want_name:
            _add_reason("expected_contract_name_mismatch")
            mismatches.append(
                {
                    "kind": "expected_contract_name_mismatch",
                    "expected": want_name,
                    "actual": actual_name,
                }
            )

    expected_selectors_raw = exp.get("expected_selectors") or []
    if expected_selectors_raw:
        if len(expected_selectors_raw) > _MAX_EXPECTED_SELECTORS:
            raise ValueError(
                f"Too many expected_selectors ({len(expected_selectors_raw)}); max is {_MAX_EXPECTED_SELECTORS}"
            )
        has_explicit_expectation = True
        probe_by_sel = {p["selector"]: p for p in probe_results}
        for spec in expected_selectors_raw:
            label, sel = _normalize_selector_spec(str(spec))
            in_bytecode = (sel in effective_selectors) or (is_proxy and sel in proxy_selectors)
            in_abi: Optional[bool] = (sel in abi_sels) if abi_sels is not None else None
            probed = probe_by_sel.get(sel)
            probe_ok = bool(probed and probed.get("ok"))
            probe_reverted = bool(probed and probed.get("reverted"))
            if not in_bytecode and not probe_ok:
                _add_reason("selector_absent_in_deployed_bytecode")
                if in_abi is False:
                    _add_reason("selector_absent_in_sourcify_abi")
                if probe_reverted:
                    _add_reason("view_probe_reverted_undeployed_selector")
                missing_selectors.append(
                    {
                        "spec": label,
                        "selector": sel,
                        "in_bytecode": in_bytecode,
                        "in_sourcify_abi": in_abi,
                        "probe_reverted": probe_reverted,
                    }
                )
                mismatches.append(
                    {
                        "kind": "expected_selector_undeployed",
                        "spec": label,
                        "selector": sel,
                        "in_bytecode": in_bytecode,
                        "in_sourcify_abi": in_abi,
                    }
                )

    forbidden_selectors_raw = exp.get("forbidden_selectors") or []
    if forbidden_selectors_raw:
        if len(forbidden_selectors_raw) > _MAX_EXPECTED_SELECTORS:
            raise ValueError(
                f"Too many forbidden_selectors ({len(forbidden_selectors_raw)}); max is {_MAX_EXPECTED_SELECTORS}"
            )
        has_explicit_expectation = True
        for spec in forbidden_selectors_raw:
            label, sel = _normalize_selector_spec(str(spec))
            in_bytecode = (sel in effective_selectors) or (is_proxy and sel in proxy_selectors)
            in_abi = (sel in abi_sels) if abi_sels is not None else None
            if in_bytecode or in_abi is True:
                _add_reason("forbidden_selector_present_onchain")
                present_forbidden_selectors.append(
                    {
                        "spec": label,
                        "selector": sel,
                        "in_bytecode": in_bytecode,
                        "in_sourcify_abi": in_abi,
                    }
                )
                mismatches.append(
                    {
                        "kind": "forbidden_selector_present_onchain",
                        "spec": label,
                        "selector": sel,
                    }
                )

    # Automatic probe-based SCAR-HARVEST-ARB01 detection even without explicit repo_expectation.
    seen_missing_sels = {m["selector"] for m in missing_selectors}
    undeployed_probes: List[Dict[str, Any]] = []
    for p in probe_results:
        if p.get("probe_classification") == "undeployed_selector":
            undeployed_probes.append(p)
            _add_reason("view_probe_reverted_undeployed_selector")
            _add_reason("selector_absent_in_deployed_bytecode")
            if p.get("selector_in_sourcify_abi") is False:
                _add_reason("selector_absent_in_sourcify_abi")
            if p["selector"] not in seen_missing_sels:
                seen_missing_sels.add(p["selector"])
                missing_selectors.append(
                    {
                        "spec": p["canonical_sig"],
                        "selector": p["selector"],
                        "in_bytecode": False,
                        "in_sourcify_abi": p.get("selector_in_sourcify_abi"),
                        "probe_reverted": True,
                    }
                )

    if mismatches:
        status = "UNDEPLOYED_REPO_DRIFT"
    elif undeployed_probes:
        status = "PROBE_DRIFT_DETECTED"
    elif has_explicit_expectation:
        status = "MATCH_CONFIRMED"
    elif bytecode_drift.get("verification_verdict") in (
        "unverified_on_sourcify",
        "unresolved_proxy_implementation",
        "no_onchain_code",
    ):
        status = "UNVERIFIED_SOURCE"
    else:
        status = "LIVE_NO_DRIFT_OBSERVED"

    return {
        "guard_id": "SCAR-HARVEST-ARB01",
        "commit_ref": commit_ref,
        "status": status,
        "false_positive_risk": status in ("UNDEPLOYED_REPO_DRIFT", "PROBE_DRIFT_DETECTED"),
        "missing_selectors": missing_selectors,
        "present_forbidden_selectors": present_forbidden_selectors,
        "mismatches": mismatches,
        "reason_codes": reason_codes,
    }


def inspect_patch_drift(
    address: str,
    *,
    chain: str = "ethereum",
    view_probes: Optional[Iterable[str]] = None,
    include_tsa: bool = True,
    timeout: int = 12,
    repo_expectation: Optional[Dict[str, Any]] = None,
    rpc_caller: Optional[Callable[[str, str, list[Any], int], Any]] = None,
    sourcify_v2_checker: Optional[Callable[[int, str, int], Dict[str, Any]]] = None,
    tsa_requester: Optional[Callable[[str], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Verify multi-standard proxy resolution, Sourcify v2 bytecode drift, and read-only view probes."""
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
    proxy_selectors = extract_bytecode_selectors(proxy_raw_code)

    proxy_anomalies: List[str] = []

    def _add_anomaly(name: str) -> None:
        if name not in proxy_anomalies:
            proxy_anomalies.append(name)

    if not proxy_code["has_code"]:
        _add_anomaly("target_no_code")

    slots: Dict[str, str] = {}
    for k, v in EIP1967_SLOTS.items():
        slot_val = str(call_rpc(rpc_url, "eth_getStorageAt", [target, v, "latest"], timeout) or "0x0")
        addr_val, is_dirty = _parse_slot_address(slot_val)
        slots[k] = addr_val
        if is_dirty:
            _add_anomaly(f"dirty_eip1967_{k}_slot")

    beacon_impl = _ZERO_ADDRESS
    beacon_resolution: Optional[Dict[str, Any]] = None
    if slots["beacon"] != _ZERO_ADDRESS:
        beacon_addr = slots["beacon"]
        beacon_raw_code = str(call_rpc(rpc_url, "eth_getCode", [beacon_addr, "latest"], timeout) or "0x")
        beacon_code = _code_metrics(beacon_raw_code)
        beacon_s2 = check_s2(chain_id, beacon_addr, timeout)
        if not beacon_code["has_code"]:
            _add_anomaly("beacon_no_code")
        ok_b, raw_b, err_b = _safe_eth_call(
            call_rpc, rpc_url, beacon_addr, function_selector("implementation()"), timeout
        )
        if ok_b:
            beacon_impl = _decode_word(raw_b).get("decoded_address", _ZERO_ADDRESS)
            if beacon_impl == _ZERO_ADDRESS:
                _add_anomaly("beacon_implementation_zero")
            elif beacon_impl == beacon_addr:
                _add_anomaly("beacon_self_referential")
        else:
            _add_anomaly("beacon_implementation_call_failed")
        beacon_rpc_matches_s2: Optional[bool] = None
        if isinstance(beacon_s2, dict):
            b_s2_sha = str(beacon_s2.get("onchain_bytecode_sha256") or "")
            if beacon_code["has_code"] and b_s2_sha:
                beacon_rpc_matches_s2 = beacon_code["bytecode_sha256"] == b_s2_sha
                if beacon_rpc_matches_s2 is False:
                    _add_anomaly("beacon_bytecode_drift_detected")
        beacon_resolution = {
            "beacon_address": beacon_addr,
            "beacon_code": beacon_code,
            "beacon_sourcify_v2": beacon_s2,
            "beacon_rpc_matches_sourcify_onchain": beacon_rpc_matches_s2,
            "implementation_call_ok": ok_b,
            "implementation_call_error": err_b,
            "beacon_implementation": beacon_impl,
            "beacon_self_referential": beacon_impl == beacon_addr,
        }

    if slots["implementation"] != _ZERO_ADDRESS and slots["beacon"] != _ZERO_ADDRESS:
        _add_anomaly("conflicting_proxy_slots")

    erc1822_slots: Dict[str, str] = {}
    zeppelin_slots: Dict[str, str] = {}
    if slots["implementation"] == _ZERO_ADDRESS and slots["beacon"] == _ZERO_ADDRESS:
        for k, v in ERC1822_SLOTS.items():
            slot_val = str(call_rpc(rpc_url, "eth_getStorageAt", [target, v, "latest"], timeout) or "0x0")
            addr_val, is_dirty = _parse_slot_address(slot_val)
            erc1822_slots[k] = addr_val
            if is_dirty:
                _add_anomaly(f"dirty_erc1822_{k}_slot")
        if erc1822_slots.get("proxiable", _ZERO_ADDRESS) == _ZERO_ADDRESS:
            for k, v in ZEPPELIN_SLOTS.items():
                slot_val = str(call_rpc(rpc_url, "eth_getStorageAt", [target, v, "latest"], timeout) or "0x0")
                addr_val, is_dirty = _parse_slot_address(slot_val)
                zeppelin_slots[k] = addr_val
                if is_dirty:
                    _add_anomaly(f"dirty_zeppelin_{k}_slot")

    eip1167_target = _parse_eip1167(proxy_raw_code)
    active_proxy_slot: Optional[str] = None
    if slots["implementation"] != _ZERO_ADDRESS:
        proxy_standard, impl_addr = "eip1967", slots["implementation"]
        active_proxy_slot = EIP1967_SLOTS["implementation"]
    elif slots["beacon"] != _ZERO_ADDRESS:
        proxy_standard, impl_addr = "eip1967_beacon", beacon_impl
        active_proxy_slot = EIP1967_SLOTS["beacon"]
    elif erc1822_slots.get("proxiable", _ZERO_ADDRESS) != _ZERO_ADDRESS:
        proxy_standard, impl_addr = "erc1822_uups", erc1822_slots["proxiable"]
        active_proxy_slot = ERC1822_SLOTS["proxiable"]
    elif zeppelin_slots.get("implementation", _ZERO_ADDRESS) != _ZERO_ADDRESS:
        proxy_standard, impl_addr = "zeppelin_os", zeppelin_slots["implementation"]
        active_proxy_slot = ZEPPELIN_SLOTS["implementation"]
    elif eip1167_target:
        proxy_standard, impl_addr = "eip1167", eip1167_target
    else:
        proxy_standard, impl_addr = "none", _ZERO_ADDRESS

    proxy_resolution_chain: List[Dict[str, str]] = []
    impl_raw_code = "0x"
    impl_code: Optional[Dict[str, Any]] = None
    impl_selectors: set[str] = set()

    if impl_addr != _ZERO_ADDRESS:
        proxy_resolution_chain.append({"from": target, "standard": proxy_standard, "to": impl_addr})
        if impl_addr == target:
            _add_anomaly("proxy_self_referential")
        seen = {target, impl_addr}
        hops = 1
        while True:
            impl_raw_code = str(call_rpc(rpc_url, "eth_getCode", [impl_addr, "latest"], timeout) or "0x")
            impl_code = _code_metrics(impl_raw_code)
            chained_target = _parse_eip1167(impl_raw_code)
            if not chained_target:
                break
            if chained_target in seen:
                _add_anomaly("proxy_resolution_cycle")
                break
            if hops >= _MAX_PROXY_HOPS:
                _add_anomaly("proxy_hop_limit_exceeded")
                break
            proxy_resolution_chain.append({"from": impl_addr, "standard": "eip1167", "to": chained_target})
            seen.add(chained_target)
            impl_addr = chained_target
            hops += 1
        impl_selectors = extract_bytecode_selectors(impl_raw_code)
        if impl_code and not impl_code["has_code"]:
            _add_anomaly("implementation_no_code")

    uups_verification: Dict[str, Any] = {
        "checked": False,
        "is_uups": False,
        "implementation_proxiable_uuid": None,
        "expected_slot": active_proxy_slot if proxy_standard in ("eip1967", "erc1822_uups") else None,
        "slot_matches": None,
        "proxy_not_delegated_guard": None,
        "selector_in_impl_bytecode": None,
    }
    if proxy_standard in ("eip1967", "erc1822_uups") and impl_addr != _ZERO_ADDRESS and impl_code and impl_code["has_code"]:
        uuid_sel = function_selector("proxiableUUID()")
        uups_verification["checked"] = True
        uups_verification["selector_in_impl_bytecode"] = uuid_sel in impl_selectors
        ok_u, raw_u, _ = _safe_eth_call(call_rpc, rpc_url, impl_addr, uuid_sel, timeout)
        clean_u = str(raw_u or "").strip().lower()
        if ok_u and _HEX32_RE.match(clean_u):
            uups_verification["implementation_proxiable_uuid"] = clean_u
            slot_matches = clean_u == active_proxy_slot
            uups_verification["slot_matches"] = slot_matches
            if slot_matches:
                uups_verification["is_uups"] = True
                if proxy_standard == "eip1967":
                    proxy_standard = "eip1967_uups"
                    if proxy_resolution_chain:
                        proxy_resolution_chain[0]["standard"] = "eip1967_uups"
                ok_pu, raw_pu, _ = _safe_eth_call(call_rpc, rpc_url, target, uuid_sel, timeout)
                if not ok_pu:
                    uups_verification["proxy_not_delegated_guard"] = True
                elif _HEX32_RE.match(str(raw_pu or "").strip().lower()):
                    uups_verification["proxy_not_delegated_guard"] = False
                    _add_anomaly("uups_proxy_missing_not_delegated_guard")
            elif (
                clean_u in (EIP1967_SLOTS["implementation"], ERC1822_SLOTS["proxiable"])
                or uups_verification["selector_in_impl_bytecode"]
            ):
                _add_anomaly("uups_proxiable_uuid_mismatch")

    proxy_sourcify_v2 = check_s2(chain_id, target, timeout)
    impl_sourcify_v2: Optional[Dict[str, Any]] = None
    if impl_addr != _ZERO_ADDRESS:
        impl_sourcify_v2 = check_s2(chain_id, impl_addr, timeout)

    # Cross-check Sourcify v2 proxyResolution against live on-chain RPC resolution.
    s2_pr = proxy_sourcify_v2.get("proxy_resolution") if isinstance(proxy_sourcify_v2, dict) else None
    if isinstance(s2_pr, dict) and s2_pr.get("is_proxy"):
        s2_impls = [
            str(entry.get("address") or "").lower()
            for entry in (s2_pr.get("implementations") or [])
            if isinstance(entry, dict) and entry.get("address")
        ]
        if proxy_standard == "none":
            _add_anomaly("sourcify_detected_untracked_proxy")
        elif impl_addr != _ZERO_ADDRESS and s2_impls and impl_addr not in s2_impls:
            _add_anomaly("sourcify_proxy_resolution_mismatch")

    is_proxy = proxy_standard != "none"
    if is_proxy and impl_addr != _ZERO_ADDRESS:
        effective_target = impl_addr
        effective_role = "implementation"
        effective_code = impl_code
        effective_sourcify = impl_sourcify_v2
        effective_selectors = impl_selectors
    elif is_proxy:
        effective_target = target
        effective_role = "proxy_unresolved"
        effective_code = None
        effective_sourcify = None
        effective_selectors = set()
    else:
        effective_target = target
        effective_role = "direct_contract"
        effective_code = proxy_code
        effective_sourcify = proxy_sourcify_v2
        effective_selectors = proxy_selectors

    bytecode_drift = verify_sourcify_bytecode_drift(
        effective_target,
        effective_role,
        effective_code,
        effective_sourcify,
        proxy_code=proxy_code if is_proxy else None,
        proxy_sourcify=proxy_sourcify_v2 if is_proxy else None,
    )
    if bytecode_drift.get("proxy_rpc_matches_sourcify_onchain") is False:
        _add_anomaly("proxy_bytecode_drift_detected")

    eff_abi_sels_raw = effective_sourcify.get("abi_function_selectors") if isinstance(effective_sourcify, dict) else None
    eff_abi_sels: Optional[set[str]] = (
        set(eff_abi_sels_raw) if isinstance(eff_abi_sels_raw, list) and eff_abi_sels_raw else None
    )

    probe_results: List[Dict[str, Any]] = []
    for p_spec in probes:
        canonical, sel, calldata = build_view_call(p_spec)
        ok_p, raw_p, err_p = _safe_eth_call(call_rpc, rpc_url, target, calldata, timeout)
        in_eff_bc = sel in effective_selectors
        in_proxy_bc = sel in proxy_selectors
        in_any_bc = in_eff_bc or (is_proxy and in_proxy_bc)
        in_abi: Optional[bool] = (sel in eff_abi_sels) if eff_abi_sels is not None else None
        entry: Dict[str, Any] = {
            "spec": p_spec,
            "canonical_sig": canonical,
            "selector": sel,
            "ok": ok_p,
            "selector_in_effective_bytecode": in_eff_bc,
            "selector_in_sourcify_abi": in_abi,
        }
        if is_proxy:
            entry["selector_in_proxy_bytecode"] = in_proxy_bc
        if ok_p:
            entry["reverted"] = False
            entry.update(_decode_word(raw_p))
            entry["probe_classification"] = (
                "live_verified" if (in_any_bc or in_abi is True) else "live_fallback_or_delegate"
            )
        else:
            reverted = ("revert" in err_p.lower()) or ("error code 3" in err_p.lower()) or ("'code': 3" in err_p.lower())
            entry["reverted"] = reverted
            entry["error"] = err_p
            if reverted:
                if not in_any_bc and in_abi is not True:
                    entry["probe_classification"] = "undeployed_selector"
                else:
                    entry["probe_classification"] = "reverted_existing_selector"
            else:
                entry["probe_classification"] = "rpc_error"
        probe_results.append(entry)

    repo_drift_guard = _evaluate_repo_drift_guard(
        is_proxy=is_proxy,
        resolved_implementation=impl_addr,
        effective_code=effective_code,
        effective_sourcify=effective_sourcify,
        effective_selectors=effective_selectors,
        proxy_selectors=proxy_selectors,
        probe_results=probe_results,
        bytecode_drift=bytecode_drift,
        repo_expectation=repo_expectation,
    )

    receipt: Dict[str, Any] = {
        "schema_version": "evm_patch_drift_oracle.v2",
        "chain": chain_key,
        "chain_id": chain_id,
        "address": target,
        "block_number": block_number,
        "proxy_standard": proxy_standard,
        "is_proxy": is_proxy,
        "resolved_implementation": impl_addr,
        "proxy_resolution_chain": proxy_resolution_chain,
        "proxy_anomalies": proxy_anomalies,
        "proxy_code": proxy_code,
        "eip1967_slots": {**slots, "beacon_implementation": beacon_impl},
        "erc1822_slots": erc1822_slots,
        "zeppelin_slots": zeppelin_slots,
        "beacon_resolution": beacon_resolution,
        "uups_verification": uups_verification,
        "proxy_sourcify_v2": proxy_sourcify_v2,
        "implementation_code": impl_code,
        "implementation_sourcify_v2": impl_sourcify_v2,
        "bytecode_drift": bytecode_drift,
        "repo_drift_guard": repo_drift_guard,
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

    proxy_standards: Dict[str, int] = {}
    verified_count = 0
    bytecode_drift_count = 0
    false_positive_risk_count = 0
    anomaly_target_count = 0
    for item in results:
        std = str(item.get("proxy_standard") or "none")
        proxy_standards[std] = proxy_standards.get(std, 0) + 1
        bd = item.get("bytecode_drift") if isinstance(item.get("bytecode_drift"), dict) else {}
        verdict = str(bd.get("verification_verdict") or "")
        if verdict in ("verified_exact_bytecode", "verified_partial_match", "verified_metadata_only"):
            verified_count += 1
        if verdict == "bytecode_drift_detected":
            bytecode_drift_count += 1
        guard = item.get("repo_drift_guard") if isinstance(item.get("repo_drift_guard"), dict) else {}
        if guard.get("false_positive_risk"):
            false_positive_risk_count += 1
        if item.get("proxy_anomalies"):
            anomaly_target_count += 1

    receipt: Dict[str, Any] = {
        "schema_version": "evm_patch_drift_oracle.preset.v1",
        "preset": key,
        "category": cfg.get("category", "defi"),
        "description": cfg.get("description", ""),
        "target_count": len(results),
        "summary": {
            "proxy_standards": dict(sorted(proxy_standards.items())),
            "verified_count": verified_count,
            "bytecode_drift_count": bytecode_drift_count,
            "false_positive_risk_count": false_positive_risk_count,
            "anomaly_target_count": anomaly_target_count,
        },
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
    parser.add_argument("--commit-ref", help="Optional repo commit reference for SCAR-HARVEST-ARB01 drift guard")
    parser.add_argument("--expect-impl", help="Expected resolved implementation 20-byte address")
    parser.add_argument("--expect-bytecode-sha256", help="Expected deployed runtime bytecode SHA-256")
    parser.add_argument("--expect-code-sha256", help="Expected CBOR-stripped runtime bytecode SHA-256")
    parser.add_argument("--expect-contract-name", help="Expected Sourcify v2 verified contract name")
    parser.add_argument(
        "--expect-selector",
        action="append",
        default=[],
        help="Expected deployed function signature or 0x4byte selector (repeatable)",
    )
    parser.add_argument(
        "--forbid-selector",
        action="append",
        default=[],
        help="Selector expected NOT to be deployed on-chain (repeatable)",
    )
    parser.add_argument("--no-tsa", action="store_true", help="Disable optional FreeTSA RFC 3161 request")
    args = parser.parse_args(argv)

    if args.list_presets:
        res = list_protocol_presets()
    elif args.preset:
        res = inspect_preset_drift(args.preset, include_tsa=not args.no_tsa)
    elif args.address:
        repo_expectation: Dict[str, Any] = {}
        if args.commit_ref:
            repo_expectation["commit_ref"] = args.commit_ref
        if args.expect_impl:
            repo_expectation["expected_implementation"] = args.expect_impl
        if args.expect_bytecode_sha256:
            repo_expectation["expected_bytecode_sha256"] = args.expect_bytecode_sha256
        if args.expect_code_sha256:
            repo_expectation["expected_code_without_metadata_sha256"] = args.expect_code_sha256
        if args.expect_contract_name:
            repo_expectation["expected_contract_name"] = args.expect_contract_name
        if args.expect_selector:
            repo_expectation["expected_selectors"] = args.expect_selector
        if args.forbid_selector:
            repo_expectation["forbidden_selectors"] = args.forbid_selector
        res = inspect_patch_drift(
            args.address,
            chain=args.chain,
            view_probes=args.probe,
            include_tsa=not args.no_tsa,
            repo_expectation=repo_expectation or None,
        )
    else:
        parser.error("Provide --list-presets, --preset <name>, or --address <0x...>")
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
