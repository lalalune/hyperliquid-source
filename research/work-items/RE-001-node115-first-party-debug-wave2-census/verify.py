#!/usr/bin/env python3
"""Compile harness/ (locked offline tikv-jemallocator ThinLTO) with rustc +1.95.0 and verify
69 strictly disjoint pure first-party Display::fmt + FieldVisitor::{visit_str,visit_bytes}
FDE byte matches against node #115 via tools/byte_progress.py::compare."""

from __future__ import annotations

import argparse
import bisect
import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent


def _find_repo_root(start: Path) -> Path:
    for p in (start, *start.parents):
        if (p / "tools" / "byte_progress.py").is_file() and (p / "artifacts" / "node" / "115" / "hl-node").is_file():
            return p
    raise RuntimeError(f"unable to locate hyperliquid-source repo root from {start}")


REPO_ROOT = _find_repo_root(PACKET_DIR)
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402

BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_JSON = REPO_ROOT / "research" / "byte-windows.json"
WORK_ITEMS_DIR = REPO_ROOT / "research" / "work-items"
HARNESS_DIR = PACKET_DIR / "harness"
WINDOWS_PATH = PACKET_DIR / "windows.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032
TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
RODATA_VA = 0x430400
RODATA_OFF = 0x430400
RODATA_SZ = 0x76E640
DATA_REL_RO_VA = 0x63F3C20
DATA_REL_RO_OFF = 0x63F1C20
DATA_REL_RO_SZ = 0xEB628

SIBLING_PACKET_TAGS = (
    "byte-match",
    "thinlto",
    "census",
    "consolidation",
    "100pct",
    "gate-closure",
    "identity",
    "compiled",
)

# [component, kind, label, start_va, size, anchor_str, sym_hint]
TARGET_WINDOWS: list[list] = [
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (JSON, code)",
    37497056,
    156,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (RMP, code)",
    37497216,
    182,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "transport",
    "field_visitor_bytes",
    "NodeIp::visit_bytes (RMP, Ip)",
    40322528,
    170,
    "Ip",
    "fp_debug_w2_harness"
  ],
  [
    "transport",
    "field_visitor_str",
    "NodeIp::visit_str (RMP, Ip)",
    40322704,
    47,
    "Ip",
    "fp_debug_w2_harness"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "ReadPrecompileResult::visit_bytes (RMP, Ok,OutOfGas,Error,UnexpectedError)",
    40446032,
    452,
    "Ok",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "ScheduleCancelAction::visit_bytes (JSON, time)",
    42502432,
    156,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "ScheduleCancelAction::visit_bytes (RMP, time)",
    42502592,
    182,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_str",
    "ScheduleCancelAction::visit_str (RMP, time)",
    42502784,
    48,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (JSON, code)",
    42514144,
    156,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (RMP, code)",
    42514304,
    182,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetDisplayNameAction::visit_bytes (JSON, name)",
    42514496,
    156,
    "name",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetDisplayNameAction::visit_bytes (RMP, name)",
    42514656,
    182,
    "name",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "SignedActionEnvelope::visit_bytes (RMP, action)",
    42531248,
    194,
    "action",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "SignedActionEnvelope::visit_bytes (JSON, action)",
    42531456,
    168,
    "action",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "OrderGroupingField::visit_bytes (RMP, g)",
    42535504,
    164,
    "g",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "OrderGroupingField::visit_bytes (JSON, g)",
    42535680,
    138,
    "g",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "CancelAssetField::visit_bytes (RMP, a)",
    42535824,
    164,
    "a",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "CancelAssetField::visit_bytes (JSON, a)",
    42536000,
    138,
    "a",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_bytes",
    "ActionNonceField::visit_bytes (RMP, nonce)",
    42539280,
    188,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_bytes",
    "ActionNonceField::visit_bytes (JSON, nonce)",
    42539472,
    162,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_str",
    "ActionNonceField::visit_str (RMP, nonce)",
    42539648,
    58,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "EvmRawTxDataField::visit_bytes (JSON, data)",
    43636080,
    156,
    "data",
    "fp_debug_w2_harness"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "EvmRawTxDataField::visit_bytes (RMP, data)",
    43636240,
    182,
    "data",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_bytes",
    "WeiField::visit_bytes (JSON, wei)",
    43636560,
    150,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_bytes",
    "WeiField::visit_bytes (RMP, wei)",
    43636720,
    176,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_str",
    "WeiField::visit_str (RMP, wei)",
    43636944,
    60,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "transport",
    "field_visitor_bytes",
    "NodeIp::visit_bytes (RMP, Ip)",
    69193856,
    170,
    "Ip",
    "fp_debug_w2_harness"
  ],
  [
    "transport",
    "field_visitor_str",
    "NodeIp::visit_str (RMP, Ip)",
    69194032,
    47,
    "Ip",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "SignedActionEnvelope::visit_bytes (JSON, action)",
    69206192,
    168,
    "action",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "SignedActionEnvelope::visit_bytes (RMP, action)",
    69206368,
    194,
    "action",
    "fp_debug_w2_harness"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "TxTypeWire::visit_bytes (RMP, Legacy,Eip2930,Eip1559,Eip4844)",
    71587568,
    419,
    "Legacy",
    "fp_debug_w2_harness"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "EvmRawTxDataField::visit_bytes (JSON, data)",
    71646544,
    156,
    "data",
    "fp_debug_w2_harness"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "EvmRawTxDataField::visit_bytes (RMP, data)",
    71646704,
    182,
    "data",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (RMP, code)",
    71654672,
    182,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (JSON, code)",
    71654864,
    156,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "ScheduleCancelAction::visit_bytes (RMP, time)",
    71680592,
    182,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "ScheduleCancelAction::visit_bytes (JSON, time)",
    71680784,
    156,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_str",
    "ScheduleCancelAction::visit_str (RMP, time)",
    71680944,
    48,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_bytes",
    "WeiField::visit_bytes (RMP, wei)",
    73972784,
    176,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_bytes",
    "WeiField::visit_bytes (JSON, wei)",
    73972960,
    150,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_str",
    "WeiField::visit_str (RMP, wei)",
    73973168,
    60,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (JSON, code)",
    74013248,
    156,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (RMP, code)",
    74013408,
    182,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetDisplayNameAction::visit_bytes (JSON, name)",
    74013632,
    156,
    "name",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetDisplayNameAction::visit_bytes (RMP, name)",
    74013792,
    182,
    "name",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "OrderGroupingField::visit_bytes (RMP, g)",
    74028080,
    164,
    "g",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "OrderGroupingField::visit_bytes (JSON, g)",
    74028256,
    138,
    "g",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "CancelAssetField::visit_bytes (RMP, a)",
    74028400,
    164,
    "a",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "CancelAssetField::visit_bytes (JSON, a)",
    74028576,
    138,
    "a",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_bytes",
    "ActionNonceField::visit_bytes (JSON, nonce)",
    74031328,
    162,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_bytes",
    "ActionNonceField::visit_bytes (RMP, nonce)",
    74031504,
    188,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_str",
    "ActionNonceField::visit_str (RMP, nonce)",
    74031744,
    58,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "EvmRawTxDataField::visit_bytes (RMP, data)",
    82870416,
    182,
    "data",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_bytes",
    "ActionNonceField::visit_bytes (RMP, nonce)",
    84650096,
    188,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_str",
    "ActionNonceField::visit_str (RMP, nonce)",
    84650288,
    58,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_bytes",
    "WeiField::visit_bytes (RMP, wei)",
    87376336,
    176,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_str",
    "WeiField::visit_str (RMP, wei)",
    87376512,
    60,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (RMP, code)",
    87396352,
    182,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "ScheduleCancelAction::visit_bytes (RMP, time)",
    87403504,
    182,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_str",
    "ScheduleCancelAction::visit_str (RMP, time)",
    87403696,
    48,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetDisplayNameAction::visit_bytes (RMP, name)",
    87407152,
    182,
    "name",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "OrderGroupingField::visit_bytes (RMP, g)",
    87418032,
    164,
    "g",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "CancelAssetField::visit_bytes (RMP, a)",
    87418208,
    164,
    "a",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "SignedActionEnvelope::visit_bytes (RMP, action)",
    93176736,
    194,
    "action",
    "fp_debug_w2_harness"
  ],
  [
    "transport",
    "field_visitor_bytes",
    "NodeIp::visit_bytes (RMP, Ip)",
    94356128,
    170,
    "Ip",
    "fp_debug_w2_harness"
  ],
  [
    "transport",
    "field_visitor_str",
    "NodeIp::visit_str (RMP, Ip)",
    94356304,
    47,
    "Ip",
    "fp_debug_w2_harness"
  ],
  [
    "node-runtime",
    "display_fmt",
    "<VisorKind as Display>::fmt",
    95072400,
    50,
    "publisher-visor",
    "VisorKind"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "TxTypeWire::visit_bytes (RMP, Legacy,Eip2930,Eip1559,Eip4844)",
    95305232,
    419,
    "Legacy",
    "fp_debug_w2_harness"
  ],
  [
    "node-runtime",
    "display_fmt",
    "<NodeKind as Display>::fmt",
    95773472,
    50,
    "validator",
    "NodeKind"
  ]
]


def parse_elf_sections(obj: bytes) -> list[tuple[int, str, int, int, int, int, int, int]]:
    if len(obj) < 64 or obj[:4] != b"\x7fELF":
        return []
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
        return []
    shstr_off = struct.unpack_from("<Q", obj, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    out = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _, _ = (
            struct.unpack_from("<IIQQQQIIQQ", obj, off)
        )
        end = obj.index(b"\x00", shstr_off + sh_name)
        name = obj[shstr_off + sh_name : end].decode("utf-8", "replace")
        out.append((i, name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    return out


def extract_obj_functions(obj: bytes) -> list[tuple[str, bytes, list[dict]]]:
    secs = parse_elf_sections(obj)
    if not secs:
        return []
    relas_by_sec: dict[int, list[dict]] = {}
    for s in secs:
        if s[2] == 4:
            rows = []
            for o in range(s[4], s[4] + s[5], 24):
                r_off, r_info, r_addend = struct.unpack_from("<QQq", obj, o)
                rows.append(
                    {
                        "offset": int(r_off),
                        "width": 4,
                        "kind": int(r_info & 0xFFFFFFFF),
                        "addend": int(r_addend),
                    }
                )
            rows.sort(key=lambda r: r["offset"])
            relas_by_sec[s[7]] = rows
    out = []
    for idx, name, _sh_type, _sh_addr, sh_offset, sh_size, _sh_link, _sh_info in secs:
        if not name.startswith(".text.") or sh_size == 0:
            continue
        if "fp_debug_w2_harness" not in name:
            continue
        body = obj[sh_offset : sh_offset + sh_size]
        rels = [r for r in relas_by_sec.get(idx, []) if 0 <= r["offset"] < sh_size]
        out.append((name, body, rels))
    return out


def compile_harness(rebuild: bool = False) -> tuple[list[tuple[str, bytes, list[dict]]], str]:
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    target_dir = Path(
        os.environ.get(
            "CARGO_TARGET_DIR",
            str(REPO_ROOT / "work" / "target" / "assets-fees-book-serde"),
        )
    )
    release_dir = target_dir / "release"
    deps_dir = release_dir / "deps"

    def _clean() -> None:
        bp = release_dir / "fp_debug_w2_harness"
        if bp.is_file():
            bp.unlink()
        if deps_dir.exists():
            for old in deps_dir.glob("fp_debug_w2_harness*"):
                if old.is_file():
                    old.unlink()

    if rebuild or not (deps_dir.exists() and any(deps_dir.glob("fp_debug_w2_harness*.rcgu.o"))):
        _clean()

    env = dict(
        os.environ,
        CARGO_BUILD_JOBS="4",
        CARGO_TARGET_DIR=str(target_dir),
        RUSTFLAGS="-C save-temps",
    )
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
    subprocess.check_call(cmd, cwd=HARNESS_DIR, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    objs = sorted(deps_dir.glob("fp_debug_w2_harness*.rcgu.o"))
    if not objs:
        _clean()
        subprocess.check_call(cmd, cwd=HARNESS_DIR, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        objs = sorted(deps_dir.glob("fp_debug_w2_harness*.rcgu.o"))

    pool: list[tuple[str, bytes, list[dict]]] = []
    for obj_path in objs:
        raw = obj_path.read_bytes()
        if raw[:4] == b"\x7fELF":
            pool.extend(extract_obj_functions(raw))
    return pool, ver


def load_rela_dyn(binary: bytes) -> dict[int, int]:
    secs = parse_elf_sections(binary)
    m: dict[int, int] = {}
    for _i, name, _t, _a, so, ss, _l, _in in secs:
        if name == ".rela.dyn":
            for o in range(so, so + ss, 24):
                ro, ri, ra = struct.unpack_from("<QQq", binary, o)
                if (ri & 0xFFFFFFFF) == 8:
                    m[ro] = ra
            break
    return m


def verify_anchor(binary: bytes, rela: dict[int, int], start: int, size: int, kind: str, anchor: str) -> None:
    tbytes = binary[TEXT_OFF + (start - TEXT_VA) : TEXT_OFF + (start - TEXT_VA) + size]
    needle = anchor.encode("ascii")
    for i in range(len(tbytes) - 7):
        if tbytes[i] in (0x48, 0x4C) and tbytes[i + 1] == 0x8D and (tbytes[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", tbytes, i + 3)[0]
            tgt = (start + i + 7) + disp
            if RODATA_VA <= tgt < RODATA_VA + RODATA_SZ:
                ro = RODATA_OFF + (tgt - RODATA_VA)
                if binary[ro : ro + len(needle)] == needle:
                    return
            elif DATA_REL_RO_VA <= tgt < DATA_REL_RO_VA + DATA_REL_RO_SZ:
                sp = rela.get(tgt)
                if sp is not None and RODATA_VA <= sp < RODATA_VA + RODATA_SZ:
                    ro = RODATA_OFF + (sp - RODATA_VA)
                    if binary[ro : ro + len(needle)] == needle:
                        return
    raise RuntimeError(f"anchor {anchor!r} not found in {kind} @0x{start:x}")


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0].startswith("0x"):
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def _to_int(val: object) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, str):
        s = val.strip()
        if s.startswith(("0x", "0X")):
            try:
                return int(s, 16)
            except ValueError:
                return None
        if s.isdigit():
            return int(s)
    return None


def _collect_json_intervals(obj: object, out: list[tuple[int, int]]) -> None:
    if isinstance(obj, dict):
        s: int | None = None
        e: int | None = None
        for sk, ek in (
            ("start", "end"), ("start_va", "end_va"), ("start_addr", "end_addr"),
            ("va_start", "va_end"), ("fde_start", "fde_end"),
        ):
            if sk in obj and ek in obj:
                s, e = _to_int(obj[sk]), _to_int(obj[ek])
                break
        if s is None:
            for sk, lk in (
                ("start", "size"), ("start_va", "size"), ("va", "size"), ("va", "len"),
                ("start", "length"), ("start_va", "bytes"), ("start_va", "size_bytes"), ("fde_start", "fde_size"),
            ):
                if sk in obj and lk in obj:
                    sv, lv = _to_int(obj[sk]), _to_int(obj[lk])
                    if sv is not None and lv is not None and sv >= TEXT_VA and 0 < lv < 0x1000000:
                        s, e = sv, sv + lv
                        break
        if s is not None and e is not None and s >= TEXT_VA and e > s and (e - s) < 0x1000000:
            out.append((s, e))
        for v in obj.values():
            _collect_json_intervals(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _collect_json_intervals(v, out)


def verify_non_overlap(records_windows: list[dict]) -> None:
    intervals = sorted((int(w["start"], 16), int(w["end"], 16)) for w in records_windows)
    for (s1, e1), (s2, e2) in zip(intervals, intervals[1:]):
        if s2 < e1:
            raise RuntimeError(f"internal overlap: 0x{s1:x}..0x{e1:x} and 0x{s2:x}..0x{e2:x}")
    int_starts = [s for s, _ in intervals]

    def _check_against(bs: int, be: int, src: str, allow_exact: bool = False) -> None:
        idx = bisect.bisect_right(int_starts, bs) - 1
        for j in (idx, idx + 1):
            if 0 <= j < len(intervals):
                s, e = intervals[j]
                if s < be and bs < e:
                    if allow_exact and (s, e) == (bs, be):
                        continue
                    raise RuntimeError(f"overlap with {src}: 0x{s:x}..0x{e:x} vs 0x{bs:x}..0x{be:x}")

    bw = json.loads(BYTE_WINDOWS_JSON.read_text(encoding="utf-8"))
    for w in bw.get("windows", []):
        bs = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        be = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        wid = str(w.get("id", w.get("unit", "")))
        allow_self = "dependency" not in w and wid.startswith("node115-fp-dbg-w2-")
        _check_against(bs, be, f"research/byte-windows.json ({wid})", allow_exact=allow_self)

    own_name = PACKET_DIR.name
    for jpath in sorted(WORK_ITEMS_DIR.glob("*/*.json")):
        pkt = jpath.parent.name
        if pkt == own_name or not any(tag in pkt for tag in SIBLING_PACKET_TAGS):
            continue
        sib_intervals: list[tuple[int, int]] = []
        _collect_json_intervals(json.loads(jpath.read_text(encoding="utf-8")), sib_intervals)
        allow_cons = pkt.startswith("RE-001-node115-first-party-wave") and pkt.endswith("-consolidation")
        for bs, be in sib_intervals:
            _check_against(bs, be, f"sibling packet {pkt}", allow_exact=allow_cons)


def build_records(rebuild: bool = False) -> tuple[dict, bytes]:
    binary = BINARY_PATH.read_bytes()
    actual_sha = hashlib.sha256(binary).hexdigest()
    if actual_sha != EXPECTED_BINARY_SHA256 or len(binary) != EXPECTED_BINARY_SIZE:
        raise RuntimeError("target binary sha256/size mismatch")
    fdes = load_fde_map()
    rela = load_rela_dyn(binary)
    pool, rustc_ver = compile_harness(rebuild=rebuild)

    pool_by_size: dict[int, list[tuple[str, bytes, list[dict]]]] = {}
    for item in pool:
        pool_by_size.setdefault(len(item[1]), []).append(item)

    windows: list[dict] = []
    bodies = bytearray()
    body_offset_by_sha: dict[str, int] = {}

    for comp, kind, label, start, size, anchor_val, sym_hint in TARGET_WINDOWS:
        end = start + size
        if fdes.get(start) != end:
            raise RuntimeError(f"FDE mismatch for {label} at 0x{start:x}..0x{end:x}")
        verify_anchor(binary, rela, start, size, kind, anchor_val)
        target_bytes = binary[TEXT_OFF + (start - TEXT_VA) : TEXT_OFF + (end - TEXT_VA)]

        best = None
        for sym, cbytes, rels in pool_by_size.get(size, []):
            if sym_hint not in sym:
                continue
            try:
                cmp_res = byte_progress.compare(cbytes, target_bytes, rels)
            except ValueError:
                continue
            if cmp_res["relocation_qualified"]:
                raw_eq = cmp_res["raw_equal_bytes"]
                if best is None or raw_eq > best[1]:
                    best = (sym, raw_eq, rels, cbytes)
        if best is None:
            raise RuntimeError(f"no 0-diff compiled match for {label} @0x{start:x} ({size} B)")
        sym, raw_eq, rels, cbytes = best
        c_sha = hashlib.sha256(cbytes).hexdigest()
        if c_sha in body_offset_by_sha:
            body_offset = body_offset_by_sha[c_sha]
        else:
            body_offset = len(bodies)
            bodies.extend(cbytes)
            body_offset_by_sha[c_sha] = body_offset

        windows.append(
            {
                "id": f"node115-fp-dbg-w2-{comp}-{start:x}",
                "component": comp,
                "kind": kind,
                "label": label,
                "start": hex(start),
                "end": hex(end),
                "size": size,
                "raw_equal_bytes": raw_eq,
                "body_offset": body_offset,
                "body_sha256": c_sha,
                "target_body_sha256": hashlib.sha256(target_bytes).hexdigest(),
                "relocations": rels,
                "relocation_offsets": [r["offset"] for r in rels],
                "non_reloc_diffs": 0,
                "compiled_symbol": sym,
                "anchor_kind": "rodata",
                "anchor": anchor_val,
            }
        )

    verify_non_overlap(windows)
    total_bytes = sum(w["size"] for w in windows)
    total_raw = sum(w["raw_equal_bytes"] for w in windows)
    by_comp: dict[str, dict[str, int]] = {}
    by_kind: dict[str, dict[str, int]] = {}
    for w in windows:
        c = by_comp.setdefault(w["component"], {"windows": 0, "bytes": 0, "raw_equal_bytes": 0})
        c["windows"] += 1
        c["bytes"] += w["size"]
        c["raw_equal_bytes"] += w["raw_equal_bytes"]
        k = by_kind.setdefault(w["kind"], {"windows": 0, "bytes": 0, "raw_equal_bytes": 0})
        k["windows"] += 1
        k["bytes"] += w["size"]
        k["raw_equal_bytes"] += w["raw_equal_bytes"]

    rec = {
        "schema_version": 1,
        "work_item": "RE-001-node115-first-party-debug-wave2-census",
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": EXPECTED_BINARY_SIZE,
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "compiler": {
            "rustc_version": rustc_ver,
            "flags": ["--edition=2021", "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin"],
            "locked_dependencies": ["tikv-jemallocator = \"=0.6.0\""],
        },
        "bodies_size": len(bodies),
        "unique_bodies": len(body_offset_by_sha),
        "bodies_sha256": hashlib.sha256(bytes(bodies)).hexdigest(),
        "summary": {
            "windows": len(windows),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw,
            "relocation_qualified_windows": len(windows),
            "by_kind": dict(sorted(by_kind.items())),
            "by_component": dict(sorted(by_comp.items())),
        },
        "windows": windows,
    }
    return rec, bytes(bodies)


def verify_records_against_live(recorded: dict, live: dict, bodies_on_disk: bytes, live_bodies: bytes) -> None:
    if recorded["target_binary"] != live["target_binary"]:
        raise AssertionError("target_binary mismatch")
    if recorded["bodies_sha256"] != live["bodies_sha256"] or bodies_on_disk != live_bodies:
        raise AssertionError("bodies.bin sha256/content mismatch")
    if recorded["summary"] != live["summary"]:
        raise AssertionError("summary mismatch")
    if len(recorded["windows"]) != len(live["windows"]):
        raise AssertionError("window count mismatch")
    for rw, lw in zip(recorded["windows"], live["windows"]):
        for key in (
            "id", "component", "kind", "label", "start", "end", "size",
            "raw_equal_bytes", "body_offset", "body_sha256", "target_body_sha256",
            "relocations", "relocation_offsets", "non_reloc_diffs", "anchor_kind", "anchor",
        ):
            if rw[key] != lw[key]:
                raise AssertionError(f"window field {key} mismatch at {rw['start']}")


def run_negative_controls(recorded: dict, live: dict, bodies: bytes) -> int:
    mutations = [
        ("bad_window_count", lambda r: r["summary"].update({"windows": 999})),
        ("bad_fde_size", lambda r: r["windows"][0].update({"size": 99})),
        ("bad_non_reloc_diff", lambda r: r["windows"][0].update({"non_reloc_diffs": 1})),
        ("bad_anchor", lambda r: r["windows"][0].update({"anchor": "corrupted anchor"})),
    ]
    rejected = 0
    for name, mutate in mutations:
        bad = copy.deepcopy(recorded)
        mutate(bad)
        try:
            verify_records_against_live(bad, live, bodies, bodies)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} unexpectedly passed")
    return rejected


EXPECTED_LICENSES_JSON_EXACT = {'autocfg@1.5.1': 'Apache-2.0 OR MIT', 'byteorder@1.5.0': 'Unlicense OR MIT', 'cc@1.12.0': 'MIT OR Apache-2.0', 'find-msvc-tools@0.1.16': 'MIT OR Apache-2.0', 'itoa@1.0.19': 'MIT OR Apache-2.0', 'libc@0.2.191': 'MIT OR Apache-2.0', 'memchr@2.8.3': 'Unlicense OR MIT', 'num-traits@0.2.19': 'MIT OR Apache-2.0', 'proc-macro2@1.0.107': 'MIT OR Apache-2.0', 'quote@1.0.47': 'MIT OR Apache-2.0', 'rmp-serde@1.3.0': 'MIT', 'rmp@0.8.15': 'MIT', 'ryu@1.0.23': 'Apache-2.0 OR BSL-1.0', 'serde@1.0.229': 'MIT OR Apache-2.0', 'serde_core@1.0.229': 'MIT OR Apache-2.0', 'serde_derive@1.0.229': 'MIT OR Apache-2.0', 'serde_json@1.0.140': 'MIT OR Apache-2.0', 'shlex@2.0.1': 'MIT OR Apache-2.0', 'syn@3.0.10': 'MIT OR Apache-2.0', 'tikv-jemalloc-sys@0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7': 'MIT/Apache-2.0', 'tikv-jemallocator@0.6.0': 'MIT/Apache-2.0', 'unicode-ident@1.0.27': '(MIT OR Apache-2.0) AND Unicode-3.0'}

def licenses_json_exact_mismatch(value):
    return None if value == EXPECTED_LICENSES_JSON_EXACT else 'licenses.json'


def main() -> int:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if licenses_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'licenses.json'))):
        raise AssertionError('licenses.json exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()

    live, live_bodies = build_records(rebuild=args.rebuild)
    if args.write:
        BODIES_PATH.write_bytes(live_bodies)
        WINDOWS_PATH.write_text(json.dumps(live, indent=2) + "\n", encoding="utf-8")
        print(
            f"WROTE {WINDOWS_PATH} & {BODIES_PATH} ({len(live_bodies)} B deduplicated across "
            f"{live['unique_bodies']} unique bodies): windows={live['summary']['windows']}, "
            f"total_bytes={live['summary']['total_bytes']}, raw_equal={live['summary']['raw_equal_bytes']}"
        )
        return 0

    recorded = json.loads(WINDOWS_PATH.read_text(encoding="utf-8"))
    bodies_on_disk = BODIES_PATH.read_bytes()
    verify_records_against_live(recorded, live, bodies_on_disk, live_bodies)
    neg = run_negative_controls(recorded, live, bodies_on_disk) if args.self_test else 0
    sm = live["summary"]
    print(
        f"PASS: {sm['windows']}/{sm['windows']} relocation-qualified, "
        f"{sm['total_bytes']} B ({sm['raw_equal_bytes']} raw-equal = "
        f"{100.0 * sm['raw_equal_bytes'] / sm['total_bytes']:.2f}%, "
        f"components={len(sm['by_component'])}), {neg}/4 negative controls rejected"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
