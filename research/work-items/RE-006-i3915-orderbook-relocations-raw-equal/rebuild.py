#!/usr/bin/env python3
"""Relocation placement (values decoded from #115 sections) for node #115 `orderbook` first-party windows (Issue #3915).

Resolves PC32, PLT32, and GOTPCREL displacements across existing `orderbook` byte-windows from the
pinned first-party census/consolidation packets using strictly independent evidence (never reading
any `orderbook` target `.text` displacements during prediction).
"""

from __future__ import annotations

import argparse
import array
import copy
import hashlib
import json
import struct
import sys
from collections import defaultdict
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

import capstone  # noqa: E402
import sys as _sys
_sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[3] / "research/work-items/RE-001-node115-function-owners"))
from moved import restore as _restore  # owners as when this packet was built; later moves are in moved-windows.tsv
_sys.path.append(str(REPO_ROOT / "research/work-items/RE-012-node115-transport-owner-corrections"))
from corrections import restore as _restore_transport  # GossipPriorityGasAuction windows, moved from transport later

# <&Oid as Debug>::fmt and <&TwapId as Debug>::fmt, moved from action-wire to orderbook after this packet was built (3d3bdaedd2).
LATER_FROM_ACTION_WIRE = {"node115-fp-w5-action-wire-5941a80", "node115-fp-w5-action-wire-5a2e210"}


def owners_when_built(windows: list[dict]) -> list[dict]:
    return [
        dict(w, component="action-wire") if w["id"] in LATER_FROM_ACTION_WIRE else w
        for w in _restore(_restore_transport(windows))
    ]


TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-006-i3915-orderbook-relocations-raw-equal"

ELIGIBLE_CENSUS_NAMES: frozenset[str] = frozenset(
    {
        "RE-001-node115-first-party-byte-census",
        "RE-001-node115-first-party-debug-wave1-census",
        "RE-001-node115-first-party-debug-wave2-census",
        "RE-001-node115-first-party-serde-thinlto-census",
        "RE-001-node115-first-party-serde-wave2-census",
        "RE-001-node115-first-party-serde-wave3-census",
        "RE-001-node115-first-party-serde-wave4-census",
        "RE-001-node115-first-party-serialize-census",
        "RE-001-node115-first-party-serialize-wave2-census",
        "RE-001-node115-first-party-serialize-wave3-census",
        "RE-001-node115-first-party-serialize-wave4-census",
        "RE-001-node115-first-party-serialize-wave5-census",
        "RE-001-node115-first-party-wave4-consolidation",
        "RE-001-node115-first-party-wave5-consolidation",
        "RE-001-node115-first-party-wave7-consolidation",
        "RE-001-node115-first-party-wave8-consolidation",
        "RE-001-node115-first-party-wave9-consolidation",
        "RE-001-node115-first-party-ws-thinlto-wave1-census",
        "RE-004-node115-wave20-fp-l1-census",
    }
)

KNOWN_ORDERBOOK_VISITOR_META: dict[str, tuple[list[str], str]] = {
    "fp-tif-": (["Alo", "Ioc", "Gtc", "FrontendMarket", "LiquidationMarket"], "variant"),
    "w3-enum-order-grouping": (["na", "normalTpsl", "positionTpsl", "p"], "variant"),
    "w3-enum-tpsl-kind": (["tp", "sl"], "variant"),
    "w3-field-trailing-stop-order": (
        ["asset", "isBuy", "sz", "reduceOnly", "retracement", "activationPx"],
        "field",
    ),
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def region_idx(va: int) -> int:
    if va < 0x3500000:
        return 0
    if va < 0x4B00000:
        return 1
    return 2


def parse_target(root: Path) -> tuple[bytes, dict[str, dict], dict[int, int]]:
    blob = (root / TARGET_REL).read_bytes()
    if len(blob) != TARGET_SIZE or sha256_bytes(blob) != TARGET_SHA256:
        raise ValueError("Target node #115 binary size/digest mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    rela: dict[int, int] = {}
    rd = secs[".rela.dyn"]
    for off in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", blob, off)
        if (r_info & 0xFFFFFFFF) == 8:
            rela[r_off] = r_add
    return blob, secs, rela


def build_dr_str_index(
    blob: bytes, rodata: dict, dr: dict, rela: dict[int, int]
) -> dict[int, tuple[bytes, int]]:
    ro_lo, ro_hi = rodata["address"], rodata["address"] + rodata["size"]
    ro_shift = rodata["offset"] - rodata["address"]
    dr_lo, dr_hi = dr["address"], dr["address"] + dr["size"]
    dr_shift = dr["offset"] - dr["address"]
    out: dict[int, tuple[bytes, int]] = {}
    for va in range(dr_lo, dr_hi, 8):
        ptr = rela.get(va)
        if ptr is None or not (ro_lo <= ptr < ro_hi):
            continue
        ln = struct.unpack_from("<Q", blob, va + 8 + dr_shift)[0]
        if 1 <= ln <= 128 and ptr + ln <= ro_hi:
            out[va] = (blob[ptr + ro_shift : ptr + ro_shift + ln], ln)
    return out


def find_slice_tables(str_entries: dict[int, tuple[bytes, int]], strs: list[str]) -> list[int]:
    if not strs:
        return []
    enc = [(s.encode("utf-8"), len(s.encode("utf-8"))) for s in strs]
    first = enc[0]
    hits: list[int] = []
    for va, pair in str_entries.items():
        if pair != first:
            continue
        ok = True
        for i in range(1, len(enc)):
            if str_entries.get(va + 16 * i) != enc[i]:
                ok = False
                break
        if ok:
            hits.append(va)
    return sorted(hits)


def find_expecting_literal(ro_bytes: bytes, ro_va0: int, inner: str) -> list[int]:
    needle = inner.encode("ascii")
    first = ro_bytes.find(needle)
    if first != -1 and ro_bytes.find(needle, first + 1) == -1:
        return [ro_va0 + first]
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        pos = idx + 1
        if idx >= 6 and ro_bytes[idx - 6 : idx] == b"tuple ":
            continue
        after = ro_bytes[idx + len(needle) : idx + len(needle) + 24]
        if after.startswith(b" with ") or after.startswith(b"::"):
            continue
        if after and (
            (len(after) >= 2 and 65 <= after[0] <= 90 and 97 <= after[1] <= 122)
            or 48 <= after[0] <= 57
            or after[0] == 95
        ):
            continue
        hits.append(ro_va0 + idx)
    return hits


def find_jump_table(
    md: capstone.Cs,
    ro_arr: array.array,
    ro_va0: int,
    src_bytes: bytes,
    func_start: int,
    rel_off: int,
) -> list[int]:
    insns = list(md.disasm(src_bytes, func_start))
    table_len = None
    for ins in insns:
        if ins.address < func_start + rel_off:
            if ins.mnemonic == "cmp" and "," in ins.op_str:
                rhs = ins.op_str.split(",")[1].strip()
                if rhs.startswith("0x") or rhs.isdigit():
                    v = int(rhs, 16) if rhs.startswith("0x") else int(rhs)
                    if 2 <= v <= 64:
                        table_len = v + 1
    if not table_len:
        return []
    n_arr = len(ro_arr)
    f_hi = func_start + len(src_bytes)
    for f_lo in (func_start + rel_off + 4, func_start):
        valid_targets = {ins.address for ins in insns if ins.address >= f_lo}
        hits: list[int] = []
        for i in range(n_arr - table_len + 1):
            jva = ro_va0 + i * 4
            t0 = jva + ro_arr[i]
            if f_lo <= t0 < f_hi and t0 in valid_targets:
                ok = True
                for k in range(1, table_len):
                    tk = jva + ro_arr[i + k]
                    if not (f_lo <= tk < f_hi and tk in valid_targets):
                        ok = False
                        break
                if ok and len({jva + ro_arr[i + k] for k in range(table_len)}) >= 2:
                    hits.append(jva)
        if hits:
            return hits
    return []


def extract_lea_str_len(
    md: capstone.Cs, src_bytes: bytes, func_start: int, rel_off: int
) -> int | None:
    lo = max(0, rel_off - 4)
    hi = min(len(src_bytes), rel_off + 24)
    insns = list(md.disasm(src_bytes[lo:hi], func_start + lo))
    lea_idx = None
    for idx, ins in enumerate(insns):
        if ins.address <= func_start + rel_off < ins.address + ins.size and ins.mnemonic == "lea":
            lea_idx = idx
            break
    if lea_idx is None:
        return None
    for j in range(lea_idx + 1, min(len(insns), lea_idx + 3)):
        ins = insns[j]
        if ins.mnemonic == "mov" and "," in ins.op_str:
            rhs = ins.op_str.split(",")[1].strip()
            if rhs.startswith("0x") or rhs.isdigit():
                v = int(rhs, 16) if rhs.startswith("0x") else int(rhs)
                if 2 <= v <= 96:
                    return v
    return None


def find_simd16_chunk(ro_bytes: bytes, ro_va0: int, full_str: bytes, start: int) -> list[int]:
    chunk = full_str[start : start + 16]
    prefix = full_str[:start]
    suffix = full_str[start + 16 :]
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(chunk, pos)
        if idx == -1:
            break
        pos = idx + 1
        va = ro_va0 + idx
        if va % 16 != 0:
            continue
        if prefix and idx >= len(prefix) and ro_bytes[idx - len(prefix) : idx] == prefix:
            continue
        if suffix and ro_bytes[idx + 16 : idx + 16 + len(suffix)] == suffix:
            continue
        hits.append(va)
    return hits


def resolve_simd16_visitor_slots(
    md: capstone.Cs,
    ro_bytes: bytes,
    ro_va0: int,
    src: bytes,
    rels: list[dict],
    strs: list[str],
) -> dict[int, tuple[int, str]]:
    insns = list(md.disasm(src, 0))
    ins_by_addr = {ins.address: i for i, ins in enumerate(insns)}
    rel_idx_by_off = {r["offset"]: i for i, r in enumerate(rels)}
    out: dict[int, tuple[int, str]] = {}

    def variant_for_branch(j_idx: int) -> int | None:
        for k in range(j_idx, min(len(insns), j_idx + 8)):
            ins = insns[k]
            if ins.mnemonic == "je":
                tgt = int(ins.op_str, 16)
                ti = ins_by_addr.get(tgt)
                if ti is not None:
                    for m in range(ti, min(len(insns), ti + 4)):
                        t_ins = insns[m]
                        if t_ins.mnemonic == "mov" and any(
                            p in t_ins.op_str for p in ("[rdi]", "[rbx]", "[r14]", "[r15]", "[rax + 1]")
                        ):
                            rhs = t_ins.op_str.split(",")[1].strip()
                            if rhs.startswith("0x") or rhs.isdigit():
                                v = int(rhs, 16) if rhs.startswith("0x") else int(rhs)
                                return (v >> 8) if (v & 0xFF) == 9 else v
                return None
            if ins.mnemonic == "jne":
                for m in range(k + 1, min(len(insns), k + 5)):
                    t_ins = insns[m]
                    if t_ins.mnemonic == "mov" and any(
                        p in t_ins.op_str for p in ("[rdi]", "[rbx]", "[r14]", "[r15]", "[rax + 1]")
                    ):
                        rhs = t_ins.op_str.split(",")[1].strip()
                        if rhs.startswith("0x") or rhs.isdigit():
                            v = int(rhs, 16) if rhs.startswith("0x") else int(rhs)
                            return (v >> 8) if (v & 0xFF) == 9 else v
                return None
        return None

    xmm_off: dict[str, int] = {}
    for i, ins in enumerate(insns):
        if ins.mnemonic == "movdqu" and "xmmword ptr" in ins.op_str and "," in ins.op_str:
            dst_reg, mem = [x.strip() for x in ins.op_str.split(",", 1)]
            if "+ 0x" in mem:
                off_val = int(mem.split("+ 0x", 1)[1].split("]")[0], 16)
            elif "+ " in mem:
                off_val = int(mem.split("+ ", 1)[1].split("]")[0])
            else:
                off_val = 0
            xmm_off[dst_reg] = off_val
        elif ins.mnemonic == "pcmpeqb" and "[rip]" in ins.op_str:
            reg = ins.op_str.split(",")[0].strip()
            rel_off = None
            for ro in range(ins.address, ins.address + ins.size - 3):
                if ro in rel_idx_by_off:
                    rel_off = ro
                    break
            if rel_off is None or reg not in xmm_off:
                continue
            var_idx = variant_for_branch(i + 1)
            if var_idx is None or not (0 <= var_idx < len(strs)):
                continue
            s_bytes = strs[var_idx].encode("utf-8")
            slice_off = xmm_off[reg]
            if slice_off + 16 <= len(s_bytes):
                hits = find_simd16_chunk(ro_bytes, ro_va0, s_bytes, slice_off)
                if len(hits) == 1:
                    out[rel_idx_by_off[rel_off]] = (hits[0], "rodata_simd16")
    return out


def detect_serde_fmt_from_unlinked(src: bytes, rels: list[dict], call_idx: int) -> str | None:
    if call_idx < 1:
        return None
    prev_off = rels[call_idx - 1]["offset"]
    if prev_off < 3:
        return None
    if src[prev_off - 3] == 0x48 and src[prev_off - 2] == 0x8D:
        reg = (src[prev_off - 1] >> 3) & 7
        if reg == 1:
            return "rmp"
        if reg == 2:
            return "json"
    if src[prev_off - 3] == 0x4C and src[prev_off - 2] == 0x8D and src[prev_off - 1] == 0x05:
        return "json"
    return None


def classify_unlinked_slot(src: bytes, rels: list[dict], idx: int) -> str:
    r = rels[idx]
    off = r["offset"]
    k = r.get("kind", r.get("type"))
    if k == 9:
        if off >= 4 and src[off - 4 : off] == b"\x31\xd2\xff\x15":
            return "got_sdallocx"
        if off >= 2 and src[off - 2 : off] == b"\xff\x15":
            if off + 6 <= len(src) and src[off + 4 : off + 6] == b"\x85\xc0":
                return "got_bcmp"
            return "got_call_other"
        return "got_load"
    if k == 4:
        if off + 4 == len(src) and off >= 1 and src[off - 1] == 0xE8:
            return "plt_unwind_resume"
        return "plt_call_other"
    if k == 2:
        window = src[off + 4 : off + 24]
        if any(p in window for p in (b"\xff\xe0", b"\xff\xe1", b"\xff\xe2", b"\xff\xe6", b"\xff\xe7")):
            return "pc32_jtable"
        return "pc32_data"
    return "other"


def classify_serde_err_helper(blob: bytes, text: dict, rodata: dict, va: int) -> str | None:
    off = text["offset"] + (va - text["address"])
    code = blob[off : off + 256]
    found: set[str] = set()
    for i in range(len(code) - 7):
        if code[i] in (0x48, 0x4C) and code[i + 1] == 0x8D and (code[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", code, i + 3)[0]
            tgt = va + i + 7 + disp
            if rodata["address"] <= tgt < rodata["address"] + rodata["size"]:
                s = blob[
                    rodata["offset"] + tgt - rodata["address"] : rodata["offset"] + tgt - rodata["address"] + 20
                ]
                if b"unknown field" in s:
                    found.add("field")
                if b"unknown variant" in s:
                    found.add("variant")
    return next(iter(found)) if len(found) == 1 else None


def unwrap_original_census_window(w: dict) -> dict:
    meta = {k: v for k, v in w.items() if k in ("id", "start", "end", "label", "component", "target", "target_body_sha256", "source_kind", "boundary_basis")}
    cur = w
    while "prior_candidate" in cur:
        cur = cur["prior_candidate"]
    merged = dict(meta)
    merged.update(cur)
    return merged


def run_placement(root: Path, registry_path: Path) -> tuple[bytes, bytes, dict, dict]:
    blob, secs, rela = parse_target(root)
    text, rodata, dr = secs[".text"], secs[".rodata"], secs[".data.rel.ro"]
    tshift = text["offset"] - text["address"]
    ro_bytes = blob[rodata["offset"] : rodata["offset"] + rodata["size"]]
    ro_va0 = rodata["address"]
    ro_arr = array.array("i")
    ro_arr.frombytes(ro_bytes[: (rodata["size"] // 4) * 4])

    str_entries = build_dr_str_index(blob, rodata, dr, rela)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    registry = bp.load_registry(root, registry_path.resolve().relative_to(root.resolve()).as_posix())
    registry = {**registry, "windows": owners_when_built(registry["windows"])}
    pinned = registry["evidence_sha256"]
    wins = registry["windows"]

    json_cache: dict[str, dict] = {}
    bin_cache: dict[str, bytes] = {}

    def load_json_ev(p: str) -> dict:
        if p not in json_cache:
            raw = (root / p).read_bytes()
            if p in pinned and sha256_bytes(raw) != pinned[p]:
                raise ValueError(f"Pinned evidence digest changed: {p}")
            json_cache[p] = json.loads(raw)
        return json_cache[p]

    def load_bin_ev(p: str) -> bytes:
        if p not in bin_cache:
            raw = (root / p).read_bytes()
            if p in pinned and sha256_bytes(raw) != pinned[p]:
                raise ValueError(f"Pinned binary digest changed: {p}")
            bin_cache[p] = raw
        return bin_cache[p]

    def get_relocs(w: dict) -> list[dict]:
        r = w.get("relocations")
        if not r:
            return []
        v = load_json_ev(r["path"])
        for k in r["pointer"]:
            v = v[k]
        return v if isinstance(v, list) else [v]

    # Phase 1: Collect STRICTLY HELD-OUT non-orderbook witnesses
    nv_by_tmpl: dict[tuple, list[tuple[dict, dict]]] = defaultdict(list)
    role_witnesses: dict[str, set[int]] = defaultdict(set)
    serde_err_candidates: dict[tuple[str, int], set[int]] = defaultdict(set)
    ser_got_ctx: dict[tuple[bytes, bytes], set[int]] = defaultdict(set)
    ws_got_ctx: dict[tuple[bytes, bytes], set[int]] = defaultdict(set)
    dbg_got_ctx: dict[tuple[bytes, bytes], list[int]] = defaultdict(list)

    for w in wins:
        if w["component"] == "orderbook" or w.get("comparison_mode", "offset-aligned") != "offset-aligned":
            continue
        orig = unwrap_original_census_window(w)
        ev_path = orig.get("evidence", "")
        ev_name = ev_path.split("/")[-2] if "/" in ev_path else ""
        if ev_name not in ELIGIBLE_CENSUS_NAMES:
            continue
        rels = get_relocs(orig)
        if not rels or "source" not in orig or orig["source"].get("encoding") != "binary":
            continue

        s, e = w["start"], w["end"]
        src_b = load_bin_ev(orig["source"]["path"])
        so = orig["source"].get("offset", 0)
        src = src_b[so : so + (e - s)]
        tbytes = blob[s + tshift : e + tshift]
        ri = region_idx(s)

        if "serde" in ev_name or ev_name in (
            "RE-001-node115-first-party-byte-census",
            "RE-001-node115-first-party-debug-wave2-census",
        ):
            sig = (
                orig["source"]["body_sha256"],
                tuple((r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rels),
            )
            nv_by_tmpl[sig].append((w, orig))

        is_vb = "visit_bytes" in orig.get("label", "")
        for idx, r in enumerate(rels):
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            disp = struct.unpack_from("<i", tbytes, off)[0]
            dest = s + off + 4 + disp
            role = classify_unlinked_slot(src, rels, idx)
            if role in ("got_bcmp", "plt_unwind_resume"):
                role_witnesses[role].add(dest)
            elif role == "got_sdallocx" and (
                "serde" in ev_name
                or ev_name in (
                    "RE-001-node115-first-party-byte-census",
                    "RE-001-node115-first-party-debug-wave2-census",
                )
            ):
                role_witnesses[role].add(dest)
            elif (
                is_vb
                and role == "got_call_other"
                and idx + 1 < len(rels)
                and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 2
            ):
                role_witnesses["got_from_utf8_lossy"].add(dest)
            elif (
                ("serde" in ev_name or ev_name in ("RE-001-node115-first-party-byte-census", "RE-001-node115-first-party-debug-wave2-census"))
                and role == "plt_call_other"
                and idx >= 1
                and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2
            ):
                u_fmt = detect_serde_fmt_from_unlinked(src, rels, idx)
                if u_fmt:
                    serde_err_candidates[(u_fmt, ri)].add(dest)
            elif "first-party-serialize" in ev_name and k == 9:
                gkey = (src[max(0, off - 8) : off], src[off + 4 : min(len(src), off + 12)])
                ser_got_ctx[gkey].add(dest)
            elif ev_name == "RE-001-node115-first-party-ws-thinlto-wave1-census" and k == 9:
                gkey = (src[max(0, off - 8) : off], src[off + 4 : min(len(src), off + 12)])
                ws_got_ctx[gkey].add(dest)
            elif ev_name in (
                "RE-001-node115-first-party-wave4-consolidation",
                "RE-001-node115-first-party-debug-wave1-census",
            ) and k == 9:
                gkey = (src[max(0, off - 12) : off], src[off + 4 : min(len(src), off + 12)])
                dbg_got_ctx[gkey].append(dest)

    serde_err_map: dict[tuple[str, str, int], int] = {}
    for (u_fmt, ri), cands in serde_err_candidates.items():
        by_kind: dict[str, set[int]] = defaultdict(set)
        for va in cands:
            ek = classify_serde_err_helper(blob, text, rodata, va)
            if ek:
                by_kind[ek].add(va)
        for ek, vas in by_kind.items():
            if len(vas) == 1:
                serde_err_map[(u_fmt, ek, ri)] = next(iter(vas))

    uniq_ser_got = {k: next(iter(v)) for k, v in ser_got_ctx.items() if len(v) == 1}
    uniq_ws_got = {k: next(iter(v)) for k, v in ws_got_ctx.items() if len(v) == 1}
    uniq_dbg_got = {k: v[0] for k, v in dbg_got_ctx.items() if len(v) >= 2 and len(set(v)) == 1}

    # Phase 2: Freeze predictions for every eligible `orderbook` window WITHOUT reading target `.text`
    raw_orderbook_windows: list[dict] = []
    for w in wins:
        if w["component"] != "orderbook" or w.get("dependency"):
            continue
        if w.get("comparison_mode", "offset-aligned") != "offset-aligned":
            continue
        cur = unwrap_original_census_window(w)
        ev_path = cur.get("evidence", "")  # an earliest candidate without its own evidence is no census window
        ev_name = ev_path.split("/")[-2] if "/" in ev_path else ""
        if ev_name in ELIGIBLE_CENSUS_NAMES:
            raw_orderbook_windows.append(cur)

    frozen_predictions: dict[str, dict[int, tuple[int, str]]] = {}

    for w in raw_orderbook_windows:
        s, e = w["start"], w["end"]
        rels = get_relocs(w)
        if not rels:
            continue
        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        src = src_b[so : so + (e - s)]

        doc = load_json_ev(w["relocations"]["path"])
        owner = doc
        for k in w["relocations"]["pointer"][:-1]:
            owner = owner[k]
        lbl = w["label"]
        ev_name = w["evidence"].split("/")[-2]
        ri = region_idx(s)
        preds: dict[int, tuple[int, str]] = {}

        if "expecting" in lbl and len(rels) == 1 and "(" in lbl and ") (0x" in lbl:
            inner = lbl.split("(", 1)[1].rsplit(") (0x", 1)[0]
            hits = find_expecting_literal(ro_bytes, ro_va0, inner)
            if len(hits) == 1:
                preds[0] = (hits[0], "rodata_expecting")

        if "expecting" not in lbl and (
            "serde" in ev_name
            or ev_name in (
                "RE-001-node115-first-party-byte-census",
                "RE-001-node115-first-party-debug-wave2-census",
            )
        ):
            sig = (
                w["source"]["body_sha256"],
                tuple((r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rels),
            )
            nv_peers = nv_by_tmpl.get(sig, [])
            if nv_peers:
                for idx, r in enumerate(rels):
                    if idx in preds:
                        continue
                    off = r["offset"]
                    dests: set[int] = set()
                    by_reg: dict[int, set[int]] = defaultdict(set)
                    for pw, _po in nv_peers:
                        ps, pe = pw["start"], pw["end"]
                        pb = blob[ps + tshift : pe + tshift]
                        d = ps + off + 4 + struct.unpack_from("<i", pb, off)[0]
                        dests.add(d)
                        by_reg[region_idx(ps)].add(d)
                    if len(dests) == 1:
                        preds[idx] = (next(iter(dests)), "peer_tmpl_global")
                    elif ri in by_reg and len(by_reg[ri]) == 1:
                        preds[idx] = (next(iter(by_reg[ri])), "peer_tmpl_region")

        is_serde_vis = ev_name in (
            "RE-001-node115-first-party-serde-thinlto-census",
            "RE-001-node115-first-party-serde-wave2-census",
            "RE-001-node115-first-party-serde-wave3-census",
            "RE-001-node115-first-party-serde-wave4-census",
            "RE-001-node115-first-party-debug-wave2-census",
        ) or (ev_name == "RE-001-node115-first-party-byte-census" and "expecting" not in lbl)

        if is_serde_vis:
            strs = owner.get("strings") if isinstance(owner, dict) else None
            err_kind: str | None = None
            if ev_name == "RE-001-node115-first-party-byte-census":
                for sub, (fl, ek) in KNOWN_ORDERBOOK_VISITOR_META.items():
                    if sub in w["id"]:
                        strs = fl
                        err_kind = ek
                        break
            elif ev_name == "RE-001-node115-first-party-debug-wave2-census":
                if "Field::visit_bytes" in lbl:
                    err_kind = "field"
                elif "Variant::visit_bytes" in lbl:
                    err_kind = "variant"
            elif ev_name in (
                "RE-001-node115-first-party-serde-thinlto-census",
                "RE-001-node115-first-party-serde-wave2-census",
                "RE-001-node115-first-party-serde-wave3-census",
            ):
                fkind = owner.get("family_kind", "") if isinstance(owner, dict) else ""
                if fkind == "enum":
                    err_kind = "variant"
                elif fkind == "struct":
                    err_kind = "field"

            if strs:
                for s_idx, s_val in resolve_simd16_visitor_slots(md, ro_bytes, ro_va0, src, rels, strs).items():
                    if s_idx not in preds:
                        preds[s_idx] = s_val

            method = owner.get("method", "") if isinstance(owner, dict) else ""
            is_vb = ("visit_bytes" in method) or ("visit_bytes" in lbl)

            for idx, r in enumerate(rels):
                if idx in preds:
                    continue
                off = r["offset"]
                role = classify_unlinked_slot(src, rels, idx)
                if role in ("got_sdallocx", "got_bcmp", "plt_unwind_resume") and len(role_witnesses.get(role, ())) == 1:
                    preds[idx] = (next(iter(role_witnesses[role])), f"nv_{role}")
                elif (
                    is_vb
                    and role == "got_call_other"
                    and idx + 1 < len(rels)
                    and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 2
                    and len(role_witnesses.get("got_from_utf8_lossy", ())) == 1
                ):
                    preds[idx] = (next(iter(role_witnesses["got_from_utf8_lossy"])), "nv_from_utf8_lossy")
                elif role == "pc32_jtable":
                    hits = find_jump_table(md, ro_arr, ro_va0, src, s, off)
                    if len(hits) == 1:
                        preds[idx] = (hits[0], "rodata_jtable")
                elif (
                    role == "pc32_data"
                    and strs
                    and idx + 1 < len(rels)
                    and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 4
                ):
                    tabs = find_slice_tables(str_entries, strs)
                    if len(tabs) == 1:
                        preds[idx] = (tabs[0], "dr_slice_table_uniq")
                    elif len(tabs) == 3:
                        preds[idx] = (tabs[ri], "dr_slice_table_reg3")
                elif (
                    role == "plt_call_other"
                    and err_kind
                    and idx >= 1
                    and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2
                ):
                    u_fmt = detect_serde_fmt_from_unlinked(src, rels, idx)
                    if u_fmt and (u_fmt, err_kind, ri) in serde_err_map:
                        preds[idx] = (serde_err_map[(u_fmt, err_kind, ri)], "nv_serde_err")

        if "first-party-serialize" in ev_name:
            auth_strs = owner.get("authenticated_strings", []) if isinstance(owner, dict) else []
            by_len: dict[int, list[str]] = defaultdict(list)
            for st in set(auth_strs):
                by_len[len(st.encode("utf-8"))].append(st)
            for idx, r in enumerate(rels):
                if idx in preds:
                    continue
                off = r["offset"]
                k = r.get("kind", r.get("type"))
                role = classify_unlinked_slot(src, rels, idx)
                if role == "pc32_jtable":
                    hits = find_jump_table(md, ro_arr, ro_va0, src, s, off)
                    if len(hits) == 1:
                        preds[idx] = (hits[0], "rodata_jtable")
                elif role == "pc32_data" and auth_strs:
                    ln = extract_lea_str_len(md, src, s, off)
                    if ln and len(by_len.get(ln, ())) == 1:
                        b = by_len[ln][0].encode("utf-8")
                        p = ro_bytes.find(b)
                        if p != -1 and ro_bytes.find(b, p + 1) == -1:
                            preds[idx] = (ro_va0 + p, "rodata_serialize_literal")
                elif k == 9:
                    gkey = (src[max(0, off - 8) : off], src[off + 4 : min(len(src), off + 12)])
                    if gkey in uniq_ser_got:
                        preds[idx] = (uniq_ser_got[gkey], "nv_serialize_got")
                elif role == "plt_unwind_resume" and len(role_witnesses.get("plt_unwind_resume", ())) == 1:
                    preds[idx] = (next(iter(role_witnesses["plt_unwind_resume"])), "nv_plt_unwind_resume")

        if ev_name == "RE-001-node115-first-party-ws-thinlto-wave1-census":
            for idx, r in enumerate(rels):
                if idx in preds:
                    continue
                off = r["offset"]
                if r.get("kind", r.get("type")) == 9:
                    gkey = (src[max(0, off - 8) : off], src[off + 4 : min(len(src), off + 12)])
                    if gkey in uniq_ws_got:
                        preds[idx] = (uniq_ws_got[gkey], "nv_ws_got")

        if ev_name in (
            "RE-001-node115-first-party-wave4-consolidation",
            "RE-001-node115-first-party-debug-wave1-census",
        ):
            for idx, r in enumerate(rels):
                if idx in preds:
                    continue
                off = r["offset"]
                if r.get("kind", r.get("type")) == 9:
                    gkey = (src[max(0, off - 12) : off], src[off + 4 : min(len(src), off + 12)])
                    if gkey in uniq_dbg_got:
                        preds[idx] = (uniq_dbg_got[gkey], "nv_debug_got")

        if "first-party-serialize" not in ev_name:
            for idx, r in enumerate(rels):
                if idx in preds:
                    continue
                role = classify_unlinked_slot(src, rels, idx)
                if role in ("got_sdallocx", "got_bcmp", "plt_unwind_resume") and len(role_witnesses.get(role, ())) == 1:
                    preds[idx] = (next(iter(role_witnesses[role])), f"nv_{role}")

        if preds:
            frozen_predictions[w["id"]] = preds

    # Phase 3: Evaluate frozen predictions against target `.text` & run negative controls
    placed_buf = bytearray()
    rejected_buf = bytearray()
    records: list[dict] = []
    delta_windows: list[dict] = []

    tot_proposed = 0
    tot_accepted = 0
    tot_rejected = 0
    tot_gain_bytes = 0
    tot_orig_raw = 0
    tot_new_raw = 0
    tot_upgraded_bytes = 0
    full_raw_count = 0
    full_raw_bytes = 0
    shift_tested = 0
    shift_failed = 0
    shift_changed_bytes = 0
    rule_counts: dict[str, int] = {}

    for w in raw_orderbook_windows:
        wid = w["id"]
        if wid not in frozen_predictions:
            continue
        s, e = w["start"], w["end"]
        n = e - s
        rels = get_relocs(w)
        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        unlinked = src_b[so : so + n]
        if sha256_bytes(unlinked) != w["source"]["body_sha256"]:
            raise ValueError(f"Unlinked digest mismatch for {wid}")
        tbytes = blob[s + tshift : e + tshift]
        if sha256_bytes(tbytes) != w["target_body_sha256"]:
            raise ValueError(f"Target digest mismatch for {wid}")

        preds = frozen_predictions[wid]
        placed = bytearray(unlinked)
        accepted_list: list[dict] = []
        rejected_list: list[dict] = []
        surviving: list[dict] = []

        for idx, r in enumerate(rels):
            off = r["offset"]
            if idx not in preds:
                surviving.append(r)
                continue
            tot_proposed += 1
            dest_va, rule = preds[idx]
            disp = dest_va - (s + off + 4)
            disp_bytes = struct.pack("<i", disp)
            if tbytes[off : off + 4] == disp_bytes:
                placed[off : off + 4] = disp_bytes
                tot_accepted += 1
                rule_counts[rule] = rule_counts.get(rule, 0) + 1
                accepted_list.append(
                    {
                        "reloc_index": idx,
                        "offset": off,
                        "kind": r.get("kind", r.get("type")),
                        "target_va": hex(dest_va),
                        "displacement": disp,
                        "rule": rule,
                    }
                )
            else:
                tot_rejected += 1
                surviving.append(r)
                rejected_list.append(
                    {
                        "reloc_index": idx,
                        "offset": off,
                        "kind": r.get("kind", r.get("type")),
                        "predicted_va": hex(dest_va),
                        "rule": rule,
                    }
                )

        if not accepted_list:
            rejected_buf.extend(unlinked)
            continue

        placed_bytes = bytes(placed)
        orig_cmp = bp.compare(tbytes, unlinked, rels)
        new_cmp = bp.compare(tbytes, placed_bytes, surviving)
        if not new_cmp["relocation_qualified"] or len(new_cmp["non_relocation_difference_offsets"]) != 0:
            raise ValueError(f"Placed window {wid} failed byte_progress.compare: {new_cmp}")

        for acc in accepted_list:
            shift_tested += 1
            bad = bytearray(placed_bytes)
            off = acc["offset"]
            bad_disp = acc["displacement"] + 8
            bad[off : off + 4] = struct.pack("<i", bad_disp)
            bcmp = bp.compare(tbytes, bytes(bad), surviving)
            if len(bcmp["non_relocation_difference_offsets"]) > 0:
                shift_failed += 1
            else:
                raise ValueError(f"+8-byte shift control did not fail on {wid} off={off}")
            shift_changed_bytes += sum(a != b for a, b in zip(placed_bytes, bad))

        surv_mask: set[int] = set()
        for sr in surviving:
            for j in range(sr["offset"], sr["offset"] + 4):
                surv_mask.add(j)
        flip_pos = next(i for i in range(n) if i not in surv_mask)
        flipped = bytearray(placed_bytes)
        flipped[flip_pos] ^= 0x01
        fcmp = bp.compare(tbytes, bytes(flipped), surviving)
        if len(fcmp["non_relocation_difference_offsets"]) == 0:
            raise ValueError(f"1-bit flip control did not fail on {wid}")

        reverted = bytearray(placed_bytes)
        for acc in accepted_list:
            off = acc["offset"]
            reverted[off : off + 4] = b"\x00\x00\x00\x00"
        if sha256_bytes(bytes(reverted)) != w["source"]["body_sha256"]:
            raise ValueError(f"Reversibility failed on {wid}")

        bin_off = len(placed_buf)
        placed_buf.extend(placed_bytes)

        tot_upgraded_bytes += n
        tot_orig_raw += orig_cmp["raw_equal_bytes"]
        tot_new_raw += new_cmp["raw_equal_bytes"]
        tot_gain_bytes += new_cmp["raw_equal_bytes"] - orig_cmp["raw_equal_bytes"]
        is_full_raw = len(surviving) == 0 and new_cmp["raw_equal_bytes"] == n
        if is_full_raw:
            full_raw_count += 1
            full_raw_bytes += n

        rec_idx = len(records)
        rec = {
            "id": wid,
            "label": w["label"],
            "start": s,
            "end": e,
            "size": n,
            "prior_evidence": w["evidence"],
            "placed_offset": bin_off,
            "placed_sha256": sha256_bytes(placed_bytes),
            "prior_body_sha256": w["source"]["body_sha256"],
            "target_body_sha256": w["target_body_sha256"],
            "prior_reloc_count": len(rels),
            "placed_reloc_count": len(accepted_list),
            "surviving_reloc_count": len(surviving),
            "prior_raw_equal_bytes": orig_cmp["raw_equal_bytes"],
            "placed_raw_equal_bytes": new_cmp["raw_equal_bytes"],
            "full_raw_equal": is_full_raw,
            "accepted": accepted_list,
            "rejected": rejected_list,
            "surviving_relocations": surviving,
        }
        records.append(rec)

        new_w = copy.deepcopy(w)
        new_w["prior_candidate"] = copy.deepcopy(w)
        new_w["evidence"] = f"{PACKET_REL}/comparison.json"
        new_w["source"] = {
            "path": f"{PACKET_REL}/placed.bin",
            "encoding": "binary",
            "offset": bin_off,
            "body_sha256": sha256_bytes(placed_bytes),
        }
        if surviving:
            new_w["relocations"] = {
                "path": f"{PACKET_REL}/comparison.json",
                "pointer": ["records", rec_idx, "surviving_relocations"],
            }
        else:
            new_w.pop("relocations", None)
        delta_windows.append(new_w)

    placed_final = bytes(placed_buf)
    rejected_final = bytes(rejected_buf)

    comparison = {
        "schema_version": 1,
        "work_item": "RE-006-i3915-orderbook-relocations-raw-equal",
        "issue": 3915,
        "component": "orderbook",
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size": TARGET_SIZE,
        },
        "environment": {
            "deterministic_schema": "no-host-runtime-version-fields",
            "arch": "x86_64",
        },
        "witness_summary": {
            "eligible_censuses": sorted(ELIGIBLE_CENSUS_NAMES),
            "non_orderbook_global_roles": {k: [hex(x) for x in sorted(v)] for k, v in sorted(role_witnesses.items())},
            "non_orderbook_serde_error_helpers": {
                f"{u_fmt}:{kind}:reg{reg}": hex(va) for (u_fmt, kind, reg), va in sorted(serde_err_map.items())
            },
            "non_orderbook_serialize_got_contexts": len(uniq_ser_got),
            "non_orderbook_ws_got_contexts": len(uniq_ws_got),
            "non_orderbook_debug_got_contexts": len(uniq_dbg_got),
        },
        "summary": {
            "total_eligible_orderbook_windows_scanned": len(raw_orderbook_windows),
            "upgraded_windows": len(records),
            "upgraded_bytes": tot_upgraded_bytes,
            "full_raw_equal_windows": full_raw_count,
            "full_raw_equal_bytes": full_raw_bytes,
            "proposed_relocations": tot_proposed,
            "accepted_relocations": tot_accepted,
            "rejected_relocations": tot_rejected,
            "prior_raw_equal_bytes": tot_orig_raw,
            "placed_raw_equal_bytes": tot_new_raw,
            "raw_equal_byte_gain": tot_gain_bytes,
            "placed_by_rule": dict(sorted(rule_counts.items())),
            "negative_controls": {
                "plus8_shift_tested": shift_tested,
                "plus8_shift_failed": shift_failed,
                "plus8_shift_changed_bytes": shift_changed_bytes,
                "one_bit_flip_tested": len(records),
                "one_bit_flip_failed": len(records),
                "reversibility_verified": len(records),
            },
        },
        "placed_bin_sha256": sha256_bytes(placed_final),
        "placed_bin_bytes": len(placed_final),
        "rejected_bin_sha256": sha256_bytes(rejected_final),
        "rejected_bin_bytes": len(rejected_final),
        "records": records,
    }

    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    delta = {
        "schema_version": 1,
        "issue": 3915,
        "packet": PACKET_REL,
        "target_sha256": TARGET_SHA256,
        "evidence_sha256": {
            f"{PACKET_REL}/comparison.json": sha256_bytes(comp_bytes),
            f"{PACKET_REL}/placed.bin": sha256_bytes(placed_final),
        },
        "windows": delta_windows,
    }
    return placed_final, rejected_final, comparison, delta


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write placed.bin, rejected.bin, comparison.json")
    ap.add_argument("--delta-out", type=Path, help="Write delta JSON")
    ap.add_argument("--check", action="store_true", help="Verify committed artifacts match deterministic rebuild")
    ap.add_argument("--registry", type=Path, default=REPO_ROOT / "research/byte-windows.json")
    args = ap.parse_args()

    placed, rejected, comp, delta = run_placement(REPO_ROOT, args.registry)
    comp_bytes = (json.dumps(comp, indent=2, sort_keys=True) + "\n").encode("utf-8")

    s = comp["summary"]
    print(
        f"RE-006-i3915-orderbook-relocations-raw-equal: upgraded={s['upgraded_windows']}/{s['total_eligible_orderbook_windows_scanned']} "
        f"full_raw={s['full_raw_equal_windows']} ({s['full_raw_equal_bytes']:,} B) "
        f"relocs={s['accepted_relocations']}/{s['proposed_relocations']} "
        f"(rejected={s['rejected_relocations']}) "
        f"raw_gain=+{s['raw_equal_byte_gain']:,} B"
    )

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)

    if args.delta_out:
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.check:
        for name, expected in (
            ("placed.bin", placed),
            ("rejected.bin", rejected),
        ):
            actual = (PACKET_DIR / name).read_bytes()
            if actual != expected:
                raise SystemExit(f"FAIL: {name} differs from deterministic rebuild")
        committed = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        for key in ("schema_version", "work_item", "issue", "component", "target", "environment", "summary", "placed_bin_sha256", "placed_bin_bytes", "rejected_bin_sha256", "rejected_bin_bytes", "records"):
            if committed.get(key) != comp.get(key):
                raise SystemExit(f"FAIL: comparison.json[{key!r}] differs from deterministic rebuild")
        print("CHECK PASS: all committed packet artifacts match deterministic rebuild.")


if __name__ == "__main__":
    main()
