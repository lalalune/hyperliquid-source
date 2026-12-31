#!/usr/bin/env python3
"""Zero-peeking independent relocation placements across remaining masked node #115 first-party `evm` windows.

Strictly disjoint from Batch 1 (`RE-011-i3918-precompile-routing`, 4 new FDEs) and
Batch 2 (`RE-011-i3918-evm-relocations-raw-equal`, 84 existing `evm` windows: 75 `Visitor::expecting`,
8 `wave4` `HyperEvm::FieldVisitor`, 1 `scaled_precompile_selector`).

Zero circularity: every predicted target address is derived strictly from:
  1. Held-out non-`evm` (`component != "evm"`) witness windows from pinned historical censuses
     (`_rjem_sdallocx`, `bcmp`, `String::from_utf8_lossy`, `_Unwind_Resume@plt`,
     per-region `rmp_serde`/`serde_json` `unknown_field`/`unknown_variant` helpers disambiguated
     by each helper's own `.rodata` diagnostic string, and unique `Serialize`/`visit_seq` GOT contexts).
  2. ELF `.rodata` 4-byte-aligned PIC jump-table scans validated against Capstone-5.0.7 instruction
     boundaries of the unlinked compiler bytes only.
  3. ELF `.data.rel.ro` + `.rela.dyn` (`R_X86_64_RELATIVE`) `&[&str]` slice-table lookup from
     each visitor's recorded variant/field string list (unique 1-hit or 3-crate regional 1-per-band).
  4. Unique `.rodata` literal lookup for `Serialize` `authenticated_strings` paired with unlinked
     `lea` + immediate length instructions.

All predictions are frozen before any `evm` target `.text` bytes are inspected. Any unpredicted
or unverified slot retains its four unlinked zero bytes and original relocation mask.
"""

from __future__ import annotations

import argparse
import array
import copy
import hashlib
import json
import platform
import struct
import sys
from collections import defaultdict
from pathlib import Path

import capstone

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    _sys.path.insert(0, str(_root / "research/work-items/RE-001-node115-four-list-owner-moves"))
    from owner_moves import before  # the owners of the day these records were made
    _reg = _bp.load_registry(_root, reg_path)
    _reg["windows"] = before(_reg["windows"])
    return _reg


PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-011-i3918-evm-remaining-relocations"

# Pinned historical census packets (strictly excludes Batch 1 & Batch 2 packets and keeps
# witness/target sets invariant to unrelated swarm PRs).
ELIGIBLE_CENSUS_NAMES: frozenset[str] = frozenset(
    {
        "RE-001-node115-first-party-byte-census",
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
        "RE-001-node115-first-party-ws-thinlto-wave1-census",
    }
)

# Recorded schema string lists for byte-census and debug-wave2 EVM visitors
# (from src/node115-evm-tx-type-names, src/node115-evm-precompile-outcome-names,
# and RE-001-node115-first-party-debug-wave2-census/windows.json labels).
KNOWN_EVM_META: dict[str, tuple[list[str], str, str]] = {
    "node115-fp-evm-tx-type-rmp": (["Legacy", "Eip2930", "Eip1559", "Eip4844"], "variant", "rmp"),
    "node115-fp-evm-tx-type-json": (["Legacy", "Eip2930", "Eip1559", "Eip4844"], "variant", "json"),
    "node115-fp-evm-precompile-outcome-rmp": (
        ["Ok", "OutOfGas", "Error", "UnexpectedError"],
        "variant",
        "rmp",
    ),
    "node115-fp-dbg-w2-evm-2692850": (
        ["Ok", "OutOfGas", "Error", "UnexpectedError"],
        "variant",
        "rmp",
    ),
    "node115-fp-dbg-w2-evm-299d570": (["data"], "field", "json"),
    "node115-fp-dbg-w2-evm-299d610": (["data"], "field", "rmp"),
    "node115-fp-dbg-w2-evm-44456f0": (
        ["Legacy", "Eip2930", "Eip1559", "Eip4844"],
        "variant",
        "rmp",
    ),
    "node115-fp-dbg-w2-evm-4453d50": (["data"], "field", "json"),
    "node115-fp-dbg-w2-evm-4453df0": (["data"], "field", "rmp"),
    "node115-fp-dbg-w2-evm-4f08090": (["data"], "field", "rmp"),
    "node115-fp-dbg-w2-evm-5ae3e10": (
        ["Legacy", "Eip2930", "Eip1559", "Eip4844"],
        "variant",
        "rmp",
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
    rsec = secs[".rela.dyn"]
    for o in range(rsec["offset"], rsec["offset"] + rsec["size"], 24):
        ro, ri, ra = struct.unpack_from("<QQq", blob, o)
        if (ri & 0xFFFFFFFF) == 8:
            rela[ro] = ra
    return blob, secs, rela


def build_dr_str_index(
    blob: bytes, rodata: dict, dr: dict, rela: dict[int, int]
) -> dict[int, tuple[int, bytes]]:
    ro_va0, ro_sz, ro_off = rodata["address"], rodata["size"], rodata["offset"]
    dr_start, dr_end, dr_off = dr["address"], dr["address"] + dr["size"], dr["offset"]
    entries: dict[int, tuple[int, bytes]] = {}
    for va in range(dr_start, dr_end - 8, 8):
        if va in rela:
            ptr = rela[va]
            ln = struct.unpack_from("<Q", blob, dr_off + (va - dr_start) + 8)[0]
            if ro_va0 <= ptr and ptr + ln <= ro_va0 + ro_sz and 0 < ln <= 80:
                entries[va] = (ptr, blob[ro_off + ptr - ro_va0 : ro_off + ptr - ro_va0 + ln])
    return entries


def find_slice_tables(
    str_entries: dict[int, tuple[int, bytes]], str_list: list[str]
) -> list[int]:
    want = [s.encode("utf-8") for s in str_list]
    k = len(want)
    hits: list[int] = []
    for va, (_ptr, b) in str_entries.items():
        if b != want[0]:
            continue
        if all(str_entries.get(va + 16 * j, (None, None))[1] == want[j] for j in range(1, k)):
            hits.append(va)
    return sorted(hits)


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
                if 2 <= v <= 64:
                    return v
    return None


def classify_slot(src: bytes, rels: list[dict], idx: int) -> str:
    r = rels[idx]
    off = r["offset"]
    k = r.get("kind", r.get("type"))
    if k == 9:
        if off >= 4 and src[off - 4 : off] == b"\x31\xd2\xff\x15":
            return "got_sdallocx"
        if off >= 7 and src[off - 7 : off] == b"\x31\xd2\x48\x89\xc3\xff\x15":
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
        win = src[off + 4 : off + 24]
        if any(p in win for p in (b"\xff\xe0", b"\xff\xe1", b"\xff\xe2", b"\xff\xe6", b"\xff\xe7")):
            return "pc32_jtable"
        return "pc32_data"
    return "other"


def detect_serde_fmt(src: bytes, rels: list[dict], call_idx: int) -> str | None:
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
    return None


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
                    rodata["offset"] + tgt - rodata["address"] : rodata["offset"]
                    + tgt
                    - rodata["address"]
                    + 20
                ]
                if b"unknown field" in s:
                    found.add("field")
                if b"unknown variant" in s:
                    found.add("variant")
    return next(iter(found)) if len(found) == 1 else None


def unwrap_original_census_window(w: dict) -> dict:
    cur = w
    while "prior_candidate" in cur:
        cur = cur["prior_candidate"]
    return cur


def run_placement(root: Path, registry_path: Path) -> tuple[bytes, dict, dict, dict]:
    blob, secs, rela = parse_target(root)
    text, rodata, dr = secs[".text"], secs[".rodata"], secs[".data.rel.ro"]
    tshift = text["offset"] - text["address"]
    ro_bytes = blob[rodata["offset"] : rodata["offset"] + rodata["size"]]
    ro_va0 = rodata["address"]
    ro_arr = array.array("i")
    ro_arr.frombytes(ro_bytes[: (rodata["size"] // 4) * 4])

    str_entries = build_dr_str_index(blob, rodata, dr, rela)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    registry = _load_sharded_registry(REPO_ROOT, registry_path)
    pinned = registry["evidence_sha256"]
    wins = registry["windows"]

    jcache: dict[str, dict] = {}
    bcache: dict[str, bytes] = {}

    def load_j(p: str) -> dict:
        if p not in jcache:
            raw = (root / p).read_bytes()
            if p in pinned and sha256_bytes(raw) != pinned[p]:
                raise ValueError(f"Pinned JSON digest changed: {p}")
            jcache[p] = json.loads(raw)
        return jcache[p]

    def load_b(p: str) -> bytes:
        if p not in bcache:
            raw = (root / p).read_bytes()
            if p in pinned and sha256_bytes(raw) != pinned[p]:
                raise ValueError(f"Pinned binary digest changed: {p}")
            bcache[p] = raw
        return bcache[p]

    def get_rels(w: dict) -> list[dict]:
        r = w.get("relocations")
        if not r:
            return []
        v = load_j(r["path"])
        for k in r["pointer"]:
            v = v[k]
        return v if isinstance(v, list) else [v]

    # Phase 1: Collect strictly held-out non-`evm` witnesses from pinned historical censuses
    role_w: dict[str, set[int]] = defaultdict(set)
    serde_err: dict[tuple[str, int], set[int]] = defaultdict(set)
    ser_got_ctx: dict[tuple[bytes, bytes], set[int]] = defaultdict(set)
    wst_got_ctx: dict[tuple[bytes, bytes], set[int]] = defaultdict(set)

    for w in wins:
        if (
            w.get("component") == "evm"
            or w.get("comparison_mode", "offset-aligned") != "offset-aligned"
        ):
            continue
        orig = unwrap_original_census_window(w)
        ev = orig.get("evidence", "")
        ev_name = ev.split("/")[-2] if "/" in ev else ""
        if ev_name not in ELIGIBLE_CENSUS_NAMES:
            continue
        rels = get_rels(orig)
        if not rels or "source" not in orig or orig["source"].get("encoding") != "binary":
            continue
        s, e = w["start"], w["end"]
        src_b = load_b(orig["source"]["path"])
        so = orig["source"].get("offset", 0)
        src = src_b[so : so + (e - s)]
        tb = blob[s + tshift : e + tshift]
        ri = region_idx(s)

        if (
            ev_name
            in (
                "RE-001-node115-first-party-byte-census",
                "RE-001-node115-first-party-debug-wave2-census",
                "RE-001-node115-first-party-serde-thinlto-census",
                "RE-001-node115-first-party-serde-wave2-census",
                "RE-001-node115-first-party-serde-wave3-census",
                "RE-001-node115-first-party-serde-wave4-census",
            )
            and s >= 0x2000000
        ):
            # The witness can cite a separate report. The pointer belongs to the relocation file.
            doc = load_j(orig["relocations"]["path"])
            owner = doc
            for k in orig["relocations"]["pointer"][:-1]:
                owner = owner[k]
            method = owner.get("method", "") if isinstance(owner, dict) else ""
            lbl = orig.get("label", w["label"])
            is_vb = (
                "visit_bytes" in method
                or "visit_bytes" in lbl
                or (isinstance(owner, dict) and owner.get("kind") == "field_visitor_bytes")
            )
            for idx, r in enumerate(rels):
                off = r["offset"]
                dest = s + off + 4 + struct.unpack_from("<i", tb, off)[0]
                role = classify_slot(src, rels, idx)
                if role in ("got_sdallocx", "got_bcmp", "plt_unwind_resume"):
                    role_w[role].add(dest)
                elif (
                    is_vb
                    and role == "got_call_other"
                    and idx + 1 < len(rels)
                    and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 2
                ):
                    role_w["got_from_utf8_lossy"].add(dest)
                elif (
                    role == "plt_call_other"
                    and idx >= 1
                    and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2
                ):
                    u_fmt = detect_serde_fmt(src, rels, idx)
                    if u_fmt:
                        serde_err[(u_fmt, ri)].add(dest)

        if "first-party-serialize" in ev_name:
            for idx, r in enumerate(rels):
                off = r["offset"]
                if r.get("kind", r.get("type")) == 9:
                    dest = s + off + 4 + struct.unpack_from("<i", tb, off)[0]
                    ctx = (src[max(0, off - 8) : off], src[off + 4 : min(len(src), off + 12)])
                    ser_got_ctx[ctx].add(dest)

        if ev_name == "RE-001-node115-first-party-ws-thinlto-wave1-census":
            for idx, r in enumerate(rels):
                off = r["offset"]
                if r.get("kind", r.get("type")) == 9:
                    dest = s + off + 4 + struct.unpack_from("<i", tb, off)[0]
                    ctx = (src[max(0, off - 8) : off], src[off + 4 : min(len(src), off + 12)])
                    wst_got_ctx[ctx].add(dest)

    serde_resolved: dict[tuple[str, int, str], int] = {}
    for (fmt, ri), cands in sorted(serde_err.items()):
        by_kind: dict[str, set[int]] = defaultdict(set)
        for c in sorted(cands):
            ck = classify_serde_err_helper(blob, text, rodata, c)
            if ck:
                by_kind[ck].add(c)
        for ck, cs in by_kind.items():
            if len(cs) == 1:
                serde_resolved[(fmt, ri, ck)] = next(iter(cs))

    uniq_ser_got = {k: next(iter(v)) for k, v in ser_got_ctx.items() if len(v) == 1}
    uniq_wst_got = {k: next(iter(v)) for k, v in wst_got_ctx.items() if len(v) == 1}

    # Phase 2: Select strictly disjoint remaining non-expecting eligible `evm` windows
    # and FREEZE all predictions before touching ANY `evm` target `.text` bytes.
    target_windows: list[dict] = []
    for w in wins:
        if w.get("component") != "evm" or w.get("dependency"):
            continue
        # Replay against the same census as phase 1, including windows
        # subsequently linked by a different packet.
        cur = unwrap_original_census_window(w)
        ev = cur.get("evidence", "")
        ev_name = ev.split("/")[-2] if "/" in ev else ""
        if ev_name not in ELIGIBLE_CENSUS_NAMES:
            continue
        # Strictly disjoint from Batch 2 (`expecting`, `wave4`, `scaled-precompile-selector`)
        if "expecting" in cur.get("label", "") or "-exp-" in cur["id"]:
            continue
        if cur.get("relocations") is None:
            continue
        target_windows.append(cur)

    frozen_predictions: dict[str, dict[int, tuple[int, str]]] = {}

    for w in target_windows:
        s, e = w["start"], w["end"]
        rels = get_rels(w)
        src_b = load_b(w["source"]["path"])
        so = w["source"].get("offset", 0)
        src = src_b[so : so + (e - s)]
        ri = region_idx(s)
        ev = w["evidence"]
        ev_name = ev.split("/")[-2]

        # The witness can cite a separate report. The pointer belongs to the relocation file.
        doc = load_j(w["relocations"]["path"])
        owner = doc
        for k in w["relocations"]["pointer"][:-1]:
            owner = owner[k]

        v_strings: list[str] | None = None
        v_kind: str | None = None
        v_fmt_hint: str | None = None
        for pref, (sl, vk, vf) in KNOWN_EVM_META.items():
            if w["id"].startswith(pref):
                v_strings, v_kind, v_fmt_hint = sl, vk, vf
                break
        if v_strings is None and isinstance(owner, dict) and "strings" in owner:
            v_strings = owner["strings"]
            lbl = owner.get("label", w["label"])
            v_kind = "variant" if "enum" in lbl else ("field" if "struct" in lbl else None)

        slice_va: int | None = None
        slice_rule = ""
        if v_strings:
            st_hits = find_slice_tables(str_entries, v_strings)
            if len(st_hits) == 1:
                slice_va = st_hits[0]
                slice_rule = "dr_slice_unique"
            elif len(st_hits) == 3:
                slice_va = st_hits[ri]
                slice_rule = "dr_slice_3band"

        auth_strs = owner.get("authenticated_strings") if isinstance(owner, dict) else None
        unique_ro_by_len: dict[int, list[int]] = defaultdict(list)
        if auth_strs:
            for st in auth_strs:
                b = st.encode("utf-8")
                idx1 = ro_bytes.find(b)
                if idx1 != -1 and ro_bytes.find(b, idx1 + 1) == -1:
                    unique_ro_by_len[len(b)].append(ro_va0 + idx1)

        preds: dict[int, tuple[int, str]] = {}
        for idx, r in enumerate(rels):
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            role = classify_slot(src, rels, idx)
            if role == "plt_unwind_resume" and len(role_w[role]) == 1:
                preds[idx] = (next(iter(role_w[role])), "witness_unwind_resume_plt")
                continue
            if v_strings is not None:
                if role in ("got_sdallocx", "got_bcmp") and len(role_w[role]) == 1:
                    preds[idx] = (next(iter(role_w[role])), f"witness_{role}")
                    continue
                if (
                    role == "got_call_other"
                    and idx + 1 < len(rels)
                    and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 2
                    and len(role_w["got_from_utf8_lossy"]) == 1
                ):
                    preds[idx] = (
                        next(iter(role_w["got_from_utf8_lossy"])),
                        "witness_from_utf8_lossy",
                    )
                    continue
                if (
                    role == "plt_call_other"
                    and idx >= 1
                    and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2
                ):
                    u_fmt = detect_serde_fmt(src, rels, idx) or v_fmt_hint
                    if u_fmt and v_kind and (u_fmt, ri, v_kind) in serde_resolved:
                        preds[idx] = (
                            serde_resolved[(u_fmt, ri, v_kind)],
                            f"witness_serde_{u_fmt}_{v_kind}_r{ri}",
                        )
                        continue
                if role == "pc32_jtable":
                    jts = find_jump_table(md, ro_arr, ro_va0, src, s, off)
                    if len(jts) == 1:
                        preds[idx] = (jts[0], "rodata_pic_jump_table")
                        continue
                if role == "pc32_data" and slice_va is not None:
                    preds[idx] = (slice_va, slice_rule)
                    continue
            if "first-party-serialize" in ev_name:
                ctx = (src[max(0, off - 8) : off], src[off + 4 : min(len(src), off + 12)])
                if k == 9 and ctx in uniq_ser_got:
                    preds[idx] = (uniq_ser_got[ctx], "witness_ser_got_ctx")
                    continue
                if k == 2 and auth_strs:
                    ln = extract_lea_str_len(md, src, s, off)
                    if ln is not None and len(unique_ro_by_len.get(ln, ())) == 1:
                        preds[idx] = (unique_ro_by_len[ln][0], "rodata_auth_str_unique")
                        continue
            if ev_name == "RE-001-node115-first-party-ws-thinlto-wave1-census":
                ctx = (src[max(0, off - 8) : off], src[off + 4 : min(len(src), off + 12)])
                if k == 9 and ctx in uniq_wst_got:
                    preds[idx] = (uniq_wst_got[ctx], "witness_wst_got_ctx")
                    continue

        if preds:
            frozen_predictions[w["id"]] = preds

    # Phase 3: Apply frozen predictions, verify against target `.text`, run negative controls
    placed_buf = bytearray()
    records: list[dict] = []
    previous_map: dict[str, dict] = {}
    delta_windows: list[dict] = []

    tot_bytes = tot_rels_before = tot_placed = tot_surviving = 0
    tot_raw_before = tot_raw_after = 0
    full_raw_windows = 0
    full_raw_bytes = 0
    shift_8_rejected = 0
    jt_shift_4_rejected = 0
    bitflip_rejected = 0
    reversible_ok = 0
    rule_counts: dict[str, int] = defaultdict(int)

    for w in target_windows:
        wid = w["id"]
        if wid not in frozen_predictions:
            continue
        s, e = w["start"], w["end"]
        sz = e - s
        rels = get_rels(w)
        src_b = load_b(w["source"]["path"])
        so = w["source"].get("offset", 0)
        src = src_b[so : so + sz]
        tb = blob[s + tshift : e + tshift]

        before_cmp = bp.compare(src, tb, rels)
        if not before_cmp["relocation_qualified"]:
            raise AssertionError(f"Original window {wid} failed baseline compare")

        preds = frozen_predictions[wid]
        placed = bytearray(src)
        placed_entries: list[dict] = []
        surviving_rels: list[dict] = []

        for idx, r in enumerate(rels):
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            addend = r["addend"]
            if idx not in preds:
                surviving_rels.append(r)
                continue
            target_va, rule = preds[idx]
            disp = target_va + addend - (s + off)
            disp_bytes = struct.pack("<i", disp)
            if tb[off : off + 4] != disp_bytes:
                raise AssertionError(
                    f"Frozen prediction mismatch on {wid} off={hex(off)} rule={rule}: "
                    f"pred={hex(target_va)} disp={disp_bytes.hex()} tgt={tb[off:off+4].hex()}"
                )
            placed[off : off + 4] = disp_bytes
            rule_counts[rule] += 1
            placed_entries.append(
                {
                    "offset": off,
                    "kind": k,
                    "addend": addend,
                    "target_va": hex(target_va),
                    "rule": rule,
                }
            )

            # Negative control 1: +8 B target shift MUST fail comparison
            bad_shift = bytearray(placed)
            bad_shift[off : off + 4] = struct.pack("<i", disp + 8)
            bad_cmp = bp.compare(bytes(bad_shift), tb, surviving_rels)
            if bad_cmp["relocation_qualified"]:
                raise AssertionError(f"+8 shift unexpectedly accepted on {wid} off={hex(off)}")
            shift_8_rejected += 1

            # Negative control 2: +4 B jump-table shift MUST fail comparison
            if rule == "rodata_pic_jump_table":
                bad_jt = bytearray(placed)
                bad_jt[off : off + 4] = struct.pack("<i", disp + 4)
                if bp.compare(bytes(bad_jt), tb, surviving_rels)["relocation_qualified"]:
                    raise AssertionError(f"+4 JT shift unexpectedly accepted on {wid}")
                jt_shift_4_rejected += 1

        placed_bytes = bytes(placed)
        after_cmp = bp.compare(placed_bytes, tb, surviving_rels)
        if not after_cmp["relocation_qualified"]:
            raise AssertionError(f"Placed window {wid} failed verification")
        if not surviving_rels and not after_cmp["raw_equal"]:
            raise AssertionError(f"Expected 100% raw-equal window {wid}")

        # Negative control 3: 1-bit flip on first unmasked byte MUST fail
        masked_positions = set()
        for r in surviving_rels:
            for j in range(r["offset"], r["offset"] + r["width"]):
                masked_positions.add(j)
        flip_pos = next(i for i in range(sz) if i not in masked_positions)
        flipped = bytearray(placed_bytes)
        flipped[flip_pos] ^= 0x01
        if bp.compare(bytes(flipped), tb, surviving_rels)["relocation_qualified"]:
            raise AssertionError(f"1-bit flip unexpectedly accepted on {wid}")
        bitflip_rejected += 1

        # Reversibility check: zeroing all placed fields recovers exact original unlinked bytes
        reverted = bytearray(placed_bytes)
        for pe in placed_entries:
            reverted[pe["offset"] : pe["offset"] + 4] = b"\x00\x00\x00\x00"
        if bytes(reverted) != src:
            raise AssertionError(f"Reversibility failed for {wid}")
        reversible_ok += 1

        bin_off = len(placed_buf)
        placed_buf.extend(placed_bytes)

        rec_idx = len(records)
        rec = {
            "id": wid,
            "start": s,
            "end": e,
            "size": sz,
            "source_offset": bin_off,
            "source_body_sha256": sha256_bytes(placed_bytes),
            "original_sha256": sha256_bytes(src),
            "raw_equal_before": before_cmp["raw_equal_bytes"],
            "raw_equal_after": after_cmp["raw_equal_bytes"],
            "raw_equal_gain": after_cmp["raw_equal_bytes"] - before_cmp["raw_equal_bytes"],
            "relocations_before": len(rels),
            "relocations_placed": len(placed_entries),
            "relocations_surviving": len(surviving_rels),
            "full_raw_equal": len(surviving_rels) == 0,
            "placed": placed_entries,
            "relocations": surviving_rels,
        }
        records.append(rec)
        previous_map[wid] = copy.deepcopy(w)

        tot_bytes += sz
        tot_rels_before += len(rels)
        tot_placed += len(placed_entries)
        tot_surviving += len(surviving_rels)
        tot_raw_before += before_cmp["raw_equal_bytes"]
        tot_raw_after += after_cmp["raw_equal_bytes"]
        if not surviving_rels:
            full_raw_windows += 1
            full_raw_bytes += sz

        new_w = copy.deepcopy(w)
        new_w["prior_candidate"] = copy.deepcopy(w)
        new_w["evidence"] = f"{PACKET_REL}/comparison.json"
        new_w["source"] = {
            "path": f"{PACKET_REL}/placed.bin",
            "encoding": "binary",
            "offset": bin_off,
            "length": sz,
            "body_sha256": rec["source_body_sha256"],
        }
        if surviving_rels:
            new_w["relocations"] = {
                "path": f"{PACKET_REL}/comparison.json",
                "pointer": ["records", rec_idx, "relocations"],
            }
        else:
            new_w["relocations"] = None
        delta_windows.append(new_w)

    placed_bin = bytes(placed_buf)
    comparison = {
        "schema_version": 1,
        "packet": PACKET_REL,
        "target_binary": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "target_size": TARGET_SIZE,
        "tool_versions": {
            "capstone": ".".join(str(x) for x in capstone.cs_version()),
        },
        "witness_bindings": {
            "roles": {k: [hex(x) for x in sorted(v)] for k, v in sorted(role_w.items())},
            "serde_err_helpers": {
                f"{fmt}_r{ri}_{ck}": hex(va) for (fmt, ri, ck), va in sorted(serde_resolved.items())
            },
            "unique_serialize_got_contexts": len(uniq_ser_got),
            "unique_ws_got_contexts": len(uniq_wst_got),
        },
        "summary": {
            "eligible_windows_scanned": len(target_windows),
            "windows_upgraded": len(records),
            "total_bytes": tot_bytes,
            "relocations_before": tot_rels_before,
            "relocations_placed": tot_placed,
            "relocations_surviving": tot_surviving,
            "raw_equal_bytes_before": tot_raw_before,
            "raw_equal_bytes_after": tot_raw_after,
            "raw_equal_gain_bytes": tot_raw_after - tot_raw_before,
            "newly_full_raw_equal_windows": full_raw_windows,
            "newly_full_raw_equal_bytes": full_raw_bytes,
            "placed_bin_sha256": sha256_bytes(placed_bin),
            "rule_counts": dict(sorted(rule_counts.items())),
            "negative_controls": {
                "shift_8_rejected": shift_8_rejected,
                "jt_shift_4_rejected": jt_shift_4_rejected,
                "bitflip_rejected": bitflip_rejected,
                "reversible_verified": reversible_ok,
            },
        },
        "records": records,
    }
    previous_doc = {
        "schema_version": 1,
        "target_sha256": TARGET_SHA256,
        "windows": previous_map,
    }
    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/comparison.json": sha256_bytes(
                (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
            ),
            f"{PACKET_REL}/placed.bin": sha256_bytes(placed_bin),
        },
        "windows": delta_windows,
    }
    return placed_bin, comparison, previous_doc, delta


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--delta-out", type=Path, default=None)
    ap.add_argument(
        "--registry",
        type=Path,
        default=REPO_ROOT / "research" / "byte-windows.json",
    )
    args = ap.parse_args()

    placed_bin, comparison, previous_doc, delta = run_placement(REPO_ROOT, args.registry)
    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    prev_bytes = (json.dumps(previous_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    s = comparison["summary"]

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed_bin)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
        (PACKET_DIR / "previous.json").write_bytes(prev_bytes)
        print(
            f"WROTE {s['windows_upgraded']} upgraded evm windows "
            f"({s['newly_full_raw_equal_windows']} newly 100% raw-equal, {s['newly_full_raw_equal_bytes']} B; "
            f"{s['relocations_placed']}/{s['relocations_before']} relocs placed, "
            f"+{s['raw_equal_gain_bytes']} raw-equal B)"
        )

    if args.delta_out is not None:
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"WROTE delta: {args.delta_out}")

    if args.check:
        if (PACKET_DIR / "placed.bin").read_bytes() != placed_bin:
            raise AssertionError("placed.bin mismatch against deterministic rebuild")
        if (PACKET_DIR / "comparison.json").read_bytes() != comp_bytes:
            raise AssertionError("comparison.json mismatch against deterministic rebuild")
        if (PACKET_DIR / "previous.json").read_bytes() != prev_bytes:
            raise AssertionError("previous.json mismatch against deterministic rebuild")
        nc = s["negative_controls"]
        print(
            f"CHECK PASS: {s['windows_upgraded']} windows upgraded, "
            f"{s['newly_full_raw_equal_windows']} newly 100% raw-equal ({s['newly_full_raw_equal_bytes']} B), "
            f"{s['relocations_placed']}/{s['relocations_before']} relocs placed, "
            f"+{s['raw_equal_gain_bytes']} raw-equal B, "
            f"controls(shift8={nc['shift_8_rejected']}, jt4={nc['jt_shift_4_rejected']}, "
            f"bitflip={nc['bitflip_rejected']}, rev={nc['reversible_verified']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
