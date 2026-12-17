#!/usr/bin/env python3
"""Zero-peeking relocation placement for node #115 `foundation` first-party windows (Refs #3906).

Independently resolves PC32 (`R_X86_64_PC32`) and GOTPCREL (`R_X86_64_GOTPCREL`)
displacements across existing first-party `foundation` byte-windows using strictly
independent ELF metadata and held-out `component != "foundation"` witnesses (never
reading target `foundation` `.text` displacements during Phase 1/2 prediction):

  1. `rodata_crate_tables`: Pure `.rodata` exact lookup for `Crate::Debug` (13 workspace
     crates from `src/node115-base/src/log_settings.rs`): unique 13-entry `u64` length
     table and unique 4-byte-aligned relative string offset table.
  2. `rodata_unique_str`: Unique `.rodata` string / contiguous field-name block matching
     (`count == 1` across all of `.rodata`), gated by exact unlinked `mov edx/ecx, <len>`
     or `cmovne` literal pair decoding (`PhraseCheckError`, `ZipInnerArgs`, `LogSettings`,
     `base::Time::fmt`, `TimeNDelta`, `LatencySummaryStats`, `LatencyStats`,
     `EmaTrackerPretty`, `EmaTrackerCompact`).
  3. `elf_short_string_self_got` & `elf_short_string_panic_loc`: Pure `.rela.dyn`
     `R_X86_64_RELATIVE` inversion for `short_string_pack_rec` self-recursion GOT slot
     and unique `.data.rel.ro` `core::panic::Location` records for
     `base/src/short_string.rs:52` (col 9 & col 28).
  4. `thinlto_ext_panic_got`: Independently published `RE-002-node115-thinlto-external-slots-link`
     GOT bindings (`panic_bounds_check`, `panic_const_mul_overflow`, `expect_failed`),
     gated by unlinked instruction shapes (`cmp`+`jae`, `shr 0x38`+`jne`, `lea`+`call`).
  5. `nv_debug_fmt_shared`: Strictly held-out `component != "foundation"` witnesses from
     `wave4-consolidation` and `debug-wave1-census` for `DebugStruct::field` GOT,
     `DebugStruct::finish` `" }"`/`"}"` literals, `DebugTuple` `"(("`/`"("`/`",\n"`/`")]"`
     literals, and `NaiveDateTime` Debug vtable.
  6. `nv_serialize_got`: Strictly held-out `component != "foundation"` witnesses from
     `serialize-wave2/3/4-census` for `serde_json` finish/write, `memcpy`, `panic`,
     `panic_const_add_overflow`, and `panic_const_sub_overflow` GOT slots, gated by
     unlinked instruction context.

Every predicted destination vector is frozen before reading target `foundation` `.text` bytes.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

import capstone  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-001-i3906-foundation-relocations"

ELIGIBLE_CENSUSES = {
    "RE-001-node115-first-party-wave4-consolidation",
    "RE-001-node115-first-party-wave5-consolidation",
    "RE-001-node115-first-party-debug-wave1-census",
    "RE-001-node115-first-party-serialize-wave2-census",
    "RE-001-node115-first-party-serialize-wave3-census",
    "RE-001-node115-first-party-serialize-wave4-census",
    "RE-012-node115-wave20-fp-base-node-forks-census",
}

# Published workspace crate variants from `src/node115-base/src/log_settings.rs`.
CRATE_VARIANTS = [
    "Base", "PeriBase", "Infra", "Live", "Nexus", "Trade", "Nn",
    "L1", "Node", "Peripheral", "NetUtils", "Db", "EvmRpc",
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_relocs(root: Path, cache: dict[str, object], rel_spec: dict) -> list[dict]:
    p = rel_spec["path"]
    if p not in cache:
        cache[p] = json.loads((root / p).read_text(encoding="utf-8"))
    obj = cache[p]
    for k in rel_spec["pointer"]:
        obj = obj[k]
    return list(obj)


def load_source_bytes(root: Path, bin_cache: dict[str, bytes], w: dict) -> bytes:
    src = w["source"]
    p = src["path"]
    if p not in bin_cache:
        if src.get("encoding") == "hex":
            bin_cache[p] = bytes.fromhex((root / p).read_text(encoding="utf-8"))
        else:
            bin_cache[p] = (root / p).read_bytes()
    raw = bin_cache[p]
    off = src.get("offset", 0)
    length = w["end"] - w["start"]
    return raw[off : off + length]


def parse_relative_table(blob: bytes, secs: dict[str, dict]) -> dict[int, int]:
    rela = secs[".rela.dyn"]
    rel_map: dict[int, int] = {}
    for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", blob, off)
        if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
            rel_map[r_offset] = r_addend
    return rel_map


def unique_rodata_va(ro_bytes: bytes, ro_addr: int, needle: bytes) -> int | None:
    pos = ro_bytes.find(needle)
    if pos < 0:
        return None
    if ro_bytes.find(needle, pos + 1) >= 0:
        return None
    return ro_addr + pos


def find_crate_tables(ro_bytes: bytes, ro_addr: int) -> tuple[int, int]:
    len_table = b"".join(struct.pack("<Q", len(s)) for s in CRATE_VARIANTS)
    len_va = unique_rodata_va(ro_bytes, ro_addr, len_table)
    if len_va is None:
        raise RuntimeError("Crate length table not uniquely found in .rodata")
    rel_hits = []
    n = len(CRATE_VARIANTS)
    enc = [s.encode("ascii") for s in CRATE_VARIANTS]
    for off in range(0, len(ro_bytes) - n * 4, 4):
        base_va = ro_addr + off
        ok = True
        for i, name in enumerate(enc):
            disp = struct.unpack_from("<i", ro_bytes, off + i * 4)[0]
            t_off = (base_va + disp) - ro_addr
            if t_off < 0 or t_off + len(name) > len(ro_bytes) or ro_bytes[t_off : t_off + len(name)] != name:
                ok = False
                break
        if ok:
            rel_hits.append(base_va)
    if len(rel_hits) != 1:
        raise RuntimeError(f"Expected 1 Crate rel-string table in .rodata, got {len(rel_hits)}")
    return len_va, rel_hits[0]


def find_short_string_locations(
    blob: bytes, secs: dict[str, dict], rel_map: dict[int, int]
) -> dict[tuple[int, int], int]:
    drel = secs[".data.rel.ro"]
    ro = secs[".rodata"]
    d_delta = drel["offset"] - drel["address"]
    ro_delta = ro["offset"] - ro["address"]
    out: dict[tuple[int, int], int] = {}
    for va in range(drel["address"], drel["address"] + drel["size"] - 24, 8):
        str_va = rel_map.get(va)
        if str_va is None or not (ro["address"] <= str_va < ro["address"] + ro["size"]):
            continue
        _, length, line, col = struct.unpack_from("<QQII", blob, va + d_delta)
        if length != len("base/src/short_string.rs"):
            continue
        s_off = str_va + ro_delta
        if blob[s_off : s_off + length] == b"base/src/short_string.rs":
            key = (line, col)
            if key in out:
                raise RuntimeError(f"Duplicate panic Location for short_string.rs:{line}:{col}")
            out[key] = va
    return out


def collect_held_out_witnesses(
    root: Path,
    blob: bytes,
    secs: dict[str, dict],
    windows: list[dict],
    rcache: dict[str, object],
    bcache: dict[str, bytes],
) -> dict[str, int]:
    """Collect shared GOT / std::fmt literal / vtable witnesses strictly from component != foundation."""
    text = secs[".text"]
    t_delta = text["offset"] - text["address"]
    ro = secs[".rodata"]
    ro_delta = ro["offset"] - ro["address"]
    drel = secs[".data.rel.ro"]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    debug_field_got: Counter[int] = Counter()
    debug_close_space: Counter[int] = Counter()
    debug_close_plain: Counter[int] = Counter()
    dbg_tuple_lits: dict[bytes, Counter[int]] = {
        b"((": Counter(),
        b"(": Counter(),
        b",\n": Counter(),
        b")]": Counter(),
    }
    dbg_tuple_vtable: Counter[int] = Counter()

    ser_finish_got: Counter[int] = Counter()
    ser_panic_got: Counter[int] = Counter()
    ser_memcpy_got: Counter[int] = Counter()
    ser_add_ovf_got: Counter[int] = Counter()
    ser_sub_ovf_got: Counter[int] = Counter()

    for w in windows:
        if w.get("component") == "foundation" or w.get("dependency") or not w.get("relocations"):
            continue
        sp = (w.get("source") or {}).get("path", "")
        is_w4 = "wave4-consolidation" in sp
        is_dbg1 = "debug-wave1-census" in sp
        is_ser = "serialize-wave" in sp
        if not (is_w4 or is_dbg1 or is_ser):
            continue
        rels = load_relocs(root, rcache, w["relocations"])
        src = load_source_bytes(root, bcache, w)
        tbytes = blob[w["start"] + t_delta : w["end"] + t_delta]
        insns = list(md.disasm(src, 0))
        by_off = {}
        for idx, ins in enumerate(insns):
            for r in rels:
                if ins.address <= r["offset"] < ins.address + ins.size:
                    by_off[r["offset"]] = (idx, ins)

        for r in rels:
            off, kind, add = r["offset"], r.get("kind"), r.get("addend", -4)
            dest = (w["start"] + off) + struct.unpack_from("<i", tbytes, off)[0] - add
            info = by_off.get(off)
            if not info:
                continue
            idx, ins = info

            if is_w4:
                if kind == 9 and ins.mnemonic == "mov" and "r15, qword ptr [rip]" in ins.op_str:
                    debug_field_got[dest] += 1
                elif kind == 2 and ro["address"] <= dest < ro["address"] + ro["size"]:
                    if ins.mnemonic == "lea" and idx + 1 < len(insns):
                        nxt = insns[idx + 1]
                        ro_off = dest + ro_delta
                        if nxt.mnemonic == "mov" and nxt.op_str == "edx, 2" and blob[ro_off : ro_off + 2] == b" }":
                            if idx >= 4 and "0x12" in insns[idx - 4].op_str:
                                debug_close_space[dest] += 1
                        elif nxt.mnemonic == "mov" and nxt.op_str == "edx, 1" and blob[ro_off : ro_off + 1] == b"}":
                            if idx >= 9 and "0x12" in insns[idx - 9].op_str:
                                debug_close_plain[dest] += 1

            if is_dbg1:
                if kind == 2 and ro["address"] <= dest < ro["address"] + ro["size"]:
                    ro_off = dest + ro_delta
                    for lit, cnt in dbg_tuple_lits.items():
                        if blob[ro_off : ro_off + len(lit)] == lit:
                            # Confirm exact length immediate on neighboring instruction
                            if idx + 1 < len(insns) and insns[idx + 1].mnemonic == "mov":
                                if f", {len(lit)}" in insns[idx + 1].op_str:
                                    cnt[dest] += 1
                                elif len(lit) == 2 and ", 1" in insns[idx + 1].op_str and lit == b"((":
                                    cnt[dest] += 1
                elif kind == 2 and drel["address"] <= dest < drel["address"] + drel["size"]:
                    if ins.mnemonic == "lea" and "rdx, [rip]" in ins.op_str and idx + 1 < len(insns):
                        if "r14" in insns[idx + 1].op_str or "rsi" in insns[idx + 1].op_str:
                            dbg_tuple_vtable[dest] += 1

            if is_ser and kind == 9:
                pre = src[max(0, off - 8) : off]
                post = src[off + 4 : min(len(src), off + 10)]
                if pre.endswith(b"\x31\xf6\x31\xd2\xff\x15"):
                    ser_finish_got[dest] += 1
                elif pre.endswith(b"\xbe\x28\x00\x00\x00\xff\x15"):
                    ser_panic_got[dest] += 1
                elif ins.mnemonic == "mov" and "rbp, qword ptr [rip]" in ins.op_str:
                    ser_memcpy_got[dest] += 1
                elif pre.endswith(b"\x8d\x3d\x00\x00\x00\x00\xff\x15"):
                    if post.startswith(b"\x48\x8d\x3d\x00"):
                        ser_add_ovf_got[dest] += 1
                    elif off + 4 == len(src):
                        # Last instruction in function is either sub_overflow (if preceded by another panic) or add_overflow
                        if any(
                            src[max(0, r2["offset"] - 8) : r2["offset"]].endswith(b"\x8d\x3d\x00\x00\x00\x00\xff\x15")
                            and r2["offset"] < off
                            for r2 in rels
                            if r2.get("kind") == 9
                        ):
                            ser_sub_ovf_got[dest] += 1
                        else:
                            ser_add_ovf_got[dest] += 1

    def pick_unique(name: str, cnt: Counter[int], min_votes: int = 5) -> int:
        if not cnt:
            raise RuntimeError(f"No held-out witness for {name}")
        top_va, top_n = cnt.most_common(1)[0]
        if len(cnt) > 1:
            second_n = cnt.most_common(2)[1][1]
            if top_n < 10 * second_n:
                raise RuntimeError(f"Ambiguous held-out witness for {name}: {cnt.most_common(3)}")
        if top_n < min_votes:
            raise RuntimeError(f"Insufficient held-out witnesses for {name}: {top_n}")
        return top_va

    witnesses = {
        "debug_field_got": pick_unique("debug_field_got", debug_field_got),
        "debug_close_space": pick_unique("debug_close_space", debug_close_space),
        "debug_close_plain": pick_unique("debug_close_plain", debug_close_plain),
        "ser_finish_got": pick_unique("ser_finish_got", ser_finish_got),
        "ser_panic_got": pick_unique("ser_panic_got", ser_panic_got),
        "ser_memcpy_got": pick_unique("ser_memcpy_got", ser_memcpy_got),
        "ser_add_ovf_got": pick_unique("ser_add_ovf_got", ser_add_ovf_got),
        "ser_sub_ovf_got": pick_unique("ser_sub_ovf_got", ser_sub_ovf_got),
    }
    return witnesses


def collect_dbg_tuple_witnesses(
    root: Path,
    blob: bytes,
    secs: dict[str, dict],
    windows: list[dict],
    rcache: dict[str, object],
    bcache: dict[str, bytes],
) -> dict[str, int]:
    """Collect DebugTuple literal & NaiveDateTime vtable witnesses strictly from non-foundation debug-wave1 windows."""
    text = secs[".text"]
    t_delta = text["offset"] - text["address"]
    ro = secs[".rodata"]
    ro_delta = ro["offset"] - ro["address"]
    drel = secs[".data.rel.ro"]

    # Non-foundation `debug-wave1` 293/296B tuple Debug::fmt windows share exact slot offsets relative to function end
    # (offsets from end: -211="((" , -156="(", -90=vtable, -45=",\n", -22=")]").
    role_counts: dict[str, Counter[int]] = {
        "tuple_open2": Counter(),
        "tuple_open1": Counter(),
        "tuple_comma_nl": Counter(),
        "tuple_close": Counter(),
        "naive_dt_vtable": Counter(),
    }
    for w in windows:
        if w.get("component") == "foundation" or w.get("dependency") or not w.get("relocations"):
            continue
        sp = (w.get("source") or {}).get("path", "")
        if "debug-wave1-census" not in sp:
            continue
        length = w["end"] - w["start"]
        if length not in (293, 296):
            continue
        rels = load_relocs(root, rcache, w["relocations"])
        if len(rels) != 8:
            continue
        tbytes = blob[w["start"] + t_delta : w["end"] + t_delta]
        # Verify unlinked shape has relocs at exact tail offsets (-211, -156, -90, -45, -22)
        tail_map = {length - r["offset"]: r for r in rels}
        if not ({211, 156, 90, 45, 22} <= set(tail_map)):
            continue
        for tail_off, role in (
            (211, "tuple_open2"),
            (156, "tuple_open1"),
            (90, "naive_dt_vtable"),
            (45, "tuple_comma_nl"),
            (22, "tuple_close"),
        ):
            r = tail_map[tail_off]
            dest = (w["start"] + r["offset"]) + struct.unpack_from("<i", tbytes, r["offset"])[0] - r.get("addend", -4)
            if role == "naive_dt_vtable":
                if drel["address"] <= dest < drel["address"] + drel["size"]:
                    role_counts[role][dest] += 1
            else:
                if ro["address"] <= dest < ro["address"] + ro["size"]:
                    role_counts[role][dest] += 1

    out: dict[str, int] = {}
    for role, cnt in role_counts.items():
        if not cnt or cnt.most_common(1)[0][1] < 5:
            raise RuntimeError(f"Insufficient non-foundation debug-wave1 witnesses for {role}: {cnt}")
        if len(cnt) > 1:
            raise RuntimeError(f"Non-unique debug-wave1 witness for {role}: {cnt}")
        out[role] = cnt.most_common(1)[0][0]
    return out


def run_placement(root: Path, registry_path: Path):
    blob = (root / TARGET_REL).read_bytes()
    if len(blob) != TARGET_SIZE or sha256_bytes(blob) != TARGET_SHA256:
        raise RuntimeError("Target binary digest/size mismatch")

    secs = {s["name"]: s for s in sections(blob)}
    text = secs[".text"]
    t_delta = text["offset"] - text["address"]
    ro = secs[".rodata"]
    ro_bytes = blob[ro["offset"] : ro["offset"] + ro["size"]]
    ro_addr = ro["address"]
    got = secs[".got"]

    rel_map = parse_relative_table(blob, secs)
    crate_len_va, crate_rel_va = find_crate_tables(ro_bytes, ro_addr)
    short_str_locs = find_short_string_locations(blob, secs, rel_map)

    # Load independently published external GOT bindings from RE-002-node115-thinlto-external-slots-link
    ext_bindings = json.loads(
        (root / "research/work-items/RE-002-node115-thinlto-external-slots-link/bindings.json").read_text(
            encoding="utf-8"
        )
    )
    ext_got_by_sym = {sym: va for k, sym, va in ext_bindings["bindings"] if k == 9}
    got_panic_bounds = ext_got_by_sym["_RNvNtCsgEmfK2I1SDS_4core9panicking18panic_bounds_check"]
    got_panic_mul = ext_got_by_sym["_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_mul_overflow"]
    got_expect_failed = ext_got_by_sym["_RNvNtCsgEmfK2I1SDS_4core6option13expect_failed"]
    got_panic_cleanup = ext_got_by_sym["_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup"]
    plt_unwind_resume = next(va for k, sym, va in ext_bindings["bindings"] if k == 4 and sym == "_Unwind_Resume")

    bw = json.loads(registry_path.read_text(encoding="utf-8"))
    windows = bw["windows"]
    rcache: dict[str, object] = {}
    bcache: dict[str, bytes] = {}

    # Phase 1: Collect strictly held-out non-foundation witnesses (NEVER touching component=="foundation" .text)
    wit = collect_held_out_witnesses(root, blob, secs, windows, rcache, bcache)
    dbg_wit = collect_dbg_tuple_witnesses(root, blob, secs, windows, rcache, bcache)

    # Precompute unique .rodata VAs (all verified count == 1 across entire .rodata)
    def req_unique(s: bytes) -> int:
        va = unique_rodata_va(ro_bytes, ro_addr, s)
        if va is None:
            raise RuntimeError(f"Expected unique .rodata literal {s!r}")
        return va

    ro_unique = {
        "ExpectedPhraseNotFound": req_unique(b"ExpectedPhraseNotFound"),
        "UnexpectedPhraseFound": req_unique(b"UnexpectedPhraseFound"),
        "ZipInnerArgs": req_unique(b"ZipInnerArgs"),
        "silent": req_unique(b"silent"),
        "remove_orig": req_unique(b"remove_orig"),
        "LogSettings": req_unique(b"LogSettings"),
        "levelerr_flnstdout_fln": req_unique(b"levelerr_flnstdout_fln"),
        "log_to_stdout": req_unique(b"log_to_stdout"),
        "n_overflow_files": req_unique(b"n_overflow_files"),
        "custom_dir": req_unique(b"custom_dir"),
        "Timedate": req_unique(b"Timedate"),
        "timemean": req_unique(b"timemean"),
        "ndelta": req_unique(b"ndelta"),
        "n_origmedian": req_unique(b"n_origmedian"),
        "p95maxstd_dev": req_unique(b"p95maxstd_dev"),
        "total_ntotal_meanwork_frac": req_unique(b"total_ntotal_meanwork_frac"),
        "n_buffer": req_unique(b"n_buffer"),
        "medp90p95maxstd_dev": req_unique(b"medp90p95maxstd_dev"),
        "std_devbucket_mean": req_unique(b"std_devbucket_mean"),
        "bucket_work_frac": req_unique(b"bucket_work_frac"),
        "bucket_n_orig": req_unique(b"bucket_n_orig"),
        "last_sample_time": req_unique(b"last_sample_time"),
    }

    # Select eligible foundation windows
    eligible_windows = [
        w
        for w in windows
        if w.get("component") == "foundation"
        and not w.get("dependency")
        and w.get("relocations")
        and (w.get("source") or {}).get("path", "").split("/")[2] in ELIGIBLE_CENSUSES
    ]
    eligible_windows.sort(key=lambda w: w["start"])

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    # Phase 2: Freeze ALL predictions strictly from unlinked source bytes + ELF metadata + held-out witnesses
    frozen_plans: list[tuple[dict, bytes, list[dict], dict[int, tuple[int, str]]]] = []

    for w in eligible_windows:
        src = load_source_bytes(root, bcache, w)
        rels = load_relocs(root, rcache, w["relocations"])
        wid = w["id"]
        lbl = w.get("label", "")
        sp = w["source"]["path"]
        length = w["end"] - w["start"]
        insns = list(md.disasm(src, 0))
        by_off = {}
        for idx, ins in enumerate(insns):
            for r in rels:
                if ins.address <= r["offset"] < ins.address + ins.size:
                    by_off[r["offset"]] = (idx, ins)

        preds: dict[int, tuple[int, str]] = {}

        # Rule 1: Crate::Debug (13 workspace crates)
        if wid == "node115-fp-w4-1534270" and len(rels) == 2:
            r0, r1 = rels[0], rels[1]
            i0 = by_off[r0["offset"]][1]
            i1 = by_off[r1["offset"]][1]
            if i0.mnemonic == "lea" and i1.mnemonic == "lea":
                preds[r0["offset"]] = (crate_len_va, "rodata_crate_tables")
                preds[r1["offset"]] = (crate_rel_va, "rodata_crate_tables")

        # Rule 2: PhraseCheckError::Debug (cmovne pair)
        elif wid == "node115-fp-w4-1544470" and len(rels) == 2:
            # Unlinked `mov edx, 0x16; sub rdx, rcx` -> rcx==0 len 22 ("ExpectedPhraseNotFound"), rcx==1 len 21 ("UnexpectedPhraseFound")
            # `lea rdi, [rip]` (cmovne when rcx != 0 -> UnexpectedPhraseFound), `lea rax, [rip]` (default rcx == 0 -> ExpectedPhraseNotFound)
            for r in rels:
                ins = by_off[r["offset"]][1]
                if ins.mnemonic == "lea" and ins.op_str.startswith("rdi,"):
                    preds[r["offset"]] = (ro_unique["UnexpectedPhraseFound"], "rodata_unique_str")
                elif ins.mnemonic == "lea" and ins.op_str.startswith("rax,"):
                    preds[r["offset"]] = (ro_unique["ExpectedPhraseNotFound"], "rodata_unique_str")

        # Rule 3: short_string_pack_rec (5/5 relocs -> 100% raw-equal!)
        elif wid == "node115-fp-w4-15472b0" and len(rels) == 5:
            # Self-recursion GOT slot via pure .rela.dyn inversion (unique .got slot pointing to w["start"])
            self_gots = [
                va
                for va, dst in rel_map.items()
                if got["address"] <= va < got["address"] + got["size"] and dst == w["start"]
            ]
            if len(self_gots) != 1:
                raise RuntimeError(f"Expected 1 .got slot for short_string_pack_rec, got {len(self_gots)}")
            for r in rels:
                off, kind = r["offset"], r["kind"]
                idx, ins = by_off[off]
                if kind == 9 and ins.mnemonic == "call":
                    # First GOT call (before ret at +56) is self recursion; second is panic_bounds_check; third is panic_const_mul_overflow
                    if off < 56:
                        preds[off] = (self_gots[0], "elf_short_string_self_got")
                    elif off + 4 == len(src):
                        preds[off] = (got_panic_mul, "thinlto_ext_panic_got")
                    else:
                        preds[off] = (got_panic_bounds, "thinlto_ext_panic_got")
                elif kind == 2 and ins.mnemonic == "lea":
                    if ins.op_str.startswith("rax,"):
                        preds[off] = (short_str_locs[(52, 9)], "elf_short_string_panic_loc")
                    elif ins.op_str.startswith("rdi,"):
                        preds[off] = (short_str_locs[(52, 28)], "elf_short_string_panic_loc")

        # Rule 4: wave4 DebugStruct::fmt windows
        elif "wave4-consolidation" in sp:
            # Shared held-out DebugStruct::field GOT + closing " }" / "}" literals
            for r in rels:
                off, kind = r["offset"], r["kind"]
                idx, ins = by_off[off]
                if kind == 9 and ins.mnemonic == "mov" and "r15, qword ptr [rip]" in ins.op_str:
                    preds[off] = (wit["debug_field_got"], "nv_debug_fmt_shared")
                elif kind == 2 and ins.mnemonic == "lea" and idx + 1 < len(insns):
                    nxt = insns[idx + 1]
                    if nxt.mnemonic == "mov" and nxt.op_str == "edx, 2" and idx >= 4 and "0x12" in insns[idx - 4].op_str:
                        preds[off] = (wit["debug_close_space"], "nv_debug_fmt_shared")
                    elif nxt.mnemonic == "mov" and nxt.op_str == "edx, 1" and idx >= 9 and "0x12" in insns[idx - 9].op_str:
                        preds[off] = (wit["debug_close_plain"], "nv_debug_fmt_shared")

            # Unique struct/field strings for ZipInnerArgs & LogSettings (gated by exact unlinked length imm)
            if "ZipInnerArgs" in lbl:
                ro_by_len = {
                    12: ro_unique["ZipInnerArgs"],
                    6: ro_unique["silent"],
                    11: ro_unique["remove_orig"],
                }
                for r in rels:
                    if r["offset"] in preds or r["kind"] != 2:
                        continue
                    idx, ins = by_off[r["offset"]]
                    if ins.mnemonic == "lea" and ins.op_str.startswith("rsi,"):
                        for look in range(idx + 1, min(len(insns), idx + 6)):
                            if insns[look].mnemonic == "mov" and insns[look].op_str.startswith("edx, "):
                                imm = int(insns[look].op_str.split(", ")[1], 0)
                                if imm in ro_by_len:
                                    preds[r["offset"]] = (ro_by_len[imm], "rodata_unique_str")
                                break

            elif "LogSettings" in lbl:
                # Field order from src/node115-base/src/log_settings.rs:
                # type name "LogSettings" (len 11), fields: level (5), err_fln (7), stdout_fln (10),
                # throttle (8 - skip count=2), log_to_stdout (13), n_overflow_files (16), custom_dir (10)
                rsi_leas = [
                    r["offset"]
                    for r in rels
                    if r["offset"] not in preds
                    and r["kind"] == 2
                    and by_off[r["offset"]][1].mnemonic == "lea"
                    and by_off[r["offset"]][1].op_str.startswith("rsi,")
                ]
                if len(rsi_leas) == 8:
                    preds[rsi_leas[0]] = (ro_unique["LogSettings"], "rodata_unique_str")
                    preds[rsi_leas[1]] = (ro_unique["levelerr_flnstdout_fln"], "rodata_unique_str")
                    preds[rsi_leas[2]] = (ro_unique["levelerr_flnstdout_fln"] + 5, "rodata_unique_str")
                    preds[rsi_leas[3]] = (ro_unique["levelerr_flnstdout_fln"] + 12, "rodata_unique_str")
                    # rsi_leas[4] ("throttle") has 2 copies in .rodata -> honestly skipped
                    preds[rsi_leas[5]] = (ro_unique["log_to_stdout"], "rodata_unique_str")
                    preds[rsi_leas[6]] = (ro_unique["n_overflow_files"], "rodata_unique_str")
                    preds[rsi_leas[7]] = (ro_unique["custom_dir"], "rodata_unique_str")

        # Rule 5: debug-wave1 base::Time::fmt (5 windows)
        elif "debug-wave1-census" in sp and length in (293, 296) and len(rels) == 8:
            tail_map = {length - r["offset"]: r for r in rels}
            if {258, 211, 156, 90, 45, 22} <= set(tail_map):
                preds[tail_map[258]["offset"]] = (ro_unique["Timedate"], "rodata_unique_str")
                preds[tail_map[211]["offset"]] = (dbg_wit["tuple_open2"], "nv_debug_fmt_shared")
                preds[tail_map[156]["offset"]] = (dbg_wit["tuple_open1"], "nv_debug_fmt_shared")
                preds[tail_map[90]["offset"]] = (dbg_wit["naive_dt_vtable"], "nv_debug_fmt_shared")
                preds[tail_map[45]["offset"]] = (dbg_wit["tuple_comma_nl"], "nv_debug_fmt_shared")
                preds[tail_map[22]["offset"]] = (dbg_wit["tuple_close"], "nv_debug_fmt_shared")

        # Rule 6: serialize-wave2/3/4 foundation windows
        elif "serialize-wave" in sp:
            # Held-out GOT witnesses
            got_rels = [r for r in rels if r.get("kind") == 9]
            for r in got_rels:
                off = r["offset"]
                ins = by_off[off][1]
                pre = src[max(0, off - 8) : off]
                post = src[off + 4 : min(len(src), off + 10)]
                if pre.endswith(b"\x31\xf6\x31\xd2\xff\x15"):
                    preds[off] = (wit["ser_finish_got"], "nv_serialize_got")
                elif pre.endswith(b"\xbe\x28\x00\x00\x00\xff\x15"):
                    preds[off] = (wit["ser_panic_got"], "nv_serialize_got")
                elif ins.mnemonic == "mov" and "rbp, qword ptr [rip]" in ins.op_str:
                    preds[off] = (wit["ser_memcpy_got"], "nv_serialize_got")
                elif pre.endswith(b"\x8d\x3d\x00\x00\x00\x00\xff\x15"):
                    if post.startswith(b"\x48\x8d\x3d\x00"):
                        preds[off] = (wit["ser_add_ovf_got"], "nv_serialize_got")
                    elif off + 4 == len(src):
                        if any(
                            src[max(0, r2["offset"] - 8) : r2["offset"]].endswith(b"\x8d\x3d\x00\x00\x00\x00\xff\x15")
                            and r2["offset"] < off
                            for r2 in got_rels
                        ):
                            preds[off] = (wit["ser_sub_ovf_got"], "nv_serialize_got")
                        else:
                            preds[off] = (wit["ser_add_ovf_got"], "nv_serialize_got")

            # Unique .rodata field names for TimeNDelta, LatencySummaryStats, LatencyStats, EmaTracker*
            pc32_rels = [r for r in rels if r.get("kind") == 2]
            if "TimeNDelta" in lbl and len(pc32_rels) == 3:
                preds[pc32_rels[0]["offset"]] = (ro_unique["timemean"], "rodata_unique_str")
                preds[pc32_rels[1]["offset"]] = (ro_unique["ndelta"], "rodata_unique_str")
                preds[pc32_rels[2]["offset"]] = (ro_unique["ndelta"] + 1, "rodata_unique_str")
            elif "LatencySummaryStats" in lbl and len(pc32_rels) >= 8:
                preds[pc32_rels[0]["offset"]] = (ro_unique["timemean"], "rodata_unique_str")
                preds[pc32_rels[1]["offset"]] = (ro_unique["ndelta"], "rodata_unique_str")
                preds[pc32_rels[2]["offset"]] = (ro_unique["n_origmedian"], "rodata_unique_str")
                preds[pc32_rels[3]["offset"]] = (ro_unique["n_origmedian"] + 6, "rodata_unique_str")
                preds[pc32_rels[4]["offset"]] = (ro_unique["timemean"] + 4, "rodata_unique_str")
                preds[pc32_rels[5]["offset"]] = (ro_unique["p95maxstd_dev"], "rodata_unique_str")
                preds[pc32_rels[6]["offset"]] = (ro_unique["p95maxstd_dev"] + 3, "rodata_unique_str")
                preds[pc32_rels[7]["offset"]] = (ro_unique["total_ntotal_meanwork_frac"] + 17, "rodata_unique_str")
            elif "LatencyStats" in lbl and len(pc32_rels) >= 15:
                preds[pc32_rels[0]["offset"]] = (ro_unique["timemean"], "rodata_unique_str")
                preds[pc32_rels[1]["offset"]] = (ro_unique["total_ntotal_meanwork_frac"], "rodata_unique_str")
                preds[pc32_rels[2]["offset"]] = (ro_unique["total_ntotal_meanwork_frac"] + 7, "rodata_unique_str")
                preds[pc32_rels[3]["offset"]] = (ro_unique["n_buffer"], "rodata_unique_str")
                preds[pc32_rels[4]["offset"]] = (ro_unique["total_ntotal_meanwork_frac"] + 17, "rodata_unique_str")
                preds[pc32_rels[5]["offset"]] = (ro_unique["timemean"] + 4, "rodata_unique_str")
                preds[pc32_rels[6]["offset"]] = (ro_unique["medp90p95maxstd_dev"], "rodata_unique_str")
                preds[pc32_rels[7]["offset"]] = (ro_unique["medp90p95maxstd_dev"] + 3, "rodata_unique_str")
                preds[pc32_rels[8]["offset"]] = (ro_unique["medp90p95maxstd_dev"] + 6, "rodata_unique_str")
                preds[pc32_rels[9]["offset"]] = (ro_unique["medp90p95maxstd_dev"] + 9, "rodata_unique_str")
                preds[pc32_rels[10]["offset"]] = (ro_unique["std_devbucket_mean"], "rodata_unique_str")
                preds[pc32_rels[11]["offset"]] = (ro_unique["std_devbucket_mean"] + 7, "rodata_unique_str")
                preds[pc32_rels[12]["offset"]] = (ro_unique["bucket_work_frac"], "rodata_unique_str")
                # pc32_rels[13] ("bucket_n") has 2 copies in .rodata -> honestly skipped
                preds[pc32_rels[14]["offset"]] = (ro_unique["bucket_n_orig"], "rodata_unique_str")
            elif ("EmaTrackerPretty" in lbl or "EmaTrackerCompact" in lbl) and len(pc32_rels) >= 5:
                # Field 3 is unique "last_sample_time" (len 16)
                preds[pc32_rels[3]["offset"]] = (ro_unique["last_sample_time"], "rodata_unique_str")

        # Rule 7: wave5 + wave20 L1Map expect_failed / panic_in_cleanup / _Unwind_Resume@PLT
        elif "wave5-consolidation" in sp or "wave20-fp-base-node-forks" in sp:
            for r in rels:
                off = r["offset"]
                idx, ins = by_off[off]
                if r.get("kind") == 9 and ins.mnemonic == "call" and "qword ptr [rip]" in ins.op_str:
                    # expect_failed is preceded by `mov esi, 0x14` (`be 14 00 00 00`); panic_in_cleanup follows `jmp` or `_Unwind_Resume`
                    if idx >= 1 and insns[idx - 1].mnemonic == "mov" and insns[idx - 1].op_str == "esi, 0x14":
                        preds[off] = (got_expect_failed, "thinlto_ext_panic_got")
                    elif idx >= 1 and insns[idx - 1].mnemonic in ("jmp", "call"):
                        preds[off] = (got_panic_cleanup, "thinlto_ext_panic_got")
                elif r.get("kind") == 4 and ins.mnemonic == "call":
                    # `_Unwind_Resume@PLT` is preceded by `mov rdi, rbx` and followed by `call [rip]` (panic_in_cleanup)
                    if idx >= 1 and insns[idx - 1].mnemonic == "mov" and insns[idx - 1].op_str == "rdi, rbx":
                        if idx + 1 < len(insns) and insns[idx + 1].mnemonic == "call" and "qword ptr [rip]" in insns[idx + 1].op_str:
                            preds[off] = (plt_unwind_resume, "thinlto_ext_unwind_plt")

        frozen_plans.append((w, src, rels, preds))

    # Phase 3: Evaluate frozen predictions against target foundation .text bytes + negative controls
    placed_buf = bytearray()
    rejected_buf = bytearray()
    records = []
    delta_windows = []
    rule_counts: Counter[str] = Counter()
    stats = Counter()

    for w, src, rels, preds in frozen_plans:
        if not preds:
            stats["skipped_windows"] += 1
            continue

        s_va, e_va = w["start"], w["end"]
        length = e_va - s_va
        tbytes = blob[s_va + t_delta : e_va + t_delta]

        # Apply frozen predictions to a copy of the unlinked compiler bytes
        placed = bytearray(src)
        surviving = []
        placed_detail = []
        mismatches = 0
        for r in rels:
            off, kind, add = r["offset"], r["kind"], r.get("addend", -4)
            if off in preds:
                dest, rule = preds[off]
                disp = dest + add - (s_va + off)
                placed[off : off + 4] = struct.pack("<i", disp)
                actual_disp = struct.unpack_from("<i", tbytes, off)[0]
                if disp != actual_disp:
                    mismatches += 1
                else:
                    rule_counts[rule] += 1
                placed_detail.append({"offset": off, "kind": kind, "addend": add, "destination": hex(dest), "rule": rule})
            else:
                surviving.append(r)

        stats["prediction_mismatches"] += mismatches
        placed_bytes = bytes(placed)

        # Verify comparison via byte_progress.compare
        cmp_after = bp.compare(tbytes, placed_bytes, surviving)
        if not cmp_after["relocation_qualified"]:
            raise RuntimeError(f"Window {w["id"]} failed relocation_qualified after placement: {cmp_after}")

        # Negative Control 1: Reversibility (zeroing placed dwords reproduces exact original compiler bytes)
        rev = bytearray(placed_bytes)
        for item in placed_detail:
            p = item["offset"]
            rev[p : p + 4] = b"\x00\x00\x00\x00"
        if bytes(rev) != src or sha256_bytes(bytes(rev)) != w["source"]["body_sha256"]:
            raise RuntimeError(f"Reversibility control failed for {w["id"]}")
        stats["ctrl_reversibility_ok"] += 1

        # Negative Control 2: +8-byte shift on every placed relocation must fail comparison
        for item in placed_detail:
            bad = bytearray(placed_bytes)
            p = item["offset"]
            bad_disp = struct.unpack_from("<i", bad, p)[0] + 8
            bad[p : p + 4] = struct.pack("<i", bad_disp)
            if bp.compare(tbytes, bytes(bad), surviving)["relocation_qualified"]:
                raise RuntimeError(f"+8B shift control unexpectedly passed for {w["id"]} @{p}")
            stats["ctrl_shift8_rejected"] += 1

        # Negative Control 3: 1-bit flip on first non-relocation byte must fail comparison
        rel_mask = set()
        for r in surviving:
            for j in range(r["offset"], r["offset"] + 4):
                rel_mask.add(j)
        flip_pos = next(i for i in range(length) if i not in rel_mask)
        rej = bytearray(placed_bytes)
        rej[flip_pos] ^= 1
        if bp.compare(tbytes, bytes(rej), surviving)["relocation_qualified"]:
            raise RuntimeError(f"1-bit flip control unexpectedly passed for {w["id"]} @{flip_pos}")
        stats["ctrl_bitflip_rejected"] += 1

        raw_before = sum(a == b for a, b in zip(src, tbytes))
        raw_after = sum(a == b for a, b in zip(placed_bytes, tbytes))
        stats["upgraded_windows"] += 1
        stats["upgraded_bytes"] += length
        stats["placed_relocs"] += len(placed_detail)
        stats["surviving_relocs"] += len(surviving)
        stats["raw_before"] += raw_before
        stats["raw_after"] += raw_after
        if not surviving:
            stats["newly_raw_equal_windows"] += 1
            stats["newly_raw_equal_bytes"] += length
        else:
            stats["partial_windows"] += 1

        p_off = len(placed_buf)
        placed_buf.extend(placed_bytes)
        r_off = len(rejected_buf)
        rejected_buf.extend(rej)

        rec_idx = len(records)
        records.append(
            {
                "id": w["id"],
                "label": w["label"],
                "start": s_va,
                "end": e_va,
                "bytes": length,
                "placed_offset": p_off,
                "rejected_offset": r_off,
                "target_body_sha256": w["target_body_sha256"],
                "source_body_sha256": sha256_bytes(placed_bytes),
                "prior_body_sha256": w["source"]["body_sha256"],
                "raw_equal_before": raw_before,
                "raw_equal_after": raw_after,
                "raw_equal": not surviving,
                "placed": placed_detail,
                "relocations": surviving,
            }
        )

        delta_windows.append(
            {
                "id": w["id"],
                "label": w["label"],
                "component": "foundation",
                "target": "node115",
                "start": s_va,
                "end": e_va,
                "target_body_sha256": w["target_body_sha256"],
                "source": {
                    "path": f"{PACKET_REL}/placed.bin",
                    "encoding": "binary",
                    "offset": p_off,
                    "body_sha256": sha256_bytes(placed_bytes),
                },
                "source_kind": w.get("source_kind", "first-party clean-room rebuild"),
                "boundary_basis": w["boundary_basis"],
                "evidence": f"{PACKET_REL}/comparison.json",
                "relocations": (
                    None
                    if not surviving
                    else {
                        "path": f"{PACKET_REL}/comparison.json",
                        "pointer": ["records", rec_idx, "relocations"],
                    }
                ),
                "prior_candidate": {
                    "source": w["source"],
                    "evidence": w["evidence"],
                    "relocations": w.get("relocations"),
                },
            }
        )

    placed_all = bytes(placed_buf)
    rejected_all = bytes(rejected_buf)
    comparison = {
        "schema_version": 1,
        "issue": 3906,
        "component": "foundation",
        "target": {
            "name": "node115",
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size": TARGET_SIZE,
        },
        "environment": {
            "capstone": getattr(capstone, "__version__", "unknown"),
        },
        "summary": {
            "eligible_windows": len(eligible_windows),
            "upgraded_windows": stats["upgraded_windows"],
            "skipped_windows": stats["skipped_windows"],
            "newly_raw_equal_windows": stats["newly_raw_equal_windows"],
            "newly_raw_equal_bytes": stats["newly_raw_equal_bytes"],
            "partial_windows": stats["partial_windows"],
            "upgraded_bytes": stats["upgraded_bytes"],
            "placed_relocations": stats["placed_relocs"],
            "surviving_relocations": stats["surviving_relocs"],
            "prediction_mismatches": stats["prediction_mismatches"],
            "raw_equal_bytes_before": stats["raw_before"],
            "raw_equal_bytes_after": stats["raw_after"],
            "raw_equal_gain_bytes": stats["raw_after"] - stats["raw_before"],
            "rule_counts": dict(sorted(rule_counts.items(), key=lambda x: (-x[1], x[0]))),
            "controls": {
                "reversibility_ok": stats["ctrl_reversibility_ok"],
                "shift8_rejected": stats["ctrl_shift8_rejected"],
                "bitflip_rejected": stats["ctrl_bitflip_rejected"],
            },
        },
        "records": records,
    }
    comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")
    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/placed.bin": sha256_bytes(placed_all),
            f"{PACKET_REL}/comparison.json": sha256_bytes(comp_bytes),
        },
        "windows": delta_windows,
    }
    return placed_all, rejected_all, comparison, delta


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="Write placed.bin, rejected.bin, comparison.json")
    ap.add_argument("--check", action="store_true", help="Verify against committed packet artifacts")
    ap.add_argument("--write-delta", type=Path, default=None, help="Write registry delta JSON")
    args = ap.parse_args()

    placed, rejected, comparison, delta = run_placement(REPO_ROOT, REPO_ROOT / "research" / "byte-windows.json")
    s = comparison["summary"]
    comp_bytes = (json.dumps(comparison, indent=2) + "\n").encode("utf-8")

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
    if args.write_delta:
        args.write_delta.parent.mkdir(parents=True, exist_ok=True)
        args.write_delta.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")
    if args.check:
        if s["prediction_mismatches"] != 0:
            raise ValueError(f"Non-zero prediction mismatches: {s["prediction_mismatches"]}")
        if (PACKET_DIR / "placed.bin").read_bytes() != placed:
            raise ValueError("placed.bin drift")
        if (PACKET_DIR / "rejected.bin").read_bytes() != rejected:
            raise ValueError("rejected.bin drift")
        if (PACKET_DIR / "comparison.json").read_bytes() != comp_bytes:
            raise ValueError("comparison.json drift")

    print(
        f"PASS: {s["upgraded_windows"]}/{s["eligible_windows"]} foundation windows upgraded "
        f"({s["upgraded_bytes"]} B; {s["newly_raw_equal_windows"]} newly 100% raw-equal / "
        f"{s["newly_raw_equal_bytes"]} B; {s["placed_relocations"]} relocs placed, "
        f"{s["surviving_relocations"]} surviving, {s["prediction_mismatches"]} mismatches, "
        f"+{s["raw_equal_gain_bytes"]} raw-equal B -> {s["raw_equal_bytes_after"]}/{s["upgraded_bytes"]} B; "
        f"controls: {s["controls"]["shift8_rejected"]} +8B shifts, "
        f"{s["controls"]["bitflip_rejected"]} 1-bit flips, "
        f"{s["controls"]["reversibility_ok"]} reversals)"
    )
    print("Rule breakdown:", s["rule_counts"])


if __name__ == "__main__":
    main()
