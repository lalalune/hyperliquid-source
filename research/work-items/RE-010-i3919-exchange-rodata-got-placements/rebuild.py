#!/usr/bin/env python3
"""RE-010 (#3919): Independently derive and place unique .rodata and .rela.dyn GOT
references across 135 first-party node #115 `exchange` windows.

No target displacement is ever read as an oracle. Every placed address is derived
solely from:
1. Unique `.rela.dyn` R_X86_64_RELATIVE / R_X86_64_GLOB_DAT slots (`__udivti3` ->
   `0x63efec0`, `report` -> `0x4524e40`, `memcmp@GLIBC_2.2.5`),
2. Unique `.rodata` matches of compiler-emitted `.rodata.cst16` float constants
   (`LCPI0`, `LCPI1`), and
3. Unique `.rodata` matches of `Visitor::expecting` UTF-8 literals (excluding
   Serde's `visit_seq` `" with "` suffix).

All non-unique or unclosed references (e.g., 13-hit `1e14_f64`, source `Location`
structs, and BTreeMap insertion helpers) are left unplaced with zero bytes altered.
"""

from __future__ import annotations

import argparse
import copy
import glob
import json
import os
import platform
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BINARY_PATH = ROOT / "artifacts" / "node" / "115" / "hl-node"
REGISTRY_PATH = ROOT / "research" / "byte-windows.json"
COMPONENTS_PATH = ROOT / "research" / "components.json"

sys.path[:0] = [
    str(ROOT / "tools"),
    str(ROOT / "research" / "work-items" / "RE-002-node115-std-census"),
    str(ROOT / "research" / "work-items" / "RE-001-node115-foundation-utc-time"),
]
import byte_progress as bp  # noqa: E402
from census import ar_members, object_functions  # noqa: E402
from compare import object_operands  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032

UDIVTI3_VA = 0x63EFEC0
REPORT_VA = 0x4524E40

BUSINESS_IDS = (
    "node115-fp-exchange-utilization-369ff10",
    "node115-fp-exchange-equity-36a0040",
    "node115-fp-w4-36a08b0",
    "node115-fp-w4-36a09f0",
    "node115-fp-exchange-yearly-bps-36a0b30",
    "node115-fp-exchange-yearly-f64-36a0d80",
    "node115-fp-exchange-outcome-conversion-2c26590",
    "node115-fp-exchange-outcome-conversion-2c267b0",
    "node115-fp-exchange-outcome-conversion-2c269b0",
    "node115-fp-exchange-outcome-conversion-555d0a0",
    "node115-fp-exchange-outcome-conversion-555d150",
)


def load_elf() -> tuple[bytes, dict[str, dict]]:
    blob = BINARY_PATH.read_bytes()
    bp.require(len(blob) == TARGET_SIZE and bp.digest(blob) == TARGET_SHA256,
               "Target hl-node #115 digest mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    return blob, secs


def read_text_window(blob: bytes, text_sec: dict, start: int, end: int) -> bytes:
    bp.require(text_sec["address"] <= start < end <= text_sec["address"] + text_sec["size"],
               "Window outside .text")
    off = text_sec["offset"] + (start - text_sec["address"])
    return blob[off : off + (end - start)]


def read_source_body(window: dict) -> bytes:
    src = window["source"]
    raw = (ROOT / src["path"]).read_bytes()
    if src["encoding"] == "hex":
        raw = bytes.fromhex(raw.decode("ascii"))
    offset = src.get("offset", 0)
    length = src.get("length", window["end"] - window["start"])
    body = raw[offset : offset + length]
    bp.require(bp.digest(body) == src["body_sha256"],
               f"Archived source body digest mismatch for {window['id']}")
    return body


def read_relocations(window: dict, ev_cache: dict[str, object]) -> list[dict]:
    ref = window.get("relocations")
    if not ref:
        return []
    path = ref["path"]
    if path not in ev_cache:
        ev_cache[path] = json.loads((ROOT / path).read_text(encoding="utf-8"))
    val = ev_cache[path]
    for key in ref["pointer"]:
        val = val[key]
    return val if isinstance(val, list) else [val]


def parse_rela_dyn_unique_slots(blob: bytes, secs: dict[str, dict]) -> dict[str, dict]:
    """Independently derive unique GOT slots from .rela.dyn + .dynsym + .dynstr."""
    rela = secs[".rela.dyn"]
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]
    dynstr_bytes = blob[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]

    def sym_name(sym_idx: int) -> str:
        st_name = struct.unpack_from("<I", blob, dynsym["offset"] + sym_idx * 24)[0]
        end = dynstr_bytes.find(b"\x00", st_name)
        return dynstr_bytes[st_name:end].decode("ascii", errors="replace")

    got = secs[".got"]
    rel_by_addend: dict[int, list[int]] = {}
    glob_dat_by_sym: dict[str, list[int]] = {}
    for i in range(0, rela["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", blob, rela["offset"] + i)
        r_type = r_info & 0xFFFFFFFF
        r_sym = r_info >> 32
        # A RELATIVE addend naming a callee also occurs in vtables, .init_array
        # and other function-pointer slots; only a slot inside .got is a GOT slot.
        if r_type == 8 and got["address"] <= r_off < got["address"] + got["size"]:
            rel_by_addend.setdefault(r_add, []).append(r_off)
        elif r_type == 6:  # R_X86_64_GLOB_DAT
            glob_dat_by_sym.setdefault(sym_name(r_sym), []).append(r_off)

    udiv_slots = rel_by_addend.get(UDIVTI3_VA, [])
    bp.require(len(udiv_slots) == 1, f"Expected unique __udivti3 slot, got {udiv_slots}")
    report_slots = rel_by_addend.get(REPORT_VA, [])
    bp.require(len(report_slots) == 1, f"Expected unique report slot, got {report_slots}")
    memcmp_slots = glob_dat_by_sym.get("memcmp", [])
    bp.require(len(memcmp_slots) == 1, f"Expected unique memcmp GLOB_DAT slot, got {memcmp_slots}")

    return {
        "__udivti3": {
            "slot_va": udiv_slots[0],
            "callee_va": UDIVTI3_VA,
            "derivation": "unique R_X86_64_RELATIVE in .rela.dyn targeting verified compiler-builtins __udivti3 (0x63efec0)",
        },
        "report": {
            "slot_va": report_slots[0],
            "callee_va": REPORT_VA,
            "derivation": "unique R_X86_64_RELATIVE in .rela.dyn targeting diagnostic reporter (0x4524e40)",
        },
        "memcmp": {
            "slot_va": memcmp_slots[0],
            "callee_va": None,
            "derivation": "unique R_X86_64_GLOB_DAT in .rela.dyn bound to dynamic symbol memcmp",
        },
    }


def find_unique_rodata_bytes(ro_bytes: bytes, ro_va: int, needle: bytes) -> list[int]:
    hits = []
    idx = 0
    while True:
        pos = ro_bytes.find(needle, idx)
        if pos == -1:
            break
        hits.append(ro_va + pos)
        idx = pos + 1
    return hits


def find_unique_expecting_rodata(ro_bytes: bytes, ro_va: int, anchor: str) -> list[int]:
    """Find all occurrences of a Serde Visitor::expecting literal in .rodata,
    excluding Serde's visit_seq invalid_length suffix (`" with "`)."""
    needle = anchor.encode("utf-8")
    hits = []
    idx = 0
    while True:
        pos = ro_bytes.find(needle, idx)
        if pos == -1:
            break
        after = ro_bytes[pos + len(needle) : pos + len(needle) + 6]
        if not after.startswith(b" with "):
            hits.append(ro_va + pos)
        idx = pos + 1
    return hits


def rebuild_sources_once(work_dir: Path, exchange_target_dir: Path) -> dict[str, tuple[bytes, list]]:
    """Rebuild all 5 clean-room Rust sources fresh with rustc +1.95.0 --offline
    and return {window_id: (raw_compiler_body, object_operands_list)}."""
    work_dir.mkdir(parents=True, exist_ok=True)
    rebuilt: dict[str, tuple[bytes, list]] = {}

    # 1. RE-001-node115-first-party-debug-wave1-census/main.rs (pure std, ThinLTO)
    dbg_dir = work_dir / "dbg_w1"
    dbg_dir.mkdir(parents=True, exist_ok=True)
    dbg_src = ROOT / "research" / "work-items" / "RE-001-node115-first-party-debug-wave1-census" / "main.rs"
    subprocess.run(
        [
            "rustc", "+1.95.0", "--edition=2021", "--crate-name", "fp_debug_w1",
            "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin", "-C", "save-temps",
            str(dbg_src), "-o", str(dbg_dir / "fp_debug_w1"),
        ],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    dbg_objs = sorted(glob.glob(str(dbg_dir / "fp_debug_w1.fp_debug_w1.*.rcgu.o")))
    bp.require(bool(dbg_objs), "No post-ThinLTO object for fp_debug_w1")
    dbg_by_sym: dict[str, tuple[bytes, list]] = {}
    for op in dbg_objs:
        obj = Path(op).read_bytes()
        for syms, body, rels in object_functions(obj):
            sym = syms[0]
            ops = object_operands(obj, sym)
            bp.require(len(ops) == len(rels), "Relocation mismatch in fp_debug_w1")
            dbg_by_sym[f".text.{sym}"] = (body, ops)
    rebuilt["__dbg_by_sym__"] = dbg_by_sym  # type: ignore[assignment]

    # 2. RE-007-node115-stream-e2-logic-byte-matches/lib.rs (pure std, rlib) -> 0x36a08b0 & 0x36a09f0
    e2_obj_path = work_dir / "w4_rlib_0.o"
    e2_src = ROOT / "research" / "work-items" / "RE-007-node115-stream-e2-logic-byte-matches" / "lib.rs"
    subprocess.run(
        [
            "rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib",
            "--crate-name", "w4_rlib_0",
            "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "codegen-units=1",
            "--emit=obj", str(e2_src), "-o", str(e2_obj_path),
        ],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    e2_obj = e2_obj_path.read_bytes()
    for syms, body, rels in object_functions(e2_obj):
        sym = syms[0]
        if "exchange_bole_reserve_utilization_bps" in sym:
            ops = object_operands(e2_obj, sym)
            bp.require(len(ops) == len(rels), "Reloc count mismatch for 0x36a08b0")
            rebuilt["node115-fp-w4-36a08b0"] = (body, ops)
        elif "exchange_bole_reserve_utilization_f64" in sym:
            ops = object_operands(e2_obj, sym)
            bp.require(len(ops) == len(rels), "Reloc count mismatch for 0x36a09f0")
            rebuilt["node115-fp-w4-36a09f0"] = (body, ops)

    # 3. src/exchange release rlib (cargo +1.95.0 --offline --locked) -> 0x36a0b30 & 0x36a0d80
    subprocess.run(
        [
            "cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
            "--manifest-path", str(ROOT / "src" / "exchange" / "Cargo.toml"),
            "--target-dir", str(exchange_target_dir), "-j", "3",
        ],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    lib_dir = exchange_target_dir / "release"
    ex_rlib = lib_dir / "libexchange.rlib"
    for member_name, obj in ar_members(ex_rlib.read_bytes()):
        if not member_name.endswith(".o"):
            continue
        for syms, body, rels in object_functions(obj):
            for wid, method in (
                ("node115-fp-exchange-yearly-bps-36a0b30", "yearly_borrow_rate_bps"),
                ("node115-fp-exchange-yearly-f64-36a0d80", "yearly_borrow_rate_f64"),
            ):
                marker = f"13ReserveRecord{len(method)}{method}17h"
                hits = [s for s in syms if marker in s]
                if hits:
                    ops = object_operands(obj, hits[0])
                    bp.require(len(ops) == len(rels), f"Reloc count mismatch for {wid}")
                    rebuilt[wid] = (body, ops)

    # 4. RE-010-node115-exchange-utilization/{report.rs,utilization.rs} -> 0x369ff10 & 0x36a0040
    util_dir = work_dir / "util"
    util_dir.mkdir(parents=True, exist_ok=True)
    util_pkt = ROOT / "research" / "work-items" / "RE-010-node115-exchange-utilization"
    profile = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=1"]
    subprocess.run(
        ["rustc", "+1.95.0", *profile, "--crate-type=rlib", str(util_pkt / "report.rs"), "--out-dir", str(util_dir)],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    subprocess.run(
        [
            "rustc", "+1.95.0", *profile, "--crate-type=rlib", "--emit=obj,link",
            "--crate-name=utilization_probe",
            "--extern", f"exchange={ex_rlib}", "-L", f"dependency={lib_dir / 'deps'}",
            "--extern", f"report={util_dir / 'libreport.rlib'}",
            str((util_pkt / "utilization.rs").relative_to(ROOT)), "--out-dir", str(util_dir),
        ],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    util_obj = (util_dir / "utilization_probe.o").read_bytes()
    for syms, body, rels in object_functions(util_obj):
        for wid, marker in (
            ("node115-fp-exchange-utilization-369ff10", "11utilization17h"),
            ("node115-fp-exchange-equity-36a0040", "6equity17h"),
        ):
            hits = [s for s in syms if marker in s]
            if hits:
                ops = object_operands(util_obj, hits[0])
                bp.require(len(ops) == len(rels), f"Reloc count mismatch for {wid}")
                rebuilt[wid] = (body, ops)

    # 5. RE-010-node115-exchange-outcome-layout/{diagnostic.rs,conversion.rs} -> 5 outcome FDEs
    out_dir = work_dir / "outcome"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_pkt = ROOT / "research" / "work-items" / "RE-010-node115-exchange-outcome-layout"
    out_flags = ["--edition=2021", "--crate-type=rlib", "-Copt-level=3", "-Coverflow-checks=yes",
                 "-Ccodegen-units=1", "-Crelocation-model=pie"]
    subprocess.run(
        ["rustc", "+1.95.0", *out_flags, str(out_pkt / "diagnostic.rs"), "--out-dir", str(out_dir)],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    subprocess.run(
        [
            "rustc", "+1.95.0", *out_flags, "--emit=obj,link",
            "--extern", f"diagnostic={out_dir / 'libdiagnostic.rlib'}",
            str(out_pkt / "conversion.rs"), "--out-dir", str(out_dir),
        ],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    out_obj = (out_dir / "conversion.o").read_bytes()
    rebuilt["__outcome_by_sha__"] = {}  # type: ignore[assignment]
    for syms, body, rels in object_functions(out_obj):
        sym = syms[0]
        ops = object_operands(out_obj, sym)
        bp.require(len(ops) == len(rels), f"Reloc count mismatch for {sym}")
        rebuilt["__outcome_by_sha__"][bp.digest(body)] = (body, ops)  # type: ignore[index]

    return rebuilt


def encode_pc_rel32(start_va: int, offset: int, dest_va: int, addend: int) -> bytes:
    disp = dest_va - (start_va + offset - addend)
    bp.require(-0x80000000 <= disp <= 0x7FFFFFFF, f"rel32 out of range: {disp}")
    return struct.pack("<i", disp)


def run_build(args: argparse.Namespace) -> dict:
    blob, secs = load_elf()
    text_sec = secs[".text"]
    rodata_sec = secs[".rodata"]
    ro_bytes = blob[rodata_sec["offset"] : rodata_sec["offset"] + rodata_sec["size"]]
    ro_va = rodata_sec["address"]

    registry = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"), object_pairs_hook=bp.unique_object)
    by_id = {w["id"]: w for w in registry["windows"]}
    ev_cache: dict[str, object] = {}

    got_slots = parse_rela_dyn_unique_slots(blob, secs)

    work_root = Path(args.work_dir).resolve()
    ex_target = Path(args.cargo_target_dir).resolve()

    # Deterministic double clean-room build with rustc +1.95.0 --offline
    build_a = rebuild_sources_once(work_root / "rep_a", ex_target)
    build_b = rebuild_sources_once(work_root / "rep_b", ex_target)

    # Resolve outcome-layout functions by exact compiler body SHA-256
    for build in (build_a, build_b):
        by_sha = build["__outcome_by_sha__"]
        for wid in BUSINESS_IDS:
            if wid.startswith("node115-fp-exchange-outcome-conversion-"):
                sha = by_id[wid]["source"]["body_sha256"]
                bp.require(sha in by_sha, f"Missing outcome rebuild matching archived sha for {wid}")
                build[wid] = by_sha[sha]

    # Verify determinism across build A and build B
    for key in BUSINESS_IDS:
        bp.require(key in build_a and key in build_b, f"Missing rebuilt business window {key}")
        bp.require(build_a[key][0] == build_b[key][0], f"Non-deterministic build for {key}")
    dbg_a = build_a["__dbg_by_sym__"]
    dbg_b = build_b["__dbg_by_sym__"]
    bp.require(dbg_a.keys() == dbg_b.keys(), "Non-deterministic debug-wave1 symbol set")
    for sym in dbg_a:
        bp.require(dbg_a[sym][0] == dbg_b[sym][0], f"Non-deterministic debug-wave1 body {sym}")

    # Collect all 124 unique-anchor debug-wave1 exchange windows
    dbg_ev = json.loads(
        (ROOT / "research" / "work-items" / "RE-001-node115-first-party-debug-wave1-census" / "windows.json")
        .read_text(encoding="utf-8")
    )
    dbg_windows = [
        w for w in registry["windows"]
        if w.get("component") == "exchange"
        and "RE-001-node115-first-party-debug-wave1-census/windows.json" in w.get("evidence", "")
    ]
    selected_dbg: list[tuple[dict, dict, int]] = []
    skipped_multi_dbg: list[dict] = []
    for w in sorted(dbg_windows, key=lambda x: x["start"]):
        row = dbg_ev
        for k in w["relocations"]["pointer"][:-1]:
            row = row[k]
        anchor = row["anchor"]
        hits = find_unique_expecting_rodata(ro_bytes, ro_va, anchor)
        if len(hits) == 1:
            selected_dbg.append((w, row, hits[0]))
        else:
            skipped_multi_dbg.append({
                "id": w["id"],
                "start": hex(w["start"]),
                "anchor": anchor,
                "candidate_count": len(hits),
                "candidates": [hex(h) for h in hits],
            })

    bp.require(len(selected_dbg) == 124, f"Expected 124 unique debug-wave1 exchange anchors, got {len(selected_dbg)}")

    linked_code = bytearray()
    records = []
    delta_windows = []

    total_placed = 0
    total_residual = 0
    total_bytes = 0
    raw_before_total = 0
    raw_after_total = 0
    raw_equal_before_wins = 0
    raw_equal_after_wins = 0
    shift_controls_rejected = 0
    bitflip_controls_rejected = 0
    reversals_verified = 0

    all_items: list[tuple[str, dict, bytes, list, dict | None, int | None]] = []
    for wid in BUSINESS_IDS:
        w = by_id[wid]
        body, ops = build_a[wid]
        archived = read_source_body(w)
        bp.require(body == archived, f"Live rustc +1.95.0 rebuild diverged from archived body for {wid}")
        all_items.append(("business", w, body, ops, None, None))
    for w, row, anchor_va in selected_dbg:
        sym = row["compiled_symbol"]
        body, ops = dbg_a[sym]
        archived = read_source_body(w)
        bp.require(body == archived, f"Live rustc +1.95.0 rebuild diverged from archived body for {w['id']}")
        all_items.append(("debug_expecting", w, body, ops, row, anchor_va))

    all_items.sort(key=lambda item: item[1]["start"])

    for category, w, orig_body, ops, dbg_row, anchor_va in all_items:
        wid = w["id"]
        start, end = w["start"], w["end"]
        length = end - start
        target = read_text_window(blob, text_sec, start, end)
        bp.require(bp.digest(target) == w["target_body_sha256"], f"Target hash mismatch for {wid}")
        orig_rels = read_relocations(w, ev_cache)
        bp.require(len(orig_rels) == len(ops), f"Reloc count mismatch vs object for {wid}")

        before_cmp = bp.compare(orig_body, target, orig_rels)
        bp.require(before_cmp["relocation_qualified"], f"Prior window not relocation-qualified: {wid}")

        placed_body = bytearray(orig_body)
        placements = []
        residual_rels = []

        for rel, op in zip(orig_rels, ops, strict=True):
            off = rel["offset"]
            kind = rel.get("kind", rel.get("type"))
            addend = rel["addend"]
            op_off, op_kind, op_addend, op_label, op_local = op
            bp.require((off, kind, addend) == (op_off, op_kind, op_addend),
                       f"Reloc tuple mismatch in {wid}: {(off, kind, addend)} vs {(op_off, op_kind, op_addend)}")

            dest_va: int | None = None
            rule: str | None = None

            if category == "debug_expecting":
                bp.require(kind == 2 and anchor_va is not None, f"Unexpected debug reloc in {wid}")
                dest_va = anchor_va
                rule = f"unique .rodata Visitor::expecting literal ({dbg_row['anchor']!r}, excluding ' with ')"
            else:
                if kind == 9 and op_label == "__udivti3":
                    dest_va = got_slots["__udivti3"]["slot_va"]
                    rule = "unique .rela.dyn R_X86_64_RELATIVE GOT slot for __udivti3 (0x63efec0)"
                elif kind == 9 and (
                    "6report6report17h" in op_label or "10diagnostic6report17h" in op_label
                ):
                    dest_va = got_slots["report"]["slot_va"]
                    rule = "unique .rela.dyn R_X86_64_RELATIVE GOT slot for diagnostic report (0x4524e40)"
                elif kind == 9 and op_label == "memcmp":
                    dest_va = got_slots["memcmp"]["slot_va"]
                    rule = "unique .rela.dyn R_X86_64_GLOB_DAT GOT slot for memcmp"
                elif kind == 2 and op_label.startswith(".LCPI"):
                    # Match compiler-emitted .rodata constant bytes in .rodata; accept ONLY if unique!
                    # 16-byte SSE constants (.LCPI0/.LCPI1) vs 8-byte double constants (1e14_f64)
                    width = 16 if len(op_local) >= 16 and wid == "node115-fp-exchange-yearly-f64-36a0d80" and off in (444, 452) else 8
                    const_bytes = op_local[:width]
                    hits = find_unique_rodata_bytes(ro_bytes, ro_va, const_bytes)
                    if len(hits) == 1:
                        dest_va = hits[0]
                        rule = f"unique {width}-byte .rodata match for compiler constant {op_label} ({const_bytes.hex()})"

            if dest_va is not None:
                # Verify unplaced slot is zero in original compiler body
                bp.require(orig_body[off : off + 4] == b"\x00\x00\x00\x00",
                           f"Non-zero compiler reloc slot in {wid} +{off}")
                encoded = encode_pc_rel32(start, off, dest_va, addend)
                placed_body[off : off + 4] = encoded
                placements.append({
                    "offset": off,
                    "kind": kind,
                    "width": 4,
                    "addend": addend,
                    "symbol": op_label,
                    "destination_va": hex(dest_va),
                    "encoded_hex": encoded.hex(),
                    "rule": rule,
                })
            else:
                residual_rels.append({
                    "offset": off,
                    "kind": kind,
                    "width": 4,
                    "addend": addend,
                })

        bp.require(len(placements) > 0, f"No placements applied to {wid}")
        placed_bytes = bytes(placed_body)
        after_cmp = bp.compare(placed_bytes, target, residual_rels)
        bp.require(after_cmp["relocation_qualified"],
                   f"Placement failed verification for {wid}: diffs={after_cmp['non_relocation_difference_offsets']}")
        if not residual_rels:
            bp.require(after_cmp["raw_equal"], f"Expected 100% raw-equal for {wid}")

        # Negative control 1: +8 byte shift on every placed destination MUST fail!
        for pl in placements:
            bad = bytearray(placed_bytes)
            shifted = encode_pc_rel32(start, pl["offset"], int(pl["destination_va"], 16) + 8, pl["addend"])
            bad[pl["offset"] : pl["offset"] + 4] = shifted
            bad_cmp = bp.compare(bytes(bad), target, residual_rels)
            bp.require(not bad_cmp["relocation_qualified"],
                       f"+8 shift control unexpectedly passed for {wid} +{pl['offset']}")
            shift_controls_rejected += 1

        # Negative control 2: single-bit flip in target body (at byte 0) MUST fail!
        bad_tgt = bytearray(target)
        bad_tgt[0] ^= 1
        bad_tgt_cmp = bp.compare(placed_bytes, bytes(bad_tgt), residual_rels)
        bp.require(not bad_tgt_cmp["relocation_qualified"],
                   f"Bit-flip control unexpectedly passed for {wid}")
        bitflip_controls_rejected += 1

        # Reversibility check: zeroing placed 4-byte fields MUST recover archived compiler body!
        reversed_body = bytearray(placed_bytes)
        for pl in placements:
            reversed_body[pl["offset"] : pl["offset"] + 4] = b"\x00\x00\x00\x00"
        bp.require(bytes(reversed_body) == orig_body, f"Reversal mismatch for {wid}")
        reversals_verified += 1

        src_offset = len(linked_code)
        linked_code.extend(placed_bytes)
        placed_sha = bp.digest(placed_bytes)

        rec_idx = len(records)
        records.append({
            "id": wid,
            "category": category,
            "start": start,
            "end": end,
            "length": length,
            "source_offset": src_offset,
            "original_body_sha256": w["source"]["body_sha256"],
            "source_body_sha256": placed_sha,
            "target_body_sha256": w["target_body_sha256"],
            "raw_equal_before": before_cmp["raw_equal_bytes"],
            "raw_equal_after": after_cmp["raw_equal_bytes"],
            "raw_equal": after_cmp["raw_equal"],
            "placed_count": len(placements),
            "residual_count": len(residual_rels),
            "placements": placements,
            "relocations": residual_rels,
        })

        prior = copy.deepcopy(w)
        upgraded = {
            "id": wid,
            "label": w["label"],
            "component": "exchange",
            "target": "node115",
            "start": start,
            "end": end,
            "target_body_sha256": w["target_body_sha256"],
            "source": {
                "path": "research/work-items/RE-010-i3919-exchange-rodata-got-placements/linked-code.bin",
                "encoding": "binary",
                "offset": src_offset,
                "length": length,
                "body_sha256": placed_sha,
            },
            "source_kind": "first-party clean-room rebuild (placed unique .rodata/.rela.dyn references)",
            "boundary_basis": (
                f"{w['boundary_basis']}; independently derived .rodata/.rela.dyn placements "
                f"({len(placements)} placed, {len(residual_rels)} residual)"
            ),
            "evidence": "research/work-items/RE-010-i3919-exchange-rodata-got-placements/linked-comparison.json",
            "relocations": None if not residual_rels else {
                "path": "research/work-items/RE-010-i3919-exchange-rodata-got-placements/linked-comparison.json",
                "pointer": ["records", rec_idx, "relocations"],
            },
            "prior_candidate": prior,
        }
        delta_windows.append(upgraded)

        total_placed += len(placements)
        total_residual += len(residual_rels)
        total_bytes += length
        raw_before_total += before_cmp["raw_equal_bytes"]
        raw_after_total += after_cmp["raw_equal_bytes"]
        raw_equal_before_wins += int(before_cmp["raw_equal"])
        raw_equal_after_wins += int(after_cmp["raw_equal"])

    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    linked_code_bytes = bytes(linked_code)
    linked_code_sha = bp.digest(linked_code_bytes)

    comparison = {
        "schema_version": 1,
        "work_item": "RE-010-i3919-exchange-rodata-got-placements",
        "issue": 3919,
        "component": "exchange",
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": TARGET_SIZE,
            "sha256": TARGET_SHA256,
        },
        "toolchain": {
            "rustc": rustc_ver,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "captured_binary_executed": False,
        },
        "got_slot_derivations": {
            k: {**v, "slot_va": hex(v["slot_va"]), "callee_va": hex(v["callee_va"]) if v["callee_va"] else None}
            for k, v in got_slots.items()
        },
        "linked_code": {
            "path": "research/work-items/RE-010-i3919-exchange-rodata-got-placements/linked-code.bin",
            "size": len(linked_code_bytes),
            "sha256": linked_code_sha,
        },
        "summary": {
            "windows_upgraded": len(records),
            "business_windows": len(BUSINESS_IDS),
            "debug_expecting_windows": len(selected_dbg),
            "debug_expecting_multi_occurrence_skipped": len(skipped_multi_dbg),
            "total_bytes": total_bytes,
            "relocations_placed": total_placed,
            "relocations_residual": total_residual,
            "raw_equal_bytes_before": raw_before_total,
            "raw_equal_bytes_after": raw_after_total,
            "raw_equal_bytes_gain": raw_after_total - raw_before_total,
            "raw_equal_windows_before": raw_equal_before_wins,
            "raw_equal_windows_after": raw_equal_after_wins,
            "shift_controls_rejected": shift_controls_rejected,
            "bitflip_controls_rejected": bitflip_controls_rejected,
            "reversals_verified": reversals_verified,
            "deterministic_double_build_verified": True,
        },
        "skipped_multi_occurrence_debug_anchors": skipped_multi_dbg,
        "records": records,
    }

    comparison_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    comparison_sha = bp.digest(comparison_bytes)

    if args.write:
        (HERE / "linked-code.bin").write_bytes(linked_code_bytes)
        (HERE / "linked-comparison.json").write_bytes(comparison_bytes)

    if args.delta_out:
        delta = {
            "schema_version": 1,
            "issue": 3919,
            "packet": "research/work-items/RE-010-i3919-exchange-rodata-got-placements",
            "target_sha256": TARGET_SHA256,
            "evidence_sha256": {
                "research/work-items/RE-010-i3919-exchange-rodata-got-placements/linked-comparison.json": comparison_sha,
                "research/work-items/RE-010-i3919-exchange-rodata-got-placements/linked-code.bin": linked_code_sha,
            },
            "windows": delta_windows,
        }
        delta_path = Path(args.delta_out)
        delta_path.parent.mkdir(parents=True, exist_ok=True)
        delta_path.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # Staged byte_progress.load_coverage verification (never touches research/byte-windows.json!)
    staged_reg = copy.deepcopy(registry)
    staged_reg["evidence_sha256"][
        "research/work-items/RE-010-i3919-exchange-rodata-got-placements/linked-comparison.json"
    ] = comparison_sha
    staged_reg["evidence_sha256"][
        "research/work-items/RE-010-i3919-exchange-rodata-got-placements/linked-code.bin"
    ] = linked_code_sha
    delta_by_id = {w["id"]: w for w in delta_windows}
    staged_reg["windows"] = [delta_by_id.get(w["id"], w) for w in staged_reg["windows"]]

    if args.write:
        staged_path = work_root / "staged-byte-windows.json"
        staged_path.write_text(json.dumps(staged_reg, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        components = json.loads(COMPONENTS_PATH.read_text(encoding="utf-8"))["components"]
        cov = bp.load_coverage(ROOT, staged_path.relative_to(ROOT), components)
        ex_cov = cov["components"]["exchange"]
        bp.require(ex_cov["raw_equal_windows"] >= raw_equal_after_wins,
                   f"Staged coverage exchange raw_equal_windows mismatch: {ex_cov}")
        comparison["staged_exchange_coverage"] = ex_cov

    if args.check_archived:
        arch_bin = (HERE / "linked-code.bin").read_bytes()
        arch_json = (HERE / "linked-comparison.json").read_bytes()
        bp.require(arch_bin == linked_code_bytes, "Rebuilt linked-code.bin differs from archived")
        bp.require(arch_json == comparison_bytes, "Rebuilt linked-comparison.json differs from archived")

    return comparison


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work-dir", default=str(ROOT / "work" / "i3919" / "batch1-build"))
    ap.add_argument("--cargo-target-dir", default=str(ROOT / "work" / "i3919" / "target"))
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check-archived", action="store_true")
    ap.add_argument("--delta-out", default="")
    args = ap.parse_args()

    res = run_build(args)
    sm = res["summary"]
    print(
        f"PASS: {sm['windows_upgraded']} exchange windows upgraded "
        f"({sm['business_windows']} business + {sm['debug_expecting_windows']} debug-expecting, "
        f"{sm['debug_expecting_multi_occurrence_skipped']} multi-occ skipped); "
        f"{sm['relocations_placed']} relocations placed ({sm['relocations_residual']} residual); "
        f"raw-equal bytes {sm['raw_equal_bytes_before']}/{sm['total_bytes']} -> "
        f"{sm['raw_equal_bytes_after']}/{sm['total_bytes']} (+{sm['raw_equal_bytes_gain']}); "
        f"100% raw-equal windows {sm['raw_equal_windows_before']} -> {sm['raw_equal_windows_after']}; "
        f"controls: {sm['shift_controls_rejected']} shift + {sm['bitflip_controls_rejected']} bitflip rejected, "
        f"{sm['reversals_verified']} reversals verified."
    )
    if "staged_exchange_coverage" in res:
        print("Staged exchange component coverage:", json.dumps(res["staged_exchange_coverage"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
