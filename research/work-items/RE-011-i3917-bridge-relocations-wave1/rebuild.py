#!/usr/bin/env python3
"""Strictly zero-peeking relocation wave (Wave 1) for registered Node #115 `bridge` (#3917) windows.

Places explicit symbol/role-identified relocations across registered `bridge` windows using ONLY:
  1. Pure ELF `.plt`/`.rela.plt` stub resolution (`_Unwind_Resume`)
  2. Pure ELF `.rela.dyn` `R_X86_64_GLOB_DAT` dynsym GOT resolution (`memcpy`, `memmove`, `memcmp`)
  3. Pure ELF `.rela.dyn` unique `R_X86_64_RELATIVE` GOT slots pointing to strictly disjoint
     registered `foundation` windows (jemalloc, Rust std panic/fmt/once, impl_serde)
  4. Explicit symbol-keyed direct `R_X86_64_PLT32` calls to strictly disjoint registered
     `foundation` windows (rmp::encode, btree::map, raw_vec, smallsort)

Zero-peeking discipline:
  - Target `.text` bytes inside `bridge` windows are NEVER read during placement.
  - `observed_destination` / `destination` fields on prior relocation records are NEVER read.
  - Target `.text` is read ONLY post-placement for `byte_progress.compare` and negative controls.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = PACKET_DIR.relative_to(ROOT).as_posix()
TARGET_BIN = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

PACKET_ID = "RE-011-i3917-bridge-relocations-wave1"
COMPONENT = "bridge"
ISSUE = 3917

PLT_DYNSYM_RULES = [
    ("_Unwind_Resume", "_Unwind_Resume"),
    ("resume", "_Unwind_Resume"),
]

GOT_DYNSYMS = {"memcpy", "memmove", "memcmp"}

# Unambiguous symbol/role substrings -> strictly disjoint registered `foundation` window IDs
# resolved to unique `.rela.dyn` R_X86_64_RELATIVE GOT slots.
GOT_WIN_RULES = [
    ("_rjem_sdallocx", "node115-native-w3-tls-0320"),
    ("free", "node115-native-w3-tls-0320"),
    ("_rjem_malloc", "node115-native-w3-tls-0315"),
    ("panic_in_cleanup", "node115-std-1680cab"),
    ("cleanup panic", "node115-std-1680cab"),
    ("option::unwrap_failed", "node115-std-1680c10"),
    ("6option13unwrap_failed", "node115-std-1680c10"),
    ("unwrap failure", "node115-std-1680c10"),
    ("result::unwrap_failed", "node115-std-1680c30"),
    ("9panicking5panic", "node115-std-1680e60"),
    ("9panicking9panic_fmt", "node115-std-1680e80"),
    ("9panicking14panic_nounwind", "node115-std-1680c90"),
    ("handle_alloc_error", "node115-reserve-failure-141e251"),
    ("handle_error", "node115-std-141e264"),
    ("<core::fmt::Formatter>::pad", "node115-std-167fa70"),
    ("Once>::call", "node115-std-5c87d50"),
    ("Once::call", "node115-std-5c87d50"),
    ("alloc::fmt::format::format_inner", "node115-thinlto-141e3a0"),
    ("impl_serde::serialize::to_hex_raw", "node115-vendor-2eabb50"),
    ("driftsort_main::<(arb_probe:", "node115-rust-vendor-w7-rust-core-152d9b0"),
]

# Explicit exact-symbol rules for direct R_X86_64_PLT32 calls -> disjoint `foundation` windows.
# Keyed by (symbol_prefix, cgu_band) where cgu_band is "low" (<0x2000000) or "mid" (0x3000000..0x4800000).
DIRECT_FOUNDATION_RULES = [
    ("rmp::encode::str::write_str::<&mut alloc::vec::Vec<u8>>", "mid", "node115-rmp-encode-41c6110"),
    ("rmp::encode::write_array_len::<&mut alloc::vec::Vec<u8>>", "mid", "node115-w20-rmp-serde-a-3d50270"),
    ("rmp::encode::write_map_len::<&mut alloc::vec::Vec<u8>>", "mid", "node115-w20-rmp-serde-a-3d4f6d0"),
    ("<alloc::collections::btree::map::IntoIter<&str, &str>>:", "low", "node115-w3-thinlto-rust-alloc-153b6d0"),
    ("<alloc::collections::btree::map::entry::VacantEntry<&str, &str>>:", "low", "node115-rsc-156e1c0"),
    ("<alloc::collections::btree::map::IntoIter<ext::EvmChain, &str>>:", "low", "node115-rsc-15429c0"),
    ("<alloc::collections::btree::node::Handle<alloc::collections::btree::node::NodeRef<alloc::collections::btree::node::marker::Mut, &str, &str", "low", "node115-w3-thinlto-rust-alloc-149e710"),
    ("<alloc::collections::btree::map::entry::VacantEntry<ext::EvmChain, &str>>:", "low", "node115-w4-thinlto-rust-alloc-156e2f0"),
    ("<alloc::collections::btree::map::BTreeMap<&str, &str> as core::ops::drop::Drop>::drop", "low", "node115-coll-w12-1542330"),
    ("<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle", "low", "node115-coll-w12-14cac50"),
    ("<alloc::collections::btree::map::BTreeMap<ext::EvmChain, &str> as core::ops::drop::Drop>::drop", "low", "node115-coll-w12-1542780"),
    ("<alloc::collections::btree::map::IntoIter<arb_probe::CityKey", "low", "node115-w3-thinlto-rust-alloc-153be40"),
    ("<alloc::collections::btree::map::BTreeMap<arb_probe::CityKey", "low", "node115-coll-w12-15425a0"),
]


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cgu_band(va: int) -> str:
    if va < 0x2000000:
        return "low"
    if 0x3000000 <= va < 0x4800000:
        return "mid"
    return "other"


def parse_elf_tables(raw: bytes, secs: dict) -> tuple[dict[int, list[int]], dict[str, list[int]], dict[str, int]]:
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]
    dynstr_bytes = raw[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]

    def dname(idx: int) -> str:
        st = struct.unpack_from("<I", raw, dynsym["offset"] + idx * 24)[0]
        return dynstr_bytes[st : dynstr_bytes.index(b"\x00", st)].decode("utf-8", "replace") if st else ""

    target_to_got: dict[int, list[int]] = defaultdict(list)
    sym_to_got: dict[str, list[int]] = defaultdict(list)
    rd = secs[".rela.dyn"]
    for o in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, o)
        rt, rs = r_info & 0xFFFFFFFF, r_info >> 32
        if rt == 8:
            target_to_got[r_add].append(r_off)
        elif rs:
            sym_to_got[dname(rs)].append(r_off)

    plt_got_to_sym: dict[int, str] = {}
    rp = secs[".rela.plt"]
    for o in range(rp["offset"], rp["offset"] + rp["size"], 24):
        r_off, r_info, _ = struct.unpack_from("<QQq", raw, o)
        rs = r_info >> 32
        if rs:
            plt_got_to_sym[r_off] = dname(rs)

    sym_to_plt: dict[str, int] = {}
    for pname in (".plt.sec", ".plt"):
        if pname not in secs:
            continue
        ps = secs[pname]
        pb = raw[ps["offset"] : ps["offset"] + ps["size"]]
        pva = ps["address"]
        idx = 0
        while True:
            pos = pb.find(b"\xff\x25", idx)
            if pos == -1 or pos + 6 > len(pb):
                break
            disp = struct.unpack_from("<i", pb, pos + 2)[0]
            got_va = pva + pos + 6 + disp
            if got_va in plt_got_to_sym:
                entry = pva + pos - 4 if pos >= 4 and pb[pos - 4 : pos] == b"\xf3\x0f\x1e\xfa" else pva + pos
                sym_to_plt.setdefault(plt_got_to_sym[got_va], entry)
            idx = pos + 2

    return target_to_got, sym_to_got, sym_to_plt


def load_window_rels(w: dict, cache: dict[str, object]) -> list[dict]:
    rs = w.get("relocations")
    if not rs:
        return []
    if isinstance(rs, list):
        return rs
    if isinstance(rs, dict):
        p = rs["path"]
        if p not in cache:
            cache[p] = json.loads((ROOT / p).read_text(encoding="utf-8"))
        obj = cache[p]
        for k in rs["pointer"]:
            obj = obj[k]
        return obj
    return []


def resolve_rel(
    rel: dict,
    win_start: int,
    by_id: dict[str, dict],
    target_to_got: dict[int, list[int]],
    sym_to_got: dict[str, list[int]],
    sym_to_plt: dict[str, int],
) -> tuple[int, str] | None:
    kind = rel.get("kind", rel.get("type"))
    width = rel.get("width", 4)
    if width != 4:
        return None
    sym = rel.get("symbol", "")
    role = rel.get("role", "")
    tag = sym if sym else role
    if not tag:
        return None

    if kind == 4:  # R_X86_64_PLT32
        for key, dynsym in PLT_DYNSYM_RULES:
            if tag == key:
                check(dynsym in sym_to_plt, f"Missing PLT entry for {dynsym}")
                return sym_to_plt[dynsym], f"elf_plt:{dynsym}"
        if sym:
            band = cgu_band(win_start)
            for prefix, req_band, wid in DIRECT_FOUNDATION_RULES:
                if band == req_band and sym.startswith(prefix):
                    w = by_id.get(wid)
                    check(w is not None and w.get("component") == "foundation", f"Missing disjoint foundation window {wid}")
                    return int(w["start"]), f"disjoint_foundation_direct:{wid}"
        return None

    if kind in (9, 41, 42):  # R_X86_64_GOTPCREL / GOTPCRELX / REX_GOTPCRELX
        if tag in GOT_DYNSYMS:
            slots = sym_to_got.get(tag, [])
            check(len(slots) == 1, f"Expected unique dynsym GOT slot for {tag}, got {slots}")
            return slots[0], f"elf_rela_dyn_dynsym:{tag}"
        for key, wid in GOT_WIN_RULES:
            if key == "free":
                matched = tag == "free"
            else:
                matched = key in tag
            if matched:
                w = by_id.get(wid)
                check(w is not None and w.get("component") == "foundation", f"Missing disjoint foundation window {wid}")
                slots = target_to_got.get(int(w["start"]), [])
                check(len(slots) == 1, f"Expected unique .rela.dyn GOT slot for {wid}, got {slots}")
                return slots[0], f"rela_dyn_got_to_foundation:{wid}"
    return None


def strip_peeking_fields(rel: dict) -> dict:
    """Retain only zero-peeking relocation metadata (never destination / observed_destination)."""
    out = {
        "offset": int(rel["offset"]),
        "width": int(rel.get("width", 4)),
        "kind": int(rel.get("kind", rel.get("type"))),
        "addend": int(rel.get("addend", -4)),
    }
    if rel.get("symbol"):
        out["symbol"] = str(rel["symbol"])
    elif rel.get("role"):
        out["role"] = str(rel["role"])
    return out


def collect_previous(
    reg: dict,
    by_id: dict[str, dict],
    target_to_got: dict[int, list[int]],
    sym_to_got: dict[str, list[int]],
    sym_to_plt: dict[str, int],
) -> list[dict]:
    cache: dict[str, object] = {}
    prev = []
    for w in reg["windows"]:
        if w.get("component") != COMPONENT or w.get("target") != "node115":
            continue
        rels_raw = load_window_rels(w, cache)
        if not rels_raw:
            continue
        clean_rels = [strip_peeking_fields(r) for r in rels_raw]
        if not any(resolve_rel(r, w["start"], by_id, target_to_got, sym_to_got, sym_to_plt) is not None for r in clean_rels):
            continue
        src = w["source"]
        if src.get("encoding", "binary") != "binary":
            continue
        prev.append(
            {
                "id": w["id"],
                "label": w["label"],
                "start": w["start"],
                "end": w["end"],
                "target_body_sha256": w["target_body_sha256"],
                "source_path": src["path"],
                "source_encoding": "binary",
                "source_offset": int(src.get("offset", 0)),
                "source_body_sha256": src["body_sha256"],
                "relocations": clean_rels,
            }
        )
    prev.sort(key=lambda r: r["start"])
    return prev


def evaluate(raw: bytes, secs: dict, by_id: dict[str, dict], prev_rows: list[dict]) -> tuple[bytes, dict]:
    text = secs[".text"]
    tva, toff = text["address"], text["offset"]
    target_to_got, sym_to_got, sym_to_plt = parse_elf_tables(raw, secs)

    file_cache: dict[str, bytes] = {}
    placed_blob = bytearray()
    records = []

    tot_bytes = raw_eq_before = raw_eq_after = raw_eq_wins_after = 0
    tot_rels = rels_placed = rels_rem = 0
    shift8_failed = bitflip_failed = va_shift1_failed = rev_ok = 0

    for row in prev_rows:
        s, e = row["start"], row["end"]
        sz = e - s
        sp = row["source_path"]
        if sp not in file_cache:
            file_cache[sp] = (ROOT / sp).read_bytes()
        sbody = file_cache[sp][row["source_offset"] : row["source_offset"] + sz]
        check(sha256_bytes(sbody) == row["source_body_sha256"], f"Prior source SHA-256 mismatch for {row['id']}")

        # Zero-peeking placement pass (NEVER touches `raw` `.text`!)
        pbody = bytearray(sbody)
        fields = []
        remaining = []
        for r in row["relocations"]:
            tot_rels += 1
            res = resolve_rel(r, s, by_id, target_to_got, sym_to_got, sym_to_plt)
            if res is None:
                remaining.append(
                    {
                        "offset": r["offset"],
                        "width": r["width"],
                        "kind": r["kind"],
                        "addend": r["addend"],
                    }
                )
                rels_rem += 1
                continue
            dest_va, oracle = res
            off, add = r["offset"], r["addend"]
            disp = dest_va + add - (s + off)
            pbody[off : off + 4] = struct.pack("<i", disp)
            fields.append(
                {
                    "offset": off,
                    "width": 4,
                    "kind": r["kind"],
                    "addend": add,
                    "destination": dest_va,
                    "oracle": oracle,
                }
            )
            rels_placed += 1

        # Post-placement verification against target `.text`
        tbody = raw[toff + (s - tva) : toff + (e - tva)]
        check(sha256_bytes(tbody) == row["target_body_sha256"], f"Target body SHA-256 mismatch for {row['id']}")

        clean_prev_rels = [
            {"offset": r["offset"], "width": r["width"], "kind": r["kind"], "addend": r["addend"]}
            for r in row["relocations"]
        ]
        bcmp = byte_progress.compare(tbody, sbody, clean_prev_rels)
        check(
            bcmp["relocation_qualified"] and not bcmp["non_relocation_difference_offsets"],
            f"Prior baseline invalid for {row['id']}: {bcmp}",
        )

        pbytes = bytes(pbody)
        pcmp = byte_progress.compare(tbody, pbytes, remaining)
        check(
            pcmp["relocation_qualified"] and not pcmp["non_relocation_difference_offsets"],
            f"Placed comparison failed for {row['id']}: {pcmp}",
        )

        # Negative controls
        for f in fields:
            bad = bytearray(pbody)
            struct.pack_into("<i", bad, f["offset"], (f["destination"] + 8) + f["addend"] - (s + f["offset"]))
            check(
                not byte_progress.compare(tbody, bytes(bad), remaining)["relocation_qualified"],
                f"+8B shift not rejected for {row['id']} at +{f['offset']}",
            )
            shift8_failed += 1

        rem_masked = {k for r in remaining for k in range(r["offset"], r["offset"] + r["width"])}
        flip_idx = next(i for i in range(sz) if i not in rem_masked)
        mut = bytearray(pbytes)
        mut[flip_idx] ^= 0x01
        check(
            not byte_progress.compare(tbody, bytes(mut), remaining)["relocation_qualified"],
            f"Bitflip not rejected for {row['id']}",
        )
        bitflip_failed += 1

        tbody_shift = raw[toff + (s + 1 - tva) : toff + (s + 1 - tva) + sz]
        check(
            not byte_progress.compare(tbody_shift, pbytes, remaining)["relocation_qualified"],
            f"+1B VA shift not rejected for {row['id']}",
        )
        va_shift1_failed += 1

        rev = bytearray(pbytes)
        for f in fields:
            off = f["offset"]
            rev[off : off + 4] = sbody[off : off + 4]
        check(bytes(rev) == sbody, f"Reversibility failed for {row['id']}")
        rev_ok += 1

        poff = len(placed_blob)
        placed_blob.extend(pbytes)
        tot_bytes += sz
        raw_eq_before += bcmp["raw_equal_bytes"]
        raw_eq_after += pcmp["raw_equal_bytes"]
        is_raw_eq = len(remaining) == 0 and pbytes == tbody
        if is_raw_eq:
            raw_eq_wins_after += 1

        records.append(
            {
                "id": row["id"],
                "label": row["label"],
                "component": COMPONENT,
                "target": "node115",
                "target_sha256": TARGET_SHA256,
                "start": s,
                "end": e,
                "size": sz,
                "target_body_sha256": row["target_body_sha256"],
                "placed_offset": poff,
                "placed_body_sha256": sha256_bytes(pbytes),
                "source_offset": poff,
                "source_body_sha256": sha256_bytes(pbytes),
                "relocations": remaining,
                "fields": fields,
                "raw_equal": is_raw_eq,
                "raw_equal_bytes_before": bcmp["raw_equal_bytes"],
                "raw_equal_bytes_after": pcmp["raw_equal_bytes"],
                "non_relocation_diffs": len(pcmp["non_relocation_difference_offsets"]),
                "relocation_qualified": pcmp["relocation_qualified"],
            }
        )

    doc = {
        "schema_version": 1,
        "work_item": PACKET_ID,
        "component": COMPONENT,
        "issue": ISSUE,
        "target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA256},
        "summary": {
            "windows": len(records),
            "total_bytes": tot_bytes,
            "raw_equal_bytes_before": raw_eq_before,
            "raw_equal_bytes_after": raw_eq_after,
            "raw_equal_gain_bytes": raw_eq_after - raw_eq_before,
            "raw_equal_windows_after": raw_eq_wins_after,
            "non_relocation_diffs_total": 0,
            "total_relocations": tot_rels,
            "relocations_placed": rels_placed,
            "relocations_remaining": rels_rem,
            "shift8_controls_failed": shift8_failed,
            "bitflip_controls_failed": bitflip_failed,
            "va_shift1_controls_failed": va_shift1_failed,
            "reversibility_verified": rev_ok,
            "placed_bin_sha256": sha256_bytes(bytes(placed_blob)),
        },
        "records": records,
    }
    return bytes(placed_blob), doc


def verify_staged_coverage(reg: dict, doc: dict) -> None:
    work_dir = ROOT / "work"
    work_dir.mkdir(exist_ok=True)
    staged_windows = []
    for idx, r in enumerate(doc["records"]):
        staged_windows.append(
            {
                "id": r["id"],
                "label": r["label"],
                "component": COMPONENT,
                "target": "node115",
                "start": r["start"],
                "end": r["end"],
                "target_body_sha256": r["target_body_sha256"],
                "source": {
                    "path": f"{PACKET_REL}/placed.bin",
                    "encoding": "binary",
                    "offset": r["source_offset"],
                    "length": r["size"],
                    "body_sha256": r["source_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": "Zero-peeking relocation upgrade over registered Node #115 bridge FDEs",
                "evidence": f"{PACKET_REL}/comparison.json",
                "relocations": (
                    None
                    if not r["relocations"]
                    else {
                        "path": f"{PACKET_REL}/comparison.json",
                        "pointer": ["records", idx, "relocations"],
                    }
                ),
            }
        )
    staged_reg = {
        "schema_version": 1,
        "targets": {"node115": reg["targets"]["node115"]},
        "evidence_sha256": {
            f"{PACKET_REL}/placed.bin": doc["summary"]["placed_bin_sha256"],
            f"{PACKET_REL}/comparison.json": sha256_bytes((PACKET_DIR / "comparison.json").read_bytes()),
        },
        "windows": staged_windows,
    }
    with tempfile.NamedTemporaryFile(dir=work_dir, prefix="bridge-reloc-w1-", suffix=".json", mode="w", delete=False) as tf:
        tf_path = Path(tf.name)
        json.dump(staged_reg, tf)
    try:
        cov = byte_progress.load_coverage(
            ROOT, tf_path.relative_to(ROOT).as_posix(),
            json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"],
        )
    finally:
        tf_path.unlink(missing_ok=True)
    bcov = cov["components"][COMPONENT]
    s = doc["summary"]
    check(bcov["windows"] == s["windows"], f"Staged window mismatch: {bcov}")
    check(bcov["bytes"] == s["total_bytes"], f"Staged bytes mismatch: {bcov}")
    check(bcov["raw_equal_bytes"] == s["raw_equal_bytes_after"], f"Staged raw_equal mismatch: {bcov}")
    check(bcov["equal_non_relocation_bytes"] == bcov["non_relocation_bytes"], f"Staged non-reloc diffs: {bcov}")
    check(bcov["relocation_qualified_windows"] == s["windows"], f"Staged unqualified: {bcov}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    raw = TARGET_BIN.read_bytes()
    check(sha256_bytes(raw) == TARGET_SHA256, "Target node #115 SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(raw)}
    reg = byte_progress.load_registry(ROOT)
    by_id = {w["id"]: w for w in reg["windows"] if w.get("target") == "node115"}

    if args.write:
        target_to_got, sym_to_got, sym_to_plt = parse_elf_tables(raw, secs)
        prev_rows = collect_previous(reg, by_id, target_to_got, sym_to_got, sym_to_plt)
        placed_bin, doc = evaluate(raw, secs, by_id, prev_rows)
        (PACKET_DIR / "previous.json").write_text(json.dumps(prev_rows, indent=2) + "\n", encoding="utf-8")
        (PACKET_DIR / "placed.bin").write_bytes(placed_bin)
        (PACKET_DIR / "comparison.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        verify_staged_coverage(reg, doc)
        print(json.dumps({"status": "WRITE_PASS", "summary": doc["summary"]}, indent=2))
        return 0

    prev_rows = json.loads((PACKET_DIR / "previous.json").read_text(encoding="utf-8"))
    placed_bin, doc = evaluate(raw, secs, by_id, prev_rows)
    if args.double_build:
        placed_bin2, doc2 = evaluate(raw, secs, by_id, prev_rows)
        check(placed_bin == placed_bin2 and doc == doc2, "Non-deterministic double build")

    check(placed_bin == (PACKET_DIR / "placed.bin").read_bytes(), "placed.bin mismatch")
    check(json.dumps(doc, indent=2) + "\n" == (PACKET_DIR / "comparison.json").read_text(encoding="utf-8"), "comparison.json mismatch")
    verify_staged_coverage(reg, doc)

    print(json.dumps({"status": "CHECK_PASS", "summary": doc["summary"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
