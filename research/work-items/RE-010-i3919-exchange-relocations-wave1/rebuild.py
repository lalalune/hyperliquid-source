#!/usr/bin/env python3
"""Zero-peeking pure-ELF relocation wave (Wave 1) for 17 registered Node #115 `exchange` (#3919) windows.

Upgrades all 17 registered `exchange` windows backed by `RE-001-node115-upper-twins-ev/bodies.bin`
to 100.00% raw-equal (`87/87` relocations placed, `0` remaining, `3,062/3,062 B` raw-equal):
- Pure ELF `.plt`/`.rela.plt` stub resolution (`_Unwind_Resume`)
- Pure ELF `.rela.dyn` dynsym GOT resolution (`memcpy`)
- Unique `.rela.dyn` `R_X86_64_RELATIVE` GOT slots to strictly disjoint `foundation` windows
  (`_rjem_malloc`, `_rjem_sdallocx`, `alloc::raw_vec::handle_error`)

Zero-peeking discipline:
- Target `.text` bytes inside `exchange` windows are NEVER read during placement.
- All destinations derive strictly from ELF dynamic tables + disjoint `foundation` windows.
- Target `.text` is read ONLY post-placement for `byte_progress.compare` and negative controls.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
TARGET_BIN = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

PACKET_ID = "RE-010-i3919-exchange-relocations-wave1"
COMPONENT = "exchange"
ISSUE = 3919
SOURCE_FILTER = "research/work-items/RE-001-node115-upper-twins-ev/bodies.bin"

GOT_WIN_RULES = [
    ("_rjem_malloc", "node115-native-w3-tls-0315"),
    ("_rjem_sdallocx", "node115-native-w3-tls-0320"),
    ("handle_error", "node115-std-141e264"),
]
GOT_DYNSYMS = {"memcpy"}
PLT_DYNSYMS = {"_Unwind_Resume"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def collect_previous(reg: dict) -> list[dict]:
    cache: dict[str, object] = {}
    prev = []
    for w in reg["windows"]:
        if w.get("component") != COMPONENT:
            continue
        src = w.get("source", {})
        if src.get("path") != SOURCE_FILTER:
            continue
        rels = load_window_rels(w, cache)
        if not rels:
            continue
        prev.append({
            "id": w["id"],
            "label": w["label"],
            "start": w["start"],
            "end": w["end"],
            "target_body_sha256": w["target_body_sha256"],
            "source_path": src["path"],
            "source_encoding": src.get("encoding", "binary"),
            "source_offset": src.get("offset", 0),
            "source_body_sha256": src["body_sha256"],
            "relocations": rels,
        })
    prev.sort(key=lambda r: r["start"])
    return prev


def resolve_rel(
    rel: dict,
    by_id: dict[str, dict],
    target_to_got: dict[int, list[int]],
    sym_to_got: dict[str, list[int]],
    sym_to_plt: dict[str, int],
) -> tuple[int, str] | None:
    sym = rel.get("symbol", "")
    kind = rel.get("kind")
    if kind == 4 and sym in PLT_DYNSYMS:
        if sym not in sym_to_plt:
            raise RuntimeError(f"Missing PLT entry for {sym}")
        return sym_to_plt[sym], f"elf_plt:{sym}"
    if kind in (9, 41, 42):
        if sym in GOT_DYNSYMS:
            slots = sym_to_got.get(sym, [])
            if len(slots) != 1:
                raise RuntimeError(f"Expected unique dynsym GOT slot for {sym}, got {slots}")
            return slots[0], f"elf_rela_dyn_dynsym:{sym}"
        for key, wid in GOT_WIN_RULES:
            if key in sym:
                w = by_id.get(wid)
                if w is None or w.get("component") != "foundation":
                    raise RuntimeError(f"Missing foundation window {wid}")
                slots = target_to_got.get(w["start"], [])
                if len(slots) != 1:
                    raise RuntimeError(f"Expected unique .rela.dyn GOT slot for {wid}, got {slots}")
                return slots[0], f"rela_dyn_got_to_foundation:{wid}"
    return None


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
        if sha256_bytes(sbody) != row["source_body_sha256"]:
            raise RuntimeError(f"Prior source SHA-256 mismatch for {row['id']}")

        # Zero-peeking placement pass (does NOT touch `raw` `.text`!)
        pbody = bytearray(sbody)
        fields = []
        remaining = []
        for r in row["relocations"]:
            tot_rels += 1
            res = resolve_rel(r, by_id, target_to_got, sym_to_got, sym_to_plt)
            if res is None:
                remaining.append({"offset": r["offset"], "width": r["width"], "kind": r["kind"], "addend": r["addend"]})
                rels_rem += 1
                continue
            dest_va, oracle = res
            off, add = r["offset"], r["addend"]
            disp = dest_va + add - (s + off)
            pbody[off : off + 4] = struct.pack("<i", disp)
            fields.append({
                "offset": off, "width": 4, "kind": r["kind"], "addend": add,
                "destination": dest_va, "oracle": oracle,
            })
            rels_placed += 1

        # Post-placement verification against target `.text`
        tbody = raw[toff + (s - tva) : toff + (e - tva)]
        if sha256_bytes(tbody) != row["target_body_sha256"]:
            raise RuntimeError(f"Target body SHA-256 mismatch for {row['id']}")

        clean_prev_rels = [
            {"offset": r["offset"], "width": r["width"], "kind": r["kind"], "addend": r["addend"]}
            for r in row["relocations"]
        ]
        bcmp = byte_progress.compare(tbody, sbody, clean_prev_rels)
        if not bcmp["relocation_qualified"] or bcmp["non_relocation_difference_offsets"]:
            raise RuntimeError(f"Prior baseline invalid for {row['id']}: {bcmp}")

        pbytes = bytes(pbody)
        pcmp = byte_progress.compare(tbody, pbytes, remaining)
        if not pcmp["relocation_qualified"] or pcmp["non_relocation_difference_offsets"]:
            raise RuntimeError(f"Placed comparison failed for {row['id']}: {pcmp}")

        # Negative controls
        for f in fields:
            bad = bytearray(pbody)
            struct.pack_into("<i", bad, f["offset"], (f["destination"] + 8) + f["addend"] - (s + f["offset"]))
            if not byte_progress.compare(tbody, bytes(bad), remaining)["relocation_qualified"]:
                shift8_failed += 1
            else:
                raise RuntimeError(f"+8B shift not rejected for {row['id']} at +{f['offset']}")

        rem_masked = {k for r in remaining for k in range(r["offset"], r["offset"] + r["width"])}
        flip_idx = next(i for i in range(sz) if i not in rem_masked)
        mut = bytearray(pbytes)
        mut[flip_idx] ^= 0x01
        if not byte_progress.compare(tbody, bytes(mut), remaining)["relocation_qualified"]:
            bitflip_failed += 1
        else:
            raise RuntimeError(f"Bitflip not rejected for {row['id']}")

        tbody_shift = raw[toff + (s + 1 - tva) : toff + (s + 1 - tva) + sz]
        if not byte_progress.compare(tbody_shift, pbytes, remaining)["relocation_qualified"]:
            va_shift1_failed += 1
        else:
            raise RuntimeError(f"+1B VA shift not rejected for {row['id']}")

        rev = bytearray(pbytes)
        for f in fields:
            off = f["offset"]
            rev[off : off + 4] = sbody[off : off + 4]
        if bytes(rev) == sbody:
            rev_ok += 1
        else:
            raise RuntimeError(f"Reversibility failed for {row['id']}")

        poff = len(placed_blob)
        placed_blob.extend(pbytes)
        tot_bytes += sz
        raw_eq_before += bcmp["raw_equal_bytes"]
        raw_eq_after += pcmp["raw_equal_bytes"]
        is_raw_eq = (len(remaining) == 0 and pbytes == tbody)
        if is_raw_eq:
            raw_eq_wins_after += 1

        records.append({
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
        })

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
        },
        "records": records,
    }
    return bytes(placed_blob), doc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    raw = TARGET_BIN.read_bytes()
    if sha256_bytes(raw) != TARGET_SHA256:
        raise RuntimeError("Target node #115 SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(raw)}
    reg = byte_progress.load_registry(ROOT)
    by_id = {w["id"]: w for w in reg["windows"]}

    if args.write:
        prev_rows = collect_previous(reg)
        placed_bin, doc = evaluate(raw, secs, by_id, prev_rows)
        (PACKET_DIR / "previous.json").write_text(json.dumps(prev_rows, indent=2) + "\n", encoding="utf-8")
        (PACKET_DIR / "placed.bin").write_bytes(placed_bin)
        (PACKET_DIR / "comparison.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"status": "WRITE_PASS", "summary": doc["summary"]}, indent=2))
        return 0

    prev_rows = json.loads((PACKET_DIR / "previous.json").read_text(encoding="utf-8"))
    placed_bin, doc = evaluate(raw, secs, by_id, prev_rows)
    if args.double_build:
        placed_bin2, doc2 = evaluate(raw, secs, by_id, prev_rows)
        if placed_bin != placed_bin2 or doc != doc2:
            raise RuntimeError("Non-deterministic double build")

    if placed_bin != (PACKET_DIR / "placed.bin").read_bytes():
        raise RuntimeError("placed.bin mismatch")
    if json.dumps(doc, indent=2) + "\n" != (PACKET_DIR / "comparison.json").read_text(encoding="utf-8"):
        raise RuntimeError("comparison.json mismatch")

    print(json.dumps({"status": "CHECK_PASS", "summary": doc["summary"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
