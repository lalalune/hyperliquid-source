#!/usr/bin/env python3
"""Zero-peeking explicit-symbol relocation wave (Wave 1) for registered Node #115 `risk` (#3916) windows.

Upgrades registered `risk` windows that carry explicit compiler relocation symbols using strictly
zero-peeking rules (ZERO reads of `risk` target `.text` bytes during placement):
1. Pure ELF `.plt`/`.rela.plt` stubs (`_Unwind_Resume`).
2. Pure ELF `.rela.dyn` dynsym GOT slots (`memcpy`, `memmove`, `memset`, `memcmp`, `bcmp`, `strlen`).
3. Unique `.rela.dyn` `R_X86_64_RELATIVE` GOT slots pointing to strictly disjoint `foundation` windows
   (`_rjem_malloc`, `_rjem_sdallocx`, `_rjem_realloc`, `handle_error`, `handle_alloc_error`,
   `panic_in_cleanup`, `panic_bounds_check`, `panic_const_add_overflow`, `panic_const_sub_overflow`,
   `unwrap_failed`, `core::panicking::panic`, `serde_json::Error::syntax`).
4. Explicit-symbol direct calls (`kind == 4`) to strictly disjoint registered `foundation` windows,
   selected solely by `(symbol_rule, caller_cgu_band)` where `caller_cgu_band` is `"low"` (`start < 0x3500000`)
   or `"high"` (`start >= 0x3500000`).

Target `.text` bytes inside `risk` windows are consulted ONLY post-placement for `byte_progress.compare`
and negative controls (`shift8`, `bitflip`, `va_shift1`, `reversibility`).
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

PACKET_ID = "RE-007-i3916-risk-relocations-wave1"
COMPONENT = "risk"
ISSUE = 3916
CGU_SPLIT = 0x3500000

GOT_WIN_RULES = [
    ("_rjem_malloc", "node115-native-w3-tls-0315"),
    ("_rjem_sdallocx", "node115-native-w3-tls-0320"),
    ("_rjem_realloc", "node115-native-w3-tls-0318"),
    ("handle_alloc_error", "node115-reserve-failure-141e251"),
    ("handle_error", "node115-std-141e264"),
    ("panic_in_cleanup", "node115-std-1680cab"),
    ("panic_bounds_check", "node115-std-1680cbf"),
    ("panic_const_add_overflow", "node115-std-1681da0"),
    ("panic_const_sub_overflow", "node115-crypto-overflow-1681e40"),
    ("unwrap_failed", "node115-std-1680c10"),
    ("serde_json5error5Error6syntax", "node115-thinlto-5c54800"),
    ("core9panicking5panic", "node115-std-1680e60"),
]
GOT_DYNSYMS = {"memcpy", "memmove", "memset", "memcmp", "bcmp", "strlen"}
PLT_DYNSYMS = {"_Unwind_Resume"}

# (symbol_substring, low_cgu_foundation_id, high_cgu_foundation_id)
CALL_WIN_RULES = [
    ("do_reserve_and_handle", "node115-coll-w12-231e050", "node115-coll-w12-43bd910"),
    ("write_str17h1f4d724b80cba2c3E", "node115-w20-rmp-serde-a-25e8750", "node115-rmp-encode-41c6110"),
    ("write_str17h5bd8893fba9fb145E", "node115-w20-rmp-serde-a-25e8bf0", "node115-w20-rmp-serde-a-41c6610"),
    ("SerializeMap15serialize_entry17h0e9391835520", "node115-w20-serde-json-a-25a0750", "node115-w20-serde-json-b-4663600"),
    ("SerializeMap15serialize_entry17hedbd6a908bb5", "node115-fde-twin-25a3fb0", "node115-fde-twin-4649740"),
    ("SerializeMap15serialize_entry17h73f88f9d3a17", "node115-w20-serde-json-b-259bc50", "node115-fde-twin-4646890"),
    ("write_uint17h8d32d0ed6cac3b0aE", "node115-w20-rmp-serde-a-25e9f10", "node115-w20-rmp-serde-a-3d51450"),
    ("write_uint17heabe91774d9e16ccE", "node115-w20-rmp-serde-a-25e9c70", None),
    ("write_map_len17h2578ea046955427bE", "node115-w20-rmp-serde-a-25e7670", "node115-w20-rmp-serde-a-3d4f6d0"),
    ("write_array_len17h39819d25334bfd05E", "node115-w20-rmp-serde-a-25e7940", "node115-w20-rmp-serde-a-3d50270"),
    ("88_$LT$serde_json..ser..Compound$LT$W$C$F$GT$$u20$as$u20$serde", None, "node115-w5-thinlto-vendored-crates-4713ba0"),
    ("91_$LT$serde_json..ser..Compound$LT$W$C$F$GT$$u20$as$u20$serde", "node115-rmp-json-w13-2ce5e10", "node115-rmp-json-w13-3d2dd80"),
    ("user_state_lookup17h75ff0749bcf3baacE", None, "node115-w20-vendored-deps-4716cc0"),
    ("ring_search17h884c9829928b9ad9E", None, "node115-foundation-map-search-45584b0"),
]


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


def resolve_rel(
    rel: dict,
    start_va: int,
    by_id: dict[str, dict],
    target_to_got: dict[int, list[int]],
    sym_to_got: dict[str, list[int]],
    sym_to_plt: dict[str, int],
) -> tuple[int, str] | None:
    sym = rel.get("symbol", "")
    if not sym:
        return None
    kind = rel.get("kind")
    if kind == 4:
        if sym in PLT_DYNSYMS:
            if sym not in sym_to_plt:
                raise RuntimeError(f"Missing PLT entry for {sym}")
            return sym_to_plt[sym], f"elf_plt:{sym}"
        band = "low" if start_va < CGU_SPLIT else "high"
        for sub, low_id, high_id in CALL_WIN_RULES:
            if sub in sym:
                wid = low_id if band == "low" else high_id
                if wid is None:
                    return None
                w = by_id.get(wid)
                if w is None or w.get("component") != "foundation":
                    raise RuntimeError(f"Missing foundation window {wid}")
                return w["start"], f"foundation_call_{band}:{wid}"
    elif kind in (9, 41, 42):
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
        if w.get("component") != COMPONENT:
            continue
        rels = load_window_rels(w, cache)
        if not rels:
            continue
        # Only include windows where at least 1 relocation resolves via zero-peeking rules
        if not any(resolve_rel(r, w["start"], by_id, target_to_got, sym_to_got, sym_to_plt) is not None for r in rels):
            continue
        src = w["source"]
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


def load_source_body(row: dict, bin_cache: dict[str, bytes]) -> bytes:
    sp = row["source_path"]
    sz = row["end"] - row["start"]
    if row["source_encoding"] == "hex":
        data = bytes.fromhex((ROOT / sp).read_text(encoding="utf-8").strip())
        off = row["source_offset"]
        return data[off : off + sz]
    if sp not in bin_cache:
        bin_cache[sp] = (ROOT / sp).read_bytes()
    off = row["source_offset"]
    return bin_cache[sp][off : off + sz]


def evaluate(raw: bytes, secs: dict, by_id: dict[str, dict], prev_rows: list[dict]) -> tuple[bytes, dict]:
    text = secs[".text"]
    tva, toff = text["address"], text["offset"]
    target_to_got, sym_to_got, sym_to_plt = parse_elf_tables(raw, secs)

    bin_cache: dict[str, bytes] = {}
    placed_blob = bytearray()
    records = []

    tot_bytes = raw_eq_before = raw_eq_after = raw_eq_wins_after = 0
    tot_rels = rels_placed = rels_rem = 0
    shift8_failed = bitflip_failed = va_shift1_failed = rev_ok = 0

    for row in prev_rows:
        s, e = row["start"], row["end"]
        sz = e - s
        sbody = load_source_body(row, bin_cache)
        if sha256_bytes(sbody) != row["source_body_sha256"]:
            raise RuntimeError(f"Prior source SHA-256 mismatch for {row['id']}")

        # Strict zero-peeking placement pass
        pbody = bytearray(sbody)
        fields = []
        remaining = []
        for r in row["relocations"]:
            tot_rels += 1
            res = resolve_rel(r, s, by_id, target_to_got, sym_to_got, sym_to_plt)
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
            # Print helpful diagnostic on mismatch
            bad_offs = pcmp["non_relocation_difference_offsets"][:8]
            raise RuntimeError(f"Placed comparison failed for {row['id']} at {bad_offs}: fields={[f for f in fields if f['offset'] in bad_offs or any(f['offset']<=b<f['offset']+4 for b in bad_offs)]}")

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
    target_to_got, sym_to_got, sym_to_plt = parse_elf_tables(raw, secs)

    if args.write:
        prev_rows = collect_previous(reg, by_id, target_to_got, sym_to_got, sym_to_plt)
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
