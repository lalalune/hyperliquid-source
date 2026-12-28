#!/usr/bin/env python3
"""Zero-peeking independent relocation placement for 29 node #115 `exchange`
windows (Issue #3919, Wave 2).

Scope (29 registered `exchange` windows across 7 pinned packets):
  - `RE-010-i3919-exchange-serialize-field-pretty` (15w)
  - `RE-010-i3919-exchange-begin-block-drops-wave2` (5w)
  - `RE-010-i3919-exchange-begin-block-drops-wave3` (6w)
  - `RE-010-i3919-exchange-begin-block-drops-wave4` (2w)
  - `RE-010-i3919-exchange-begin-block-l1map-collect` (1w)
  - `RE-010-node115-exchange-stake-cleanup` (3w)

Strictly zero-peeking placement (ZERO reads of target `.text` before freezing
all placements):
  1. Pure ELF `.plt`/`.plt.sec` -> `.rela.plt` (`_Unwind_Resume`).
  2. Pure ELF `.rela.dyn` `R_X86_64_RELATIVE` unique GOT -> disjoint registered
     `foundation` windows (`_rjem_malloc`, `_rjem_sdallocx`, `handle_error`,
     `panic`, `panic_in_cleanup`, `panic_const_add_overflow`,
     `panic_const_sub_overflow`, `serde_json::Error::syntax`, `driftsort_main`).
  3. Caller CGU-band (`start < 0x3500000` vs `>= 0x3500000`) -> disjoint
     registered `foundation` windows (`serialize_key`, `do_reserve`).

Post-promotion idempotent: `previous.json` pins each window's pre-wave unlinked
body source spec and relocation role names (NEVER reading `target_hex` or
`bindings[*].address`/`target` during placement).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from collections import defaultdict
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress as bp  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_BIN = ROOT / TARGET_REL
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

PREV_PATH = PACKET_DIR / "previous.json"
PLACED_PATH = PACKET_DIR / "placed.bin"
COMP_PATH = PACKET_DIR / "comparison.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

SOURCE_PACKETS = [
    "RE-010-i3919-exchange-serialize-field-pretty",
    "RE-010-i3919-exchange-begin-block-drops-wave2",
    "RE-010-i3919-exchange-begin-block-drops-wave3",
    "RE-010-i3919-exchange-begin-block-drops-wave4",
    "RE-010-i3919-exchange-begin-block-l1map-collect",
    "RE-010-node115-exchange-stake-cleanup",
]

PLT_ROLES = {"_Unwind_Resume", "resume"}

# Role name (from probe source / unlinked reloc contract) -> disjoint foundation window id
ROLE_GOT_FND: dict[str, str] = {
    "error_syntax": "node115-thinlto-5c54800",
    "panic": "node115-std-1680e60",
    "_rjem_sdallocx": "node115-native-w3-tls-0320",
    "release": "node115-native-w3-tls-0320",
    "allocate": "node115-native-w3-tls-0315",
    "failed": "node115-std-141e264",
    "panic_in_cleanup": "node115-std-1680cab",
    "panic_const_add_overflow": "node115-std-1681da0",
    "panic_const_sub_overflow": "node115-crypto-overflow-1681e40",
    "driftsort_main": "node115-w20-unattributed-b-36ef330",
}

ROLE_BAND_FND: dict[str, tuple[str, str]] = {
    "serialize_key": (
        "node115-w5-thinlto-vendored-crates-26077c0",
        "node115-w5-thinlto-vendored-crates-510d230",
    ),
    "do_reserve": (
        "node115-coll-w12-231e050",
        "node115-coll-w12-5963a10",
    ),
    "reserve": (
        "node115-coll-w12-231e050",
        "node115-coll-w12-5963a10",
    ),
}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_elf_sections(raw: bytes) -> dict[str, tuple]:
    e_shoff, = struct.unpack_from("<Q", raw, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shs = [
        struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = shs[e_shstrndx][4]
    out = {}
    for s in shs:
        p = shstr_off + s[0]
        name = raw[p : raw.index(b"\x00", p)].decode("utf-8", "replace")
        out[name] = s
    return out


def parse_non_text_elf_tables(
    raw: bytes, secs: dict[str, tuple]
) -> tuple[dict[int, list[int]], dict[str, int]]:
    got_lo = secs[".got"][3]
    got_hi = got_lo + secs[".got"][5]
    dynsym_sh = secs[".dynsym"]
    dynstr_off = secs[".dynstr"][4]
    dynsyms = []
    for pos in range(dynsym_sh[4], dynsym_sh[4] + dynsym_sh[5], dynsym_sh[9]):
        st_name, = struct.unpack_from("<I", raw, pos)
        p = dynstr_off + st_name
        dynsyms.append(raw[p : raw.index(b"\x00", p)].decode("utf-8", "replace"))

    target_to_got: dict[int, list[int]] = defaultdict(list)
    rela_dyn = secs[".rela.dyn"]
    for pos in range(rela_dyn[4], rela_dyn[4] + rela_dyn[5], rela_dyn[9]):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, pos)
        if (r_info & 0xFFFFFFFF) == 8 and got_lo <= r_off < got_hi:
            target_to_got[r_add].append(r_off)

    gotplt_to_sym: dict[int, str] = {}
    rela_plt = secs[".rela.plt"]
    for pos in range(rela_plt[4], rela_plt[4] + rela_plt[5], rela_plt[9]):
        r_off, r_info, _ = struct.unpack_from("<QQq", raw, pos)
        gotplt_to_sym[r_off] = dynsyms[r_info >> 32]

    sym_to_plt: dict[str, int] = {}
    for pname in (".plt.sec", ".plt"):
        if pname in secs:
            pva, poff, psz = secs[pname][3:6]
            pdata = raw[poff : poff + psz]
            for off in range(0, psz - 6):
                if pdata[off : off + 2] == b"\xff\x25":
                    disp, = struct.unpack_from("<i", pdata, off + 2)
                    gva = pva + off + 6 + disp
                    if gva in gotplt_to_sym:
                        sym_to_plt[gotplt_to_sym[gva]] = (pva + off) & ~0xF
    return target_to_got, sym_to_plt


def read_source_body(src: dict, sz: int, cache: dict[str, bytes]) -> bytes:
    sp = src["path"]
    enc = src.get("encoding", "binary")
    if sp not in cache:
        if enc == "hex":
            raw_txt = (ROOT / sp).read_text(encoding="utf-8").strip()
            cache[sp] = bytes.fromhex("".join(raw_txt.split()))
        else:
            cache[sp] = (ROOT / sp).read_bytes()
    off = src.get("offset", 0)
    body = cache[sp][off : off + sz]
    if sha256_bytes(body) != src["body_sha256"]:
        raise RuntimeError(f"Source body SHA mismatch for {sp}@{off}")
    return body


def extract_previous() -> dict:
    reg = bp.load_registry(ROOT)
    wins = reg["windows"]
    bj_cache = {
        p: json.loads((ROOT / "research/work-items" / p / "bindings.json").read_text(encoding="utf-8"))
        for p in SOURCE_PACKETS
    }
    rows = []
    for w in wins:
        if w.get("component") != "exchange" or not isinstance(w.get("relocations"), dict):
            continue
        rel_p = str(w["relocations"].get("path", ""))
        matched_pkt = next((p for p in SOURCE_PACKETS if p in rel_p), None)
        if matched_pkt is None:
            continue
        rec_idx = w["relocations"]["pointer"][1]
        rec = bj_cache[matched_pkt]["records"][rec_idx]
        # Extract ONLY offset/kind/width/addend + symbolic role name (NEVER target/address/slot_value!)
        role_by_off = {b["offset"]: b.get("role", "") for b in rec.get("bindings", [])}
        rels = []
        for r in rec["relocations"]:
            rels.append(
                {
                    "offset": int(r["offset"]),
                    "kind": int(r["kind"]),
                    "width": int(r.get("width", 4)),
                    "addend": int(r["addend"]),
                    "role": str(role_by_off.get(r["offset"], "")),
                }
            )
        # Keep only windows where at least 1 reloc matches our zero-peeking rules
        has_any = any(
            (rr["kind"] == 4 and rr["role"] in PLT_ROLES)
            or (rr["kind"] == 9 and rr["role"] in ROLE_GOT_FND)
            or (rr["kind"] == 4 and rr["role"] in ROLE_BAND_FND)
            for rr in rels
        )
        if not has_any:
            continue
        rows.append(
            {
                "id": w["id"],
                "label": w["label"],
                "origin": matched_pkt,
                "start": w["start"],
                "end": w["end"],
                "target_body_sha256": w["target_body_sha256"],
                "source": w["source"],
                "relocations": rels,
            }
        )
    rows.sort(key=lambda r: r["start"])
    payload = {
        "schema_version": 1,
        "work_item": "RE-010-i3919-exchange-relocations-wave2",
        "target_sha256": TARGET_SHA256,
        "windows": rows,
    }
    PREV_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def place_all(
    prev: dict,
    raw: bytes,
    secs: dict[str, tuple],
    fnd_by_id: dict[str, dict],
    va_shift: int = 0,
) -> tuple[bytes, list[dict], dict]:
    target_to_got, sym_to_plt = parse_non_text_elf_tables(raw, secs)
    bcache: dict[str, bytes] = {}
    placed_chunks: list[bytes] = []
    frozen: list[dict] = []
    rule_counts: dict[str, int] = defaultdict(int)
    cursor = 0

    for row in prev["windows"]:
        sz = row["end"] - row["start"]
        unlinked = read_source_body(row["source"], sz, bcache)
        buf = bytearray(unlinked)
        placed_list = []
        remaining = []
        eff_start = row["start"] + va_shift

        for rel in row["relocations"]:
            off = rel["offset"]
            rt = rel["kind"]
            add = rel["addend"]
            role = rel.get("role", "")
            dest_va = None
            rule = None

            if rt == 4 and role in PLT_ROLES and "_Unwind_Resume" in sym_to_plt:
                dest_va, rule = sym_to_plt["_Unwind_Resume"], "plt:_Unwind_Resume"
            elif rt == 9 and role in ROLE_GOT_FND:
                wid = ROLE_GOT_FND[role]
                w = fnd_by_id.get(wid)
                if w is not None:
                    gs = target_to_got.get(w["start"], [])
                    if len(gs) == 1:
                        dest_va, rule = gs[0], f"fndgot:{wid}"
            elif rt == 4 and role in ROLE_BAND_FND:
                lo_id, hi_id = ROLE_BAND_FND[role]
                wid = lo_id if row["start"] < 0x3500000 else hi_id
                w = fnd_by_id.get(wid)
                if w is not None:
                    dest_va, rule = w["start"], f"band:{wid}"

            if dest_va is not None and rule is not None:
                disp = dest_va - (eff_start + off - add)
                struct.pack_into("<i", buf, off, disp)
                placed_list.append(
                    {
                        "offset": off,
                        "kind": rt,
                        "addend": add,
                        "destination": dest_va,
                        "rule": rule,
                    }
                )
                rule_counts[rule] += 1
            else:
                remaining.append(
                    {
                        "offset": off,
                        "kind": rt,
                        "width": rel["width"],
                        "addend": add,
                    }
                )

        body = bytes(buf)
        placed_chunks.append(body)
        frozen.append(
            {
                "id": row["id"],
                "label": row["label"],
                "origin": row["origin"],
                "component": "exchange",
                "target": "node115",
                "start": row["start"],
                "end": row["end"],
                "bytes": sz,
                "source_offset": cursor,
                "unlinked_sha256": row["source"]["body_sha256"],
                "source_body_sha256": sha256_bytes(body),
                "target_body_sha256": row["target_body_sha256"],
                "placed": placed_list,
                "relocations": remaining,
            }
        )
        cursor += sz

    return b"".join(placed_chunks), frozen, dict(sorted(rule_counts.items()))


def verify_against_target(placed_bin: bytes, frozen: list[dict], raw: bytes, secs: dict[str, tuple], prev: dict) -> dict:
    text_va, text_off, _ = secs[".text"][3:6]
    tot_bytes = tot_raw_before = tot_raw_after = 0
    tot_placed = tot_remaining = tot_non_reloc_diffs = tot_mismatched = full_raw_after = 0
    bcache: dict[str, bytes] = {}
    prev_by_id = {w["id"]: w for w in prev["windows"]}

    for rec in frozen:
        st, en = rec["start"], rec["end"]
        sz = en - st
        tbody = raw[text_off + (st - text_va) : text_off + (en - text_va)]
        if sha256_bytes(tbody) != rec["target_body_sha256"]:
            raise RuntimeError(f"Target body SHA mismatch for {rec['id']}")
        pbody = placed_bin[rec["source_offset"] : rec["source_offset"] + sz]
        ubody = read_source_body(prev_by_id[rec["id"]]["source"], sz, bcache)

        raw_before = sum(1 for a, b in zip(ubody, tbody) if a == b)
        raw_after = sum(1 for a, b in zip(pbody, tbody) if a == b)
        rem_mask = {r["offset"] + k for r in rec["relocations"] for k in range(r["width"])}
        non_reloc_diffs = sum(1 for i in range(sz) if i not in rem_mask and pbody[i] != tbody[i])
        mismatched = sum(1 for pl in rec["placed"] if pbody[pl["offset"] : pl["offset"] + 4] != tbody[pl["offset"] : pl["offset"] + 4])

        rec["raw_equal_before"] = raw_before
        rec["raw_equal_bytes"] = raw_after
        rec["raw_equal"] = raw_after == sz
        rec["non_reloc_diffs"] = non_reloc_diffs
        rec["mismatched_placed"] = mismatched

        tot_bytes += sz
        tot_raw_before += raw_before
        tot_raw_after += raw_after
        tot_placed += len(rec["placed"])
        tot_remaining += len(rec["relocations"])
        tot_non_reloc_diffs += non_reloc_diffs
        tot_mismatched += mismatched
        if raw_after == sz:
            full_raw_after += 1

    return {
        "windows": len(frozen),
        "total_bytes": tot_bytes,
        "placed_relocations": tot_placed,
        "remaining_relocations": tot_remaining,
        "raw_equal_bytes_before": tot_raw_before,
        "raw_equal_bytes_after": tot_raw_after,
        "net_raw_equal_gain": tot_raw_after - tot_raw_before,
        "full_raw_equal_windows": full_raw_after,
        "non_reloc_diffs": tot_non_reloc_diffs,
        "mismatched_placed": tot_mismatched,
    }


def run_negative_controls(prev: dict, raw: bytes, secs: dict[str, tuple], fnd_by_id: dict[str, dict], placed_bin: bytes, frozen: list[dict]) -> dict:
    text_va, text_off, _ = secs[".text"][3:6]
    shift8_rejected = bitflip_rejected = reversibility_ok = 0
    bcache: dict[str, bytes] = {}
    prev_by_id = {w["id"]: w for w in prev["windows"]}
    for rec in frozen:
        st, en = rec["start"], rec["end"]
        sz = en - st
        tbody = raw[text_off + (st - text_va) : text_off + (en - text_va)]
        pbody = placed_bin[rec["source_offset"] : rec["source_offset"] + sz]
        o0 = rec["placed"][0]["offset"]
        mut = bytearray(pbody)
        d0, = struct.unpack_from("<i", mut, o0)
        struct.pack_into("<i", mut, o0, d0 + 8)
        if bytes(mut[o0 : o0 + 4]) != tbody[o0 : o0 + 4]:
            shift8_rejected += 1
        mut2 = bytearray(pbody)
        mut2[0] ^= 0x01
        if bytes(mut2) != tbody:
            bitflip_rejected += 1
        ubody = bytearray(read_source_body(prev_by_id[rec["id"]]["source"], sz, bcache))
        pb_z = bytearray(pbody)
        for pl in rec["placed"]:
            o = pl["offset"]
            pb_z[o : o + 4] = b"\x00\x00\x00\x00"
            ubody[o : o + 4] = b"\x00\x00\x00\x00"
        if bytes(pb_z) == bytes(ubody):
            reversibility_ok += 1

    shifted_bin, shifted_frozen, _ = place_all(prev, raw, secs, fnd_by_id, va_shift=1)
    shifted_summary = verify_against_target(shifted_bin, shifted_frozen, raw, secs, prev)
    return {
        "shift8_rejected": shift8_rejected,
        "shift8_expected": len(frozen),
        "bitflip_rejected": bitflip_rejected,
        "bitflip_expected": len(frozen),
        "va_shift1_mismatched_placed": shifted_summary["mismatched_placed"],
        "va_shift1_expected": sum(len(r["placed"]) for r in frozen),
        "reversibility_ok": reversibility_ok,
        "reversibility_expected": len(frozen),
    }


def write_manifest() -> None:
    files = sorted(p.name for p in PACKET_DIR.iterdir() if p.is_file() and p.name != "MANIFEST.sha256")
    MANIFEST_PATH.write_text("\n".join(f"{sha256_bytes((PACKET_DIR / f).read_bytes())}  {f}" for f in files) + "\n", encoding="utf-8")


def build_once(prev: dict, raw: bytes, secs: dict[str, tuple], fnd_by_id: dict[str, dict]) -> tuple[bytes, dict]:
    placed_bin, frozen, rule_counts = place_all(prev, raw, secs, fnd_by_id)
    summary = verify_against_target(placed_bin, frozen, raw, secs, prev)
    if summary["non_reloc_diffs"] != 0 or summary["mismatched_placed"] != 0:
        raise RuntimeError(f"Verification failed: {summary}")
    neg = run_negative_controls(prev, raw, secs, fnd_by_id, placed_bin, frozen)
    if (
        neg["shift8_rejected"] != neg["shift8_expected"]
        or neg["bitflip_rejected"] != neg["bitflip_expected"]
        or neg["va_shift1_mismatched_placed"] != neg["va_shift1_expected"]
        or neg["reversibility_ok"] != neg["reversibility_expected"]
    ):
        raise RuntimeError(f"Negative control failed: {neg}")
    comp = {
        "schema_version": 1,
        "work_item": "RE-010-i3919-exchange-relocations-wave2",
        "component": "exchange",
        "issue": 3919,
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256},
        "placed_bin_sha256": sha256_bytes(placed_bin),
        "rule_counts": rule_counts,
        "summary": summary,
        "negative_controls": neg,
        "records": frozen,
    }
    return placed_bin, comp


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--extract-previous", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    args = ap.parse_args()

    prev = extract_previous() if args.extract_previous else json.loads(PREV_PATH.read_text(encoding="utf-8"))
    raw = TARGET_BIN.read_bytes()
    if sha256_bytes(raw) != TARGET_SHA256:
        raise RuntimeError("Target binary SHA-256 mismatch")
    secs = parse_elf_sections(raw)

    reg = bp.load_registry(ROOT)
    fnd_by_id = {w["id"]: w for w in reg["windows"] if w.get("component") == "foundation"}

    placed1, comp1 = build_once(prev, raw, secs, fnd_by_id)
    if args.double_build:
        placed2, comp2 = build_once(prev, raw, secs, fnd_by_id)
        if placed1 != placed2 or json.dumps(comp1, sort_keys=True) != json.dumps(comp2, sort_keys=True):
            raise RuntimeError("Double-build mismatch")

    if args.write:
        PLACED_PATH.write_bytes(placed1)
        COMP_PATH.write_text(json.dumps(comp1, indent=2) + "\n", encoding="utf-8")
        write_manifest()
        print("WRITE_PASS", json.dumps(comp1["summary"]))
    if args.check:
        if PLACED_PATH.read_bytes() != placed1:
            raise RuntimeError("placed.bin drift vs fresh build")
        if COMP_PATH.read_text(encoding="utf-8") != json.dumps(comp1, indent=2) + "\n":
            raise RuntimeError("comparison.json drift vs fresh build")
        print("CHECK_PASS", json.dumps(comp1["summary"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
