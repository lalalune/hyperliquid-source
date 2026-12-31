#!/usr/bin/env python3
"""Zero-peeking bound relocation placement for 22 first-party node #115 consensus windows (Refs #3926).

Phase 1 reads ONLY committed bound site destinations (`S`) from the 4 immutable source packets
(`consensus-writer-depth`, `consensus-signing-bindings`, `consensus-timeout-writers`,
`consensus-tree-writers`) and writes `S + A - P` into the compiled object bodies without
reading `artifacts/node/115/hl-node` `.text`.

Phase 2 independently verifies all 22 placed windows (10,206 B) against `artifacts/node/115/hl-node`
(SHA-256 `a6e2897c...`) plus 4 negative/corruption control suites.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_text_section(bin_path: Path) -> tuple[bytes, int, int, str]:
    data = bin_path.read_bytes()
    digest = _sha256(data)
    if digest != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch: {digest} != {TARGET_SHA256}")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = secs[e_shstrndx][4]

    def get_str(idx: int) -> str:
        end = data.index(b"\x00", shstr_off + idx)
        return data[shstr_off + idx : end].decode("utf-8", "replace")

    for sh in secs:
        if get_str(sh[0]) == ".text":
            return data, sh[3], sh[4], digest
    raise ValueError(".text section not found")


def _load_source_body(src: dict, length: int) -> bytes:
    path = ROOT / src["path"]
    enc = src["encoding"]
    off = src["offset"]
    if enc == "binary":
        raw = path.read_bytes()
        body = raw[off : off + length]
    elif enc == "hex":
        raw = bytes.fromhex(path.read_text(encoding="utf-8").strip())
        body = raw[off : off + length]
    else:
        raise ValueError(f"Unsupported encoding: {enc}")
    if len(body) != length:
        raise ValueError(f"Source body length {len(body)} != {length} for {src}")
    if _sha256(body) != src["body_sha256"]:
        raise ValueError(f"Source body SHA-256 mismatch for {src}")
    return body


def _load_evidence_map(ev_rel: str) -> dict[int, dict]:
    doc = json.loads((ROOT / ev_rel).read_text(encoding="utf-8"))
    by_start: dict[int, dict] = {}
    for key in ("records", "related"):
        items = doc.get(key)
        if isinstance(items, list):
            for rec in items:
                if isinstance(rec, dict) and "start" in rec:
                    by_start[rec["start"]] = rec
    return by_start


def _place_phase1(pinned_windows: list[dict]) -> tuple[bytes, bytes, list[dict]]:
    """Phase 1: strictly zero-peeking placement using ONLY committed bound destinations."""
    ev_cache: dict[str, dict[int, dict]] = {}
    placed_buf = bytearray()
    rejected_buf = bytearray()
    proposals = []

    for w in pinned_windows:
        ev_rel = w["evidence"]
        if ev_rel not in ev_cache:
            ev_cache[ev_rel] = _load_evidence_map(ev_rel)
        rec = ev_cache[ev_rel].get(w["start"])
        if rec is None:
            raise ValueError("Missing evidence record for start=%#x in %s" % (w["start"], ev_rel))

        length = w["end"] - w["start"]
        orig_body = _load_source_body(w["source"], length)
        rels = rec.get("relocations", [])
        sites = rec.get("sites", [])

        site_by_off: dict[int, dict] = {}
        for st in sites:
            if "offset" in st:
                site_by_off[st["offset"]] = st
            elif "pc" in st:
                for rl in rels:
                    if w["start"] + rl["offset"] in (st["pc"] + 1, st["pc"] + 2, st["pc"] + 3):
                        site_by_off[rl["offset"]] = st
                        break

        placed_body = bytearray(orig_body)
        rejected_body = bytearray(orig_body)
        placed_sites = []
        for rl in rels:
            off = rl["offset"]
            width = rl.get("width", 4)
            if width != 4 or off < 0 or off + 4 > length:
                raise ValueError("Invalid reloc %s for %s" % (rl, w["id"]))
            st = site_by_off.get(off)
            if st is None or "destination" not in st:
                raise ValueError("Missing bound destination for %s offset=%d" % (w["id"], off))
            dest = int(st["destination"])
            addend = int(rl.get("addend", -4))
            place_va = w["start"] + off
            disp = dest + addend - place_va
            orig_word = struct.unpack_from("<i", orig_body, off)[0]
            struct.pack_into("<i", placed_body, off, disp)
            struct.pack_into("<i", rejected_body, off, disp + 8)
            placed_sites.append({
                "offset": off,
                "width": width,
                "type": rl.get("type", rl.get("kind", 4)),
                "addend": addend,
                "destination": dest,
                "destination_hex": hex(dest),
                "orig_word": orig_word,
                "placed_word": disp,
                "role": st.get("role", ""),
                "symbol": st.get("symbol", ""),
            })

        placed_off = len(placed_buf)
        placed_buf.extend(placed_body)
        rej_off = len(rejected_buf)
        rejected_buf.extend(rejected_body)

        proposals.append({
            "window": w,
            "length": length,
            "orig_body": orig_body,
            "placed_body": bytes(placed_body),
            "rejected_body": bytes(rejected_body),
            "placed_offset": placed_off,
            "rejected_offset": rej_off,
            "placed_sites": placed_sites,
        })

    return bytes(placed_buf), bytes(rejected_buf), proposals


def build_comparison() -> tuple[bytes, bytes, dict]:
    inputs = json.loads((PACKET_DIR / "inputs.json").read_text(encoding="utf-8"))
    pinned_windows = inputs["windows"]
    placed_bin, rejected_bin, proposals = _place_phase1(pinned_windows)

    # Phase 2: independent target verification + 4 negative/corruption control suites
    tdata, text_va, text_off, digest = _parse_text_section(ROOT / TARGET_REL)

    records = []
    tot_bytes = 0
    tot_before_raw = 0
    tot_after_raw = 0
    tot_relocs = 0
    neg_shift8_rejected = 0
    neg_start4_rejected = 0
    neg_bitflip_rejected = 0
    neg_reversals_ok = 0

    for prop in proposals:
        w = prop["window"]
        length = prop["length"]
        orig_body = prop["orig_body"]
        placed_body = prop["placed_body"]
        placed_sites = prop["placed_sites"]
        tbody = tdata[text_off + (w["start"] - text_va) : text_off + (w["end"] - text_va)]
        if _sha256(tbody) != w["target_body_sha256"]:
            raise ValueError("Target body SHA-256 mismatch for %s" % w["id"])

        before_raw = sum(1 for i in range(length) if orig_body[i] == tbody[i])
        after_raw = sum(1 for i in range(length) if placed_body[i] == tbody[i])
        if after_raw != length:
            raise ValueError("Placed window %s not 100%% raw-equal: %d/%d" % (w["id"], after_raw, length))

        # Control 1: every individual +8B destination shift must fail raw equality
        for ps in placed_sites:
            mut = bytearray(placed_body)
            struct.pack_into("<i", mut, ps["offset"], ps["placed_word"] + 8)
            if bytes(mut) == tbody:
                raise RuntimeError("Negative control +8B shift failed for %s@%d" % (w["id"], ps["offset"]))
            neg_shift8_rejected += 1

        # Control 2: +4B start-address shift (P -> P + 4) must fail raw equality
        mut_p4 = bytearray(placed_body)
        for ps in placed_sites:
            struct.pack_into("<i", mut_p4, ps["offset"], ps["placed_word"] - 4)
        if bytes(mut_p4) == tbody:
            raise RuntimeError("Negative control +4B start shift failed for %s" % w["id"])
        neg_start4_rejected += 1

        # Control 3: 1-bit flip at non-relocation byte 0 must fail raw equality
        mut_flip = bytearray(placed_body)
        mut_flip[0] ^= 0x01
        if bytes(mut_flip) == tbody:
            raise RuntimeError("Negative control 1-bit flip failed for %s" % w["id"])
        neg_bitflip_rejected += 1

        # Control 4: exact reversal recovers original source_body_sha256
        rev = bytearray(placed_body)
        for ps in placed_sites:
            struct.pack_into("<i", rev, ps["offset"], ps["orig_word"])
        if _sha256(bytes(rev)) != w["source"]["body_sha256"]:
            raise RuntimeError("Reversal control failed for %s" % w["id"])
        neg_reversals_ok += 1

        tot_bytes += length
        tot_before_raw += before_raw
        tot_after_raw += after_raw
        tot_relocs += len(placed_sites)

        records.append({
            "id": w["id"],
            "label": w["label"],
            "component": "consensus",
            "target": "node115",
            "start": w["start"],
            "end": w["end"],
            "start_hex": hex(w["start"]),
            "end_hex": hex(w["end"]),
            "bytes": length,
            "evidence": w["evidence"],
            "prior_source_sha256": w["source"]["body_sha256"],
            "target_body_sha256": w["target_body_sha256"],
            "placed_offset": prop["placed_offset"],
            "placed_sha256": _sha256(placed_body),
            "rejected_offset": prop["rejected_offset"],
            "rejected_sha256": _sha256(prop["rejected_body"]),
            "before_raw_equal_bytes": before_raw,
            "after_raw_equal_bytes": after_raw,
            "raw_equal_gain_bytes": after_raw - before_raw,
            "raw_equal": after_raw == length,
            "relocations_placed": len(placed_sites),
            "relocations_remaining": 0,
            "sites": [
                {
                    "offset": ps["offset"],
                    "width": ps["width"],
                    "type": ps["type"],
                    "addend": ps["addend"],
                    "destination": ps["destination"],
                    "destination_hex": ps["destination_hex"],
                    "role": ps["role"],
                    "symbol": ps["symbol"],
                }
                for ps in placed_sites
            ],
        })

    doc = {
        "schema_version": 1,
        "work_item": "RE-008-i3926-consensus-bound-relocations",
        "issue": 3926,
        "component": "consensus",
        "target_release": "115",
        "target_path": TARGET_REL,
        "target_sha256": digest,
        "placed_bin_sha256": _sha256(placed_bin),
        "rejected_bin_sha256": _sha256(rejected_bin),
        "summary": {
            "windows": len(records),
            "newly_raw_equal_windows": sum(1 for r in records if r["raw_equal"]),
            "bytes": tot_bytes,
            "before_raw_equal_bytes": tot_before_raw,
            "after_raw_equal_bytes": tot_after_raw,
            "raw_equal_gain_bytes": tot_after_raw - tot_before_raw,
            "relocations_placed": tot_relocs,
            "relocations_remaining": 0,
            "mismatches": 0,
            "negative_controls": {
                "shift8_rejected": neg_shift8_rejected,
                "start4_rejected": neg_start4_rejected,
                "bitflip_rejected": neg_bitflip_rejected,
                "reversals_ok": neg_reversals_ok,
            },
        },
        "records": records,
    }
    return placed_bin, rejected_bin, doc


def main() -> None:
    parser = argparse.ArgumentParser(description="Rebuild & verify RE-008-i3926-consensus-bound-relocations")
    parser.add_argument("--write", action="store_true", help="Write placed.bin, rejected.bin, comparison.json")
    parser.add_argument("--check", action="store_true", help="Verify exact byte equality with committed files")
    args = parser.parse_args()

    placed_bin, rejected_bin, doc = build_comparison()
    comp_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed_bin)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected_bin)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)

    if args.check or not args.write:
        if (PACKET_DIR / "placed.bin").read_bytes() != placed_bin:
            raise ValueError("placed.bin mismatch against deterministic rebuild")
        if (PACKET_DIR / "rejected.bin").read_bytes() != rejected_bin:
            raise ValueError("rejected.bin mismatch against deterministic rebuild")
        if (PACKET_DIR / "comparison.json").read_bytes() != comp_bytes:
            raise ValueError("comparison.json mismatch against deterministic rebuild")

    s = doc["summary"]
    print(
        "PASS: %d/%d consensus bound windows 100%% raw-equal (%d/%d B, +%d raw-equal B, %d/%d relocs placed, 0 open, 0 mismatches)"
        % (
            s["newly_raw_equal_windows"],
            s["windows"],
            s["after_raw_equal_bytes"],
            s["bytes"],
            s["raw_equal_gain_bytes"],
            s["relocations_placed"],
            s["relocations_placed"],
        )
    )

if __name__ == "__main__":
    main()
