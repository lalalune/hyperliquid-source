#!/usr/bin/env python3
"""Independent relocation placement for 3 node #115 first-party info-api FDEs (3,642 B -> 100% raw-equal).

Builds cleanly on top of the partially placed bytes in
`research/work-items/RE-012-i3921-info-api-reference-placements/linked-bodies.bin`
and resolves ALL 60 remaining relocations across 3 complete first-party FDEs with zero
native-displacement peeking:
- `node115-fp-w3-enum-info-request-json-2744200` (`InfoRequest` 55-variant JSON `visit_str`, 2,554 B, 41 relocs):
  - 1 `.rodata` jump table: blind 24-cell instruction-boundary jump-table scan (switch bound
    `0x17 + 1 = 24` decoded directly from the compiler's own `cmp rcx, 0x17` instruction).
  - 40 `.rodata.cst16` SIMD chunks: unique 16-byte-aligned singleton scan in `[0x44f000, 0x458000)`.
- `node115-fp-ser4-info-api-2ed7ce0` (`PerpAssetCtxApi::serialize`, 592 B, 11 relocs) and
  `node115-fp-ser4-info-api-2ed7f30` (`SpotAssetCtxApi::serialize`, 496 B, 8 relocs):
  - 12 `.text` calls to `serde_json` string-field helper: independently recovered from non-`info-api`
    `fees` witness `node115-fp-ser-fees-2ed6910` (and confirmed by `exchange` `node115-fp-ser3-exchange-2ed62e0`).
  - 4 `.text` calls to `serde_json` `Option<String>`-field helper: independently recovered from non-`info-api`
    `risk` witness `node115-fp-ser2-risk-2f0fd90`.
  - 2 `.rodata` closing-brace `"}..."` literals: independently recovered from non-`info-api` `exchange`
    witness `node115-fp-ser3-exchange-2ed62e0` (unique 1-hit `b"}cumVlm"` in `.rodata`).
  - 1 `.rodata` `"oraclePx"` field-name literal: unique 1-hit in `[0x458000, 0x45b000)` `.rodata` literal band.

Cross-host deterministic (no runtime Python/library version strings in comparison.json)
and `-O`-safe (all invariants raise RuntimeError rather than using assert).
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = "research/work-items/RE-012-i3921-info-api-enum-and-ctx-raw-equal"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import capstone
from byte_progress import compare, load_registry
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

TARGET_WINDOW_IDS = [
    "node115-fp-w3-enum-info-request-json-2744200",
    "node115-fp-ser4-info-api-2ed7ce0",
    "node115-fp-ser4-info-api-2ed7f30",
]

# Independent non-info-api witnesses.
FEES_SER_WITNESS = "node115-fp-ser-fees-2ed6910"
RISK_SER_WITNESS = "node115-fp-ser2-risk-2f0fd90"
EXCHANGE_SER_WITNESS = "node115-fp-ser3-exchange-2ed62e0"

# Exact 40 16-byte SIMD string comparison chunks emitted in InfoRequest JSON visit_str (2744200).
ENUM_2744200_CST16 = [
    (67, b"loyAuctionStatus"),
    (75, b"spotPairDeployAu"),
    (112, b"ityAuctionStatus"),
    (120, b"gossipPriorityAu"),
    (166, b"tory\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
    (174, b"aqav2InterestHis"),
    (223, b"userVaultEquitie"),
    (231, b"s\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
    (466, b"rowLendUserState"),
    (474, b"borrowLendUserSt"),
    (659, b"clearinghouseSta"),
    (667, b"te\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
    (707, b"frontendOpenOrde"),
    (715, b"rs\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
    (755, b"maxMarketOrderNt"),
    (763, b"ls\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
    (803, b"userDexAbstracti"),
    (811, b"on\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
    (1450, b"meDeployerLimits"),
    (1458, b"outcomeDeployerL"),
    (1495, b"oMultiSigSigners"),
    (1503, b"userToMultiSigSi"),
    (1549, b"earinghouseState"),
    (1557, b"spotClearinghous"),
    (1594, b"tOpenInterestCap"),
    (1602, b"perpsAtOpenInter"),
    (1639, b"LendReserveState"),
    (1647, b"borrowLendReserv"),
    (1684, b"nciseAnnotations"),
    (1692, b"perpConciseAnnot"),
    (1733, b"delegatorSummary"),
    (1761, b"validatorL1Votes"),
    (1789, b"approvedBuilders"),
    (1817, b"outcomeTemplates"),
    (2052, b"endReserveStates"),
    (2060, b"allBorrowLendRes"),
    (2102, b"loyAuctionStatus"),
    (2110, b"perpDeployAuctio"),
    (2147, b"nciseAnnotations"),
    (2155, b"tokenConciseAnno"),
]

# PLT32 call roles inside PerpAssetCtxApi::serialize (2ed7ce0) and SpotAssetCtxApi::serialize (2ed7f30).
SER4_OPT_STR_OFFSETS = {
    "node115-fp-ser4-info-api-2ed7ce0": {260, 352, 398},
    "node115-fp-ser4-info-api-2ed7f30": {214},
}


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resolve_rels(w: dict, ev_cache: dict) -> list:
    rref = w.get("relocations")
    if rref is None and isinstance(w.get("prior_candidate"), dict):
        rref = w["prior_candidate"].get("relocations")
    if rref is None:
        return []
    if isinstance(rref, list):
        return rref
    path = rref["path"]
    if path not in ev_cache:
        ev_cache[path] = json.loads((ROOT / path).read_text(encoding="utf-8"))
    cur = ev_cache[path]
    for k in rref["pointer"]:
        cur = cur[k]
    return cur


def find_unique_cst16(ro_bytes: bytes, ro_va: int, chunk16: bytes) -> int:
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(chunk16, pos)
        if idx == -1:
            break
        va = ro_va + idx
        if va % 16 == 0 and 0x44F000 <= va < 0x458000:
            hits.append(va)
        pos = idx + 1
    check(len(hits) == 1, f"Expected 1 .rodata.cst16 hit for {chunk16!r}, got {[hex(x) for x in hits]}")
    return hits[0]


def find_unique_rodata_in_band(ro_bytes: bytes, ro_va: int, needle: bytes, lo: int, hi: int) -> int:
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        va = ro_va + idx
        if lo <= va < hi:
            hits.append(va)
        pos = idx + 1
    check(
        len(hits) == 1,
        f"Expected 1 .rodata hit for {needle!r} in [{hex(lo)}, {hex(hi)}), got {[hex(x) for x in hits]}",
    )
    return hits[0]


def extract_switch_ncells(md: capstone.Cs, body: bytes) -> int:
    for ins in list(md.disasm(body, 0))[:10]:
        if ins.mnemonic == "cmp" and "," in ins.op_str:
            rhs = ins.op_str.split(",", 1)[1].strip()
            try:
                return int(rhs, 0) + 1
            except ValueError:
                pass
    raise RuntimeError("Could not extract switch bound from compiler prologue")


def find_unique_jt(ro_bytes: bytes, ro_va: int, start_va: int, valid_offs: set[int], ncells: int) -> int:
    hits: list[int] = []
    n = len(ro_bytes)
    for off in range(0, n - 4 * ncells + 1, 4):
        va = ro_va + off
        ok = True
        for k in range(ncells):
            ck = struct.unpack_from("<i", ro_bytes, off + 4 * k)[0]
            if (va + ck) - start_va not in valid_offs:
                ok = False
                break
        if ok:
            hits.append(va)
    check(len(hits) == 1, f"Expected 1 {ncells}-cell jump table for {hex(start_va)}, got {[hex(x) for x in hits]}")
    return hits[0]


def recover_witness_targets(data: bytes, ttext: dict, w: dict, ev_cache: dict) -> dict[int, int]:
    check(w["component"] != "info-api", f"Witness {w['id']} must not belong to info-api")
    s = w["start"]
    out: dict[int, int] = {}
    for rel in resolve_rels(w, ev_cache):
        off = rel["offset"]
        add = rel.get("addend", -4)
        disp = struct.unpack_from("<i", data, ttext["offset"] + (s - ttext["address"]) + off)[0]
        out[off] = s + off + disp - add
    return out


def build_or_check(check_only: bool) -> None:
    target_path = ROOT / TARGET_REL
    data = target_path.read_bytes()
    actual_sha = sha256_bytes(data)
    check(actual_sha == TARGET_SHA, f"Target SHA-256 mismatch: {actual_sha} != {TARGET_SHA}")

    secs = {s["name"]: s for s in sections(data)}
    ttext = secs[".text"]
    tro = secs[".rodata"]
    ro_bytes = data[tro["offset"] : tro["offset"] + tro["size"]]
    ro_va = tro["address"]

    bw = load_registry(ROOT)
    by_id = {w["id"]: w for w in bw["windows"]}
    ev_cache: dict = {}

    # 1. Independently resolve non-info-api witnesses for PerpAssetCtxApi / SpotAssetCtxApi serializers.
    fees_wt = recover_witness_targets(data, ttext, by_id[FEES_SER_WITNESS], ev_cache)
    ser_str_va = fees_wt[76]
    check(fees_wt[117] == ser_str_va, "Inconsistent string-field serializer helper in fees witness")

    risk_wt = recover_witness_targets(data, ttext, by_id[RISK_SER_WITNESS], ev_cache)
    ser_opt_str_va = risk_wt[156]

    exch_wt = recover_witness_targets(data, ttext, by_id[EXCHANGE_SER_WITNESS], ev_cache)
    check(exch_wt[76] == ser_str_va, "Exchange witness disagrees on string-field serializer helper")
    close_brace_va = exch_wt[241]

    oracle_px_va = find_unique_rodata_in_band(ro_bytes, ro_va, b"oraclePx", 0x458000, 0x45B000)

    # 2. Independently scan all 40 .rodata.cst16 SIMD chunks for InfoRequest JSON visit_str.
    cst16_by_off = {off: (find_unique_cst16(ro_bytes, ro_va, ch), ch) for off, ch in ENUM_2744200_CST16}

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    records = []
    previous_entries = []
    placed_buf = bytearray()
    total_shift8 = 0
    total_jt_shift4 = 0

    for wid in TARGET_WINDOW_IDS:
        base = by_id[wid]
        # Replay the original partially linked inputs after a subsequent placement.
        while base.get("prior_candidate") and not base["relocations"]:
            prior = base["prior_candidate"]
            for key in ("id", "component", "target", "start", "end", "target_body_sha256"):
                check(prior[key] == base[key], f"Replacement identity mismatch for {wid}")
            base = prior
        s, e = base["start"], base["end"]
        sz = e - s
        tbody = data[ttext["offset"] + (s - ttext["address"]) : ttext["offset"] + (e - ttext["address"])]
        check(sha256_bytes(tbody) == base["target_body_sha256"], f"Target body SHA mismatch for {wid}")

        src_all = (ROOT / base["source"]["path"]).read_bytes()
        src_off = base["source"].get("offset", 0)
        unlinked = src_all[src_off : src_off + sz]
        check(sha256_bytes(unlinked) == base["source"]["body_sha256"], f"Source SHA mismatch for {wid}")

        rels = resolve_rels(base, ev_cache)
        fields = []

        if wid == "node115-fp-w3-enum-info-request-json-2744200":
            valid_offs = {ins.address for ins in md.disasm(unlinked, 0)}
            ncells = extract_switch_ncells(md, unlinked)
            check(ncells == 24, f"Expected 24 switch cells for 2744200, got {ncells}")
            jt_va = find_unique_jt(ro_bytes, ro_va, s, valid_offs, ncells)
            for r in rels:
                off = r["offset"]
                rkind = r.get("kind", r.get("type"))
                addend = r.get("addend", -4)
                check(rkind == 2, f"Unexpected reloc kind {rkind} in {wid}")
                if off == 20:
                    dest, basis = jt_va, "blind_rodata_jt:info_request_json_24cell"
                elif off in cst16_by_off:
                    dest, ch = cst16_by_off[off]
                    basis = f"unique_cst16:{ch.rstrip(b'\\x00').decode('latin1')}"
                else:
                    raise RuntimeError(f"Unmapped PC32 off={off} in {wid}")
                fields.append({
                    "offset": off,
                    "width": 4,
                    "kind": rkind,
                    "addend": addend,
                    "destination": dest,
                    "basis": basis,
                })
        else:
            opt_offs = SER4_OPT_STR_OFFSETS[wid]
            pc32_list = [r["offset"] for r in rels if r.get("kind", r.get("type")) == 2]
            last_pc32_off = pc32_list[-1]
            for r in rels:
                off = r["offset"]
                rkind = r.get("kind", r.get("type"))
                addend = r.get("addend", -4)
                if rkind == 4:
                    if off in opt_offs:
                        dest, basis = ser_opt_str_va, f"witness_text:{RISK_SER_WITNESS}:serialize_opt_str_field"
                    else:
                        dest, basis = ser_str_va, f"witness_text:{FEES_SER_WITNESS}:serialize_str_field"
                elif rkind == 2:
                    if off == last_pc32_off:
                        dest, basis = close_brace_va, f"witness_rodata:{EXCHANGE_SER_WITNESS}:close_brace"
                    elif wid == "node115-fp-ser4-info-api-2ed7ce0" and off == 291:
                        dest, basis = oracle_px_va, "unique_rodata_band:oraclePx"
                    else:
                        raise RuntimeError(f"Unmapped PC32 off={off} in {wid}")
                else:
                    raise RuntimeError(f"Unexpected reloc kind {rkind} in {wid}")
                fields.append({
                    "offset": off,
                    "width": 4,
                    "kind": rkind,
                    "addend": addend,
                    "destination": dest,
                    "basis": basis,
                })

        placed = bytearray(unlinked)
        orig_slots: list[tuple[int, bytes]] = []
        for f in fields:
            off = f["offset"]
            orig_slots.append((off, bytes(placed[off : off + 4])))
            disp = f["destination"] + f["addend"] - (s + off)
            struct.pack_into("<i", placed, off, disp)

        cmp_before = compare(unlinked, tbody, rels)
        cmp_after = compare(bytes(placed), tbody, [])
        check(
            cmp_after["raw_equal"],
            f"Placement failed raw_equal for {wid}: diffs={cmp_after['raw_difference_offsets'][:10]}",
        )

        # Reversibility control.
        reverted = bytearray(placed)
        for off, orig4 in orig_slots:
            reverted[off : off + 4] = orig4
        check(bytes(reverted) == unlinked, f"Reversibility failed for {wid}")

        # Negative controls: +8 shift on every placed field, +4 on every JT, 1-bit flip on byte 0.
        for f in fields:
            off = f["offset"]
            bad8 = bytearray(placed)
            struct.pack_into("<i", bad8, off, (f["destination"] + 8) + f["addend"] - (s + off))
            check(bytes(bad8) != tbody, f"+8 shift control unexpectedly matched for {wid}@{off}")
            total_shift8 += 1
            if f["basis"].startswith("blind_rodata_jt:"):
                bad4 = bytearray(placed)
                struct.pack_into("<i", bad4, off, (f["destination"] + 4) + f["addend"] - (s + off))
                check(bytes(bad4) != tbody, f"+4 JT shift control unexpectedly matched for {wid}@{off}")
                total_jt_shift4 += 1

        flipped = bytearray(placed)
        flipped[0] ^= 0x01
        check(bytes(flipped) != tbody, f"1-bit flip control unexpectedly matched for {wid}")

        poff = len(placed_buf)
        placed_buf.extend(placed)
        psha = sha256_bytes(bytes(placed))

        records.append({
            "id": wid,
            "component": "info-api",
            "start_va": hex(s),
            "end_va": hex(e),
            "start": s,
            "end": e,
            "size": sz,
            "placed_offset": poff,
            "target_body_sha256": base["target_body_sha256"],
            "unlinked_body_sha256": base["source"]["body_sha256"],
            "placed_body_sha256": psha,
            "raw_equal_before": cmp_before["raw_equal_bytes"],
            "raw_equal_after": cmp_after["raw_equal_bytes"],
            "fields": fields,
            "relocations": [],
        })
        previous_entries.append(base)

    summary = {
        "windows": len(records),
        "total_bytes": sum(r["size"] for r in records),
        "raw_equal_windows_before": 0,
        "raw_equal_windows_after": len(records),
        "raw_equal_bytes_before": sum(r["raw_equal_before"] for r in records),
        "raw_equal_bytes_after": sum(r["raw_equal_after"] for r in records),
        "raw_equal_bytes_gain": sum(r["raw_equal_after"] - r["raw_equal_before"] for r in records),
        "relocations_placed": sum(len(r["fields"]) for r in records),
        "relocations_remaining": 0,
        "shift8_controls_failed": total_shift8,
        "jt_shift4_controls_failed": total_jt_shift4,
        "bitflip_controls_failed": len(records),
        "reversibility_verified": len(records),
        "placed_bin_sha256": sha256_bytes(bytes(placed_buf)),
    }

    doc = {
        "schema_version": 1,
        "packet": "RE-012-i3921-info-api-enum-and-ctx-raw-equal",
        "issue": 3921,
        "component": "info-api",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA},
        "witnesses": {
            "fees_serialize_str_field": FEES_SER_WITNESS,
            "risk_serialize_opt_str_field": RISK_SER_WITNESS,
            "exchange_close_brace": EXCHANGE_SER_WITNESS,
        },
        "summary": summary,
        "records": records,
    }

    comp_text = json.dumps(doc, indent=2) + "\n"
    prev_text = json.dumps(previous_entries, indent=2) + "\n"

    if check_only:
        check((PACKET_DIR / "placed.bin").read_bytes() == bytes(placed_buf), "placed.bin drift")
        check((PACKET_DIR / "comparison.json").read_text(encoding="utf-8") == comp_text, "comparison.json drift")
        check((PACKET_DIR / "previous.json").read_text(encoding="utf-8") == prev_text, "previous.json drift")
        print(json.dumps({"status": "CHECK_PASS", "summary": summary}, indent=2))
        return

    PACKET_DIR.mkdir(parents=True, exist_ok=True)
    (PACKET_DIR / "placed.bin").write_bytes(bytes(placed_buf))
    (PACKET_DIR / "comparison.json").write_text(comp_text, encoding="utf-8")
    (PACKET_DIR / "previous.json").write_text(prev_text, encoding="utf-8")
    print(json.dumps({"status": "BUILT", "summary": summary}, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    build_or_check(check_only=args.check)
