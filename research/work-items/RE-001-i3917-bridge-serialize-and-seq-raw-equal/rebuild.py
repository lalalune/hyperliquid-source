#!/usr/bin/env python3
"""Independent relocation placement for 11 node #115 first-party bridge windows (4,959 B -> 100% raw-equal).

Zero native-displacement reading for target prediction:
- 5 BridgeEvent::serialize (Fam34) windows (2,805 B, 75 relocations):
  - .rodata jump tables (5 sites): blind 6-cell instruction-boundary jump-table scan.
  - .rodata 5-variant contiguous block (25 sites): exact 3-hit scan for
    b"DepositInvalidatedWithdrawalRequestedWithdrawalFinalizedWithdrawalFinalizedValidatorSetUpdate",
    indexed 1-to-1 by CGU band (0: <0x3800000, 1: 0x3800000..0x5000000, 2: >=0x5000000),
    with deterministic variant offsets (+0, +66, +28, +47, +7).
  - .rodata 6th variant singleton (5 sites): unique 1-hit scan for
    b"RequestedValidatorSetUpdateEvent".
  - .text serialize helpers (40 sites): CGU-scoped helpers independently recovered from
    non-bridge `risk` enum-serialize witnesses (`node115-fp-ser-risk-22e3a20`,
    `node115-fp-ser-risk-366c890`, `node115-fp-ser-risk-4d72e00`).
- 6 UserAndUsd::visit_seq & DestinationAndUsd::visit_seq windows (2,154 B, 54 relocations):
  - .data.rel.ro Expected vtable, panic Location, .text callees, and .got panic slot
    (42 sites): independently recovered per CGU from non-bridge `fees` `visit_seq` witnesses
    (`node115-fp-wst-w1-fees-180de20`, `node115-fp-wst-w1-fees-2f92e00`,
    `node115-fp-wst-w1-fees-47e5740`).
  - .data.rel.ro fat-pointer labels (12 sites): unique `.rela.dyn` R_X86_64_RELATIVE scan for
    `"struct UserAndUsd with 2 elements"` (33 B) / `"struct DestinationAndUsd with 2 elements"`
    (40 B) inside `[vtable, vtable + 0x1000)` of the CGU's recovered Expected vtable.

Cross-host deterministic (no runtime Python/library versions embedded in comparison.json)
and `-O`-safe (all invariants raise RuntimeError rather than using assert).
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = "research/work-items/RE-001-i3917-bridge-serialize-and-seq-raw-equal"
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import capstone
from byte_progress import compare, load_registry
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

SER_WINDOW_IDS = [
    "node115-fp-ser-bridge-291ee60",
    "node115-fp-ser-bridge-291f0a0",
    "node115-fp-ser-bridge-44d2b50",
    "node115-fp-ser-bridge-5afbd90",
    "node115-fp-ser-bridge-5afbfd0",
]

SEQ_WINDOW_SPECS = [
    ("node115-fp-wst-w1-bridge-1802cc0", 0, b"struct UserAndUsd with 2 elements"),
    ("node115-fp-wst-w1-bridge-18099e0", 0, b"struct DestinationAndUsd with 2 elements"),
    ("node115-fp-wst-w1-bridge-2f87190", 1, b"struct UserAndUsd with 2 elements"),
    ("node115-fp-wst-w1-bridge-2f8e3b0", 1, b"struct DestinationAndUsd with 2 elements"),
    ("node115-fp-wst-w1-bridge-47d9fd0", 2, b"struct UserAndUsd with 2 elements"),
    ("node115-fp-wst-w1-bridge-47e10f0", 2, b"struct DestinationAndUsd with 2 elements"),
]

# Independent non-bridge witnesses.
RISK_SER_WITNESSES = {
    0: "node115-fp-ser-risk-22e3a20",
    1: "node115-fp-ser-risk-366c890",
    2: "node115-fp-ser-risk-4d72e00",
}
FEES_SEQ_WITNESSES = {
    0: "node115-fp-wst-w1-fees-180de20",
    1: "node115-fp-wst-w1-fees-2f92e00",
    2: "node115-fp-wst-w1-fees-47e5740",
}

BRIDGE_EVENT_5BLOCK = (
    b"DepositInvalidatedWithdrawalRequestedWithdrawal"
    b"FinalizedWithdrawalFinalizedValidatorSetUpdate"
)
BRIDGE_EVENT_6TH = b"RequestedValidatorSetUpdateEvent"
# Exact PC32 offsets in the 561B BridgeEvent::serialize body after the jump table at off=7:
# off=54 Deposit (+0), off=102 FinalizedValidatorSetUpdate (+66),
# off=150 RequestedWithdrawal (+28), off=198 FinalizedWithdrawal (+47),
# off=243 InvalidatedWithdrawal (+7), off=288 RequestedValidatorSetUpdateEvent (singleton).
SER_VARIANT_OFFSETS = [
    (54, 0, "Deposit"),
    (102, 66, "FinalizedValidatorSetUpdate"),
    (150, 28, "RequestedWithdrawal"),
    (198, 47, "FinalizedWithdrawal"),
    (243, 7, "InvalidatedWithdrawal"),
]


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ser_cgu_of(start_va: int) -> int:
    if start_va < 0x3800000:
        return 0
    if start_va < 0x5000000:
        return 1
    return 2


def resolve_rels(w: dict, ev_cache: dict, prefer_unlinked: bool = False) -> list:
    base = w
    if prefer_unlinked:
        while isinstance(base.get("prior_candidate"), dict):
            base = base["prior_candidate"]
    rref = base.get("relocations")
    if rref is None and isinstance(base.get("prior_candidate"), dict):
        rref = base["prior_candidate"].get("relocations")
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


def parse_rela_dyn_relative(data: bytes, secs: dict) -> dict[int, int]:
    trd = secs[".rela.dyn"]
    rel_map: dict[int, int] = {}
    for off in range(trd["offset"], trd["offset"] + trd["size"], 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_map[r_offset] = r_addend
    return rel_map


def find_all_bytes(haystack: bytes, base_va: int, needle: bytes) -> list[int]:
    hits: list[int] = []
    pos = 0
    while True:
        idx = haystack.find(needle, pos)
        if idx == -1:
            break
        hits.append(base_va + idx)
        pos = idx + 1
    return hits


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


def find_unique_fatptr_near_vtable(
    data: bytes, tro: dict, tdr: dict, rel_map: dict[int, int], vtable_va: int, label: bytes
) -> int:
    hits: list[int] = []
    lo, hi = vtable_va, vtable_va + 0x1000
    for va, ptr in rel_map.items():
        if lo <= va < hi and tro["address"] <= ptr < tro["address"] + tro["size"]:
            length = struct.unpack_from("<Q", data, tdr["offset"] + (va + 8 - tdr["address"]))[0]
            if length == len(label):
                ro_off = tro["offset"] + (ptr - tro["address"])
                if data[ro_off : ro_off + length] == label:
                    hits.append(va)
    check(
        len(hits) == 1,
        f"Expected 1 fat-ptr for {label!r} in [{hex(lo)}, {hex(hi)}), got {[hex(x) for x in hits]}",
    )
    return hits[0]


def recover_witness_targets(data: bytes, ttext: dict, w: dict, ev_cache: dict) -> dict[int, int]:
    """Read relocation targets from an independent NON-bridge witness window."""
    check(w["component"] != "bridge", f"Witness {w['id']} must not belong to bridge")
    s = w["start"]
    out: dict[int, int] = {}
    for rel in resolve_rels(w, ev_cache, prefer_unlinked=True):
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
    tdr = secs[".data.rel.ro"]
    ro_bytes = data[tro["offset"] : tro["offset"] + tro["size"]]
    ro_va = tro["address"]
    rel_map = parse_rela_dyn_relative(data, secs)

    bw = load_registry(ROOT)
    by_id = {w["id"]: w for w in bw["windows"]}
    ev_cache: dict = {}

    # 1. Independently scan .rodata for BridgeEvent 5-variant blocks (3 CGUs) & 6th variant singleton.
    block_hits = find_all_bytes(ro_bytes, ro_va, BRIDGE_EVENT_5BLOCK)
    check(len(block_hits) == 3, f"Expected exactly 3 BridgeEvent 5-variant blocks, got {[hex(x) for x in block_hits]}")
    s6_hits = find_all_bytes(ro_bytes, ro_va, BRIDGE_EVENT_6TH)
    check(len(s6_hits) == 1, f"Expected exactly 1 singleton for {BRIDGE_EVENT_6TH!r}, got {[hex(x) for x in s6_hits]}")
    s6_va = s6_hits[0]

    # 2. Independently recover BridgeEvent::serialize .text callees from non-bridge `risk` witnesses.
    ser_helpers: dict[int, tuple[int, int]] = {}
    for cgu, wid in RISK_SER_WITNESSES.items():
        wt = recover_witness_targets(data, ttext, by_id[wid], ev_cache)
        # In every risk Fam34 witness, the first PLT32 call is serialize_str, followed by write_str_len calls.
        w_rels = resolve_rels(by_id[wid], ev_cache, prefer_unlinked=True)
        plt32_offs = [r["offset"] for r in w_rels if r.get("kind", r.get("type")) == 4]
        check(len(plt32_offs) >= 2, f"Expected >=2 PLT32 calls in witness {wid}")
        ser_str_va = wt[plt32_offs[0]]
        write_len_va = wt[plt32_offs[1]]
        check(all(wt[o] == write_len_va for o in plt32_offs[1:]), f"Inconsistent helper calls in witness {wid}")
        ser_helpers[cgu] = (ser_str_va, write_len_va)

    # 3. Independently recover visit_seq CGU helpers from non-bridge `fees` witnesses.
    seq_helpers: dict[int, dict[str, int]] = {}
    for cgu, wid in FEES_SEQ_WITNESSES.items():
        wt = recover_witness_targets(data, ttext, by_id[wid], ev_cache)
        w_rels = resolve_rels(by_id[wid], ev_cache, prefer_unlinked=True)
        # In every fees visit_seq witness:
        # rel[1] = Expected vtable (.data.rel.ro), rel[2] = invalid_length (.text),
        # rel[3] = element deserializer (.text), rel[-2] = panic Location (.data.rel.ro),
        # rel[-1] = panic GOT slot (.got).
        seq_helpers[cgu] = {
            "vtable": wt[w_rels[1]["offset"]],
            "invalid_length": wt[w_rels[2]["offset"]],
            "elem_de": wt[w_rels[3]["offset"]],
            "panic_loc": wt[w_rels[-2]["offset"]],
            "panic_got": wt[w_rels[-1]["offset"]],
        }

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    records = []
    previous_entries = []
    placed_buf = bytearray()
    total_shift8 = 0
    total_jt_shift4 = 0

    all_tasks: list[tuple[str, str, int, bytes | None]] = [
        ("ser", wid, ser_cgu_of(by_id[wid]["start"]), None) for wid in SER_WINDOW_IDS
    ] + [
        ("seq", wid, cgu, label) for wid, cgu, label in SEQ_WINDOW_SPECS
    ]

    for family, wid, cgu, seq_label in all_tasks:
        base = by_id[wid]
        while base.get("relocations") is None and base.get("prior_candidate"):
            base = base["prior_candidate"]
        s, e = base["start"], base["end"]
        sz = e - s
        tbody = data[ttext["offset"] + (s - ttext["address"]) : ttext["offset"] + (e - ttext["address"])]
        check(sha256_bytes(tbody) == base["target_body_sha256"], f"Target body SHA mismatch for {wid}")

        src_all = (ROOT / base["source"]["path"]).read_bytes()
        src_off = base["source"].get("offset", 0)
        unlinked = src_all[src_off : src_off + sz]
        check(sha256_bytes(unlinked) == base["source"]["body_sha256"], f"Unlinked SHA mismatch for {wid}")

        rels = resolve_rels(base, ev_cache)
        fields = []

        if family == "ser":
            valid_offs = {ins.address for ins in md.disasm(unlinked, 0)}
            jt_va = find_unique_jt(ro_bytes, ro_va, s, valid_offs, 6)
            blk_va = block_hits[cgu]
            ser_str_va, write_len_va = ser_helpers[cgu]
            var_by_off = {off: (blk_va + delta, vname) for off, delta, vname in SER_VARIANT_OFFSETS}
            plt32_idx = 0
            for r in rels:
                off = r["offset"]
                rkind = r.get("kind", r.get("type"))
                addend = r.get("addend", -4)
                if rkind == 2:
                    if off == 7:
                        dest, basis = jt_va, "blind_rodata_jt:bridge_event_serialize_6cell"
                    elif off in var_by_off:
                        dest, vname = var_by_off[off]
                        basis = f"cgu{cgu}_rodata_5block:{vname}"
                    elif off == 288:
                        dest, basis = s6_va, "unique_rodata_singleton:RequestedValidatorSetUpdateEvent"
                    else:
                        raise RuntimeError(f"Unmapped PC32 off={off} in {wid}")
                elif rkind == 4:
                    if plt32_idx == 0:
                        dest, basis = ser_str_va, f"witness_text:{RISK_SER_WITNESSES[cgu]}:serialize_str"
                    else:
                        dest, basis = write_len_va, f"witness_text:{RISK_SER_WITNESSES[cgu]}:write_str_len"
                    plt32_idx += 1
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
        else:
            check(seq_label is not None, f"Missing seq_label for {wid}")
            h = seq_helpers[cgu]
            fatptr_va = find_unique_fatptr_near_vtable(data, tro, tdr, rel_map, h["vtable"], seq_label)
            witness_id = FEES_SEQ_WITNESSES[cgu]
            pc32_idx = 0
            plt32_idx = 0
            for r in rels:
                off = r["offset"]
                rkind = r.get("kind", r.get("type"))
                addend = r.get("addend", -4)
                if rkind == 2:
                    if pc32_idx in (0, 2):
                        dest, basis = fatptr_va, f"cgu{cgu}_relro_fatptr:{seq_label.decode('ascii')}"
                    elif pc32_idx in (1, 3):
                        dest, basis = h["vtable"], f"witness_relro:{witness_id}:expected_vtable"
                    elif pc32_idx == 4:
                        dest, basis = h["panic_loc"], f"witness_relro:{witness_id}:panic_location"
                    else:
                        raise RuntimeError(f"Unexpected PC32 #{pc32_idx} at off={off} in {wid}")
                    pc32_idx += 1
                elif rkind == 4:
                    if plt32_idx in (0, 2):
                        dest, basis = h["invalid_length"], f"witness_text:{witness_id}:invalid_length"
                    elif plt32_idx == 1:
                        dest, basis = h["elem_de"], f"witness_text:{witness_id}:elem_deserialize"
                    else:
                        raise RuntimeError(f"Unexpected PLT32 #{plt32_idx} at off={off} in {wid}")
                    plt32_idx += 1
                elif rkind == 9:
                    dest, basis = h["panic_got"], f"witness_got:{witness_id}:panic_got"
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
            "component": "bridge",
            "family": family,
            "cgu": cgu,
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
        "packet": "RE-001-i3917-bridge-serialize-and-seq-raw-equal",
        "issue": 3917,
        "component": "bridge",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA},
        "witnesses": {
            "risk_enum_serialize": {f"cgu{k}": v for k, v in RISK_SER_WITNESSES.items()},
            "fees_visit_seq": {f"cgu{k}": v for k, v in FEES_SEQ_WITNESSES.items()},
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
