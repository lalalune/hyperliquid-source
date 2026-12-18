"""Test a complete alternate newtype build at the direct OutcomeDeployer call."""
import json
from pathlib import Path
import struct

from replay import PACKETS, elf, require


def relative(t, va, offset):
    return va + offset + 4 + struct.unpack("<i", t.read(va+offset, 4))[0]


def deployer(t, long_body, fields, string_writer, candidates):
    require(len(long_body) == 219 and len(fields) == 4, "long variant")
    require([f["offset"] for f in fields] == [98, 109, 187, 201], "long fields")
    require("to_hex_raw" in fields[0]["symbol"] and fields[0]["symbol"] == fields[2]["symbol"], "hex")
    require("write_str" in fields[1]["symbol"], "str")
    long_hits = []
    for va in candidates[219]:
        code = t.read(va, 219)
        if elf.bp.compare(long_body, code, elf.strip(fields))["relocation_qualified"]:
            long_hits.append((va, relative(t, va, 109)))
    print("219-byte build", elf.sha(long_body), [(hex(a), hex(b)) for a, b in long_hits])
    witness, = [va for va, writer in long_hits if writer == string_writer]
    slot = relative(t, witness, 98)
    require(slot == relative(t, witness, 187), "two formatter calls")
    dyn = t.secs[".rela.dyn"]
    entries = struct.iter_unpack("<QQq", elf.rodata(t, dyn["addr"], dyn["size"]))
    require([(kind, ptr) for addr, kind, ptr in entries if addr == slot] == [(8, 0x2eabb50)], "hex GOT")
    # Use the separate buffered short instance for the pooled extension error.
    sibling = 0x41a2540
    require(t.fde_extent(sibling) == 177, "sibling FDE")
    literal = relative(t, sibling, 159)
    require(elf.rodata(t, literal, 14) == b"expected tuple", "error string")
    source = PACKETS / "RE-010-alt-action-serializers"
    report = json.loads((source / "comparison.json").read_bytes())
    require(report["target_sha256"] == elf.TARGET_SHA256, "alternate target")
    rec, = [r for r in report["records"] if r["start"] == sibling]
    require("serialize_newtype_struct" in rec["symbol"] and rec["end"] == sibling+177, "newtype")
    offset = rec["source_offset"]
    body = (source / "bodies.bin").read_bytes()[offset:offset+177]
    require(elf.sha(body) == rec["source_body_sha256"], "alternate build")
    require("to_hex_raw" in rec["refers"][0][1] and "write_str" in rec["refers"][1][1] and
            bytes.fromhex(rec["refers"][2][1]) == b"expected tuple", "alternate roles")
    rel = rec["relocations"]
    require([(r["offset"], r["kind"], r["width"], r["addend"]) for r in rel] ==
            [(98, 9, 4, -4), (109, 4, 4, -4), (159, 2, 4, -4)], "alternate RELA")
    require(elf.bp.compare(body, t.read(sibling, 177), rel)["relocation_qualified"], "buffered")
    print("177-byte build", elf.sha(body), "GOT, writer, error", hex(slot), hex(string_writer), hex(literal))
    hits = []
    for va in candidates[177]:
        dst = t.read(va, 177)
        raw = elf.bp.compare(body, dst, rel)
        if not raw["relocation_qualified"]:
            continue
        placed = bytearray(body)
        for field, dest in zip(rel, (slot, string_writer, literal)):
            pos = field["offset"]
            struct.pack_into("<i", placed, pos, dest-va-pos-4)
        print(hex(va), raw["raw_equal_bytes"], "raw, placed differences",
              [i for i, (x, y) in enumerate(zip(placed, dst)) if x != y])
        if placed == dst:
            hits.append(va)
            print("placed", elf.sha(placed))
            for field, wrong in zip(rel, (slot+8, relative(t, sibling, 109), relative(t, witness, 201))):
                pos = field["offset"]
                bad = placed.copy()
                struct.pack_into("<i", bad, pos, wrong-va-pos-4)
                require(bad != dst and elf.bp.compare(bad, dst, rel)["relocation_qualified"], "bad placement")
                print("rejected", pos, hex(wrong))
    match, = hits
    require(match != sibling, "writer distinction")
    return match
