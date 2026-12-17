#!/usr/bin/env python3
"""Read and authenticate JSON long-significand fallbacks without running the ELF."""

import hashlib
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RANGES = {
    (0x3EF20F0, 0x3EF2432): "b7054d2175f436a53ceddd9c5c9232b56a017657b72f2750f486565f58214844",
    (0x3EF2440, 0x3EF25C6): "72e2caea5827bc133b04ca355b4bf721591d3c16abdc4f48eb5a9f8ac411885f",
    (0x5C50E60, 0x5C5111A): "76ee7f620cd55ba4b22a219e296bff9da28410203ee2afc05d7bcc65a84e94a2",
    (0x5C515F0, 0x5C51878): "3cc4fd8777dcb843093bb953e9a098fcc82412fa80e106cc6980754b4ad01b0c",
    (0x5C51B90, 0x5C51D67): "3863a8513b9eb1c0f655ac98d57bd7e814e9b2bd3b375c56f442e023d6d004df",
    (0x5C52460, 0x5C525B3): "72148a651f5a7c11e5924a8ca33c63ee01e79581ce5e968e9cb8d4c605a8658f",
}
ANCHORS = (
    (0x3EF2515, "4c39c176c64c39d175064180fb0576bb", "whole retained coefficient limit"),
    (0x3EF2200, "4839d976134c39f10f85bb0100004080fd05", "fraction retained coefficient limit"),
    (0x5C51BDA, "4080fd0a73454e8d341049ffc6", "whole only skips ASCII digits"),
    (0x5C51C25, "4589d04180fe2e0f84ee00", "whole sets count scale before dot handoff"),
    (0x5C50EE0, "4c39d976134c39e10f85960100004080fd05", "whole-to-fraction can resume accumulation"),
    (0x5C50F42, "4501f00f80b5010000", "scale adjusted for accepted dotted digits"),
    (0x5C51084, "4501f00f8080000000", "preserve adjusted scale at second overflow"),
    (0x5C5248A, "80fb0977164c894e28", "fraction commits only another discarded digit"),
    (0x5C524A5, "4183cb204183fb657514", "post-discard exponent marker case fold"),
    (0x5C524ED, "3d35010000", "fraction scaling table bound"),
    (0x5C51C7A, "3d35010000", "whole scaling table bound"),
    (0x5C50F9B, "3d35010000", "dotted whole scaling table bound"),
)
EDGES = (
    (0x3EF252D, "ff15", 0x64E1340),
    (0x3EF23D5, "ff15", 0x64E1338),
    (0x5C51D26, "e8", 0x5C50E60),
    (0x5C510A4, "ff25", 0x64E1338),
    (0x5C51C46, "e8", 0x5C515F0),
    (0x5C50F6C, "e9", 0x5C515F0),
    (0x5C524B5, "e8", 0x5C515F0),
)
SLOTS = {0x64E1330: 0x945558, 0x64E1338: 0x5C52460, 0x64E1340: 0x5C51B90}


def edge_matches(code, address, opcode, target):
    if not code.startswith(opcode):
        return False
    offset = int.from_bytes(code[len(opcode):], "little", signed=True)
    return address + len(code) + offset == target


def mutate_last(code):
    return code[:-1] + bytes([code[-1] ^ 1])


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(data).hexdigest() == TARGET
    sections, header = unwind_index(data)
    _, rows = eh_frame_records(data, sections)
    indexed = {(row["start"], row["fde"]) for row in header}
    extents = {(row["start"], row["end"]) for row in rows if (row["start"], row["fde"]) in indexed}
    for (start, end), digest in RANGES.items():
        assert (start, end) in extents
        assert hashlib.sha256(read_va(data, start, end - start)).hexdigest() == digest
    for address, raw, role in ANCHORS:
        expected = bytes.fromhex(raw)
        observed = read_va(data, address, len(expected))
        assert observed == expected, (hex(address), role)
        assert mutate_last(observed) != expected
    for address, opcode, target in EDGES:
        opcode = bytes.fromhex(opcode)
        observed = read_va(data, address, len(opcode) + 4)
        assert edge_matches(observed, address, opcode, target), hex(address)
        assert not edge_matches(mutate_last(observed), address, opcode, target)
    section = next(row for row in sections if row["name"] == ".rela.dyn")
    offset = section["offset"]
    relocations = {
        address: (kind, value)
        for address, kind, value in struct.iter_unpack("<QQq", data[offset:offset + section["size"]])
        if address in SLOTS
    }
    for address, target in SLOTS.items():
        assert relocations[address] == (8, target), hex(address)
    table = struct.unpack("<309d", read_va(data, SLOTS[0x64E1330], 309 * 8))
    assert table == tuple(float(f"1e{i}") for i in range(309))
    print(f"node #115 SHA-256 {TARGET}")
    print(f"{len(RANGES)} indexed FDEs, {len(ANCHORS)} operand anchors, "
          f"{len(EDGES)} call/tail edges, {len(SLOTS)} relative slots, 309 powers of ten")
    controls = len(ANCHORS) + len(EDGES)
    print(f"{controls}/{controls} local instruction edits rejected")


if __name__ == "__main__":
    main()
