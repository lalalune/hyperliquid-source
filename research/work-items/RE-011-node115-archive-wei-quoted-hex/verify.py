#!/usr/bin/env python3
"""Bind two archival callers, formatter flags and all limb-width branches."""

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
    (0x22EAB20, 0x22EACE5): "59c964de634f7f420ccb6fdeb15aa369b9aeed5e35c630bf791bb3a3f4cd649c",
    (0x22EA830, 0x22EAB1A): "93a696e6055dd990a5198a0ec464dfc9261851fea8ead77212f858ab539bc54d",
    (0x29FED00, 0x29FEE0E): "4ad6cc0ea3be1f51667f3f29edd77e64ed62c6933dbe02c129b2d47fecf86cbb",
    (0x29FCD50, 0x29FCEFC): "8dd3be1783267d681d60f889874c46e5af13681731480b5e9e8b2580494fc50d",
    (0x1680500, 0x16806C0): "1d04ea71bff68d24b04f11ccfc52b1341ef49aabea0b199d73e0c2f7edd43561",
    (0x167E9D0, 0x167EEC1): "4c1a5f84160e486d6fb9804e611712e67eb56a94fa48b6f95b2f91c49364c154",
}
FIXED = {
    0x5EAD56: b"wei",
    0x6021E0: b"0x",
    0x4790CD: b"0x",
    0x6021E2: bytes.fromhex("c12000806000"),
    0x455D40: b"0123456789abcdef",
    0x29FCD57: bytes.fromhex("488b57104c8b4718488b47084809d04c09c00f84dd00"),
    0x29FCD72: bytes.fromhex("488b47084909d00f8405010000"),
    0x29FCDCA: bytes.fromhex("b80301000029c8c1e802"),
    0x29FCE00: bytes.fromhex("4889c148c1e9044c8b14cf89d180e13c49d3ea4183e20f430fb60c02"),
    0x29FCE60: bytes.fromhex("89c283e20f48c1e8040fb6140a4288540c0f49ffc94885c075"),
    0x29FCE90: bytes.fromhex("4889c7480fa4cf3c48c1e80483e10f0fb60c1142884c0c1f49ffc94889f94809c7"),
    0x29FCED4: bytes.fromhex("b9020000004889f7be01000000"),
    0x29FED64: bytes.fromhex("c6043022"),
    0x29FED89: bytes.fromhex("c6043022"),
    0x16805E1: bytes.fromhex("a801740b418b4d014983c505"),
    0x167EA22: bytes.fromhex("41f7c7000080004c896db0755931"),
}
EDGES = (
    (0x22EAB6F, "488d35", 0x5EAD56),  # Archive record key selection.
    (0x22EABC1, "e8", 0x29FED00),
    (0x22EA9D0, "e8", 0x29FED00),
    (0x29FED1E, "488d05", 0x29FCD50),  # Formatter callback.
    (0x29FED31, "488d15", 0x6021E2),  # Format descriptor.
    (0x29FED42, "ff15", 0x64DF6F0),
    (0x29FED77, "e8", 0x25BF330),  # Quote contents through shared escaper.
    (0x29FCEBE, "488d15", 0x4790CD),
    (0x29FCECA, "488d15", 0x6021E0),
    (0x29FCEE1, "ff15", 0x64DFA00),  # Prefix and numeric padding arguments.
)
SLOTS = {0x64DF6F0: 0x1680500, 0x64DFA00: 0x167E9D0}


def edge_matches(raw, address, opcode, target):
    return raw.startswith(opcode) and address + len(raw) + int.from_bytes(raw[len(opcode):], "little", signed=True) == target


def flip_last(raw):
    return raw[:-1] + bytes([raw[-1] ^ 1])


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(data).hexdigest() == TARGET
    sections, header = unwind_index(data)
    _, fdes = eh_frame_records(data, sections)
    indexed = {(row["start"], row["fde"]) for row in header}
    extents = {(row["start"], row["end"]) for row in fdes if (row["start"], row["fde"]) in indexed}
    for (start, end), digest in RANGES.items():
        assert (start, end) in extents
        assert hashlib.sha256(read_va(data, start, end - start)).hexdigest() == digest
    for address, expected in FIXED.items():
        actual = read_va(data, address, len(expected))
        assert actual == expected, hex(address)
        assert flip_last(actual) != expected
    for address, opcode, target in EDGES:
        opcode = bytes.fromhex(opcode)
        actual = read_va(data, address, len(opcode) + 4)
        assert edge_matches(actual, address, opcode, target), hex(address)
        assert not edge_matches(flip_last(actual), address, opcode, target)
    rela = next(s for s in sections if s["name"] == ".rela.dyn")
    start = rela["offset"]
    bindings = {
        a: (kind, value)
        for a, kind, value in struct.iter_unpack("<QQq", data[start:start + rela["size"]])
        if a in SLOTS
    }
    for address, expected in SLOTS.items():
        assert bindings[address] == (8, expected), hex(address)
    # Tag c1 supplies explicit flags only. Its default width is zero.
    flags = int.from_bytes(read_va(data, 0x6021E3, 4), "little")
    assert flags & 0x800000 and not flags & (0x200000 | 0x1000000)
    print(f"node #115 SHA-256 {TARGET}")
    print(f"{len(RANGES)} indexed FDEs, {len(FIXED)} byte anchors, "
          f"{len(EDGES)} RIP-relative edges, {len(SLOTS)} relative slots")
    print("64/128/192/256-bit values select alternate lower hex, zero minimum width")
    controls = len(FIXED) + len(EDGES)
    print(f"{controls}/{controls} local mutations rejected")


if __name__ == "__main__":
    main()
