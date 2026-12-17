#!/usr/bin/env python3
"""Authenticate the captured JSON text reader and its selected static call edges."""

import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RANGES = {
    (0x2631B90, 0x2631D43): "36bc4dcfa61514c2b1a47af1611f02b29f06ef3b44c0b812fb9df4750b6a893e",
    (0x5C572B0, 0x5C575DA): "acc761f1f92002d40ed56a383fbbf4c423fd7b768d98de59d0a9ca94c0da37ec",
    (0x16815E0, 0x16817D7): "3ff2fdb7228f89579b15327cfe53871b0d275e0c54668dfeca9b349800836de0",
}
ANCHORS = (
    (0x2631BBB, "4889422848c7421000000000", "caller updates cursor and resets scratch"),
    (0x5C572F2, "be010000004c89e2", "strict escape flag and scratch argument"),
    (0x5C57403, "4d897e10", "scratch path stores cursor before validation"),
    (0x5C5741A, "807c242000", "test scratch validator result"),
    (0x5C57434, "48c70301000000", "scratch success tag"),
    (0x5C57446, "48c70302000000", "error tag"),
    (0x5C57461, "4d897e10", "borrowed path stores cursor before validation"),
    (0x5C57473, "807c242000", "test borrowed validator result"),
    (0x5C5748D, "48c70300000000", "borrowed success tag"),
    (0x5C574E0, "48c74424380f000000", "scratch UTF-8 error code"),
    (0x5C5752E, "48c74424380f000000", "borrowed UTF-8 error code"),
)
CALLS = (
    (0x2631BCC, b"\xff\x15", 0x64E4CE0),
    (0x5C572FA, b"\xe8", 0x5C55F50),
    (0x5C5730F, b"\xe8", 0x5C567C0),
    (0x5C57414, b"\xff\x15", 0x64DFCA8),
    (0x5C5746D, b"\xff\x15", 0x64DFCA8),
)
SLOTS = {0x64E4CE0: 0x5C572B0, 0x64DFCA8: 0x16815E0}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_anchor(observed, expected, role):
    require(observed == expected, role)


def check_call(observed, va, opcode, target):
    require(observed.startswith(opcode), f"call opcode at {va:#x}")
    rel = int.from_bytes(observed[len(opcode):], "little", signed=True)
    require(va + len(observed) + rel == target, f"call target at {va:#x}")


def check_slot(record, expected):
    require(record == (8, expected), f"expected relative relocation to {expected:#x}")


def reject(check, *args):
    try:
        check(*args)
    except ValueError:
        return
    raise AssertionError(f"accepted mutation: {check.__name__} {args}")


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(data).hexdigest() == TARGET, "target SHA-256")
    sections, header = unwind_index(data)
    _, records = eh_frame_records(data, sections)
    indexed = {(row["start"], row["fde"]) for row in header}
    extents = {
        (row["start"], row["end"])
        for row in records
        if (row["start"], row["fde"]) in indexed
    }
    for (start, end), digest in RANGES.items():
        require((start, end) in extents, f"indexed FDE {start:#x}..{end:#x}")
        require(hashlib.sha256(read_va(data, start, end - start)).hexdigest() == digest,
                f"body SHA-256 at {start:#x}")
    for va, raw, role in ANCHORS:
        expected = bytes.fromhex(raw)
        observed = read_va(data, va, len(expected))
        check_anchor(observed, expected, role)
        reject(check_anchor, observed[:-1] + bytes([observed[-1] ^ 1]), expected, role)
    for va, opcode, target in CALLS:
        observed = read_va(data, va, len(opcode) + 4)
        check_call(observed, va, opcode, target)
        reject(check_call, observed[:-1] + bytes([observed[-1] ^ 1]), va, opcode, target)
    rela = next(section for section in sections if section["name"] == ".rela.dyn")
    offset = rela["offset"]
    relocations = {
        va: (kind, target)
        for va, kind, target in struct.iter_unpack("<QQq", data[offset:offset + rela["size"]])
        if va in SLOTS
    }
    for slot, expected in SLOTS.items():
        check_slot(relocations.get(slot), expected)
        reject(check_slot, (8, expected + 1), expected)
    controls = len(ANCHORS) + len(CALLS) + len(SLOTS)
    print(f"node #115 SHA-256 {TARGET}")
    print(f"{len(RANGES)} indexed FDEs, {len(ANCHORS)} operand anchors, "
          f"{len(CALLS)} call edges and {len(SLOTS)} relative slots verified")
    print(f"{controls}/{controls} local mutations rejected below the whole-ELF digest guard")


if __name__ == "__main__":
    main()
