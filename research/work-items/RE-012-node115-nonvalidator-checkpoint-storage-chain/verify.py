#!/usr/bin/env python3
"""Authenticate the selected CLI -> startup loader -> engine handoff on node #115."""
import hashlib
import struct
from pathlib import Path

TARGET = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sections(data):
    if data[:6] != b"\x7fELF\x02\x01":
        raise ValueError("expected ELF64 little-endian")
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    rows = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize)
            for i in range(shnum)]
    names = rows[shstrndx]
    table = data[names[4]:names[4] + names[5]]
    out = {}
    for row in rows:
        end = table.find(b"\0", row[0])
        out[table[row[0]:end].decode()] = row
    return out


def va_offset(data, va, size):
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    hits = []
    for i in range(phnum):
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + i * phentsize)
        if p_type == 1 and p_vaddr <= va and va + size <= p_vaddr + p_filesz:
            hits.append(p_offset + va - p_vaddr)
    if len(hits) != 1:
        raise ValueError(f"ambiguous/non-file VA {va:#x}")
    return hits[0]


def rela_target(data, slot):
    sec = sections(data)[".rela.dyn"]
    off, size, entsize = sec[4], sec[5], sec[9]
    found = []
    for pos in range(off, off + size, entsize):
        r_offset, r_info, addend = struct.unpack_from("<QQq", data, pos)
        if r_offset == slot:
            found.append((r_info & 0xffffffff, addend))
    if len(found) != 1 or found[0][0] != 8:
        raise ValueError(f"missing unique R_X86_64_RELATIVE at {slot:#x}")
    return found[0][1]


SPANS = {
    # run-non-validator table target and its call into the parent async poller
    0x2ae45b7: "c6830b02000000",
    0x2ae4627: "e8c4680000",       # -> 0x2aeaef0
    0x2aec151: "e80a450000",       # -> 0x2af0660
    0x2af0a5f: "e80c110500",       # -> 0x2b41b70
    0x2b41f2d: "ff15f5579a03",     # -> relocated slot 0x64e7728
    0x2aec179: "ba80030000",       # 0x380-byte poll result prefix
    0x2aec184: "488bac2460070000",  # output field at rsp+0x380
    0x2aec3ef: "ff154bb09f03",     # -> relocated slot 0x64e7440
}


def check(data, authenticate=True):
    try:
        if authenticate and hashlib.sha256(data).hexdigest() != DIGEST:
            return False
        for va, expected in SPANS.items():
            off = va_offset(data, va, len(bytes.fromhex(expected)))
            if data[off:off + len(bytes.fromhex(expected))] != bytes.fromhex(expected):
                return False
        table = va_offset(data, 0x60411c, 4)
        target = 0x60411c + struct.unpack_from("<i", data, table)[0]
        if target != 0x2ae45b7:
            return False
        return (rela_target(data, 0x64e7728) == 0x3c12800 and
                rela_target(data, 0x64e7440) == 0x5a6bfb0)
    except (KeyError, ValueError, struct.error):
        return False


image = TARGET.read_bytes()
assert hashlib.sha256(image).hexdigest() == DIGEST, "target digest mismatch"
assert check(image), "selected static edge does not match"
mutations = list(SPANS) + [0x60411c]
for va in mutations:
    broken = bytearray(image)
    off = va_offset(broken, va, 1)
    broken[off] ^= 1
    assert not check(broken, authenticate=False), f"corruption was accepted at {va:#x}"
print(f"OK: authenticated target; {len(SPANS)} instruction spans, CLI table edge, "
      "two relocated targets, and 9 corruption controls")
