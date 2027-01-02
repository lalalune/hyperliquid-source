"""Verify selected perpetual category projection instructions in the pinned node #115 ELF."""
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va

def _strict_object_pairs_269_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == TARGET
sections, header = unwind_index(data)
_, fdes = eh_frame_records(data, sections)
indexed = {(entry["start"], entry["fde"]) for entry in header}
extents = {entry["start"]: entry["end"] for entry in fdes
           if (entry["start"], entry["fde"]) in indexed}
packet = json.loads(Path(__file__).with_name("instructions.json").read_text(), object_pairs_hook=_strict_object_pairs_269_0204)

def matches(reader):
    for function, end, instructions in packet:
        lo = int(function, 16)
        hi = int(end, 16)
        if extents.get(lo) != hi:
            return False
        for address, raw, _assembly in instructions:
            start = int(address, 16)
            expected = bytes.fromhex(raw)
            if not (lo <= start < start + len(expected) <= hi):
                return False
            if reader(start, len(expected)) != expected:
                return False
    return True

def read(addr, size):
    return read_va(data, addr, size)

def rel32(addr, opcode):
    insn = read(addr, len(opcode) + 4)
    assert insn.startswith(opcode)
    return addr + len(insn) + struct.unpack_from("<i", insn, len(opcode))[0]

assert matches(read)
for function, _end, instructions in packet:
    altered = int(instructions[0][0], 16)
    def mutate(addr, size):
        original = read(addr, size)
        return bytes([original[0] ^ 1]) + original[1:] if addr == altered else original
    assert not matches(mutate), function

rela = next(section for section in sections if section["name"] == ".rela.dyn")
relocs = {addr: addend for addr, typ, addend in struct.iter_unpack(
    "<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]
) if typ == 8}
def jump_entry(site, opcode, selector):
    table = rel32(site, opcode)
    return table + struct.unpack("<i", read(table + selector * 4, 4))[0]

assert read(rel32(0x273c7fe, b"\x48\x8d\x0d"), 14) == b"perpCategories"
assert jump_entry(0x273bf5f, b"\x48\x8d\x0d", 44) == 0x273c784
assert jump_entry(0x2973988, b"\x48\x8d\x0d", 44) == 0x2975b16
assert relocs[rel32(0x2975b30, b"\x48\x8d\x05") + 24] == 0x2980380
assert relocs[rel32(0x29803e4, b"\x48\x8d\x05") + 24] == 0x297a730
assert relocs[rel32(0x2cfa197, b"\xff\x15")] == 0x4f3b300
assert jump_entry(0x2f00c52, b"\x48\x8d\x05", 46 - 2) == 0x2f00e2d
assert rel32(0x2973c5e, b"\x0f\x85") == 0x29747dd
for site, target in [
    (0x297a779, 0x29d0400), (0x29d0479, 0x2a3f080),
    (0x2a3f182, 0x2cf9fd0), (0x2a3f2a0, 0x2cf9fd0),
    (0x2cfa09c, 0x2375e90), (0x2375eac, 0x22b45c0),
    (0x2cfa188, 0x26d25e0), (0x2cfa0bf, 0x231ab80),
    (0x2f00e37, 0x2ef9940), (0x2ef9a61, 0x2eb5140),
    (0x2eb54fd, 0x2ecabd0), (0x2eb5565, 0x2ecabd0),
]:
    assert rel32(site, b"\xe8") == target
assert rel32(0x26d2688, b"\xff\x15") == 0x64dfb50
assert rel32(0x231ac03, b"\xff\x15") == 0x64df9f8
dynsyms = next(section for section in sections if section["name"] == ".dynsym")
dynstrs = next(section for section in sections if section["name"] == ".dynstr")
for slot, symbol in [(0x64dfb50, b"memcmp"), (0x64df9f8, b"bcmp")]:
    rec = next(info for addr, info, _ in struct.iter_unpack(
        "<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]
    ) if addr == slot)
    assert rec & 0xffffffff == 6
    name = struct.unpack_from("<I", data, dynsyms["offset"] + 24 * (rec >> 32))[0]
    start = dynstrs["offset"] + name
    assert data[start:start + len(symbol) + 1] == symbol + b"\0"
print(f"Verified {sum(len(item[2]) for item in packet)} selected instructions "
      f"in {len(packet)} indexed ranges; {len(packet)} mutation controls passed")
