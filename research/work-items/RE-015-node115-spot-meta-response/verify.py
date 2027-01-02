"""Verify selected spot metadata writer instructions in the pinned node #115 ELF."""
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va

def _strict_object_pairs_270_0238(pairs):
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
packet = json.loads(Path(__file__).with_name("instructions.json").read_text(), object_pairs_hook=_strict_object_pairs_270_0238)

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

assert read(rel32(0x273ccc0, b"\x48\x8d\x0d"), 8) == b"spotMeta"
assert read(rel32(0x273ccf0, b"\x48\x8d\x35"), 19) == b"includeDebugDetails"
assert jump_entry(0x273bf5f, b"\x48\x8d\x0d", 4) == 0x273cc39
assert jump_entry(0x2973988, b"\x48\x8d\x0d", 4) == 0x2975e67
assert relocs[rel32(0x2e401f7, b"\x48\x8d\x05") + 24] == 0x29738e0
assert relocs[rel32(0x2975e85, b"\x48\x8d\x05") + 24] == 0x297de10
assert rel32(0x2975e76, b"\xe8") == 0x297c660
assert rel32(0x297408c, b"\x0f\x81") == 0x2974d31
assert rel32(0x2974d84, b"\xe9") == 0x2975bf2
assert relocs[rel32(0x2e404cb, b"\xff\x15")] == 0x2f00c30
table = rel32(0x2f00c52, b"\x48\x8d\x05")
assert table + struct.unpack("<i", read(table + (7 - 2) * 4, 4))[0] == 0x2f01170
for site, target in [(0x2f01197, 0x2ef5c90), (0x2ef5ce1, 0x2f190f0)]:
    assert rel32(site, b"\xe8") == target
for site, field in [
    (0x2f19127, b"universe"), (0x2f19150, b"tokens"),
    (0x2f18fdb, b"tokens"), (0x2f19005, b"name"), (0x2f19032, b"index"),
    (0x2f19058, b"isCanonical"), (0x2f18c42, b"name"),
    (0x2f18c76, b"szDecimals"), (0x2f18ca7, b"weiDecimals"),
    (0x2f18cd5, b"index"), (0x2f198d8, b"tokenId"),
    (0x2f18d1d, b"isCanonical"), (0x2f199d8, b"evmContract"),
    (0x2f18d65, b"fullName"), (0x2f18d93, b"deployerTradingFeeShare"),
    (0x2f18dc2, b"deployerLabel"), (0x2f19998, b"debugDetails"),
    (0x2ee3e37, b"address"), (0x2ee3e60, b"evm_extra_wei_decimals"),
]:
    assert read(rel32(site, b"\x48\x8d\x35"), len(field)) == field
assert read(0x455d40, 16) == b"0123456789abcdef"
assert relocs[rel32(0x2edf995, b"\xff\x15")] == 0x44a61d0
print(f"Verified {sum(len(item[2]) for item in packet)} selected instructions "
      f"in {len(packet)} indexed ranges; {len(packet)} mutation controls passed")
