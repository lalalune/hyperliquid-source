"""Authenticate the selected node #115 instructions offline. Run from the repository root."""
import hashlib
import json
import sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
sys.path.insert(0, "tools")
from freeze_snapshot_115 import read_va
from elf_index import unwind_index
from fde_extents import eh_frame_records

def _strict_object_pairs_269_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sections, header = unwind_index(data)
_, records = eh_frame_records(data, sections)
indexed = {(r["start"], r["fde"]) for r in header}
extents = {(r["start"], r["end"]) for r in records if (r["start"], r["fde"]) in indexed}
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
actual = {}
instructions = {}
bounds = [(0x2e3ed10, 0x2e414d3), (0x29738e0, 0x2977559), (0x2f00c30, 0x2f018b9), (0x2ef6430, 0x2ef6815), (0x2f15410, 0x2f1555c), (0x2edf980, 0x2edfa63), (0x2ebfd30, 0x2ebfeb0), (0x2ebbe50, 0x2ebc087), (0x2eb3470, 0x2eb400e)]
for lo, hi in bounds:
    assert (lo, hi) in extents
    for i in md.disasm(read_va(data, lo, hi-lo), lo):
        instructions[i.address] = i
        actual[f"{i.address:x}"] = f"{i.mnemonic} {i.op_str}".rstrip()
expected = json.loads(Path(__file__).with_name("instructions.json").read_text(), object_pairs_hook=_strict_object_pairs_269_0204)
def matches(values):
    return all(values.get(k) == v for k, v in expected.items())
assert matches(actual)
sites = (0x29754b4, 0x2ef648e, 0x2ef6494, 0x2ef665d, 0x2f154d9, 0x2eb3a16)
for site in sites:
    instruction = instructions[site]
    changed = bytes(instruction.bytes[:-1]) + bytes([instruction.bytes[-1] ^ 1])
    altered = next(md.disasm(changed, site), None)
    replacement = None if altered is None else f"{altered.mnemonic} {altered.op_str}"
    assert not matches({**actual, f"{site:x}": replacement})
print(f"{len(sites)} instruction-byte controls rejected")
print(f"{len(expected)} selected native instructions matched in {len(bounds)} indexed ranges")


import struct
from elf_index import sections

def read(address, length):
    return read_va(data, address, length)

def entry(raw, table):
    return table + struct.unpack("<i", raw)[0]

tables = [(0x600060, 32, 0x2976623), (0x642598, 38-2, 0x2f00d72)]
for table, index, expected_target in tables:
    raw = read(table + index*4, 4)
    assert entry(raw, table) == expected_target
    mutated = bytes([raw[0] ^ 1]) + raw[1:]
    assert entry(mutated, table) != expected_target

rel = next(s for s in sections(data) if s["name"] == ".rela.dyn")
records = data[rel["offset"]:rel["offset"]+rel["size"]]
offsets = {0x6441e98: 0x29738e0, 0x64e8930: 0x2f00c30}
got = {addr: addend for addr, info, addend in struct.iter_unpack("<QQq", records)
       if info == 8 and addr in offsets}
assert got == offsets

fields = [(6570893, 'totalOiCap'), (6570903, 'oiSzCapPerPerp'), (6570917, 'maxTransferNtl'), (6570931, 'coinToOiCap')]
assert read(0x453040, 16) == b"application/json"
for address, key in fields:
    expected_key = key.encode()
    raw = read(address, len(expected_key))
    assert raw == expected_key
    assert bytes([raw[0] ^ 1]) + raw[1:] != expected_key

# The existing node115 InfoRequest table stores consecutive (pointer,length)
# descriptors. Resolve the request's pointer through the actual ELF RELA entry.
request_pointer = 0x643a9e0 + 32 * 16
request_reloc = [(info, addend) for addr, info, addend in struct.iter_unpack("<QQq", records)
                 if addr == request_pointer]
assert len(request_reloc) == 1 and request_reloc[0][0] == 8
request_length = struct.unpack("<Q", read(request_pointer + 8, 8))[0]
assert read(request_reloc[0][1], request_length) == b'perpDexLimits'
print("Validated the request descriptor, both dispatch tables, linked HTTP calls and exact JSON keys")
print(f"{len(tables)} jump-table and {len(fields)} field-literal controls rejected")


def immediate(address):
    value = instructions[address].operands[-1]
    assert value.type == X86_OP_IMM
    return value.imm


sentinel = (immediate(0x2ef645b) & ((1 << 64) - 1)) + instructions[0x2ef6486].operands[1].mem.disp
assert sentinel == 0x8000000000000001
assert immediate(0x2ef648e) == 0x2ef6655
assert immediate(0x2ef665d) == 0x2f15410
assert immediate(0x2ef6494).to_bytes(4, "little") == b"null"
assert tuple(immediate(s) for s in (0x2eb34cd, 0x2eb3535, 0x2eb398d, 0x2eb3a3b)) == (91, 93, 91, 93)

formatter = instructions[0x2edf995]
operand = formatter.operands[0]
assert operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP
formatter_slot = formatter.address + formatter.size + operand.mem.disp
assert [(info, addend) for addr, info, addend in struct.iter_unpack("<QQq", records)
        if addr == formatter_slot] == [(8, 0x44a61d0)]
print("Validated the null sentinel, pair delimiters and relocated number formatter")
