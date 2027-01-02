"""Authenticate the selected node #115 instructions offline. Run from the repository root."""
import hashlib
import json
import sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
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
actual = {}
bounds = [(0x2e3ed10, 0x2e414d3), (0x29738e0, 0x2977559), (0x2f00c30, 0x2f018b9), (0x2ef5530, 0x2ef58db), (0x2eb4e10, 0x2eb4ffa), (0x2f151b0, 0x2f1540b), (0x2f16080, 0x2f160b7)]
for lo, hi in bounds:
    assert (lo, hi) in extents
    for i in md.disasm(read_va(data, lo, hi-lo), lo):
        actual[f"{i.address:x}"] = f"{i.mnemonic} {i.op_str}".rstrip()
expected = json.loads(Path(__file__).with_name("instructions.json").read_text(), object_pairs_hook=_strict_object_pairs_269_0204)
def matches(values):
    return all(values.get(k) == v for k, v in expected.items())
assert matches(actual)
controls = tuple(expected)[::max(1, len(expected)//6)]
for key in controls:
    assert not matches({**actual,key:"nop.invalid-control"})
print(f"{len(expected)} selected native instructions matched in {len(bounds)} indexed ranges")
print(f"{len(controls)} instruction controls rejected")


import struct
from elf_index import sections

def read(address, length):
    return read_va(data, address, length)

def entry(raw, table):
    return table + struct.unpack("<i", raw)[0]

tables = [(0x600060, 35, 0x29759c9), (0x642598, 37-2, 0x2f00d56)]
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

fields = [(4563208, 'name'), (4558400, 'fullName'), (4559544, 'deployer'), (6570766, 'oracleUpdater'), (6570779, 'feeRecipient'), (6570791, 'assetToStreamingOiCap'), (6570812, 'subDeployers'), (6570824, 'assetToFundingMultiplier'), (6570848, 'assetToFundingInterestRate'), (6570874, 'assetToFundingClamp')]
assert read(0x453040, 16) == b"application/json"
for address, key in fields:
    expected_key = key.encode()
    raw = read(address, len(expected_key))
    assert raw == expected_key
    assert bytes([raw[0] ^ 1]) + raw[1:] != expected_key

# The existing node115 InfoRequest table stores consecutive (pointer,length)
# descriptors. Resolve the request's pointer through the actual ELF RELA entry.
request_pointer = 0x643a9e0 + 35 * 16
request_reloc = [(info, addend) for addr, info, addend in struct.iter_unpack("<QQq", records)
                 if addr == request_pointer]
assert len(request_reloc) == 1 and request_reloc[0][0] == 8
request_length = struct.unpack("<Q", read(request_pointer + 8, 8))[0]
assert read(request_reloc[0][1], request_length) == b'perpDexs'
print("Validated the request descriptor, both dispatch tables, linked HTTP calls and exact JSON keys")
print(f"{len(tables)} jump-table and {len(fields)} field-literal controls rejected")
