#!/usr/bin/env python3
import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DATA = json.loads((Path(__file__).parent / "records.json").read_text())

EXPECTED_RECORDS = {'target': 'artifacts/node/115/hl-node', 'relocation': {'slot': '0x64e1760', 'type': 8, 'addend': '0x5cf9600'}, 'fdes': [{'start': '0x15d6fd0', 'end': '0x15d8447'}, {'start': '0x5cf9600', 'end': '0x5cfa5b0'}, {'start': '0x5cde590', 'end': '0x5cde702'}], 'windows': [{'va': '0x15d7026', 'bytes': 'ff1534a7f004'}, {'va': '0x15d70c2', 'bytes': 'ff1598a6f004'}, {'va': '0x5cf9600', 'bytes': '554889e54157415641554154534883e4804881ec000800004989f64889fb80be'}, {'va': '0x5cf9664', 'bytes': '488d742470e8826bfeff4c8ba424000400004c8bbc24'}, {'va': '0x5cde590', 'bytes': '5541574156534883ec18b90100000031c0f00fb10f0f859a0000004c8b35de18'}], 'limits': ['captured_code_not_executed_or_emulated', 'helper_abi_incomplete', 'callee_semantics_incomplete']}
EXPECTED_EXCERPT_SHA256 = 'b5eff7ababe275f2a188ac5d6fcde2a956516168e83f20fb0ea15063a22363f4'
def records_mismatch(data):
    return None if {k: data.get(k) for k in EXPECTED_RECORDS} == EXPECTED_RECORDS else "records.json"

def sections(data):
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3a)
    raw = []
    for i in range(shnum):
        raw.append(struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize))
    string = raw[shstrndx]
    table = data[string[4]:string[4] + string[5]]
    out = {}
    for row in raw:
        name = table[row[0]:].split(b"\0", 1)[0].decode()
        out[name] = row
    return out

def text_bytes(data, va, size):
    return data[int(va, 16) - 0x1000:int(va, 16) - 0x1000 + size]

def main():
    data = TARGET.read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA == DATA["sha256"]
    assert records_mismatch(DATA) is None, "records.json fdes/windows/relocation differ"
    for row in DATA["windows"]:
        raw = bytes.fromhex(row["bytes"])
        assert text_bytes(data, row["va"], len(raw)) == raw
    rela = sections(data)[".rela.dyn"]
    entries = {}
    for slot, info, addend in struct.iter_unpack("<QQq", data[rela[4]:rela[4] + rela[5]]):
        entries[slot] = (info, addend)
    assert entries[int(DATA["relocation"]["slot"], 16)] == (DATA["relocation"]["type"], int(DATA["relocation"]["addend"], 16))
    excerpt_bytes = (Path(__file__).parent / "excerpts.objdump.txt").read_bytes()
    assert hashlib.sha256(excerpt_bytes).hexdigest() == EXPECTED_EXCERPT_SHA256, "excerpts.objdump.txt differs"
    excerpt = excerpt_bytes.decode()
    for marker in ("15d7026", "15d70c2", "5cf9600", "5cf9664", "5cde590"):
        assert marker in excerpt
    print(json.dumps({"target_sha256": SHA, "windows_verified": 5,
                      "relocation_verified": True,
                      "captured_code_executed_or_emulated": False}, sort_keys=True))

if __name__ == "__main__":
    main()
