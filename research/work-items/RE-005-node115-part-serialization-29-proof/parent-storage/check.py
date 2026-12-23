"""RE-005 static collection dispatch."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import fde_extents

image = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(image).hexdigest()
if not __debug__ or digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    sys.exit("wrong image or assertions disabled")
print(digest, "capstone", capstone.__version__)
sec = {s["name"]: s for s in sections(image)}


def read(name, va, n):
    s = sec[name]
    i = va - s["address"]
    assert 0 <= i <= s["size"] - n
    start = s["offset"] + i
    return image[start:start+n]


fde = {r["start"]: r["end"] for r in fde_extents(image)[1]}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
import mmap
import json

with open("research/catalogue/byte-coverage.json", "rb") as stream:
    catalog = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
    for va, label in [(0x2e3c2e0, "node115-re005-qc-inline-votes-2e3c2e0"),
                      (0x24d0960, "node115-btl-24d0960"),
                      (0x239fc90, "node115-coll-w12-239fc90")]:
        start = catalog.find(('{"id":"' + label + '"').encode())
        assert start >= 0
        record = json.JSONDecoder().raw_decode(catalog[start:start+8192].decode())[0]
        body = read(".text", va, fde[va]-va)
        assert (record["start"], record["end"]) == (va, fde[va])
        assert record["target_body_sha256"] == hashlib.sha256(body).hexdigest()
        print(label, hex(va), hex(fde[va]), record["target_body_sha256"], record.get("label"))
        if va == 0x2e3c2e0:
            code = {i.address:i for i in md.disasm(body, va)}
            for addr, i in code.items():
                if 0x2e3c4b0 <= addr < 0x2e3c512 or 0x2e3c58c <= addr <= 0x2e3c631:
                    print(hex(addr), i.bytes.hex(), i.mnemonic, i.op_str)

for site, dst in [(0x2e3c4b0,0x2318520),(0x2e3c4f4,0x239fc90),(0x2e3c5a8,0x24d0960)]:
    assert code[site].mnemonic == "call" and code[site].operands[0].imm == dst
cmp = code[0x2e3c4c4]
branch = code[0x2e3c4c8]
assert cmp.mnemonic == "cmp" and cmp.reg_name(cmp.operands[0].reg) == "rdx"
assert branch.mnemonic == "jbe" and branch.operands[0].imm == 0x2e3c58c
assert code[0x2e3c5a6].op_str == "esi, esi"
cases = [(0,True),(1,True),(63,True),(64,True),(65,False),(130,False)]
def check(limit, inclusive):
    return all((n <= limit if inclusive else n < limit) == small for n, small in cases)
limit = cmp.operands[1].imm
assert check(limit, True) and not check(limit, False) and not check(limit ^ 1, True)
print("dispatch", cases, "rejected strict branch and changed limit")
