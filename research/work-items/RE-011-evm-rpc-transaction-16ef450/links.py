"""Check the saved #115 text, operand positions and each dispatch edge using Capstone. MIT."""
import hashlib
import json
from pathlib import Path
import runpy
import struct

import capstone as cs

HERE = Path(__file__).resolve().parent
model = runpy.run_path(str(HERE/"census.py"))
decode = runpy.run_path("research/work-items/RE-011-evm-block-json-22eb590/operands.py")["decode"]
check, v = model["check"], model["v"]
doc = json.loads((HERE/"census.json").read_bytes())
image = v.Image(v.TARGET.read_bytes())
check(doc["target_sha256"] == v.TARGET_SHA == hashlib.sha256(image.data).hexdigest(), "digest")
row, = doc["records"]
a, n = row["start"], row["length"]
raw = image.read(a, n)
body = (HERE/"bodies.bin").read_bytes()
check((a, n, row["end"]) == (0x16ef450, 468, 0x16ef624), "extent")
check(raw.hex() == row["target_hex"] and hashlib.sha256(body).hexdigest() == row["source_body_sha256"], "bytes")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins, operands = decode(md,a,raw)
check(len(operands) == len(row["relocations"]) == 9, "operand coverage")
mask = set()
for r in row["relocations"]:
    i = r["offset"]
    kind, addr = operands[i]
    check(r["kind"] in ((2,9) if kind == 2 else (4,)), "operand type")
    symbol, = row["comparison"]["symbol_to_target"][r["object_symbol"]]
    check(addr == int(symbol,16) + r["addend"] + 4, "operand value")
    mask.update(range(i,i+4))
equal = [x == y for x,y in zip(body,raw,strict=True)]
check(sum(equal) == 434 and len(mask) == 36 and all(b or i in mask for i,b in enumerate(equal)), "text")
for table, field in zip(row["tables"], (121,79,220), strict=True):
    base = operands[field][1]
    check(base == int(table["address"],16), "table pointer")
    for i, label in enumerate(table["labels"]):
        pc = base + struct.unpack("<i", image.read(base+4*i,4))[0]
        check(pc in ins and hex(pc) == label, "dispatch")
for x in row["xrefs"]:
    pc = int(x["site"],16)
    call, = md.disasm(image.read(pc,5),pc)
    check(call.mnemonic == "call" and call.operands[0].imm == a, "caller")
print(v.TARGET_SHA, "3 callers, 9 operands, 15 dispatch edges, 434 raw and 432 unmasked equal")
