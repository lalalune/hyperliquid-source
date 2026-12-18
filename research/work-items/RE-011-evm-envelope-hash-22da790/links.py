"""Independent Capstone checks on the saved #115 operand bindings. MIT."""
import hashlib
import json
from pathlib import Path
import runpy
import struct

import capstone as cs

HERE = Path(__file__).resolve().parent
model = runpy.run_path(str(HERE/"census.py"))
decode = runpy.run_path("research/work-items/RE-011-evm-block-json-22eb590/operands.py")["decode"]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
doc = json.loads((HERE/"census.json").read_bytes())
check, v = model["check"], model["v"]
image = v.Image(v.TARGET.read_bytes())
check(doc["target_sha256"] == v.TARGET_SHA == hashlib.sha256(image.data).hexdigest(), "digest")


def verify(row, compiled, fields):
    a, b = row["start"], row["end"]
    raw = image.read(a,b-a)
    check(row["target_hex"] == raw.hex(), "target")
    ins, operands = decode(md,a,raw)
    check(len(operands) == len(fields), "operand coverage")
    mask = set()
    for i, kind, dest in fields:
        typ, addr = operands[i]
        check(addr == dest and (kind in (2,9) if typ == 2 else kind == 4), "operand")
        mask.update(range(i,i+4))
    check(len(mask) == 4*len(fields), "overlap")
    check(all(x == y or i in mask for i,(x,y) in enumerate(zip(raw,compiled,strict=True))), "text")
    return ins


row, = doc["records"]
raw = (HERE/"bodies.bin").read_bytes()
check(hashlib.sha256(raw).hexdigest() == row["source_body_sha256"], "object")
links = doc["links"]
targets = [0x5e9620]+[link["initializer"]["start"] for link in links]
ins = verify(row,raw,[(r["offset"],r["kind"],t) for r,t in zip(row["relocations"],targets,strict=True)])
labels = [0x5e9620+x for x in struct.unpack("<5i",image.read(0x5e9620,20))]
check([hex(x) for x in labels] == row["table"]["labels"] and all(x in ins for x in labels), "jump table")
seen = set()
for link in links:
    child = link["initializer"]
    check([p["target"] for p in child["fields"][0]["pointers"]] ==
          [m["start"] for m in link["methods"]], "callback binding")
    for helper in [child,*link["methods"]]:
        check(helper["start"] not in seen, "duplicate helper")
        seen.add(helper["start"])
        verify(helper,bytes.fromhex(helper["source_hex"]),
               [(r["offset"],r["kind"],int(r["dest"],16)) for r in helper["fields"]])
check(len(seen) == 15, "helpers")
print(doc["target_sha256"], "accessor and 15 helpers, five table entries verified")
