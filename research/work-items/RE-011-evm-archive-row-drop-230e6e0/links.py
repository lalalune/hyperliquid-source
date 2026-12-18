"""Check all #115 cleanup operand destinations against the retained object bytes. MIT."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import runpy
import struct

import capstone as cs

if not __debug__:
    raise RuntimeError("assertions required")

HERE = Path(__file__).resolve().parent
base = runpy.run_path("research/work-items/RE-011-evm-block-json-22eb590/operands.py")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
doc = json.loads((HERE/"census.json").read_bytes())
built = (HERE/"bodies.bin").read_bytes()
model = runpy.run_path(str(HERE/"census.py"))
check = model["check"]
image = model["v"].Image(model["v"].TARGET.read_bytes())
check(doc["target_sha256"] == model["v"].TARGET_SHA == hashlib.sha256(image.data).hexdigest(), "digest")
sites = {}
for label, child in doc["children"].items():
    a, b = child["start"], child["end"]
    check((model["CHILDREN"] | model["POLL_CHILD"])[label] == a, "binding")
    check(hashlib.sha256(image.read(a,b-a)).hexdigest() == child["sha256"], "child digest")
    for pc in child["sites"]:
        check(int(pc,16) not in sites, "duplicate call")
        sites[int(pc,16)] = a
seen, counts = set(), Counter()
for row in doc["records"]:
    a,b = row["start"],row["end"]
    raw = image.read(a, b-a)
    check(row["target_hex"] == raw.hex() and not seen.intersection(range(a,b)), "target")
    seen.update(range(a,b))
    compiled = built[row["source_offset"]:row["source_offset"]+len(raw)]
    check(hashlib.sha256(compiled).hexdigest() == row["source_body_sha256"], "source")
    ins, operands = base["decode"](md, a, raw)
    fields = set()
    for r in row["relocations"]:
        i, k = r["offset"], r["object_symbol"]
        kind, dest = operands[i]
        check(r["kind"] in ((2,9) if kind == 2 else (4,)) and r["addend"] == -4, "operand")
        check(not fields.intersection(range(i,i+4)) and r["width"] == 4, "mask")
        fields.update(range(i,i+4))
        check(row["comparison"]["symbol_to_target"][k] == [hex(dest)], "destination")
        if a+i-1 in sites:
            check(sites[a+i-1] == dest, "child")
            counts["child"] += 1
        counts["fields"] += 1
    check(set(operands) == {r["offset"] for r in row["relocations"]}, "operand coverage")
    equal = [x == y for x,y in zip(raw,compiled,strict=True)]
    check(all(ok or i in fields for i,ok in enumerate(equal)), "unmasked")
    counts["raw"] += sum(equal)
    counts["unmasked"] += len(raw)-len(fields)
    counts["bodies"] += 1
check(len(seen) == len(built) == 878, "extent sum")
check(counts == dict(bodies=2, fields=26, child=13, raw=785, unmasked=774), "totals")
print(doc["target_sha256"], len(seen), dict(counts))
