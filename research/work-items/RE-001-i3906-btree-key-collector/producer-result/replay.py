# SPDX-License-Identifier: MIT
"""Compare the producer output slot and whole collector, from repository root."""
from pathlib import Path
import json
import runpy
import struct
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent
prior = runpy.run_path(str(here.parent/"ranked-insertion/replay.py"))
read, flags, sha = (prior[k] for k in ("read","flags","sha"))
source = prior["model"].split("use std::collections::LinkedList")[0]+(here/"collect.rs").read_text()
node = prior["node"]
start = 0x457c740
target = read(start,472)
old = json.loads((here.parent/"batch-unwind/records.json").read_text())["records"]
if not (old["project"]["target_hex"]==target.hex()):
    raise AssertionError()
if not (read(0x44dcef1,5)==b"\xe8"+struct.pack("<i",start-0x44dcef6)):
    raise AssertionError()
frames = sp.check_output(["readelf","-wf",node],text=True).splitlines()
for name in ("project","producer","caller","fill"):
    if not (old[name]["frame"] in frames):
        raise AssertionError()

def build(code):
    with tempfile.TemporaryDirectory(dir="work") as temp:
        root = Path(temp)
        (root/"row.rs").write_text(code)
        sp.run(flags,cwd=root,check=True)
        symbols = {}
        tables = []
        for obj in root.glob("row.row.*.rcgu.o"):
            symbols.update(prior["extract"](obj,"^project$|3row4fill|6insert17"))
            data = obj.read_bytes()
            for s in prior["sections"](data):
                if s["name"]==".gcc_except_table.project":
                    tables.append(data[s["offset"]:s["offset"]+s["size"]])
        table, = tables
        return symbols,table

built,table = build(source)
if not ((built,table)==build(source)):
    raise AssertionError()
b,rel = built["project"]
before = build(prior["model"])[0]["project"][0]
if not (len(before)==488 and len(b)==len(target)):
    raise AssertionError()
if not (read(0x340ca4,40,".gcc_except_table").hex()==old["project"]["table"]):
    raise AssertionError()
print("RE-001 #3906 node #115",prior["digest"])
print("Two builds agree. Project",len(before),"->",len(b),"target",len(target))
print("LSDA source",table.hex(),"target",old["project"]["table"])
with tempfile.TemporaryDirectory(dir="work") as temp:
    root = Path(temp)
    (root/"row.rs").write_text(source)
    sp.run("rustc +1.95.0 --edition=2021 --test row.rs".split(),cwd=root,check=True)
    log = sp.check_output(["./row","--test-threads=1"],cwd=root,text=True)
    if not ("2 passed" in log):
        raise AssertionError()
    print("Ordering and synthetic producer transfer tests passed.")
edges = [("3row5drive",4,0x457d950),("_rjem_sdallocx",9,0x64df4a0),
         ("3row4fill",4,0x3d3a190),("linked_list..LinkedList",4,0x4591b90),
         ("btree..map..BTreeMap",4,0x392ffe0),("_Unwind_Resume",4,0x63f0a50),
         ("panic_in_cleanup",9,0x64df4c0)]
if not (len(edges)==len(rel)):
    raise AssertionError()
placed = bytearray(b)
for (part,kind,dest),r in zip(edges,rel):
    if not (part in r["symbol"] and (r["kind"],r["width"],r["addend"])==(kind,4,-4)):
        raise AssertionError()
    j = r["offset"]
    if not (b[j:j+4]==bytes(4)):
        raise AssertionError()
    struct.pack_into("<i",placed,j,dest-start-j-4)
    if not (placed[j:j+4]==target[j:j+4]):
        raise AssertionError()
fill = rel[2]["symbol"].removeprefix(".text.")
fb,fr = built[fill]
record = json.loads((here.parent/"ranked-insertion/records.json").read_text())["records"]
if not (fb.hex()==record[0]["source"] and fr==record[0]["rel"]):
    raise AssertionError()
if not (built[fr[0]["symbol"]][0].hex()==record[1]["source"]):
    raise AssertionError()
stats = prior["compare"](b,target,rel)
if not (not stats["relocation_qualified"] and len(stats["non_relocation_difference_offsets"])==31):
    raise AssertionError()
decoder = prior["decoder"]
decoder.detail=True

def instructions(body):
    ops=list(decoder.disasm(body,start))
    if not (sum(i.size for i in ops)==472):
        raise AssertionError()
    return ops

def same_handoff(body):
    # The only permitted scheduling difference for this diagnostic is moving
    # the independent output address calculation over six fixed instructions.
    if body[:75]!=target[:75] or body[109:]!=target[109:]:
        return False
    a = list(decoder.disasm(bytes(body[75:109]),start+75))
    t = [i for i in instructions(target) if 75<=i.address-start<109]
    if len(a)!=7 or len(t)!=7 or t[0].mnemonic!="lea" or t[0].op_str!="r14, [rsp + 0x90]":
        return False
    for i in t[1:]:
        reads,writes=i.regs_access()
        names=lambda ids:{i.reg_name(r) for r in ids}
        if "r14" in names(reads+writes) or "rsp" in names(writes):
            return False
    return [i.bytes for i in a]==[i.bytes for i in t[1:]+t[:1]]

if not (same_handoff(placed)):
    raise AssertionError()
for j in range(len(b)):
    bad = placed.copy()
    bad[j]^=1
    if not (not same_handoff(bad)):
        raise AssertionError()
print("Raw",stats["raw_equal_bytes"],"placed",sum(x==y for x,y in zip(placed,target)),
      "of 472. Unmatched. Rejected 472 corruptions in scheduling diagnostic.")
def trace(buf):
    return [f"{i.address-start:#05x} {i.mnemonic} {i.op_str}" for i in instructions(buf)
            if 75<=i.address-start<120]
result = dict(target_sha256=prior["digest"],source_sha256=sha(source.encode()),flags=flags,
              frame=old["project"]["frame"],prior=before.hex(),source=b.hex(),target=target.hex(),
              relocations=rel,destinations=[hex(x[2]) for x in edges],comparison=stats,
              source_table=table.hex(),target_table=old["project"]["table"],
              source_sequence=trace(placed),target_sequence=trace(target))
encoded=json.dumps(result,indent=2)+"\n"
if sys.argv[1:]==["--emit"]:
    (here/"records.json").write_text(encoded)
    (here/"body.bin").write_bytes(b)
else:
    if not ((here/"records.json").read_text()==encoded and (here/"body.bin").read_bytes()==b):
        raise AssertionError()
