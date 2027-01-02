# SPDX-License-Identifier: MIT
"""RE-001 #3906. Ranked batch insertion chain."""
from pathlib import Path
import hashlib
import json
import runpy
import struct
import subprocess as sp
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
from byte_progress import compare
from elf_index import sections

if not __debug__:
    raise RuntimeError("Run with assertions")
packet = Path(__file__).resolve().parent
here = packet.parent/"batch-unwind"
node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
sha = lambda data: hashlib.sha256(data).hexdigest()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not (sha(image) == digest):
    raise AssertionError()
sec = {s["name"]:s for s in sections(image)}
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
extract = runpy.run_path("research/work-items/RE-001-node115-upper-l1map-drop-variants/build.py")["obj_functions"]
source = (here.parent/"probe.rs").read_text().split("use std::collections")[0]
source += (here.parent/"selection-order/selection.rs").read_text() + (here/"batch.rs").read_text()
flags = "rustc +1.95.0 --edition=2021 --crate-type cdylib --emit=obj -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Cllvm-args=-inline-threshold=225 -Csave-temps row.rs".split()


def build(code):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root/"row.rs").write_text(code)
        sp.run(flags, cwd=root, check=True)
        objs = list(root.glob("row.row.*.rcgu.o"))
        symbols = {k:v for obj in objs for k,v in extract(obj, "^project$|3row|insert|IntoIter|BTreeSet").items()}
        return symbols
def read(va,n,section=".text"):
    s = sec[section]
    if not (s["address"] <= va and va+n <= s["address"]+s["size"]):
        raise AssertionError()
    i = va-s["address"]+s["offset"]
    return image[i:i+n]


direct = source.replace("#[inline(never)]\nfn add","fn add")
model = direct.replace("if (x as i64) < 0 { !x } else { x | (1 << 63) }",
                       "if x & (1 << 63) == 0 { x | (1 << 63) } else { !x }")
if not (source != direct != model):
    raise AssertionError()
windows = [
    ("3row4fill",0x3d3a190,161),
    ("BTreeMap$LT$K$C$V$C$A$GT$6insert17",0x3900ef0,377),
    ("12insert_entry",0x3706460,285),
    ("16insert_recursing",0x350d3c0,2499),
]
def pick(symbols):
    result = []
    for label,_,_ in windows:
        name, = [k for k in symbols if label in k]
        result.append((name,*symbols[name]))
    return result

def main():
    built = pick(build(model))
    if not (built == pick(build(model))):
        raise AssertionError()
    _,prior,pr = pick(build(direct))[1]
    before = compare(prior,read(0x3900ef0,377),pr)
    if not (len(before["non_relocation_difference_offsets"])==67):
        raise AssertionError()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root/"row.rs").write_text(model)
        sp.run("rustc +1.95.0 --edition=2021 --test row.rs".split(),cwd=root,check=True)
        sp.run(["./row","--quiet"],cwd=root,check=True,stdout=sp.PIPE)
    frames = sp.check_output(["readelf","-wf",node],text=True).splitlines()
    dyn = sp.check_output(["readelf","-rW",node],text=True).splitlines()
    slots = {"_rjem_sdallocx":(0x64df4a0,"635de30"),"_rjem_malloc":(0x64df480,"6355830"),
             "memcmp":(0x64dfb50,"memcmp@"),"memmove":(0x64df568,"memmove@"),
             "memcpy":(0x64df508,"memcpy@"),"handle_alloc_error":(0x64df490,"141e251"),
             "5panic":(0x64df730,"1680e60"),"unwrap_failed":(0x64df830,"1680c10"),
             "slice_index_fail":(0x64df570,"16817e0")}
    lines = []
    for slot,val in slots.values():
        line, = [s for s in dyn if s.startswith(f"{slot:016x} ")]
        if not (("GLOB_DAT" in line and val in line) if "@" in val else (
            "RELATIVE" in line and line.endswith(" "+val))):
            raise AssertionError()
        lines.append(line)
    if not (read(0x63f0a50,6,".plt").hex()=="ff2522d70f00"):
        raise AssertionError()
    resume, = [s for s in dyn if s.startswith("00000000064ee178 ") and "_Unwind_Resume@" in s]
    lines.append(resume)
    data = {0x3706460:[0x4585c0,0x6465080],
            0x350d3c0:[0x6465128,0x6465140,0x797e1d,0x6465158,0x797df5,0x6465110,
                       0x6465128,0x6465068,0x64650c8,0x797d67,0x6465098,0x4585c0,0x64650b0]}
    records = []
    call = read(0x457c85b,5)
    if not (call == b"\xe8"+struct.pack("<i",0x3d3a190-0x457c860)):
        raise AssertionError()
    print("RE-001 #3906 node #115",digest,"capstone",capstone.__version__)
    print("Two builds agree. Ranked test passed. Sign-negative-first insert retains 67 differences.")
    for index,((label,a,n),(name,b,rel)) in enumerate(zip(windows,built)):
        frame, = [s for s in frames if " FDE " in s and f"pc={a:016x}..{a+n:016x}" in s]
        t = read(a,n)
        if not (len(b)==n==sum(i.size for i in decoder.disasm(t,a))):
            raise AssertionError()
        stats = compare(b,t,rel)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        dests = []
        refs = iter(data.get(a,[]))
        fixed = bytearray(b)
        for field in rel:
            j,s,k = (field[q] for q in ("offset","symbol","kind"))
            if not (field["width"]==4 and field["addend"]==-4 and b[j:j+4]==bytes(4)):
                raise AssertionError()
            if k==4:
                if not (b[j-1]==232):
                    raise AssertionError()
                if s=="_Unwind_Resume":
                    dest=0x63f0a50
                else:
                    if not (s==built[index+1][0]):
                        raise AssertionError()
                    dest=windows[index+1][1]
            elif k==9:
                dest, = [v[0] for key,v in slots.items() if key in s]
            else:
                if not (k==2 and "anon" in s):
                    raise AssertionError()
                dest=next(refs)
            dests.append(hex(dest))
            struct.pack_into("<i",fixed,j,dest-4-a-j)
        if not (next(refs,None) is None and fixed==t):
            raise AssertionError()
        if index<3:
            if not (dests.count(hex(windows[index+1][1]))==1):
                raise AssertionError()
        for j in range(n):
            bad=fixed.copy()
            bad[j]^=1
            if not (bad!=t):
                raise AssertionError()
        print(hex(a),n,"raw",stats["raw_equal_bytes"],"placed",n,"fields",len(rel))
        records.append(dict(frame=frame,name=name,source=b.hex(),target=t.hex(),rel=rel,
                            dests=dests,comparison=stats))
    result=dict(target=digest,flags=flags,source_sha256=sha(model.encode()),caller=call.hex(),
                bindings=lines,records=records,prior=dict(body=prior.hex(),rel=pr,comparison=before))
    encoded=json.dumps(result,indent=2)+"\n"
    if sys.argv[1:]==["--emit"]:
        (packet/"records.json").write_text(encoded)
    else:
        if not ((packet/"records.json").read_text()==encoded):
            raise AssertionError()
    print("Rejected single-bit changes at every placed byte, including relocation fields.")

if __name__=="__main__":
    main()
