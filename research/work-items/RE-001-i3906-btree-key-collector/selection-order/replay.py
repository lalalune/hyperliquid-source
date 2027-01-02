# SPDX-License-Identifier: MIT
"""Static #115 branch convergence check, from repository root."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess as sp
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
from elf_index import sections

if not __debug__:
    raise RuntimeError("Assertions required")
here = Path(__file__).resolve().parent
prior = here.parent / "row-project-44dcd90"
node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not (sha(image) == digest):
    raise AssertionError()
text, = [s for s in sections(image) if s["name"] == ".text"]
delta = text["offset"] - text["address"]
bounds = {0x44dcd90: 0x44dcf71, 0x457c740: 0x457c918, 0x3d3a190: 0x3d3a231,
          0x3900ef0: 0x3901069, 0x451f270: 0x451f3a3, 0x4363680: 0x43637e2}
frames = [l for l in sp.check_output(["readelf", "-wf", node], text=True).splitlines()
          if " FDE " in l and any(f"pc={a:016x}..{b:016x}" in l for a,b in bounds.items())]
if not (len(frames) == len(bounds)):
    raise AssertionError()
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ins = {}
for a,b in bounds.items():
    body = image[a+delta:b+delta]
    decoded = list(decoder.disasm(body, a))
    if not (sum(i.size for i in decoded) == b-a):
        raise AssertionError()
    ins.update({i.address:i for i in decoded})
    for i in decoded:
        if i.mnemonic.startswith("j"):
            if not (int(i.op_str, 16) in ins):
                raise AssertionError()
edges = {0x44dcef1:0x457c740, 0x457c85b:0x3d3a190, 0x3d3a1da:0x3900ef0,
         0x44dcf38:0x451f270, 0x451f354:0x4363680}
for a,b in edges.items():
    if not (ins[a].mnemonic == "call" and ins[a].op_str == hex(b)):
        raise AssertionError()
for a in (0x3900fb3, 0x43636f5):
    i = ins[a]
    if not (i.bytes[:2] == b"\xff\x15"):
        raise AssertionError()
    if not (a+i.size+struct.unpack("<i",i.bytes[2:])[0] == 0x64dfb50):
        raise AssertionError()
imports = [l for l in sp.check_output(["readelf","-rW",node], text=True).splitlines()
           if l.startswith("00000000064dfb50 ")]
if not (len(imports)==1 and "GLOB_DAT" in imports[0] and "memcmp@" in imports[0]):
    raise AssertionError()
model = (here/"selection.rs").read_text()
callback = (prior/"row.rs").read_text().replace("Tree(ResultMap)", "Tree(BTreeMap<Address, Value>)")
callback = callback.replace("type ResultMap = BTreeMap<Address, Value>;", model).replace("ResultMap","Selection")
reference = json.loads((prior/"records.json").read_text())
extract = runpy.run_path("research/work-items/RE-001-node115-upper-l1map-drop-variants/build.py")["obj_functions"]


def build():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root/"row.rs").write_text(callback)
        cmd = "rustc +1.95.0 --edition=2021 --crate-type cdylib --emit=obj -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 -Clto=thin -Cllvm-args=-inline-threshold=100 -Csave-temps row.rs".split()
        if not (cmd == reference["compiler"]):
            raise AssertionError()
        sp.run(cmd, cwd=root, check=True)
        obj, = root.glob("row.row.*.rcgu.o")
        return extract(obj,"^project$")["project"]


raw,rel = build()
if not ((raw,rel) == build() and raw == (prior/"body.bin").read_bytes()):
    raise AssertionError()
if not (len(raw)==481 and len(rel)==4):
    raise AssertionError()
placed = bytearray(raw)
for r,(off,name,dest) in zip(rel,reference["calls"]):
    if not ((r["offset"],r["kind"],r["addend"],r["width"]) == (off,4,-4,4)):
        raise AssertionError()
    if not (r["symbol"].startswith(f".text._ZN3row{len(name)}{name}17h")):
        raise AssertionError()
    if not (ins[0x44dcd90+off-1].op_str == hex(dest)):
        raise AssertionError()
    struct.pack_into("<i",placed,off,dest-4-0x44dcd90-off)
if not (placed == image[0x44dcd90+delta:0x44dcf71+delta]):
    raise AssertionError()
with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    for name,code in [("correct",model),("no_inversion",model.replace("!x", "x")),
                      ("ignore_tail",model.replace("Ord, PartialOrd, Eq, PartialEq, Clone", "Eq, PartialEq, Clone") + """
impl Ord for Ranked {
    fn cmp(&self, b: &Self) -> std::cmp::Ordering {
        self.0.cmp(&b.0).then(self.1[..19].cmp(&b.1[..19]))
    }
}
impl PartialOrd for Ranked {
    fn partial_cmp(&self, b: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(b)) }
}
"""),
                      ("reverse",model.replace("rank(self.0).cmp(&rank(other.0))","rank(other.0).cmp(&rank(self.0))"))]:
        (root/"test.rs").write_text(code)
        sp.run("rustc +1.95.0 --edition=2021 --test test.rs -o check".split(),cwd=root,check=True)
        result = sp.run(["./check"],cwd=root,capture_output=True,text=True)
        if not (result.returncode == (0 if name=="correct" else 101)):
            raise AssertionError(name)
        if name!="correct":
            if not ("assertion" in result.stdout):
                raise AssertionError(result.stdout[:300])
        print(name, result.returncode)
print("RE-001 #3906 node #115",digest, "capstone",capstone.__version__)
print("callback two builds",sha(callback.encode()),"raw",sha(raw),"placed",sha(placed))
print(*frames,*imports,sep="\n")
for r in rel:
    print(r)
for a,i in ins.items():
    if a in edges or 0x3900f0d<=a<=0x3900fff or 0x436368e<=a<=0x4363700 or 0x3d3a1c0<=a<=0x3d3a1e6:
        print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
