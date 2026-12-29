"""Static withdrawal insertion controls and differential fixtures."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import eh_frame_records

here = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3917 node #115", digest)
sec = sections(data)
text = next(s for s in sec if s["name"] == ".text")
_, fdes = eh_frame_records(data, sec)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ops = {}
import json
def extent(start):
    f, = (f for f in fdes if f["start"]==start)
    offset = text["offset"]+start-text["address"]
    b = data[offset:offset+f["end"]-start]
    print("FDE",hex(start),hex(f["end"]),hex(offset),hashlib.sha256(b).hexdigest())
    return b

for start, ranges in [
    (0x3cddd50, [(0x3cddd73,0x3cdde23),(0x3cddeb6,0x3cddf56),
                 (0x3cde0a6,0x3cde0ec),(0x3cde158,0x3cde18a),(0x3cde248,0x3cde270)]),
    (0x3884ae0,[(0x3884ae0,0x3884c57)]),
    (0x3dbc220,[(0x3dbc234,0x3dbc240),(0x3dbc340,0x3dbc447)]),
    (0x3dc59d0,[(0x3dc59dc,0x3dc59e5),(0x3dc5a34,0x3dc5ae8)])]:
    body=extent(start)
    ins=list(md.disasm(body,start))
    assert sum(i.size for i in ins)==len(body)
    for i in ins:
        ops[i.address]=i
        if any(lo<=i.address<hi for lo,hi in ranges):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or "-")
for site, dest in [(0x3cdde1e,0x3dbc220),(0x3cddf4a,0x3884ae0),
                   (0x3884b0c,0x3dc59d0),(0x3884bbb,0x3559a60),
                   (0x3dbc346,0x3909890),(0x3cde25a,0x370aee0)]:
    assert ops[site].mnemonic=="call" and ops[site].operands[0].imm==dest
i=ops[0x3884c4c]
got=i.address+i.size+i.operands[0].mem.disp
line, = [l for l in subprocess.check_output(["readelf","-rW",target],text=True).splitlines()
         if l.startswith(f"{got:016x} ")]
print(line)
assert "R_X86_64_RELATIVE" in line and int(line.split()[-1],16)==0x36e8bf0

# Check four existing dependency records directly, using only published masks.
windows=json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))["windows"]
for va in (0x3909890,0x370aee0,0x3559a60,0x36e8bf0):
    w, = (w for w in windows if w["start"]==va)
    b=extent(va)
    src=w["source"]
    a=Path(src["path"]).read_bytes()[src["offset"]:][:src["length"]]
    assert len(a)==len(b) and hashlib.sha256(a).hexdigest()==src["body_sha256"]
    skip=set()
    r=w["relocations"]
    if r:
        entries=json.loads(Path(r["path"]).read_text(encoding="utf-8"))
        for key in r["pointer"]:
            entries=entries[key]
        for e in entries:
            j=e["offset"]
            assert e["width"]==4
            print("relocation",j,a[j:j+4].hex(),b[j:j+4].hex())
            skip.update(range(j,j+4))
    diffs={j for j in range(len(a)) if a[j]!=b[j]}
    print(w["id"],w["label"][:115],"raw differences",sorted(diffs),"masked",len(skip))
    assert diffs<=skip
    changed=bytearray(a)
    changed[0]^=1
    assert any(changed[j]!=b[j] for j in range(len(b)) if j not in skip)
    print("rejected altered prologue")

assert ops[0x3cddd87].mnemonic=="setb" and ops[0x3cddefc].mnemonic=="setae"
low=ops[0x3cddd83].operands[1].imm
high=ops[0x3cddef8].operands[1].imm
assert (low,high)==(32,64)
assert ops[0x3dbc404].operands[1].imm==104
rows, answers=[],[]
counts=[0,0]
for tree in (0,1):
    for n in (0,1,11,12,30,31,32,33,63,64,65,90):
        for head in ([0] if tree or not n else [0,n//2,n-1]):
            for q in range(2*n+1):
                rows.append(bytes([tree,n,head,q]))
                keys=range(1,2*n,2)
                image={k:bytes((k+j)%256 for j in range(72)) for k in keys}
                final=bool(tree and n>=low)
                if not final and q not in image and n>=high:
                    final=True
                if tree!=final:
                    counts[tree]+=1
                result=int(q in image).to_bytes(8,"little")+image.get(q,bytes([0xaa])*72)
                image[q]=bytes(range(72))
                answers.append(bytes([final])+result+b"".join(bytes([k])*32+image[k] for k in sorted(image)))
print("cases",len(rows),"promote/demote",counts)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    for opt in ("0", "3"):
        lib = Path(tmp) / "libabi.rlib"
        exe = Path(tmp) / "probe"
        cmd = ["rustc", "--edition=2021", "-C", "opt-level="+opt]
        subprocess.run(cmd + ["--crate-type=rlib", "--crate-name=node115_bridge_request_abi",
                       "src/node115-bridge-request-abi/src/lib.rs", "-o", lib], check=True)
        subprocess.run(cmd + [here/"probe.rs", "--extern", f"node115_bridge_request_abi={lib}",
                              "-o", exe], check=True)
        output = subprocess.check_output([exe], input=b"".join(rows))
        assert output == b"".join(answers)
        print("opt", opt, "equal", len(output), hashlib.sha256(output).hexdigest())
