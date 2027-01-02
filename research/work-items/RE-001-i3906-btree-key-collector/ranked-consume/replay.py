# SPDX-License-Identifier: MIT
"""Compare the ranked two-stage consumer against the bridge leaf."""
import json
from pathlib import Path
import runpy
import struct
import subprocess as sp
import sys
import tempfile

here = Path(__file__).parent
base = runpy.run_path(str(here.parent/"ranked-bridge/replay.py"))
m = base["m"]
read, sha = m["read"],m["sha"]
source = base["source"].replace("let hit = lookup(context, *key)?;",
    "let copied = *key;\n            let hit = lookup(context, copied)?;")
source = source.replace("&'a u8,", "&'a bool,").replace("flag: u8","flag: bool")
source = source.replace("(15, 1, 2, 3, 4)","(15, true, 2, 3, 4)").replace("&15, &1,","&15, &true,")

def build(code, test=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)/"run"
        root.mkdir()
        for src,dest in [("profile.toml","Cargo.toml"),("deps.lock","Cargo.lock")]:
            (root/dest).write_bytes((base["here"]/src).read_bytes())
        (root/"row.rs").write_text(code)
        sp.run(base["command"].split(),cwd=root,check=True)
        symbols={}
        tables=[]
        for obj in (root/"target/release/deps").glob("row.row*.o"):
            symbols.update(m["extract"](obj,base["pattern"]))
            data=obj.read_bytes()
            for s in m["sections"](data):
                if s["name"].startswith(".gcc_except_table.") and "12consume_iter17" in s["name"]:
                    tables.append(data[s["offset"]:s["offset"]+s["size"]])
        if test:
            log=sp.check_output("cargo +1.95.0 test --offline --locked --lib".split(),cwd=root,text=True)
            if not ("2 passed" in log):
                raise AssertionError()
        table,=tables
        name,=[k for k in symbols if "12consume_iter" in k]
        bridge,=[k for k in symbols if "6helper17" in k]
        if not (symbols[bridge][1][0]["symbol"]==name):
            raise AssertionError()
        if not (symbols[bridge][0].hex()==(base["here"]/"bridge.hex").read_text().strip()):
            raise AssertionError()
        return name,*symbols[name],table

before=build(base["source"])
after=build(source,True)
if not (after==build(source)):
    raise AssertionError()
name,b,r,table=after
print("RE-001 #3906 node #115",m["digest"])
print("Repeated consumer builds agree. Two Rust tests passed.",flush=True)

a=0x3913ec0
t=read(a,383)
frames=sp.check_output(["readelf","-wf",m["node"]],text=True).splitlines()
bounds=[(a,383),(0x4716be0,214),(0x446b840,1008),(0x43bbe20,100)]
fdes=[]
for va,n in bounds:
    line,=[s for s in frames if " FDE " in s and f"pc={va:016x}..{va+n:016x}" in s]
    fdes.append(line)
ptr=m["sec"][".eh_frame"]["address"]+int(fdes[0].split()[0],16)+17
disp=read(ptr-1,5,".eh_frame")
if not (disp[0]==4 and ptr+int.from_bytes(disp[1:],"little",signed=True)==0x2d373c):
    raise AssertionError()
lsda=read(0x2d373c,24,".gcc_except_table")
if not (lsda.hex()=="ffff0112830136dd0200dd010bc90200e801970100000000"):
    raise AssertionError()
if not (table.hex()=="ffff0112830136dc0200dd010ac80200e701970100000000"):
    raise AssertionError()
dyn=sp.check_output(["readelf","-rW",m["node"]],text=True).splitlines()
bindings=[]
for slot,value in [(0x64e8ca0,"43bbe20"),(0x64df4a0,"635de30"),(0x64ee178,"_Unwind_Resume@")]:
    line,=[s for s in dyn if s.startswith(f"{slot:016x} ")]
    if not (("JUMP_SLOT" in line and value in line) if "@" in value else (
        "RELATIVE" in line and line.endswith(" "+value))):
        raise AssertionError()
    bindings.append(line)
if not (read(0x63f0a50,6,".plt").hex()=="ff2522d70f00"):
    raise AssertionError()
grow=read(0x43bbe20,100)
if not (grow==Path("research/work-items/RE-002-node115-wave20-clone-growth-link/linked-code.bin").read_bytes()[:100]):
    raise AssertionError()
if not (grow[38:50].hex()=="41b80800000041b920000000"):
    raise AssertionError()
if not (read(0x3ebd879,5)==b"\xe8"+struct.pack("<i",a-0x3ebd87e)):
    raise AssertionError()
if not (len(b)==len(before[1])==382):
    raise AssertionError()
if not ([(x["offset"],x["kind"],x["addend"],x["width"]) for x in r]==[
    (137,4,-4,4),(181,4,-4,4),(227,4,-4,4),(370,9,-4,4),(378,4,-4,4)]):
    raise AssertionError()
roles=["6lookup","4rank","8grow_one","_rjem_sdallocx","_Unwind_Resume"]
if not (all(role in x["symbol"] for role,x in zip(roles,r))):
    raise AssertionError()
decoder=m["decoder"]
decoder.detail=True

def decode(data):
    ops=list(decoder.disasm(data,0))
    if not (sum(i.size for i in ops)==len(data)):
        raise AssertionError()
    return ops

def trace(data):
    return [f"{i.address:#05x} {i.mnemonic} {i.op_str}" for i in decode(data)]

def direct(data,j,dest):
    return data[j:j+5]==b"\xe8"+struct.pack("<i",dest-a-j-5)

if not (direct(t,136,0x4716be0) and direct(t,180,0x446b840)):
    raise AssertionError()
if not (direct(t,378,0x63f0a50)):
    raise AssertionError()
if not (t[226:232]==b"\xff\x15"+struct.pack("<i",0x64e8ca0-a-232)):
    raise AssertionError()
if not (t[369:375]==b"\xff\x15"+struct.pack("<i",0x64df4a0-a-375)):
    raise AssertionError()
# Diagnostic only. Pair instructions by ordinal. Require identical internal
# branch destinations by ordinal, never changing source or target bytes.
def same_flow(data):
    try:
        left,right=decode(data),decode(t)
        if len(left)!=len(right):
            return False
        positions=[{i.address:j for j,i in enumerate(ops)} for ops in (left,right)]
        for x,y in zip(left,right):
            if x.mnemonic!=y.mnemonic:
                return False
            if x.mnemonic.startswith("j"):
                if positions[0][x.operands[0].imm]!=positions[1][y.operands[0].imm]:
                    return False
            elif x.mnemonic=="call":
                if (x.address,y.address) not in [(136,136),(180,180),(226,226),(368,369),(377,378)]:
                    return False
                if x.bytes!=(b"\xff\x15"+bytes(4) if x.address==368 else b"\xe8"+bytes(4)):
                    return False
            elif x.bytes!=y.bytes:
                return False
        return True
    except (KeyError,AssertionError,IndexError):
        return False

if not (same_flow(b) and not same_flow(before[1])):
    raise AssertionError()
for j in (110,157,189,220,226,227,328,377):
    bad=bytearray(b)
    bad[j]^=1
    if not (not same_flow(bytes(bad))):
        raise AssertionError()
print("Rejected original load order and eight control mutations.")
# First landing pad to end, bounded independently by the two LSDAs.
tail=bytearray(b[328:])
for off,dest in [(370,0x64df4a0),(378,0x63f0a50)]:
    struct.pack_into("<i",tail,off-328,dest-a-(off+1)-4)
if not (tail==t[329:]):
    raise AssertionError()
print("Unmatched consumer 382 vs 383. 54-byte cleanup matches after placement.")
result=dict(target_sha256=m["digest"],source_sha256=sha(source.encode()),command=base["command"],
            frames=fdes,bindings=bindings,source=b.hex(),target=t.hex(),prior=before[1].hex(),
            symbol=name,relocations=r,source_table=table.hex(),target_table=lsda.hex(),
            augmentation=disp.hex(),grow=grow.hex(),source_ops=trace(b),target_ops=trace(t))
files={"records.json":json.dumps(result,indent=2)+"\n","consumer.hex":b.hex()+"\n"}
for f,data in files.items():
    if sys.argv[1:]==["--emit"]:
        (here/f).write_text(data)
    else:
        if not ((here/f).read_text()==data):
            raise AssertionError()
