"""Offline RE-011 forwarded response checks. Run from the repository root."""
import hashlib
from pathlib import Path
import struct
import subprocess as sp
import sys
import capstone
sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va

target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #115", digest, sys.version.split()[0], capstone.__version__)
sections, header = unwind_index(data)
_, records = eh_frame_records(data, sections)
index = {(r["start"],r["fde"]) for r in header}
bounds = {(r["start"],r["end"]) for r in records if (r["start"],r["fde"]) in index}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
for start,end in [(0x1705620,0x170574f),(0x1700ad0,0x1700bd0),(0x17061f0,0x170700f),
                  (0x1707010,0x17077b2),(0x1700bd0,0x1700d8d)]:
    assert (start,end) in bounds
    raw=read_va(data,start,end-start)
    print("indexed FDE",hex(start),hex(end),hashlib.sha256(raw).hexdigest())
    for i in md.disasm(raw,start):
        ins[i.address]=i
        if any(a<=i.address<b for a,b in [
            (0x1705620,0x170574f),(0x1700ad0,0x1700b94),(0x1706274,0x17063d8),
            (0x17069ba,0x1706a25),(0x1706dbb,0x1706dc9),(0x17072d2,0x17072d7),
            (0x1700c15,0x1700c24),(0x170656d,0x1706570),(0x17065e6,0x17065eb),
            (0x1706cd8,0x1706cde),(0x1706af4,0x1706b07),(0x1707210,0x170721e)]):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    assert i.address+i.size==end

def imm(site):
    return ins[site].operands[-1].imm

table=0x1706289+ins[0x1706282].disp
entry=read_va(data,table,4)
print("array jump",hex(table),entry.hex())
assert table+struct.unpack("<i",entry)[0]==0x1706293
for site,dest in [(0x17072d2,0x17061f0),(0x1706356,0x1705620),(0x170637c,0x17061f0),
                  (0x1706a20,0x1700ad0)]:
    assert ins[site].mnemonic=="call" and imm(site)==dest
assert imm(0x1706328)==5 and imm(0x1706386)==22
assert imm(0x170636b)==0x17069ba and imm(0x17062ad)==0x1706dbb
assert ins[0x1706a17].mnemonic=="inc"
assert imm(0x170569d)==imm(0x1705713)==imm(0x1700b7e)==93
assert imm(0x17056b9)==44 and imm(0x1705645)==0x100002600
assert ins[0x1700b89].op_str=="qword ptr [rdi + 0x28], rax"
tag=imm(0x17069d1)
assert tag==imm(0x1706a00)
budget=imm(0x1700c15)>>8
key=f"{imm(0x1707210)}:61="
cases=[]
def success(body,desc):
    buf=b'{"a":'+body+b'}!'
    cases.append((buf.hex()+"\n",f"{len(buf)-2} [{key}{desc};]"))

values=[(b'null',str(imm(0x170656d))),(b'true',f'0:{imm(0x17065e6)}'),
        (b'[]',f'{tag}[]'),(b'{"a":[]}',f'{imm(0x1706cd8)}[{key}{tag}[];]'),
        (b'"x"',f'{imm(0x1706af4)}:78'),(b'"\\t"',f'{imm(0x1706b04)}:09')]
from itertools import product
for pad in [b'',b' \t\r\n']:
    for count in range(5):
        for items in product(values,repeat=count):
            success(b'['+pad+(pad+b','+pad).join(x for x,_ in items)+pad+b']',
                    f'{tag}['+''.join(y+';' for _,y in items)+']')
    for suffix,site in [(b'',0x1705676),(b'null',0x1705676),(b'null,',0x1705700),
                        (b'null,',0x1705737),(b'null',0x1705729)]:
        prefix=b'{"a":['+pad+suffix+pad
        for tail in ([b']'] if site==0x1705737 else
                     [bytes([x]) for x in range(256) if x not in (9,10,13,32,44,93)]
                     if site==0x1705729 else [b'']):
            cases.append(((prefix+tail).hex()+"\n",f'error {len(prefix)} {imm(site)}'))
for depth in range(1,budget-2):
    success(b'['*depth+b'[],[]'+b']'*depth,f'{tag}['*depth+f'{tag}[];{tag}[];'+'];'*(depth-1)+']')
for opener in [b'[',b'{']:
    prefix=b'{"a":'+b'['*(budget-2)
    cases.append(((prefix+opener+(b"],[]"+b"]"*(budget-2)+b"}!" if opener==b"[" else b"")).hex()+"\n",f'error {len(prefix)} {imm(0x1706dbb)}'))
build = "work/rpc-arrays"
for cmd in [["rustc","-V"],["cargo","build","--offline","--locked","--manifest-path",
            "src/node115-raw-response-translation/Cargo.toml","--target-dir",build],
            ["rustc","--edition=2024",str(Path(__file__).with_name("probe.rs").relative_to(Path.cwd())),"--extern",
             f"node115_raw_response_translation={build}/debug/libnode115_raw_response_translation.rlib",
             "-L",f"dependency={build}/debug/deps","-o",build+"/probe"]]:
    print(*cmd)
    print(sp.check_output(cmd,text=True).strip())
got = sp.check_output([build+"/probe"],input="".join(x for x,_ in cases),text=True).splitlines()
assert len(got) == len(cases)
diff = [(x,y,z) for (x,y),z in zip(cases,got) if y != z]
print("cases",len(got),"mismatches",len(diff),diff[:2])
assert not diff
for old,new in [(f'{tag}[','21['),(' 21',' 7'),(' 24',' 2'),(' 5',' 2')]:
    errors=sum(y.replace(old,new)!=z for (_,y),z in zip(cases,got))
    assert errors
    print("mutant",old,new,errors)
