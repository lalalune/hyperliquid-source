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
for start,end in [(0x1700bd0,0x1700d8d),(0x17061f0,0x170700f),(0x1707010,0x17077b2),
                  (0x1700a10,0x1700ac3),(0x17053a0,0x1705503)]:
    assert (start,end) in bounds
    raw = read_va(data,start,end-start)
    print("indexed FDE",hex(start),hex(end),hashlib.sha256(raw).hexdigest())
    for i in md.disasm(raw,start):
        ins[i.address] = i
        if any(a <= i.address < b for a,b in [
            (0x1700c15,0x1700c24),(0x1706293,0x17062b3),(0x17065f0,0x170689b),
            (0x1706ba8,0x1706bea),(0x1706c32,0x1706ce6),(0x1706dbb,0x1706dc9),
            (0x1707092,0x1707176),(0x17072d2,0x1707356),(0x17074e4,0x17074f3),
            (0x1700a10,0x1700aa1),(0x1705420,0x1705439),(0x17054bc,0x17054de),
            (0x170656d,0x1706570),(0x17065e6,0x17065eb),(0x17064f2,0x17064f7),
            (0x1706af4,0x1706b07),(0x1707210,0x170721e),(0x17053f6,0x170540a)]):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    assert i.address+i.size == end

def imm(site):
    return ins[site].operands[-1].imm

for site,dest in [(0x1700c1f,0x1707010),(0x17072d2,0x17061f0),(0x1706817,0x17061f0),
                  (0x170715b,0x17053a0),(0x17066bd,0x17053a0),(0x1706bbe,0x1700a10),
                  (0x17074ee,0x1751380)]:
    assert ins[site].mnemonic == "call" and imm(site)==dest
for site,dest in [(0x1707170,0x17074e4),(0x17066d8,0x1706c86),
                  (0x170660a,0x1706dbb),(0x17062ad,0x1706dbb)]:
    assert ins[site].mnemonic in ("je","jne") and imm(site)==dest
for site in (0x1706710,0x17071a8,0x17068d8):
    assert site+ins[site].size+ins[site].disp==0x64e08f8
assert imm(0x1706677)==imm(0x1707118)==6
assert imm(0x170681c)==imm(0x17072df)==22
assert ins[0x1706604].mnemonic=="dec" and ins[0x1706bb5].mnemonic=="inc"
assert ins[0x1700a96].op_str=="qword ptr [rdi + 0x28], rax"
assert imm(0x17067f5)==imm(0x17072b0)==58
assert imm(0x1700a8b)==imm(0x1705420)==125
budget = imm(0x1700c15)>>8
tag = imm(0x1706cd8)
borrow,owned = imm(0x1706786),imm(0x1706781)
assert (borrow,owned)==(imm(0x1707210),imm(0x170721a))
print("budget",budget,"map tag",tag,"stride",1<<imm(0x1706677))
cases = []
def add(buf,expected):
    cases.append((buf.hex()+"\n",expected))

# Construct ordered row sequences directly, without parsing input in Python.
keys = [(b'"a"',f'{borrow}:61'),(b'"\\u0061"',f'{owned}:61'),(b'"\xff"',f'{borrow}:ff')]
values = [(b'null',str(imm(0x170656d))),(b'true',f'0:{imm(0x17065e6)}'),
          (b'false','0:0'),(b'"x"',f'{imm(0x1706af4)}:78'),
          (b'"\\t"',f'{imm(0x1706b04)}:09'),(b'{}',f'{tag}[]')]
rows = [(k+b' : '+v,key+'='+val+';') for k,key in keys for v,val in values]
for left,x in rows:
    for right,y in rows:
        for pad in (b'',b'\r\n\t '):
            body = left+b','+pad+right
            for n in (0,1,3):
                buf = pad+b'{'+b'"a":{'*n+body+b'}'*n+pad
                add(buf+b'}!',f'{len(buf)} ['+(f'{borrow}:61={tag}[')*n+x+y+'];'*n+']')
for depth in range(1,budget):
    buf = b'{"a":'*(depth-1)+b'{}'+b'}'*(depth-1)
    add(buf,f'{len(buf)-1} ['+(f'{borrow}:61={tag}[')*(depth-1)+'];'*(depth-1)+']')
    for tail,site in [(b'',0x17053f6),(b',}',0x17054c2),(b'!',0x17054d5)]:
        if depth>1:
            add(buf[:-1]+tail,f'error {len(buf)-1+int(tail==b",}")} {imm(site)}')
for token in (b'[',b'{'):
    buf = b'{"a":'*(budget-1)+b' '
    add(buf+token,f'error {len(buf)} {imm(0x1706dbb)}')
build = "work/rpc-collect"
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
for name,mutate in [
    ("outer close consumed",lambda y: y if y.startswith("error") else str(int(y.split()[0])+1)+" "+y.split()[1]),
    ("map tag",lambda y:y.replace(f"={tag}[","=20[")),
    ("depth error",lambda y:y[:-2]+"23" if y.endswith(" 24") else y),
    ("fold duplicate",lambda y:y.replace("13:61=18;13:61=18;","13:61=18;"))]:
    errors = sum(mutate(y)!=z for (_,y),z in zip(cases,got))
    assert errors
    print("mutant",name,"detected",errors)
