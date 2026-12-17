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
def inspect(starts, ranges):
    for start in starts:
        end, = [b for a,b in bounds if a==start]
        raw=read_va(data,start,end-start)
        print("indexed FDE",hex(start),hex(end),hashlib.sha256(raw).hexdigest())
        for i in md.disasm(raw,start):
            ins[i.address]=i
            if any(a<=i.address<b for a,b in ranges):
                print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
        assert i.address+i.size==end

def relocation(site):
    i=ins[site]
    slot=site+i.size+i.disp
    line, = [line for line in relocs if line.startswith(f"{slot:016x} ")]
    print(line)
    assert line.split()[2]=="R_X86_64_RELATIVE"
    return int(line.split()[-1],16)

relocs=sp.check_output(["readelf","-rW",target],text=True).splitlines()
inspect([0x17061f0,0x1700040,0x16ffcf0,0x1700420,0x5c525c0],
        [(0x1706401,0x170644c),(0x1700158,0x170016c),(0x16ffd13,0x16ffd55),
         (0x1700420,0x17006a8),(0x5c525c0,0x5c52667)])
def imm(site):
    return ins[site].operands[-1].imm

def constant(site,size):
    i=ins[site]
    va=site+i.size+i.disp
    buf=read_va(data,va,size)
    print("operand",hex(va),buf.hex())
    return buf

assert imm(0x1706401)==imm(0x1706447)==0x1700040
assert imm(0x1700158)==imm(0x1700167)==0x16ffcf0
assert imm(0x16ffd34)==0x1700420
assert relocation(0x1700671)==0x5c525c0
table=relocation(0x17005ae)
size=imm(0x170055f)
raw=read_va(data,table,8*size)
powers=struct.unpack(f"<{size}d",raw)
assert powers==tuple(float(10**i) for i in range(size))
print("power table",size,hashlib.sha256(raw).hexdigest())
step=imm(0x1700591)
assert step==size-1 and constant(0x170056a,8)==raw[-8:]
assert constant(0x5c5261b,8)==constant(0x17005e8,8)==struct.pack("<d",-0.)
assert imm(0x1700635)==imm(0x5c52633)==14
assert imm(0x17004cd)*10+imm(0x17004da)==2**31-1
assert ins[0x1700531].mnemonic=="cmovo"
tag=imm(0x170641e)&255
prefix=b'{"id":'
cases=[]
def expect(token,x,scale=0,error=None,offset=0):
    at=len(prefix)+len(token)-offset
    v=float(x)
    while scale < -step and v:
        v/=powers[step]
        scale+=step
    if v:
        if scale>=size:
            error=14
        elif scale<0:
            v/=powers[-scale]
        else:
            v*=powers[scale]
            if v==float("inf"):
                error=14
    bits=struct.pack(">d",-v if token.startswith('-') else v).hex()
    result=f'error {at} {error}' if error else f'{tag} {at} {bits}'
    cases.append(((prefix+token.encode()+b'}').hex()+"\n",result))

def compare(name):
    build = "work/rpc-"+name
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
    for old,new in [("8000000000000000","0000000000000000"),("0000000000000001","0000000000000000"),(" 14"," 13"),(" 13"," 5")]:
        count=sum(y.endswith(old) and y[:-len(old)]+new!=z for (_,y),z in zip(cases,got))
        print("mutated suffix",old,count)
        assert count
    for row in cases[::max(1,len(cases)//8)]:
        print("sample",row)

if __name__=="__main__":
    for sign in ["","-"]:
        for x in (0,1,5,17,9007199254740993,2**64-1):
            for exp in [*range(-650,311),-2147483647,2147483647]:
                expect(f"{sign}{x}E{exp:+}",x,exp)
            for tail in ("2147483648","99999999999999999999"):
                expect(f"{sign}{x}e{tail}",0,error=14 if x else None,
                       offset=len(tail)-10 if x else 0)
                expect(f"{sign}{x}e-{tail}",0)
        for marker in ("e","E+","e-"):
            start=prefix+(sign+"7"+marker).encode()
            cases.append((start.hex()+"\n",f"error {len(start)} {imm(0x170060c)}"))
            for c in range(256):
                if c not in b'0123456789' and not (marker=="e" and c in b'+-'):
                    cases.append(((start+bytes([c])).hex()+"\n",f"error {len(start)+1} {imm(0x1700677)}"))
    compare("exponents")
