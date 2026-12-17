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
for start,end in [(0x17061f0,0x170700f),(0x1700040,0x17001c7),(0x16ffcf0,0x1700032),
                  (0x1707010,0x17077b2)]:
    assert (start,end) in bounds
    raw=read_va(data,start,end-start)
    print("indexed FDE",hex(start),hex(end),hashlib.sha256(raw).hexdigest())
    for i in md.disasm(raw,start):
        ins[i.address]=i
        if any(a<=i.address<b for a,b in [
            (0x17072d2,0x17072e3),(0x17063e1,0x170645c),(0x1706570,0x1706575),
            (0x1706d0a,0x1706d31),(0x1700040,0x17001c7),(0x16ffcf0,0x16ffdc1),
            (0x16ffe58,0x16ffe62),(0x16fffb5,0x16fffc9)]):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    assert i.address+i.size==end

def imm(site):
    return ins[site].operands[-1].imm

def constant(site,size):
    i=ins[site]
    va=site+i.size+i.disp
    buf=read_va(data,va,size)
    print("operand",hex(va),buf.hex())
    return buf

assert imm(0x17072d2)==0x17061f0
assert imm(0x1706401)==imm(0x1706447)==0x1700040
assert imm(0x1700158)==imm(0x1700167)==0x16ffcf0
assert ins[0x17063ff].op_str=="edx, edx" and imm(0x1706442)==1
assert ins[0x170012c].disp+0x1700132==0x64e1340
assert ins[0x16ffd6c].mnemonic=="js" and imm(0x16ffd6c)==0x16ffe58
assert ins[0x1706d0f].op_str=="byte ptr [rcx], r15b"
assert ins[0x1706d25].op_str=="qword ptr [rcx + 8], rbx"
high=struct.unpack("<II",constant(0x16ffd77,8))
bias=struct.unpack("<dd",constant(0x16ffd7f,16))
sign=imm(0x16ffd98)%(1<<64)
limit=imm(0x17000b3)+1
last=imm(0x170011c)
assert limit*10+last==2**64-1
tags=imm(0x170641e).to_bytes(4,"little")
assert imm(0x170641b)==3
assert imm(0x1700084)==imm(0x17001af)
print("tags",tags.hex(),"threshold",limit,last)

def convert(x):
    # Reconstruct the two target SSE lanes independently of Rust's u64 cast.
    def lane(n):
        word=(x>>(32*n))&0xffffffff
        return struct.unpack("<d",struct.pack("<II",word,high[n]))[0]-bias[n]
    return struct.unpack("<Q",struct.pack("<d",lane(1)+lane(0)))[0]|sign

cases=[]
def add(buf,expected):
    cases.append((buf.hex()+"\n",expected))

prefix=b'{"id":'
magnitudes=set(range(256))
for k in range(64):
    for delta in [-1,0,1]:
        magnitudes.add(2**k+delta)
for base in [2**63,2**64-4096,2**64-1]:
    magnitudes.update(range(base-2049,min(2**64,base+2050)))
for negative in (0,1):
    start=prefix+b'-'*negative
    for x in sorted(magnitudes):
        buf=start+str(x).encode()
        bits=x
        kind=imm(0x16ffd55)
        if negative:
            bits=(-x)%(1<<64)
            if bits&sign:
                kind=imm(0x16ffe58)
            else:
                kind=0
                bits=convert(x)
        add(buf+b'}!',f'{tags[kind]} {len(buf)} {bits:016x}')
    for digit in range(10):
        add(start+b'0'+bytes([48+digit]),f'error {len(start)+1} {imm(0x1700084)}')
    for x in (0,1,limit,limit+1,2**64-1):
        buf=start+str(x).encode()
        tails=[imm(i) for i in (0x16ffd13,0x16ffd1c,0x16ffd21)]
        if x>=limit:
            tails.extend(range(48+(last+1 if x==limit else 0),58))
        for c in tails:
            add(buf+bytes([c])+b'0}',f'pause {len(buf)} {negative} {x}')
start=prefix+b'-'
add(start,f'error {len(start)} {imm(0x170016c)}')
for c in range(256):
    if not 48<=c<=57:
        add(start+bytes([c])+b'}',f'error {len(start)+1} {imm(0x17001af)}')
build = "work/rpc-integers"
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
for label,old,new in [('negative zero','10 8 8000000000000000','8 8 0000000000000000'),
                      ('signed minimum','8 26 8000000000000000','10 26 c3e0000000000000'),
                      ('overflow digit','pause 25 ','pause 26 '),
                      ('bad sign cursor','error 8 ','error 7 ')]:
    count=sum(y.startswith(old) and y.replace(old,new)!=z for (_,y),z in zip(cases,got))
    assert count
    print("mutant",label,count)
