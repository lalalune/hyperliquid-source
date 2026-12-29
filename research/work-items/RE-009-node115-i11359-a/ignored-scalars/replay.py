# SPDX-License-Identifier: MIT
"""Restart scalar comparison. No target instructions are executed."""
import hashlib
import struct
import subprocess
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

if not __debug__:
    raise RuntimeError("run without -O")
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-009 #115", digest)
rows = {int(r[0], 16): r for r in (line.split("\t") for line in
        Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:])}
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
code = {}
# readelf -lW: R VA == file offset; RX VA == offset + 0x1000.
def body(start, end):
    row = rows[start]
    assert int(row[1], 16) == end and row[3] == ".text"
    raw = data[start-4096:end-4096]
    ins = list(cs.disasm(raw, start))
    assert sum(i.size for i in ins) == len(raw)
    print("FDE", *row[:5], hashlib.sha256(raw).hexdigest())
    code.update((i.address, i) for i in ins)
    return ins

def record(i):
    print(f"{i.address:x}", i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())

def expect(at, op):
    i = code[at]
    assert f"{i.mnemonic} {i.op_str}" == op, (hex(at), i.mnemonic, i.op_str)
    record(i)

def entry(base, n):
    offset = base + 4*n
    raw = data[offset:offset+4]
    dst = base + struct.unpack("<i", raw)[0]
    assert dst in code
    print("table", hex(offset), raw.hex(), hex(dst))
    return dst

import sys
from capstone.x86 import X86_REG_RIP

binary = Path(sys.argv[1])
src = binary.read_bytes()
def output(*args):
    return subprocess.check_output(args, text=True)

def relative(path):
    return {int(p[0],16):int(p[3],16) for line in output("readelf","-rW",path).splitlines()
            if len(p:=line.split())==4 and p[2]=="R_X86_64_RELATIVE"}

def rip(i):
    m=i.operands[-1].mem
    assert m.base==X86_REG_RIP
    return i.address+i.size+m.disp

def symbol(name, length):
    [(a,b)] = [(int(p[0],16),int(p[1],16)) for line in output("nm","-SC",binary).splitlines()
               if len(p:=line.split())==4 and p[3].endswith(name) and int(p[1],16)==length]
    assert f"pc={a:016x}..{a+b:016x}" in output("readelf","-wf",binary)
    raw=src[a-4096:a+b-4096]
    print("source",name,hex(a),b,hashlib.sha256(raw).hexdigest())
    return a,raw

body(0x1b44f30,0x1b463a7)
for va in [0x1b451e7,0x1b451ec,0x1b451f5,0x1b451f9,0x1b4520c]:
    record(code[va])
outer=body(0x19ccaf0,0x19cd101)
for i in outer:
    if i.address < 0x19ccbad or i.address in (0x19ccdbf,0x19ccdc4):
        record(i)
inner=body(0x14ba530,0x14ba60a)
for i in inner:
    record(i)
a,caller=symbol("::any_inner",1640)
b,helper=symbol("::any_num",218)
s={i.address:i for i in cs.disasm(caller,a)}
s.update((i.address,i) for i in cs.disasm(helper,b))
tr,sr=relative(target),relative(binary)
for records,rel,site,dst in [(code,tr,0x19ccb99,0x14ba530),(s,sr,a+0xb6,b)]:
    i=records[site]
    record(i)
    assert rel[rip(i)]==dst
    print("RELATIVE",hex(rip(i)),hex(dst))
raw=data[0x14b9530:0x14b960a]
diff=[i for i,(x,y) in enumerate(zip(raw,helper)) if x!=y]
mask=set()
for off in (0x17,0x8f):
    x,y=code[0x14ba530+off],s[b+off]
    assert x.mnemonic==y.mnemonic=="lea" and x.disp_offset==y.disp_offset==3
    mask.update(range(off+3,off+7))
    record(y)
print("helper",len(raw),"raw equal",218-len(diff),"differences",diff,"disp32",sorted(mask))
assert set(diff)<=mask
def same_body(candidate):
    return len(candidate)==len(raw) and all(x==y or i in mask
        for i,(x,y) in enumerate(zip(raw,candidate)))

bad=bytearray(helper)
bad[0x29]^=1
assert same_body(helper) and not same_body(bad)
print("rejected altered success tag at +0x29")
print("helper source bytes",helper.hex())
tb,sb=rip(code[0x14ba547]),rip(s[b+0x17])
width={0x27:0,0x9b:1,0x6f:2,0x4d:4,0x2b:8,0xbc:None}
sizes={}
for n in range(33):
    t=entry(tb,n)-0x14ba530
    packed=src[sb+4*n:sb+4*n+4]
    u=sb+struct.unpack("<i",packed)[0]-b
    print("marker",hex(192+n),packed.hex(),hex(u),width[t])
    assert t==u
    sizes[192+n]=width[t]
for records,rel,at,blob in [(code,tr,0x14ba5bf,data),(s,sr,b+0x8f,src)]:
    loc=rip(records[at])
    desc=blob[loc-8192:loc-8192+24]
    msg=blob[rel[loc]:rel[loc]+27]
    print("error",hex(loc),desc.hex(),hex(rel[loc]),msg)
    assert struct.unpack("<QQQ",desc)==(0,27,37) and msg==b"failed to fill whole buffer"
assert sizes[0xca]==4 and sizes[0xcb]==8
assert entry(tb,10)-0x14ba530 != entry(tb,11)-0x14ba530
print("float width swap distinguished")
cases=[]
for m in range(256):
    if m<128 or m>=224:
        w=sizes[224] if m>=224 else 0
    elif m>=192:
        dst=entry(rip(code[0x19ccb77]),m)
        if dst==0x19ccdbf:
            cases.append((bytes([m,42]),"2 Some(42)"))
            continue
        if dst!=0x19ccb88:
            continue
        w=sizes[m]
    else:
        continue
    for k in range(w+1):
        payload=bytes([m])+bytes([0xff])*k
        cases.append((payload+b'*' if k==w else payload,"9 Some(42)" if k==w else "1 None"))
def check(rows):
    inp="".join(x.hex()+"\n" for x,_ in rows)
    out=subprocess.check_output([binary],input=inp,text=True).splitlines()
    assert len(out)==len(rows)
    for (x,want),got in zip(rows,out):
        print(x.hex(),want,got)
        assert want==got
    print("passed",len(rows))
check(cases)
