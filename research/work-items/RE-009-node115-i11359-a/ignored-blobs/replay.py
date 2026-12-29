# SPDX-License-Identifier: MIT
"""Restart ignored blobs. No target instructions are executed."""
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
from collections import Counter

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
expect(0x1b451e7,"call 0x19ccaf0")
for i in body(0x19ccaf0,0x19cd101):
    if any(lo<=i.address<hi for lo,hi in [
        (0x19ccb67,0x19ccb88),(0x19ccd1b,0x19ccd63),
        (0x19ccdc9,0x19ccdd5),(0x19ccdfc,0x19cce23),
        (0x19cce50,0x19ccec1),(0x19ccf5b,0x19ccf63),(0x19ccf8b,0x19cd04a)]):
        record(i)
assert [entry(0x5064dc,m) for m in (196,197,198,217,218,219)]==[
    0x19ccdfc,0x19ccd3a,0x19ccd1b,0x19cce79,0x19cce50,0x19cce98]
expect(0x19cd041,"mov al, 9")
expect(0x19ccfc9,"mov byte ptr [rdi], 9")
slot=rip(code[0x19cd038])
dst=relative(target)[slot]
assert (slot,dst)==(0x64dfca8,0x16815e0)
print("target RELATIVE",hex(slot),hex(dst))
helper=body(dst,0x16817d7)
a,compiled=symbol("::from_utf8",503)
b,reader=symbol("::any_inner",1610)
rel=relative(binary)
calls=list(cs.disasm(reader,b))
[call]=[i for i in calls if i.mnemonic=="call" and "rip" in i.op_str and rel.get(rip(i))==a]
after=calls.index(call)+1
assert [(i.mnemonic,i.op_str) for i in calls[after:after+2]]==[("mov","al, 9"),("mov","byte ptr [rbx], al")]
print("source RELATIVE",hex(rip(call)),hex(a))
for i in calls:
    if call.address-15<=i.address<=call.address+18:
        record(i)
actual=data[dst-4096:dst-4096+503]
print("compiled",compiled.hex())
print("target",actual.hex())
refs=list(cs.disasm(compiled,a))
def table_ref(ins):
    [i]=[i for i in ins if "rip" in i.op_str]
    assert i.mnemonic=="lea" and i.disp_size==4
    record(i)
    return i.address-ins[0].address+i.disp_offset,rip(i)
off,t=table_ref(helper)
off2,s=table_ref(refs)
assert off==off2==46 and t==0x46ebe7
diff=[i for i in range(503) if actual[i]!=compiled[i]]
print("raw_equal",503-len(diff),"of 503; differences",diff)
def same(x,y):
    return x[:off]==y[:off] and x[off+4:]==y[off+4:]
assert same(actual,compiled)
assert not same(actual,bytes([compiled[0]^1])+compiled[1:])
table=data[t:t+256]
assert table==src[s:s+256] and table!=src[s+1:s+257]
print("table",hex(t),hex(s),table.hex())
print("non-displacement 499/499 table 256/256 opcode and shifted table controls rejected")

cases={}
def add(b,t,n):
    assert cases.setdefault(b.hex(),(t,n))==(t,n)
for depth in (0,29,30):
    prefix=b'\x91'*depth
    for marker in [*range(160,192),196,197,198,217,218,219]:
        start=prefix+bytes([marker])
        width={196:1,197:2,198:4,217:1,218:2,219:4}.get(marker,0)
        for k in range(width):
            add(start+bytes(k),1,len(start)+k)
        sizes=[0,1,2,3,4,15,16,17,255,256**width-1] if width else [marker&31]
        for size in sizes:
            head=start+(size.to_bytes(width,'big') if width else b'')
            for k in range(min(size,32)):
                add(head+b'\x03'*k,1,len(head))
            if size>255:
                continue
            payloads=[b'A'*size,b'\xff'*size]
            if size==1:
                payloads.extend(bytes([x]) for x in range(256))
            for raw in ('c080','dfbf','eda080','e282ac','f0908080','f4908080','f48fbfbf'):
                if size==len(raw)//2:
                    payloads.append(bytes.fromhex(raw))
            for payload in payloads:
                add(head+payload+b'\x2a',9,len(head)+size)
inp="".join(f"{tag} {n} {h}\n" for h,(tag,n) in cases.items())
result=subprocess.check_output([sys.argv[1]],input=inp.encode())
lines=result.decode().splitlines()
assert len(lines)==len(cases)
for key,line in zip(cases,lines):
    if key in ("a1ff2a","a3eda0802a","d904f49080802a","c40203","da00","dbffffffff03",
                "91"*30+"a1ff2a","91"*30+"c401ff2a"):
        print(line)
print("cases",len(lines),"by tag",sorted(Counter(t for t,n in cases.values()).items()))
print("input",hashlib.sha256(inp.encode()).hexdigest())
print("output",hashlib.sha256(result).hexdigest())
binary.with_name("cases.log").write_bytes(result)
