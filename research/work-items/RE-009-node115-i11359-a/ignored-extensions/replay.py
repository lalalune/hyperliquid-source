# SPDX-License-Identifier: MIT
"""Restart ignored extensions. No target instructions are executed."""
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

body(0x1b44f30,0x1b463a7)
expect(0x1b451e7,"call 0x19ccaf0")
for i in body(0x19ccaf0,0x19cd101):
    if any(lo<=i.address<hi for lo,hi in [
        (0x19ccaf0,0x19ccb88),(0x19ccbad,0x19ccbf5),
        (0x19ccec1,0x19ccf5b),(0x19cd04a,0x19cd0cb)]):
        record(i)
markers=[199,200,201,*range(212,217)]
assert all(entry(0x5064dc,m)==0x19ccbad for m in markers)
assert [entry(0x506860,m-199) for m in markers]==[
    0x19ccbce,0x19ccecb,0x19ccf0c,0x19ccf47,0x19ccf51,0x19ccec1,0x19ccef8,0x19ccf02]
expect(0x19cd070,"je 0x19cd0a2")
expect(0x19cd07b,"je 0x19cd0aa")
expect(0x19cd094,"jae 0x19cd0b3")
expect(0x19cd0c0,"mov word ptr [rbx + 0x22], cx")
cases={}
def add(b,t,n):
    assert cases.setdefault(b.hex(),(t,n))==(t,n)

for wrappers in range(31):
    prefix=b'\x91'*wrappers
    for m in markers:
        base=prefix+bytes([m])
        width={199:1,200:2,201:4}.get(m,0)
        for k in range(width):
            add(base+bytes(k),1,len(base)+k)
        sizes=[0,1,3,16,255,256**width-1] if width else [1<<(m-212)]
        for size in sizes:
            header=base+(size.to_bytes(width,'big') if width else b'')
            deep=wrappers==30
            add(header,8 if deep else 1,len(header))
            for k in range(min(size,17)):
                add(header+b'\x07'+b'\x04'*k,8 if deep else 1,len(header)+int(not deep))
            if size<=255:
                for typ in ([7] if deep else [0,7,127,128,193,255]):
                    full=header+bytes([typ])+b'\x04'*size
                    add(full+b'\x2a',8 if deep else 9,len(header) if deep else len(full))
inp="".join(f"{tag} {n} {h}\n" for h,(tag,n) in cases.items())
result=subprocess.check_output([sys.argv[1]],input=inp.encode())
lines=result.decode().splitlines()
assert len(lines)==len(cases)
for key,line in zip(cases,lines):
    if key in ("d5","d50704","d50704042a","c700072a","c9ffffffff0704",
                "91"*30+"c800","91"*30+"c80000","91"*30+"d50704042a"):
        print(line)
print("cases",len(lines),"by tag",sorted(Counter(t for t,n in cases.values()).items()))
print("input",hashlib.sha256(inp.encode()).hexdigest())
print("output",hashlib.sha256(result).hexdigest())
Path("work/i11359-ext/cases.log").write_bytes(result)
