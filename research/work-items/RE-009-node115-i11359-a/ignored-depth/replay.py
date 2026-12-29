# SPDX-License-Identifier: MIT
"""Restart container depth. No target instructions are executed."""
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

for start,end,regions in [
    (0x26a3610,0x26a392c,[(0x26a3892,0x26a38af)]),
    (0x1b44f30,0x1b463a7,[(0x1b45085,0x1b450a9),(0x1b451d7,0x1b45211)]),
    (0x19ccaf0,0x19cd101,[(0x19ccaf0,0x19ccb88),(0x19ccbf5,0x19ccd1b),
        (0x19ccd63,0x19ccdfc),(0x19cce23,0x19cce79),(0x19ccf63,0x19ccf8b),
        (0x19cd0a2,0x19cd0aa)])
]:
    for i in body(start,end):
        if any(lo<=i.address<hi for lo,hi in regions):
            record(i)
expect(0x26a3897,"mov word ptr [rsp + 0x42], 0x20")
expect(0x1b45093,"dec ax")
expect(0x1b451e7,"call 0x19ccaf0")
for site in (0x19ccc2b,0x19ccc47,0x19cccab):
    expect(site,"call 0x19ccaf0")
for site in (0x19ccc0c,0x19ccc8d):
    expect(site,"je 0x19cd0a2")
expect(0x19cd0a2,"mov byte ptr [rdi], 8")
assert [entry(0x5064dc,m) for m in range(220,224)]==[
    0x19cce23,0x19ccdd5,0x19ccd63,0x19ccd94]
# Single-child wrappers use 07 for a map key. 2a witnesses the cursor.
cases={}
def add(h,tag):
    assert cases.setdefault(h,tag)==tag

for wrapper in ["91","8107","dc0001","dd00000001","de000107","df0000000107"]:
    for n in range(31):
        prefix=wrapper*n
        add(prefix+"002a",9)
        add(prefix+"c12a",2)
        add(prefix,0)
        for empty in ["80","90","dc0000","dd00000000","de0000","df00000000"]:
            add(prefix+empty+"2a",8 if n==30 else 9)
        for m in range(220,224):
            width=2 if m%2==0 else 4
            for k in range(width):
                add(prefix+f"{m:02x}"+"00"*k,1)
    add(wrapper*31+"002a",8)
    # Successful siblings each get the same remaining budget.
    add("92"+(wrapper*29+"00")*2+"2a",9)
    add("81"+(wrapper*29+"00")*2+"2a",9)
    add("81"+wrapper*29+"00"+wrapper*30+"002a",8)
for count in range(16):
    for base,arity in [(128,2),(144,1)]:
        h=f"{base+count:02x}"
        add(h+"00"*(arity*count)+"2a",9)
        for k in range(arity*count):
            add(h+"00"*k,0)
            add(h+"00"*k+"c12a",2)
for m in range(220,224):
    width=2 if m%2==0 else 4
    add(f"{m:02x}"+"ff"*width+"00",0)
inp="".join(f"{tag} {h}\n" for h,tag in cases.items())
result=subprocess.check_output([sys.argv[1]],input=inp.encode())
lines=result.decode().splitlines()
assert len(lines)==len(cases)
for key,line in zip(cases,lines):
    if key in ("81c12a","8100c12a","91","df000000","91"*30+"802a",
               "91"*29+"802a","91"*30+"df00","91"*31+"002a","92"+("91"*29+"00")*2+"2a"):
        print(line)
print("cases",len(lines),"by tag",sorted(Counter(cases.values()).items()))
print("input",hashlib.sha256(inp.encode()).hexdigest())
print("output",hashlib.sha256(result).hexdigest())
Path("work/i11359-depth/cases.log").write_bytes(result)
