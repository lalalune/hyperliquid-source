# SPDX-License-Identifier: MIT
"""Static map presence audit. No target instructions are executed."""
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

body(0x26a3610,0x26a392c)
expect(0x26a38aa,"call 0x1b44f30")
reader = body(0x1b44f30,0x1b463a7)
for lo,hi in [(0x1b45081,0x1b45128),(0x1b45186,0x1b45211),
              (0x1b4541c,0x1b4557f),(0x1b45ce5,0x1b45daf),
              (0x1b4600b,0x1b460aa),(0x1b46138,0x1b461cb)]:
    for i in reader:
        if lo <= i.address < hi:
            record(i)
for start,end in [(0x18be120,0x18be1ba),(0x18a1190,0x18a11ce),(0x24a7c50,0x24a7c63)]:
    for i in body(start,end):
        record(i)
for a,op in {
    0x1b450a3:"je 0x1b45cf3", 0x1b450bf:"mov qword ptr [rsp + 0x38], 0",
    0x1b4510f:"mov qword ptr [rsp + 0x38], rax",
    0x1b45122:"je 0x1b45ce5", 0x1b451d1:"je 0x1b454ee",
    0x1b454c2:"jmp 0x1b454ee", 0x1b454ee:"mov r12, qword ptr [rsp + 0x38]",
    0x1b454f6:"jne 0x1b46138", 0x1b45512:"call 0x199ce60",
    0x1b4551f:"jne 0x1b450cf", 0x1b45556:"mov qword ptr [rsp + 0x38], rax",
    0x1b4556f:"jne 0x1b45f0f",0x1b45ced:"jne 0x1b4603a",
    0x1b46042:"mov byte ptr [rsp + 0x88], 9",0x1b4617d:"call 0x18be120",
    0x1b45d3b:"call 0x18be120",0x18be19d:"mov byte ptr [rbx], 6",
    0x1b461c6:"jmp 0x1b4600b",0x1b4600e:"call 0x18802e0",
    0x1b46027:"jne 0x1b4607c",0x1b46095:"mov byte ptr [rbx], r13b"
}.items():
    expect(a,op)
def rip(at):
    i=code[at]
    return at+i.size+i.operands[-1].mem.disp

name=code[0x1b454db].operands[-1].imm.to_bytes(8,"little")
assert name==b"exchange"
for site,prefix in [(0x1b45d2c,b"missing field `"),(0x1b46166,b"duplicate field `")]:
    addr=rip(site)
    fmt=bytes([len(prefix)])+prefix+b"\xc0\x01`\0"
    assert data[addr:addr+len(fmt)]==fmt
    print(hex(addr),fmt)
for site in [0x1b45cfb,0x1b46138]:
    addr=rip(site)
    assert data[addr:addr+8]==name
    print(hex(addr),name)
rels=subprocess.check_output(["readelf","-rW",target],text=True).splitlines()
for site,dst in [(0x1b450e7,"memcpy@GLIBC_2.14"),(0x1b450f6,"6355830"),
                 (0x1b4601d,"635de30"),(0x18a11ad,"635de30")]:
    lines=[l for l in rels if l.startswith(f"{rip(site):016x} ")]
    assert len(lines)==1 and dst in lines[0].split()[3:]
    print(hex(site),lines[0])
assert rip(0x1b4601d)==rip(0x18a11ad)
print("both error templates and shared release slot verified")
