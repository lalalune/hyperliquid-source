# SPDX-License-Identifier: MIT
"""Static map truncation audit. No target instructions are executed."""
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

reader=body(0x1b44f30,0x1b463a7)
skip=body(0x19ccaf0,0x19cd101)
for start,end in [(0x1b44f83,0x1b4500d),(0x1b45081,0x1b450cf),
                  (0x1b4511d,0x1b45211),(0x1b4541c,0x1b45449),
                  (0x1b4594d,0x1b459a9),(0x1b45a4d,0x1b45a64),
                  (0x1b45e06,0x1b45e59),(0x1b45fbf,0x1b46029),
                  (0x1b4607c,0x1b460aa),(0x19ccaf0,0x19ccb46),
                  (0x19ccba2,0x19ccbad)]:
    assert start in code
    for i in code.values():
        if start<=i.address<end:
            record(i)
lea=code[0x1b44ffc]
table=lea.address+lea.size+lea.operands[1].mem.disp
assert table==0x57834c
assert entry(table,222)==0x1b4594d and entry(table,223)==0x1b4597e
for a,op in {
  0x1b44fd5:"and al, 0xf",0x1b45959:"jb 0x1b45a4d",0x1b45966:"rol dx, 8",
  0x1b4598a:"jb 0x1b45a4d",0x1b4599a:"bswap edx",
  0x1b45a50:"mov qword ptr [r14 + 0x10], rax",0x1b45a54:"mov qword ptr [r14 + 0x18], 0",
  0x1b45a5c:"mov byte ptr [rbx], 1",0x1b45142:"je 0x1b45e41",
  0x1b45e51:"xor r13d, r13d",0x1b45e54:"jmp 0x1b45fd5",
  0x1b45188:"and dl, 0x1f",0x1b4518d:"jb 0x1b4541c",
  0x1b45425:"jb 0x1b45fbf",0x1b45fd2:"mov r13b, 1",
  0x1b451e7:"call 0x19ccaf0",0x19ccb14:"je 0x19ccb33",
  0x19ccb33:"mov byte ptr [rdi], 0",0x1b451f9:"jne 0x1b45e06",
  0x1b45e3c:"jmp 0x1b45ffc",0x1b46009:"je 0x1b4607c",
  0x1b4600e:"call 0x18802e0",0x1b46095:"mov byte ptr [rbx], r13b"
}.items():
    expect(a,op)
# Confirm that the short key bypasses both cursor writes and the validation call.
assert [i.address for i in reader if 0x1b45425<i.address<0x1b45fbf
        and i.address<0x1b45449 and i.op_str.startswith("qword ptr [r14")] == [0x1b45433,0x1b45437]
assert not any("[r14" in i.op_str for i in reader if 0x1b45fbf<=i.address<0x1b46023)
print("header, key, skipped value and ownership branches verified")
