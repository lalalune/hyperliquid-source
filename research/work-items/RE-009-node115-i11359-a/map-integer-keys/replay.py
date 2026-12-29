# SPDX-License-Identifier: MIT
"""Static integer-key dispatch audit. No target instructions are executed."""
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

body(0x26a3610, 0x26a392c)
body(0x1b44f30, 0x1b463a7)
expect(0x26a38aa, "call 0x1b44f30")
for i in code.values():
    if 0x1b45128 <= i.address < 0x1b45211:
        record(i)
slot = code[0x1b451b7]
got = slot.address + slot.size + slot.operands[0].mem.disp
assert got == 0x64e4228
rel = [s for s in subprocess.check_output(["readelf", "-rW", target], text=True).splitlines()
       if s.startswith(f"{got:016x} ")]
assert len(rel) == 1 and rel[0].split()[2:] == ["R_X86_64_RELATIVE", "33e4c40"]
print(rel[0])
helper = body(0x33e4c40, 0x33e4eb2)
for i in helper:
    if not (0x33e4c61 <= i.address < 0x33e4c94 or 0x33e4e31 <= i.address < 0x33e4e54
            or 0x33e4e64 <= i.address < 0x33e4e8c):
        record(i)
for key, op in {
    0x1b45161:"xor esi, esi", 0x1b45165:"mov sil, 0xe0",
    0x1b451c6:"jne 0x1b45fd5", 0x1b451cc:"cmp byte ptr [rsp + 1], 0",
    0x1b451d1:"je 0x1b454ee", 0x1b451e7:"call 0x19ccaf0",
    0x1b454f6:"jne 0x1b46138", 0x1b45512:"call 0x199ce60",
    0x33e4c99:"test cl, cl", 0x33e4e25:"setne byte ptr [rdi + 1]",
    0x33e4e29:"mov byte ptr [rdi], 9", 0x33e4dfe:"mov byte ptr [rdi], 1",
    0x30467bd:"mov byte ptr [rbx], 6"
}.items():
    if key == 0x30467bd:
        body(0x3046740, 0x30467da)
    expect(key, op)

assert entry(0x770004, 32) == 0x33e4e54
expect(0x33e4e5a, "call 0x3ba5700")
routes = {}
for n, (u, cmp_at, s, call, fmt, end) in enumerate([
    (0x33e4d58,0x33e4d70,0x33e4d0d,0x33e4d34,0x3ba5700,0x3ba5772),
    (0x33e4d3e,0x33e4e19,0x33e4da9,0x33e4dd3,0x3bb1210,0x3bb1282),
    (0x33e4cef,0x33e4d05,0x33e4d78,0x33e4d9f,0x3bb8fb0,0x3bb9021),
    (0x33e4cae,0x33e4cc8,0x33e4ddd,0x33e4ea8,0x3bb9d00,0x3bb9d6e)
]):
    for marker, dst in [(0xcc+n,u), (0xd0+n,s)]:
        assert entry(0x578718, marker) == 0x1b451a6
        assert entry(0x770004, marker-0xc0) == dst
    cmp = code[cmp_at]
    width = cmp.operands[0].size
    assert cmp.mnemonic == "cmp" and cmp.operands[1].imm == 0 and width == 1 << n
    expect(call, f"call {fmt:#x}")
    path = body(fmt, end)
    for i in path:
        if i.mnemonic in ("call", "lea"):
            record(i)
    assert [i.op_str for i in path if i.mnemonic == "call"] == ["0x3046740"]
    assert any(i.mnemonic == "lea" and i.address+i.size+i.operands[1].mem.disp == 0x44f07a
               for i in path)
    routes[0xcc+n] = (width, False)
    routes[0xd0+n] = (width, True)
print("format", data[0x44f07a:0x44f098])
assert data[0x44f07b:0x44f089] == b"invalid type: "

# Manual projection of dispatch above. Cursor is relative to start of key.
def classify(key):
    m = key[0]
    if m < 128:
        return ("skip" if m else "field", 1)
    if m >= 224:
        return ("type", 1)
    w, signed = routes[m]
    if len(key) <= w:
        return ("short", len(key))
    return ("type" if signed else "skip" if any(key[1:w+1]) else "field", w+1)

from collections import Counter
results = Counter()
def check(key, label, consumed):
    assert classify(key) == (label, consumed)
    results[label] += 1

for m in [*range(128), *range(224,256)]:
    check(bytes([m, 0xff]), "type" if m>=224 else "skip" if m else "field", 1)
for n, letter in enumerate("BHIQ"):
    width = struct.calcsize(">"+letter)
    for signed in (False, True):
        prefix = bytes([(0xd0 if signed else 0xcc)+n])
        for size in range(width):
            check(prefix + bytes(size), "short", size+1)
        for v in [0, *(1<<i for i in range(8*width)), (1<<(8*width))-1]:
            raw = prefix + struct.pack(">"+letter, v)
            label = "type" if signed else "field" if v == 0 else "skip"
            check(raw+b"\xff", label, len(raw))
            if v == 0:
                print("zero", raw.hex(), classify(raw))
print("projection controls", sum(results.values()), dict(results))
