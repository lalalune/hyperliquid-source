"""MIT. RE-002 #11388. Interpret only the selected decoded poll blocks."""
import contextlib
import hashlib
import io
import itertools
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from capstone import CS_OP_REG, CS_OP_IMM, CS_OP_MEM

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    chain = runpy.run_path(str(here.parent / "tls-reader-edge/replay.py"))
print(log.getvalue().splitlines()[0])
tip, p = chain["tip"], chain["p"]
poll, read, show = p["poll"], p["read"], p["show"]
for lo, hi in [(0x2a1fe06, 0x2a1ff90), (0x2a200b4, 0x2a200e1), (0x2a207ee, 0x2a20941)]:
    show(poll, lo, hi)
slots = {a: v for a, t, v in struct.iter_unpack("<QQq", p["elf"].get_section_by_name(".rela.dyn").data())
         if t == 8 and a in (0x64df4a0, 0x64e2230, 0x64e2238, 0x64e2288)}
assert slots == {0x64df4a0: 0x635de30, 0x64e2230: 0x1705060,
                 0x64e2238: 0x5bdbf30, 0x64e2288: 0x5bd7df0}
for slot, dest in slots.items():
    print("RELATIVE", hex(slot), hex(dest))
convert = p["frame"](0x1078418, 0x1705060, 284, 0x197374)
code = p["frame"](0x13c8a0c, 0x5bdbf30, 4239, 0x3fcd00)
header = read(0xfd9000, 17)
_, cie, delta, n, aug = struct.unpack("<IIiIB", header)
assert (0xfd9004-cie, 0xfd9008+delta, n, aug) == (0xca6ed8, 0x5bd7df0, 1763, 0)
print("display FDE", header.hex())
display = {i.address: i for i in p["decoder"].disasm(read(0x5bd7df0, n), 0x5bd7df0)}
show(convert, 0, 0x17050d5)
show(code, 0, 0x5bdbfa2)
show(display, 0, 0x5bd7e0a)
show(display, 0x5bd8020, 0x5bd803d)


def rip(i):
    return i.address+i.size+i.disp


def arm(i, tag):
    base = rip(i)
    raw = read(base+4*tag, 4)
    dest = base+struct.unpack("<i", raw)[0]
    print(hex(base), tag, raw.hex(), hex(dest))
    return dest


assert arm(convert[0x1705082], 0) == 0x1705092
assert slots[rip(convert[0x17050cf])] == min(code)
assert arm(code[0x5bdbf4a], 9) == 0x5bdbf5a
assert slots[rip(code[0x5bdbf9c])] == min(display)
assert arm(display[0x5bd7df7], 9) == 0x5bd8020
assert arm(display[0x5bd7df7], 23) != 0x5bd8020
message = read(rip(display[0x5bd802b]), display[0x5bd8032].operands[1].imm)
assert message == b"invalid block range"
print(message)

MAX = (1 << 64)-1
S, F, PTR = 0x10000, 0x20000, 0x30000


def project(body, tag, explicit, stored, count, cap):
    regs = dict(rsp=S, r13=F, rax=count, rcx=tag, rbp=explicit, rbx=0x40000, r14=0)
    mem = {}
    for offset, value in [(0x90, count), (0xa8, cap), (0xb0, PTR)]:
        mem[F+offset] = value
    calls = released = 0
    pc = 0x2a1fe8b
    visited = set()
    zf = cf = None
    for _ in range(150):
        if pc == 0x2a200e1:
            assert 0x2a200bc in visited and not released
            return f"{calls} range {mem[F+0xc0]} {mem[F+0x90]}"
        i = body[pc]
        visited.add(pc)
        op, args = i.mnemonic, i.operands
        pc += i.size

        def key(o):
            if o.type == CS_OP_REG:
                name = i.reg_name(o.reg)
                return {"eax": "rax", "ecx": "rcx", "edx": "rdx", "bpl": "rbp", "spl": "rsp",
                        "r12d": "r12", "r13d": "r13"}.get(name, name)
            assert o.type == CS_OP_MEM and not o.mem.index
            return regs[i.reg_name(o.mem.base)]+o.mem.disp

        def get(o):
            if o.type == CS_OP_IMM:
                v = o.imm
            elif o.type == CS_OP_REG:
                v = regs[key(o)]
            else:
                k = key(o)
                if k not in mem:
                    assert S <= k < S+0x200
                    return 0  # opaque scratch payload, never used as a predicate
                v = mem[k]
            return v % (1 << (8*o.size))

        def put(v):
            dst = args[0]
            table = regs if dst.type == CS_OP_REG else mem
            table[key(dst)] = v % (1 << (8*dst.size))

        if op.startswith("mov"):
            put(get(args[1]))
        elif op == "lea":
            put(key(args[1]))
        elif op in ("cmp", "test"):
            x, y = map(get, args)
            zf, cf = (x == y, x < y) if op == "cmp" else ((x & y) == 0, False)
        elif op in ("jmp", "jne", "je", "jbe", "jae"):
            if {"jmp": True, "jne": not zf, "je": zf, "jbe": cf or zf, "jae": not cf}[op]:
                pc = args[0].imm
        elif op == "inc":
            put(get(args[0])+1)
            zf = get(args[0]) == 0
        elif op in ("adc", "sub", "xor", "shl"):
            if op == "xor" and args[0].reg == args[1].reg:
                put(0)
                continue
            x, y = map(get, args)
            if op == "adc":
                put(x+y+cf)
            elif op == "sub":
                put(x-y)
            elif op == "shl":
                put(x << y)
            else:
                put(x ^ y)
        elif op == "call":
            dest = args[0].imm if args[0].type == CS_OP_IMM else slots[rip(i)]
            if dest == 0x2a21c70:
                assert regs["rdi"] == S+0xb0
                mem[S+0xb0], mem[S+0xb8] = 3, stored
                calls += 1
            elif dest == 0x635de30:
                assert regs["rdi"] == PTR and regs["rdx"] == 0
                released = regs["rsi"]
            elif dest == 0x1705060:
                assert regs["rsi"] == S+0xb0 and regs["rdi"] == S+0x208
                assert 0x2a200bc not in visited and 0x2a2086d in visited
                assert (mem[F+0x2ee], mem[F+0x2e8]) == (0, 1)
                return f"{calls} error {mem[S+0xb0]} {released}"
            else:
                assert dest in (0x29ef330, 0x29eaf30)
        else:
            raise AssertionError(hex(i.address))
    raise AssertionError("unexpected path")


cases = list(itertools.product(range(6), (0, MAX-1, MAX), (1, MAX-1, MAX),
                               (1, 2, 5, 6, MAX), (0, 1 << 63, 1, 100)))
inputs = "".join(" ".join(map(str, row))+"\n" for row in cases)
print(subprocess.check_output(["rustc", "-Vv"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as d:
    hashes = []
    exe = Path(d)/"outcome"
    for _ in range(2):
        subprocess.run(["rustc", "--edition=2021", "-O", "-C", "overflow-checks=yes",
                        str(here/"outcome.rs"), "-o", exe], check=True)
        hashes.append(hashlib.sha256(exe.read_bytes()).hexdigest())
        if len(hashes) == 1:
            exe.unlink()
    assert hashes[0] == hashes[1]
    print("two builds", hashes[0])
    results = subprocess.check_output([str(exe)], input=inputs, text=True).splitlines()
expected = [project(poll, *case) for case in cases]
assert expected == results
for row, result in zip(cases, results):
    print(*row, "=>", result)
print(len(results), "matched", sum("error" in x for x in results), "errors")
for a, off in [(0x2a1fea1, -1), (0x2a1feba, -1), (0x2a1ff88, -1),
               (0x2a20813, -1), (0x2a208ab, 2), (0x2a1fe9c, 1)]:
    changed = tip["mutate"](poll, a, off, 8 if a == 0x2a208ab else 1)
    misses = sum(project(changed, *row) != result for row, result in zip(cases, results))
    assert misses
    print("rejected", hex(a), misses)
