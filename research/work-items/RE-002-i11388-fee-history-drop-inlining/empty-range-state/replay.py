"""MIT. Static #115 range admission and future lifetime projection."""
import contextlib
import hashlib
import io
import itertools
from pathlib import Path
import runpy
import subprocess
import tempfile

from capstone import CS_OP_IMM, CS_OP_REG, CS_OP_MEM

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    prior = runpy.run_path(str(here.parent / "tip-overflow-exit/replay.py"))
print(log.getvalue().splitlines()[0])
poll, p, show = (prior[k] for k in ("poll", "p", "show"))
assert poll.keys() == p["frame"](0x116b71c, 0x2a1fd20, 8013, 0x250758).keys()
lookup = p["frame"](0x1169384, 0x2a06530, 471, 0x24e7d8)
for lo, hi in [(0x2a1fe06, 0x2a1fe4e), (0x2a20044, 0x2a2004c),
               (0x2a200bc, 0x2a201ce), (0x2a2055d, 0x2a205a7),
               (0x2a2065e, 0x2a20694), (0x2a20720, 0x2a207fb)]:
    show(poll, lo, hi)
assert poll[0x2a201c9].operands[0].imm == min(lookup)
S, F, E = 0x10000, 0x20000, 0x30000
MAX = (1 << 64)-1


def project(body, tag, explicit, tip, count, context, extensions):
    _, kind, first, length = prior["project"](body, tag, explicit, tip, count, 0).split()
    assert kind == "range"
    height = int(first)+int(length)-1
    regs = dict(rsp=S, r13=F, r12=int(first), rbp=height, r14=E, rbx=0, r15=0)
    mem = {}

    def store(a, n, x):
        mem.update(enumerate(x.to_bytes(n, "little"), a))

    def read(a, n):
        return int.from_bytes(bytes(mem[k] for k in range(a, a+n)), "little")

    store(F+0x88, 8, context)
    store(E, 8, extensions)
    # Opaque payload bytes copied on tag 9. No predicate consumes them.
    store(S+0x88, 7, 0)
    store(S+0x78, 8, 0)
    pc = 0x2a200e1
    flag_writes = []
    for _ in range(120):
        i = body[pc]
        op, args = i.mnemonic, i.operands
        pc += i.size

        def key(o):
            if o.type == CS_OP_REG:
                name = i.reg_name(o.reg)
                return {"eax": "rax", "ecx": "rcx", "bpl": "rbp"}.get(name, name)
            assert o.type == CS_OP_MEM and not o.mem.index
            return regs[i.reg_name(o.mem.base)]+o.mem.disp

        def get(o):
            if o.type == CS_OP_IMM:
                return o.imm
            if o.type == CS_OP_REG:
                return regs[key(o)] % (1 << (8*o.size))
            return read(key(o), o.size)

        if op in ("mov", "movabs", "movupd", "lea", "xorpd"):
            if op == "xorpd":
                assert args[0].reg == args[1].reg
                v = 0
            else:
                v = key(args[1]) if op == "lea" else get(args[1])
            dst = key(args[0])
            if isinstance(dst, str):
                regs[dst] = v
            else:
                store(dst, args[0].size, v)
                if F+0x2e9 <= dst <= F+0x2ed and i.address >= 0x2a20720:
                    flag_writes.append(dst-F)
        elif op in ("test", "cmp"):
            x, y = map(get, args)
            zf, cf = (x == y, x < y) if op == "cmp" else (not (x & y), False)
        elif op in ("jmp", "jb", "jae", "je", "jne"):
            if {"jmp": True, "jb": cf, "jae": not cf, "je": zf, "jne": not zf}[op]:
                pc = args[0].imm
        elif op == "call" and i.address == 0x2a201c9:
            assert regs["rdi"] == S+0xb0
            action = f'lookup {regs["rsi"]} {regs["rdx"]}'
            break
        else:
            raise AssertionError(hex(i.address))
        if pc == 0x2a207fb:
            assert regs["r15"] == 1 << 63 and flag_writes == list(range(0x2e9, 0x2ee))
            action = f'error {regs["rbp"] & 255}'
            break
    else:
        raise AssertionError("path")
    assert [read(F+a, 8) for a in range(0xc8, 0x140, 8)] == [
        0, 16, 0, 0, 8, 0, 0, 16, 0, 0, 8, 0, 0, 8, 0]
    flags = "".join(str(mem[F+a]) for a in range(0x2e9, 0x2ee))
    return f"{read(F+0x150, 8)} {read(F+0x158, 8)} {action} {mem[F+0x2e0]} {flags}"


def compare(source, cases, expected):
    print(subprocess.check_output(["rustc", "-Vv"], text=True).strip())
    inputs = "".join(" ".join(map(str, row))+"\n" for row in cases)
    with tempfile.TemporaryDirectory(dir="work") as d:
        exe = Path(d)/source.stem
        hashes = []
        for _ in range(2):
            subprocess.run(["rustc", "--edition=2021", "-O", "-C", "overflow-checks=yes",
                            str(source), "-o", exe], check=True)
            hashes.append(hashlib.sha256(exe.read_bytes()).hexdigest())
            if len(hashes) == 1:
                exe.unlink()
        assert hashes[0] == hashes[1]
        print("two builds", hashes[0])
        results = subprocess.check_output([str(exe)], input=inputs, text=True).splitlines()
    assert expected == results
    for row, result in zip(cases, results):
        print(*row, "=>", result)
    print(len(results), "matched")


cases = list(itertools.product((0, 4, 5), (0, MAX-1), (0, 1, 1 << 63, MAX-1),
                               (1, 2, 5, MAX), (4096, 8192), (0, 16384)))
expected = [project(poll, *row) for row in cases]
compare(here/"state.rs", cases, expected)
print("rejected before lookup", sum("error" in r for r in expected))
for a, off, bit in [(0x2a201aa, 1, 1), (0x2a20044, -1, 1), (0x2a20579, -1, 1),
                    (0x2a207e6, -1, 1), (0x2a20191, 2, 8)]:
    changed = prior["tip"]["mutate"](poll, a, off, bit)
    misses = sum(project(changed, *row) != result for row, result in zip(cases, expected))
    assert misses
    print("rejected", hex(a), misses)
