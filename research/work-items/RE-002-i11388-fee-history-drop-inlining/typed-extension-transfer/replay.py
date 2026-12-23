"""MIT. RE-002 #11388. Interpret #115 lookup over synthetic extension tables."""
import contextlib
import io
from pathlib import Path
import runpy
import struct

from capstone import CS_OP_IMM, CS_OP_REG, CS_OP_MEM

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    base = runpy.run_path(str(here.parent / "empty-range-state/replay.py"))
print(*log.getvalue().splitlines()[:3], sep="\n")
p, body, poll = (base[k] for k in ("p", "lookup", "poll"))
show = p["show"]
show(body)
show(poll, 0x2a201b0, 0x2a201f1)
show(poll, 0x2a20306, 0x2a2045c)
for fde, start, size, lsda, site in [
    (0x10f8fb4, 0x232ae70, 507, 0x2108b8, body[0x2a0654c]),
    (0x11640ec, 0x29e4c10, 190, 0x24c0bc, body[0x2a066d5]),
    (0x11694c8, 0x2a0acc0, 1639, 0x24eafc, poll[0x2a20457]),
]:
    assert site.operands[0].imm == min(p["frame"](fde, start, size, lsda))
elf = p["elf"]
slot = base["prior"]["rip"](body[0x2a066b4])
rel = [t for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
       if a == slot and v == 0]
assert rel == [(7 << 32) | 6] and elf.get_section_by_name(".dynsym").get_symbol(7).name == "memcpy"
print("GLOB_DAT", hex(slot), "memcpy", rel)
control = p["read"](base["prior"]["rip"](body[0x2a06578]), 16)
assert control == b"S"*16
print("control", control.hex())
KEY = 0xa65ad9692065030d37ae65ed6e200eef
S, OUT, TABLE, CTRL, DATA, VT, CHILD = [i << 16 for i in range(1, 8)]
F = 0x80000
aliases = dict(ebp="rbp", esi="rsi", dl="rdx", r8b="r8", ecx="rcx", eax="rax", al="rax", edx="rdx", edi="rdi", di="rdi", r8d="r8", r8w="r8", r9d="r9")


def fixture(depth, lane, hit):
    if depth < 0:
        return {}
    # 64 slots, wrapped groups in probe order. A high-bit tombstone
    # occupies lane one. Two kinds of same-control nonmatching key.
    table = {}
    for group in range(depth+1):
        origin = (13, 29, 61, 45)[group]
        for j in range(16 if group < depth else lane+1):
            index = (origin+j) % 64
            if group == depth and lane == 15 and j == 14:
                continue
            if group == depth and j == lane and hit:
                table[index] = KEY
            elif j == 1:
                table[index] = None
            else:
                table[index] = KEY ^ ((index+1) << (64 if j % 2 else 0))
    return table


def project(ins, depth, lane, hit, present, ident, seed, trace=False):
    table = fixture(depth, lane, hit)
    mem = {}

    def put(a, n, v):
        mem.update(enumerate(v.to_bytes(n, "little"), a))

    def raw(a, n):
        return bytes(mem[k] for k in range(a, a+n))

    def read(a, n):
        return int.from_bytes(raw(a, n), "little")

    put(TABLE, 8, CTRL)
    put(TABLE+8, 8, 63)
    put(TABLE+24, 8, sum(k is not None for k in table.values()))
    for j in range(80):
        idx = j % 64
        key = table.get(idx)
        mem[CTRL+j] = 0x53 if key is not None else (128 if idx in table else 255)
        if key is not None:
            entry = CTRL-32*(idx+1)
            put(entry, 16, key)
            put(entry+16, 8, DATA+idx)
            put(entry+24, 8, VT)
    regs = dict(rsp=S, rdi=OUT, rdx=TABLE if depth != -2 else 0, rsi=123)
    pc = 0x2a0653e  # after fixed stack allocation
    ins = {**ins, **poll}
    visited = set()
    calls = []
    for _ in range(2000):
        if pc == 0x2a201f1:
            assert calls[-1] == 0x2a066d5
            return f'drop {regs["rbp"]} {int(0x2a0660f in calls)}'
        if pc == 0x2a20457:
            assert calls[-1] == 0x2a066b4
            assert (regs["rdi"], regs["rsi"], regs["rdx"]) == (OUT, F+0x1d8, 456)
            assert read(F+0x2a8, 8) == 21 and read(F+0x2b0, 8) == 24
            assert read(F+0x2c0, 8) == F+0x160 and mem[F+0x2c8] == 0
            return f"transfer {raw(F+0x160, 120).hex()} {raw(F+0x2c9, 17).hex()}"
        visited.add(pc)
        i = ins[pc]
        op, args = i.mnemonic, i.operands
        pc += i.size

        def name(r):
            s = i.reg_name(r)
            return aliases.get(s, s)

        def address(o):
            m = o.mem
            return regs[name(m.base)]+m.disp+(regs[name(m.index)]*m.scale if m.index else 0)

        def get(o):
            if o.type == CS_OP_IMM:
                return o.imm
            if o.type == CS_OP_REG:
                return regs[name(o.reg)] % (1 << (8*o.size))
            assert o.type == CS_OP_MEM
            if i.reg_name(o.mem.base) == "rip":
                return int.from_bytes(control, "little")
            return read(address(o), o.size)

        def write(v):
            o = args[0]
            v %= 1 << (8*o.size)
            if o.type == CS_OP_REG:
                r = name(o.reg)
                if o.size < 4 and op != "movzx":
                    v |= regs[r] & (-1 << (8*o.size))
                regs[r] = v
            else:
                put(address(o), o.size, v)

        if op.startswith("mov"):
            write(get(args[1]))
        elif op == "lea":
            write(address(args[1]))
        elif op in ("test", "cmp"):
            x, y = map(get, args)
            zero = (x == y) if op == "cmp" else not (x & y)
        elif op in ("je", "jne", "jmp"):
            if op == "jmp" or (op == "je") == zero:
                pc = args[0].imm
        elif op == "pcmpeqd":
            assert args[0].reg == args[1].reg
            write(-1)
        elif op == "pcmpeqb":
            x, y = map(get, args)
            write(sum(255 << k for k in range(0, 128, 8) if not ((x ^ y) >> k & 255)))
        elif op == "pmovmskb":
            v = get(args[1])
            write(sum(((v >> (8*j+7)) & 1) << j for j in range(16)))
        elif op == "tzcnt":
            x = get(args[1])
            assert x
            write((x & -x).bit_length()-1)
        elif op in ("and", "or", "xor", "add", "sub", "shl"):
            x, y = map(get, args)
            v = {"and": x & y, "or": x | y, "xor": x ^ y, "add": x+y, "sub": x-y}.get(op)
            write(x << y if op == "shl" else v)
            zero = get(args[0]) == 0
        elif op == "call":
            a = i.address
            calls.append(a)
            if a == 0x2a0654c:
                assert regs["rdi"] == S+144 and regs["rsi"] == 123
                mem.update((S+144+j, (seed+j) % 256) for j in range(120))
            elif a == 0x2a06603:
                assert address(args[0]) == VT+40 and table[regs["rdi"]-DATA] == KEY
                regs.update(rax=CHILD if present else 0, rdx=VT+128)
            elif a == 0x2a0660f:
                assert address(args[0]) == VT+152 and regs["rdi"] == S
                assert regs["rsi"] == (CHILD if present else 0)
                put(S, 16, ident)
                if present:
                    mem.update((CHILD+j, (seed-j) % 256) for j in range(17))
            elif a == 0x2a066b4:
                assert (regs["rdi"], regs["rsi"], regs["rdx"]) == (OUT, S, 144)
                # Preserve unknown padding, never read it as a field.
                mem.update({OUT+j: mem[S+j] for j in range(144) if S+j in mem})
            else:
                assert a == 0x2a066d5 and regs["rdi"] == S+144
        else:
            raise AssertionError((hex(i.address), op))
        if pc == 0x2a066da:
            if trace:
                coverage.update(visited)
            regs = dict(rsp=OUT-0xb0, r13=F, r12=21, rbp=24, r15=456, r14=F+0x2e0)
            pc = 0x2a201ce
    raise AssertionError("unterminated")


coverage = set()
cases = [(depth, lane, hit, present, ident, seed)
         for depth in (-2, -1, 0, 1, 2, 3)
         for lane in ((0,) if depth < 0 else (0, 3, 15))
         for hit, present, ident in ([(False, True, KEY)] if depth < 0 else [
             (False, True, KEY), (True, False, KEY), (True, True, KEY ^ 1),
             (True, True, KEY ^ (1 << 127)), (True, True, KEY)])
         for seed in (0, 249)]
expected = [project(body, *row, trace=True) for row in cases]
print("visited", len(coverage), "of", len(body), "unvisited", *map(hex, sorted(body.keys()-coverage)))
inputs = []
for row, result in zip(cases, expected):
    depth, lane, hit, present, ident, seed = row
    keys = [f"{k:x}" for k in fixture(depth, lane, hit).values() if k is not None]
    inputs.append((seed, int(present), f"{ident:x}", *keys))
    print(row, result)
# The long logical key lists are reproducible from the compact rows above.
with contextlib.redirect_stdout(io.StringIO()) as builds:
    base["compare"](here/"lookup.rs", inputs, expected)
for line in builds.getvalue().splitlines():
    if " => " not in line:
        print(line)
assert coverage == {a for a in body if 0x2a0653e <= a < 0x2a066da}
print("transfers", sum(r.startswith("transfer") for r in expected))
for a, off, bit in [(0x2a066bc, -1, 1), (0x2a06627, 1, 1), (0x2a0662d, -1, 16),
                    (0x2a06675, 4, 16), (0x2a06584, 2, 128), (0x2a0656c, 8, 1)]:
    changed = base["prior"]["tip"]["mutate"](body, a, off, bit)
    misses = sum(project(changed, *row) != result for row, result in zip(cases, expected))
    assert misses
    print("rejected", hex(a), misses)
