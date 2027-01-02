"""Offline RE-001 join rejection to candidate continuation, ELF virtual addresses."""
import hashlib
import io
import struct
from collections import Counter
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
if hashlib.sha256(raw).hexdigest() != SHA or not __debug__:
    raise ValueError("require node #115 and enabled assertions")
print("RE-001 #3929", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(io.BytesIO(raw))
if not (elf["e_machine"] == "EM_X86_64" and elf.little_endian):
    raise AssertionError()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(section, va, size):
    s = elf.get_section_by_name(section)
    delta = va - s["sh_addr"]
    if not (0 <= delta <= s["sh_size"] - size):
        raise AssertionError()
    off = s["sh_offset"] + delta
    return raw[off:off + size]


def decode(start, end):
    ins = {i.address: i for i in md.disasm(read(".text", start, end-start), start)}
    if not (sum(i.size for i in ins.values()) == end-start):
        raise AssertionError()
    return ins


def frame(addr, start, end):
    length, back, delta, size = struct.unpack("<IIiI", read(".eh_frame", addr, 16))
    cie = addr + 4 - back
    if not (length >= 12 and cie == 0x103d604):
        raise AssertionError()
    if not (read(".eh_frame", cie+4, 21) == bytes.fromhex(
        "00000000 01 7a504c5200 017810 07 9b11244b05 1b1b")):
        raise AssertionError()
    if not (addr + 8 + delta == start and start + size == end):
        raise AssertionError()
    ins = decode(start, end)
    print(f"FDE {addr:x} [{start:x},{end:x}) {size} bytes {len(ins)} instructions")
    return ins


poll = frame(0x117c1fc, 0x2ad7140, 0x2adce3a)
join = frame(0x13670a4, 0x56467d0, 0x56471a8)
slots = {0x64e7388: 0x56467d0, 0x64e6e88: 0x564ad60, 0x64e0ae8: 0x5c9b830}
rela = elf.get_section_by_name(".rela.dyn")
if not (sorted((a, t, v) for a, t, v in struct.iter_unpack("<QQq", rela.data())
              if a in slots) == sorted((a, 8, v) for a, v in slots.items())):
    raise AssertionError()


def check(ins, pc, expected):
    i = ins[pc]
    actual = f"{i.mnemonic} {i.op_str}".rstrip()
    if not (actual == expected):
        raise AssertionError((hex(pc), actual, expected))
    print(f"{pc:x} {i.bytes.hex()} {actual}")


def xref(pc, mnemonic, target):
    i = poll[pc]
    m = i.operands[-1].mem
    if not (i.mnemonic == mnemonic and m.base == cs.x86.X86_REG_RIP and not m.index):
        raise AssertionError()
    if mnemonic != "call":
        if not (i.reg_name(i.operands[0].reg) == ("rdi" if pc == 0x2ada9be else "rax")):
            raise AssertionError()
    if not (pc + i.size + m.disp == target):
        raise AssertionError()
    print(f"{pc:x} {i.bytes.hex()} {mnemonic} {target:x} -> {slots.get(target,target):x}")


def paths(ins, start, stops, forced=None):
    """Enumerate local direct edges. Count syntactic paths, without feasibility claims."""
    todo = [(start, ())]
    while todo:
        pc, seen = todo.pop()
        if not (pc not in seen):
            raise AssertionError()
        if pc in stops:
            yield seen + (pc,)
            continue
        i = ins[pc]
        if not (i.mnemonic not in ("ret", "ud2")):
            raise AssertionError()
        nxt = pc + i.size
        if i.group(cs.CS_GRP_JUMP):
            if not (i.operands[0].type == cs.CS_OP_IMM):
                raise AssertionError()
            dest = i.operands[0].imm
            if not forced or forced.get(pc, True):
                todo.append((dest, seen + (pc,)))
            if i.mnemonic == "jmp" or (forced and forced.get(pc, False)):
                continue
        todo.append((nxt, seen + (pc,)))


check(join, 0x56467ef, "mov r13, rdi")
check(join, 0x5646cad, "je 0x5646df7")
for pc, op in zip([x for x in join if 0x5646cb3 <= x < 0x5646ce3], [
    "movups xmm0, xmmword ptr [rsp + 0x180]", "movups xmm1, xmmword ptr [rsp + 0x190]",
    "movups xmmword ptr [r13 + 0x11], xmm1", "movups xmmword ptr [r13 + 1], xmm0",
    "mov byte ptr [r13], 0x3c", "movups xmm0, xmmword ptr [rbx]",
    "movups xmm1, xmmword ptr [rbx + 0x10]", "movups xmmword ptr [r13 + 0x21], xmm0",
    "movups xmmword ptr [r13 + 0x31], xmm1"], strict=True):
    check(join, pc, op)
check(join, 0x5646df6, "ret")
if not (all(0x5646de2 in p for p in paths(join, 0x5646ce3, {0x5646df6}))):
    raise AssertionError()
check(poll, 0x2ad9fa6, "lea r12, [rsp + 0x220]")
check(poll, 0x2ad9fc3, "mov rdi, r12")
xref(0x2ad9fcc, "call", 0x64e7388)
check(poll, 0x2ad9fd5, "cmp byte ptr [rsp + 0x220], 0x44")
check(poll, 0x2ad9fdd, "je 0x2ada41c")
check(poll, 0x2adc3de, "ud2")
pre = list(paths(poll, 0x2ad9fe3, {0x2ada414, 0x2adc3de}))
for p in pre:
    for pc in p[:-1]:
        for o in poll[pc].operands:
            if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RSP:
                if not (not o.mem.index and (o.mem.disp + o.size <= 0x220 or o.mem.disp >= 0x268)):
                    raise AssertionError()
    if not ((0x2ada3d2 in p) == (p[-1] == 0x2ada414)):
        raise AssertionError()
print("non-44 prelude", Counter(hex(p[-1]) for p in pre))
if not (Counter(p[-1] for p in pre) == {0x2ada414: 72, 0x2adc3de: 2}):
    raise AssertionError()


def transfer(ins, path):
    # Byte origins are distinct strings. Numeric bytes stand for constants only.
    origins = [0x3c] + [f"J+{n}" for n in range(1, 72)]
    stack = dict(enumerate(origins, 0x220))
    regs = {}
    aliases = {"eax": "rax", "al": "rax", "ecx": "rcx", "ebp": "rbp",
               "bpl": "rbp", "r12d": "r12", "r12w": "r12", "r13d": "r13"}

    def reg(o):
        name = md.reg_name(o.reg)
        return aliases.get(name, name)

    def load(o):
        if o.type == cs.CS_OP_IMM:
            return list(o.imm.to_bytes(o.size, "little"))
        if o.type == cs.CS_OP_REG:
            return regs.get(reg(o), [None]*16)[:o.size]
        if not (o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RSP and not o.mem.index):
            raise AssertionError()
        return [stack.get(o.mem.disp + k) for k in range(o.size)]

    def save(o, values):
        if not (len(values) == o.size):
            raise AssertionError()
        if o.type == cs.CS_OP_REG:
            regs[reg(o)] = values + ([0]*4 if o.size == 4 else [])
        elif o.mem.base == cs.x86.X86_REG_RSP:
            if not (not o.mem.index):
                raise AssertionError()
            stack.update(enumerate(values, o.mem.disp))
        else:
            if not (o.mem.base in (cs.x86.X86_REG_RBX, cs.x86.X86_REG_RAX)):
                raise AssertionError()

    for pc in path[:-1]:
        i = ins[pc]
        op = i.mnemonic
        if op == "call":
            regs = {r: v for r, v in regs.items() if r in ("rbp","rbx","r12","r13","r14","r15")}
        elif op in ("je", "jne", "test", "xor", "lea"):
            if op in ("xor", "lea"):
                if not (reg(i.operands[0]) in ("rdi", "edx")):
                    raise AssertionError()
        elif op == "cmp":
            a, b = map(load, i.operands)
            if not (None not in a and (a == b) == (pc == 0x2ada7d1)):
                raise AssertionError()
        else:
            dst, src = i.operands
            v = load(src)
            if op in ("shr", "shl"):
                if not (v[0] % 8 == 0):
                    raise AssertionError()
                n = v[0] // 8
                v = ([0]*n + load(dst))[:dst.size] if op == "shl" else load(dst)[n:] + [0]*n
            elif op == "or":
                old = load(dst)
                if not (all(x == 0 or y == 0 for x, y in zip(old, v))):
                    raise AssertionError()
                v = [x or y for x, y in zip(old, v)]
            elif op == "movzx":
                v += [0]*(dst.size - src.size)
            else:
                if not (op in ("mov", "movaps", "movapd", "movdqa", "movdqu")):
                    raise AssertionError()
            save(dst, v)
    return [k for k, val in enumerate(origins) if stack.get(0xd78 + k) != val]


for pc, expected in [
    (0x2ada4dd, "cmp bpl, 0x45"), (0x2ada4e1, "je 0x2adbdcb"),
    (0x2ada503, "cmp bpl, 0x44"), (0x2ada507, "jne 0x2ada600"),
    (0x2ada676, "mov r13d, 3"), (0x2ada7d1, "cmp r13, 3"),
    (0x2ada7d5, "jne 0x2adaa11")]:
    check(poll, pc, expected)
routes = list(paths(poll, 0x2ada414, {0x2ada852},
                    {0x2ada4e1: False, 0x2ada507: True, 0x2ada7d5: False}))
if not (len(routes) == 2):
    raise AssertionError()
for route in routes:
    if not (not transfer(poll, route)):
        raise AssertionError()
    print("3c path", len(route)-1, "instructions; rsp+220 -> rsp+d78 72/72 origins")

for pc, op in [
    (0x2ada923, "lea rax, [rsp + 0xd78]"), (0x2ada92b, "mov qword ptr [rsp + 0x930], rax"),
    (0x2ada93a, "mov qword ptr [rsp + 0x938], rax"),
    (0x2ada949, "mov qword ptr [rsp + 0x2b0], rax"), (0x2ada951, "lea rax, [rsp + 0x910]"),
    (0x2ada959, "mov qword ptr [rsp + 0x2b8], rax"), (0x2ada99f, "lea rax, [rsp + 0x2b0]"),
    (0x2ada9a7, "mov qword ptr [rsp + 0x1310], rax"), (0x2ada9c5, "lea rsi, [rsp + 0x12f0]"),
    (0x2ada9ff, "lea rdi, [rsp + 0xd78]"), (0x2adaa07, "call 0x2aaf620"),
    (0x2adac38, "mov r14, qword ptr [rbx + 0x28]"),
    (0x2adac40, "lock cmpxchg byte ptr [r14], cl"),
    (0x2adac4b, "mov byte ptr [r14 + 0x58], 2"),
    (0x2adac54, "lock cmpxchg byte ptr [r14], cl"),
    (0x2adac5f, "cmp byte ptr [rbx + 0x56], 1"), (0x2adac63, "jne 0x2adbc85"),
    (0x2adaca3, "lea r15, [rbx + 0x70]"), (0x2adacaf, "mov rsi, r15"),
    (0x2adacc4, "call 0x2ae0100"), (0x2adbc85, "movabs rax, 0x4014000000000000"),
    (0x2adbc8f, "mov qword ptr [rbx + 0x60], rax"), (0x2adbc9a, "lea r14, [rbx + 0x60]"),
    (0x2adbc9e, "mov rdi, r14"), (0x2adbca9, "call 0x2a90a50")]:
    check(poll, pc, op)
xref(0x2ada933, "mov", 0x64e6e88)
xref(0x2ada942, "lea", 0x445dce)
xref(0x2ada9be, "lea", 0x43460d)
xref(0x2ada9cd, "call", 0x64e0ae8)
for va, literal in [(0x445dce, b"#error connecting to candidate peer \xc0\x0f with greeting \xc0\x02: \xc0\x00"),
                    (0x43460d, b"\xc0\x0a WARN >>> \xc0\x04 @@ \xc0\x02\n\n\x00")]:
    if not (read(".rodata", va, len(literal)) == literal):
        raise AssertionError()
    print(hex(va), literal)
post = list(paths(poll, 0x2ada852, {0x2adacc4, 0x2adbca9}))
required = [0x2ada923, 0x2ada933, 0x2ada942, 0x2ada9cd, 0x2ada9ff, 0x2adaa07,
            0x2adac38, 0x2adac40, 0x2adac4b, 0x2adac54, 0x2adac5f, 0x2adac63]
for p in post:
    if not ([pc for pc in p if pc in required] == required):
        raise AssertionError()
    for pc in p[:p.index(0x2adaa07)]:
        for o in poll[pc].operands:
            if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RSP and o.access & cs.CS_AC_WRITE:
                if not (not o.mem.index and (o.mem.disp + o.size <= 0xd78 or o.mem.disp >= 0xdc0)):
                    raise AssertionError()
    if not ((0x2adbc85 in p) == (p[-1] == 0x2adbca9)):
        raise AssertionError()
counts = Counter(hex(p[-1]) for p in post)
if not (counts == {"0x2adacc4": 24, "0x2adbca9": 24}):
    raise AssertionError()
print("warning -> cleanup -> publish byte 2 -> continuation", counts)

# Modify an actual encoded load, then decode the damaged FDE again.
pc = 0x2ada484
start, end = 0x2ad7140, 0x2adce3a
bad = bytearray(read(".text", start, end-start))
offset = pc-start + poll[pc].disp_offset
if not (bad[offset] == 0x58):
    raise AssertionError()
bad[offset] += 1
damaged = {i.address: i for i in md.disasm(bytes(bad), start)}
for route in routes:
    changed = transfer(damaged, route)
    if not (changed == list(range(56, 72))):
        raise AssertionError()
print(f"REJECT {pc:x} {poll[pc].bytes.hex()} -> {damaged[pc].bytes.hex()} offsets 56..71 on both paths")

check(poll, 0x2ad716b, "mov qword ptr [rsp + 0x1b8], rdi")
check(poll, 0x2adaca7, "lea rdi, [rsp + 0x350]")
check(poll, 0x2adacc9, "movzx r12d, byte ptr [rsp + 0x350]")
check(poll, 0x2adacd2, "cmp r12b, 0x45")
check(poll, 0x2adacd6, "je 0x2adbd7d")
check(poll, 0x2adbcae, "test al, al")
check(poll, 0x2adbcb0, "jne 0x2adbd94")
check(poll, 0x2adbdf3, "mov byte ptr [rbx + 0x58], al")
check(poll, 0x2adbe07, "ret")
for branch, entry, mark in [(0x2adacd6, 0x2adbd81, 4), (0x2adbcb0, 0x2adbd94, 5)]:
    route, = paths(poll, branch, {0x2adbe07}, {branch: True})
    check(poll, entry, "mov rax, qword ptr [rsp + 0x1b8]")
    check(poll, entry + 8, "mov qword ptr [rax], 3")
    check(poll, entry + 15, f"mov al, {mark}")
    if not (route[route.index(entry):route.index(0x2adbdf3)+1] == (
        entry, entry+8, entry+15, entry+17, 0x2adbdf3)):
        raise AssertionError()
    print(f"taken {branch:x} -> out word 3, F+58={mark}, ret")
