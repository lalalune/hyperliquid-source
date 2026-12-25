# SPDX-License-Identifier: MIT
"""Static fee-byte origins for the second #115 system list item. No target execution."""
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import parse_cie, pcrel, sdata4, uleb
from re011_balance_read115 import Image, dynamic_symbol

if not __debug__:
    raise SystemExit("Run without -O")
TARGET = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Actual .eh_frame record VA, initial PC and exclusive end. No global FDE walk.
FRAMES = (
    (0x1169574, 0x2a0b970, 0x2a0bf44),
    (0x10f9554, 0x232dff0, 0x232e7c5),
    (0x1080c34, 0x176d6c0, 0x176ec94),
    (0x1075f0c, 0x16ef450, 0x16ef624),
    (0xcc7c98,  0x16e0b70, 0x16e0bd4),
    (0xd2e568,  0x260afa0, 0x260b1c2),
    (0xd217dc,  0x255bc60, 0x255bd35),
    (0x10ef36c, 0x22e0590, 0x22e084c),
    (0x10eaf00, 0x22b32a0, 0x22b3895),
    (0xd74468,  0x299df00, 0x299e067),
    (0xd24e44,  0x2595980, 0x2595afa),
    (0xd783cc,  0x29fcd50, 0x29fcefc),
)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code, owner, witness, data, prior = {}, {}, set(), {}, {}
shared = set()
MC = "call qword ptr [@64df508]"


def open_target():
    global image
    raw = (ROOT / TARGET).read_bytes()
    record, = (e for e in json.loads((ROOT / "provenance/artifacts.json").read_text())["files"]
               if e["path"] == TARGET)
    assert record["sha256"] == hashlib.sha256(raw).hexdigest() == SHA
    assert len(raw) == record["size"] and struct.unpack_from("<H", raw, 18)[0] == 62
    print(HERE.name, "Linux x86-64 node #115", TARGET, SHA)
    print(f"python3 -B {HERE.relative_to(ROOT)}/verify.py")
    print("Python", sys.version.split()[0], "Capstone", cs.__version__, "Intel syntax, linked ELF VA")
    image = Image(raw)
    frame = image.section(".eh_frame")
    lo = frame["address"]
    assert frame["offset"] == lo
    for f, start, stop in FRAMES:
        size, delta = struct.unpack_from("<II", raw, f)
        cie, end = f + 4 - delta, f + 4 + size
        n, ident = struct.unpack_from("<II", raw, cie)
        assert lo <= cie < cie+4+n <= f < end <= lo+frame["size"] and ident == 0
        c = parse_cie(raw, cie, cie+8, cie+4+n, lo, lo)
        assert c["fde_encoding"] == 0x1b
        pc, p = pcrel(raw, f+8, end, lo, lo)
        extent, p = sdata4(raw, p, end)
        aug, p = uleb(raw, p, end)
        assert p+aug <= end and aug == (4 if c["lsda_encoding"] is not None else 0)
        assert pc == start and pc+extent == stop
        body = image.read(start, extent, executable=True)
        for i in md.disasm(body, start):
            assert i.address == pc and pc not in code
            code[pc], owner[pc] = i, start
            pc += i.size
        assert pc == stop
        print(f"FDE {f:x} CIE {cie:x} {start:x}..{stop:x} PC/range={raw[f+8:f+16].hex()}")
    rela = image.section(".rela.dyn")
    wanted = {0x64e22b8: (8, 0x176d6c0), 0x64e21e8: (8, 0x16e0b70),
              0x64df508: (7 << 32 | 6, 0), 0x64df6f0: (8, 0x1680500),
              0x64dfa00: (8, 0x167e9d0)}
    for slot, info, value in struct.iter_unpack("<QQq", memoryview(raw)[
            rela["offset"]:rela["offset"]+rela["size"]]):
        if slot in wanted:
            assert wanted.pop(slot) == (info, value)
            print(f"RELA {slot:x} info={info:x} addend={value:x}",
                  "memcpy" if slot == 0x64df508 else "RELATIVE")
    assert not wanted and dynamic_symbol(image, 7)[0] == "memcpy"

    # Reuse the selected prior byte witnesses instead of transcribing the adapter,
    # array and tag-clone proofs. Each range is rechecked against the pinned ELF.
    for name, expected in (
        ("readers", "a45bf140f6c9c3f597d627bdc9c974f80153eb9252d56309563f35cea4fbddfd"),
        ("writer", "65996c04eb410e0ba1a84b2b1245ba91f7547bb5573cf8de3c429f8121410ab5"),
    ):
        path = HERE.parent / ("RE-011-node115-i11361-feecaps-" + name) / "offline.log"
        log = path.read_bytes()
        assert SHA.encode() in log.splitlines()[0]
        assert hashlib.sha256(log).hexdigest() == expected
        print("prior", name, expected)
        prior[name] = {int(pc, 16): bytes.fromhex(b) for pc, b in
                       re.findall(r"^ *([0-9a-f]{7}) ([0-9a-f]+) +", log.decode(), re.M)}


def asm(i):
    op = i.op_str
    if "[rip " in op:
        addr = i.address + i.size + i.operands[-1].mem.disp
        op = op[:op.index("[rip ")] + f"[@{addr:x}]"
    return (i.mnemonic + " " + op).rstrip()


def seq(pc, *ops):
    for op in ops:
        witness.add(pc)
        i = code[pc]
        assert asm(i) == op, (hex(pc), asm(i), op)
        pc += i.size
    return pc


def reuse(name, start, last):
    shared.add((name, start, last))
    pc = start
    while True:
        i = code[pc]
        assert i.bytes == prior[name][pc], (name, hex(pc), asm(i))
        if pc == last:
            return
        pc += i.size
        assert pc <= last


def literal(a, size):
    r = image.section(".rodata")
    assert r["address"] <= a <= r["address"] + r["size"] - size
    data[a] = image.read(a, size)
    return data[a]


def table(load, base, dest, idx, address, expected, jump=None):
    pc = seq(load, f"lea {base}, [@{address:x}]",
             f"movsxd {dest}, dword ptr [{base} + {idx}*4]", f"add {dest}, {base}")
    seq(jump or pc, f"jmp {dest}")
    # Check only the dynamic entries, indexing the signed offsets from table base.
    arms = tuple(address + d for d in struct.unpack("<3i", literal(address+8, 12)))
    assert arms == expected and all(owner[a] == owner[load] for a in arms)
    return arms


def disp(pc):
    op, = [x for x in code[pc].operands if x.type == cs.CS_OP_MEM]
    return op.mem.disp


def imm(pc):
    op = code[pc].operands[-1]
    assert op.type == cs.CS_OP_IMM
    return op.imm


def copy(dst, d, src, s, length):
    """Only labels are moved. None means an untracked byte, never implicit zero."""
    assert 0 <= s <= len(src)-length and 0 <= d <= len(dst)-length
    dst[d:d+length] = src[s:s+length]


def fee_moves(pcs, banks, regs):
    """Selected scalar fee transfers. Derive register, memory offset and width from operands."""
    for pc in pcs:
        witness.add(pc)
        i = code[pc]
        dst, src = i.operands
        assert i.mnemonic == "mov" and dst.size == src.size == 8
        def loc(op):
            assert op.type == cs.CS_OP_MEM and not op.mem.index
            return banks[i.reg_name(op.mem.base)], op.mem.disp
        if src.type == cs.CS_OP_MEM:
            bank, off = loc(src)
            assert dst.type == cs.CS_OP_REG
            regs[i.reg_name(dst.reg)] = bank[off:off+8]
        else:
            bank, off = loc(dst)
            assert src.type == cs.CS_OP_REG
            value = regs[i.reg_name(src.reg)]
            assert len(value) == 8 and 0 <= off <= len(bank)-8
            bank[off:off+8] = value


def input_loop():
    seq(0x2a0bdc8, "call 0x232dff0")
    seq(0x232e004, "mov r15, rdx")
    seq(0x232e00a, "mov r14, rdi")
    seq(0x232e023, "mov qword ptr [rsp + 0x78], r14")
    seq(0x232e057, "mov qword ptr [rsp + 8], 0", "mov qword ptr [rsp + 0x10], 0x10",
        "mov qword ptr [rsp + 0x18], 0", "mov rax, qword ptr [r15]",
        "mov rbx, qword ptr [r15 + 8]", "mov rcx, qword ptr [r15 + 0x10]",
        "lea rdx, [rcx + rcx*8]", "shl rdx, 5", "add rdx, rbx")
    seq(0x232e092, "mov qword ptr [rsp + 0x40], rdx", "mov qword ptr [rsp + 0x68], rdx",
        "test rcx, rcx", "je 0x232e648")
    seq(0x232e0c3, "add rbx, 0x120", "xor r13d, r13d", "mov r15, qword ptr [@64df508]",
        "lea r12, [rsp + 0x5c0]", "lea r14, [rsp + 0x190]", "jmp 0x232e113")
    seq(0x232e0f0, "add rbx, 0x120", "mov rax, qword ptr [rsp + 0x98]", "add rax, 0x120",
        "inc r13", "cmp rax, qword ptr [rsp + 0x40]", "je 0x232e64d",
        "movdqa xmm0, xmmword ptr [rbx - 0x120]", "pcmpeqb xmm0, xmmword ptr [@4507f0]",
        "pmovmskb eax, xmm0", "cmp eax, 0xffff", "je 0x232e652",
        "lea rax, [rbx - 0x120]", "mov rbp, qword ptr [rbx - 0x120]",
        "mov qword ptr [rsp], rbx")
    assert literal(0x4507f0, 16) == struct.pack("<QQ", 5, 0)
    seq(0x232e14b, "mov qword ptr [rsp + 0x98], rax", "lea rsi, [rax + 0x10]",
        "mov edx, 0x110", "mov qword ptr [rsp + 0x48], r13", "lea r13, [rsp + 0x2e0]",
        "mov rdi, r13", "call r15", "mov edx, 0x110", "mov rdi, r12", "mov rsi, r13",
        "mov r13, qword ptr [rsp + 0x48]", "call r15")
    seq(0x232e192, "mov qword ptr [rsp + 0x4a0], rbp", "mov edx, 0x110",
        "lea rdi, [rsp + 0x4b0]", "mov rsi, r12", "call r15", "mov edx, 0xe0",
        "mov rdi, r12", "lea rsi, [rsp + 0x4a0]", "call r15")
    seq(0x232e1eb, "mov rdi, r14", "mov rsi, r12", "call qword ptr [@64e22b8]",
        "mov rax, qword ptr [rsp + 0x190]")
    # The cursor saved at [rsp] is restored in both cases before the back edge.
    table(0x232e207, "rdx", "rsi", "rax", 0x5ea758,
          (0x232e256, 0x232e239, 0x232e231), 0x232e21d)
    seq(0x232e266, "jmp 0x232e278")
    seq(0x232e278, "mov rbx, qword ptr [rsp]")
    seq(0x232e250, "mov rbx, qword ptr [rsp]", "jmp 0x232e29c")
    stride = (1 + code[0x232e07d].operands[1].mem.scale) << imm(0x232e081)
    assert stride == imm(0x232e0f0) == imm(0x232e0ff) == -disp(0x232e132) == 0x120
    return stride


def typed(k, wire, alt):
    arms = table(0x176d71c, "rcx", "rdx", "rax", 0x481548,
                 (0x176de02, 0x176e0dd, 0x176da19), 0x176d75d)
    seq(0x176d6d1, "mov qword ptr [rsp + 0x48], rdi")
    seq(0x176d6dd, "mov rax, qword ptr [rsi]")
    local, result = [None]*0x468, [None]*0x150
    banks, regs = {"rsi": wire, "rsp": local}, {}
    fee_moves((0x176d6fe, 0x176d702, 0x176d706, 0x176d70a, 0x176d70f), banks, regs)
    stores = {
        2: (0x176de5e, 0x176de66, 0x176de6e, 0x176de76, 0x176de7b),
        3: (0x176e167, 0x176e16f, 0x176e177, 0x176e17f, 0x176e184),
        4: (0x176da31, 0x176db2c, 0x176db34, 0x176db3c, 0x176db41, 0x176db49, 0x176db51),
    }[k]
    branch, other, first, second, back, final, tag, length = {
        2: (0x176df20, 0x176e6c7, 0x176df26, 0x176df95, 0x176e020, 0x176e046, 0x176e0d1, 0xb0),
        3: (0x176e231, 0x176e764, 0x176e237, 0x176e2a6, None, 0x176e33f, 0x176e3d3, 0xd0),
        4: (0x176dc45, 0x176e93b, 0x176dc4b, 0x176dcba, 0x176dd45, 0x176dd6b, 0x176ddf6, 0xc0),
    }[k]
    path(arms[k-2], *stores, branch)
    fee_moves(stores, banks, regs)
    assert local[0xf0:0x110] == wire[0x50:0x70], "typed limbs"
    seq(branch, f"jne {other:#x}")
    start = other+0x17 if alt else first
    size = f"mov edx, {length:#x}"
    seq(start, "lea rdi, [rsp + 0x1f0]", "lea rsi, [rsp + 0xb0]", size, MC)
    path(other if alt else first, start, second, *([back] if back else []), final, tag, 0x176e6b2, 0x176e6c6)
    if alt:
        seq((0x176e75f, 0x176e7fc, 0x176e9c9)[k-2],
            ("jne " if k == 4 else "jmp ") + hex(second))
    copy(local, disp(start), local, disp(start+8), imm(start+16))
    if back:
        seq(second, "lea r14, [rsp + 0x390]", "lea rsi, [rsp + 0x1f0]",
            "mov rbx, qword ptr [@64df508]", size, "mov rdi, r14", "call rbx")
        seq(back, "lea rdi, [rsp + 0x1f0]", size, "mov rsi, r14", "call rbx")
        copy(local, disp(second), local, disp(second+8), imm(second+23))
        copy(local, disp(back), local, disp(second), imm(back+8))
    else:
        seq(second, "lea rdi, [rsp + 0x390]", "lea rsi, [rsp + 0x1f0]", size, MC)
        copy(local, disp(second), local, disp(second+8), imm(second+16))
    seq(final, "mov rbx, qword ptr [rsp + 0x48]", "lea rdi, [rbx + 0x10]",
        f"lea rsi, [rsp + {0x1f0 if back else 0x390:#x}]", size, MC)
    seq(tag, f"mov qword ptr [rbx], {k}", "jmp 0x176e6b2")
    seq(0x176e6c6, "ret")
    copy(result, disp(final+5), local, disp(final+9), imm(final+17))
    assert result[0x50:0x70] == wire[0x50:0x70], "typed return"
    return result, imm(tag)


def build(k, offset, labels, alt):
    stack = [None]*0x7f8
    scratch, ret = disp(0x232e0d4), disp(0x232e0dc)
    copy(stack, disp(0x232e161), labels, offset + disp(0x232e153), imm(0x232e157))
    copy(stack, scratch, stack, disp(0x232e161), imm(0x232e16f))
    copy(stack, disp(0x232e19f), stack, scratch, imm(0x232e19a))
    copy(stack, scratch, stack, disp(0x232e1b5), imm(0x232e1ad))
    fees = labels[offset+0x50:offset+0x70]
    assert stack[scratch+0x50:scratch+0x70] == fees and None not in fees
    payload, kind = typed(k, stack[scratch:scratch+0xe0], alt)
    copy(stack, ret+0x50, payload, 0x50, 32)
    seq(0x232e456, "mov qword ptr [rsp + 0x128], 0")
    seq(0x232e46e, "mov rax, qword ptr [rsp + 0x190]")
    arms = table(0x232e496, "rcx", "rax", "rax", 0x5ea76c,
                 (0x232e4f8, 0x232e521, 0x232e4cf))
    arm = arms[kind-2]
    if kind == 3:
        path(arm, 0x232e566, 0x232e59a, 0x232e5d0)
        seq(0x232e566, "mov edx, 0xd0", "lea rdi, [rsp + 0x5c8]", "lea rsi, [rsp + 0x1a0]",
            "call r15", "mov qword ptr [rsp + 0x2e0], 2", "mov edx, 0xd8",
            "lea rdi, [rsp + 0x2e8]", "mov rsi, r12", "call r15")
        seq(0x232e5a4, "jmp 0x232e5d0")
        copy(stack, disp(0x232e56b), stack, disp(0x232e573), imm(0x232e566))
        copy(stack, disp(0x232e58f), stack, scratch, imm(0x232e58a))
        tag = imm(0x232e57e)
    else:
        seq(arm, f"mov edx, {0x120 if kind == 2 else 0x130:#x}",
            "lea rdi, [rsp + 0x2f0]", "lea rsi, [rsp + 0x1a0]", "call r15",
            f"mov qword ptr [rsp + 0x2e0], {5 if kind == 2 else 7}", "jmp 0x232e5d0")
        copy(stack, disp(arm+5), stack, disp(arm+13), imm(arm))
        tag = imm(arm+24)
    reuse("readers", 0x232e5d0, 0x232e5e3)
    env = disp(0x232e5d3)
    assert stack[env+0x50:env+0x70] == fees, "repacked limits"
    assert tag == {2: 5, 3: 2, 4: 7}[k]
    # Only the no-base-fee constructor edge. Compute the selected cap displacement.
    seq(0x16ef460, "mov r14, rsi", "mov rbx, rdi")
    seq(0x16ef47f, "cmp dword ptr [rdx + 0x20], 1", "jne 0x16ef4b3")
    assert disp(0x232e456) == disp(0x232e5db)+disp(0x16ef47f)
    assert imm(0x232e456) != imm(0x16ef47f)
    seq(0x16ef4b3, "mov rcx, qword ptr [r14]", "mov rax, rcx", "sub rax, 3",
        "mov edx, 3", "cmovae rdx, rax")
    caps = table(0x16ef4c6, "rax", "rdx", "rdx", 0x47d430,
                 (0x16ef4d6, 0x16ef4ef, 0x16ef4d6))
    idx = tag-3 if tag >= 3 else 3
    cap = caps[idx-2]
    if cap == 0x16ef4ef:
        seq(cap, "xor eax, eax", "cmp ecx, 2", "setne al", "shl eax, 6",
            "add rax, 0x50", "jmp 0x16ef545")
        price = imm(0x16ef4fa) + ((tag != imm(0x16ef4f1)) << imm(0x16ef4f7))
    else:
        seq(cap, "mov eax, 0x50", "jmp 0x16ef545")
        price = imm(cap)
    assert price == 0x50
    seq(0x16ef545, "mov r12, qword ptr [r14 + rax]", "mov r13, qword ptr [r14 + rax + 8]",
        "jmp 0x16ef582")
    reuse("readers", 0x16ef582, 0x16ef58e)
    seq(0x16ef5cb, "mov qword ptr [rbx + 8], 0", "mov qword ptr [rbx], 1")
    result = [None]*0x230
    copy(result, disp(0x16ef582), stack, env, imm(0x16ef586))
    regs = {reg: stack[p:p+8] for reg, p in
            (("r12", env+price), ("r13", env+price+disp(0x16ef549)))}
    fee_moves((0x16ef5da, 0x16ef5de), {"rbx": result}, regs)
    assert result[0x10:0x20] == fees[:16], "stored price"
    assert result[0xa0:0xc0] == fees, "stored limits"
    return result, tag


def append_and_read():
    seq(0x232e5e8, "mov rbp, qword ptr [rsp + 0x18]", "cmp rbp, qword ptr [rsp + 8]",
        "jne 0x232e5ff", "lea rdi, [rsp + 8]", "call qword ptr [@64e21e8]")
    seq(0x16e0b77, "mov rbx, rdi", "mov rsi, qword ptr [rdi]", "lea rax, [rsi + rsi]",
        "cmp rax, 5", "mov r14d, 4", "cmovae r14, rax", "mov rdx, qword ptr [rdi + 8]",
        "mov rdi, rsp", "mov r8d, 0x10", "mov r9d, 0x230", "mov rcx, r14", "call 0x16e0be0",
        "cmp dword ptr [rsp], 1", "je 0x16e0bc4", "mov rax, qword ptr [rsp + 8]",
        "mov qword ptr [rbx + 8], rax", "mov qword ptr [rbx], r14")
    assert 2*imm(0x232e057) < imm(0x16e0b81) and imm(0x16e0b85) > 1
    reuse("readers", 0x232e5ff, 0x232e619)
    seq(0x232e630, "je 0x232e0f0")
    seq(0x232e643, "jmp 0x232e0f0", "xor r13d, r13d", "jmp 0x232e652",
        "mov rbx, qword ptr [rsp + 0x40]", "mov qword ptr [rsp + 0x58], rbx")
    reuse("readers", 0x232e666, 0x232e67a)
    seq(0x260b181, "call 0x255bc60")
    for a, b in ((0x255bc68, 0x255bc6f), (0x255bc8d, 0x255bc98),
                 (0x255bca2, 0x255bcb0), (0x255bcc0, 0x255bcc3), (0x255bcda, 0x255bcf6)):
        reuse("readers", a, b)
    seq(0x255bc9d, "test rax, rax", "jne 0x255bd15")
    seq(0x255bcd5, "test rax, rax", "jne 0x255bd21")
    width = imm(0x232e5ff)
    assert width == imm(0x232e60b) == imm(0x16e0b9c) == imm(0x255bca2) == 0x230
    assert width == imm(0x255bca9) == -imm(0x255bcb0) == imm(0x255bce5) == -imm(0x255bcec)
    return width


def outer(element, tag):
    for a, b in ((0x22e05a6, 0x22e05a9), (0x22e05c9, 0x22e05d1),
                 (0x22b32b1, 0x22b32c4), (0x22b32f0, 0x22b3347),
                 (0x22b36cd, 0x22b36ec), (0x22b3739, 0x22b3744),
                 (0x22e0623, 0x22e062b), (0x22e067c, 0x22e0684),
                 (0x22e06b0, 0x22e06cd), (0x22e06e4, 0x22e0723),
                 (0x22e07c7, 0x22e07c7), (0x22e0801, 0x22e080e),
                 (0x299df0a, 0x299df0a), (0x299dfdc, 0x299dffc),
                 (0x2595999, 0x2595999), (0x2595a05, 0x2595a44)):
        reuse("writer", a, b)
    table(0x22b32c7, "rcx", "rdx", "rdx", 0x5e939c, (0x22b3309, 0x22b3322, 0x22b32f0))
    assert imm({5: 0x22b3316, 2: 0x22b333b, 7: 0x22b32fd}[tag]) == tag
    assert imm(0x16ef5d3) & 1 and (tag-5) % (1 << 64) < (1 << 64)-2
    stack, regs = [None]*0x2b0, {}
    banks = {"r14": element, "rsp": stack}
    fee_moves((0x22e0686, 0x22e068a, 0x22e068f, 0x22e0723, 0x22e07cf, 0x22e07d7), banks, regs)
    # High cap word zero: xor r13d,r13d preserves that zero. Both paths clear XMM0.
    assert imm(0x22e0708) == imm(0x22e071d) == 1
    seq(0x22e07df, "movaps xmm0, xmmword ptr [rsp + 0x60]",
        "movups xmmword ptr [rsp + 0x268], xmm0")
    assert disp(0x22e0703) == disp(0x22e0718) == disp(0x22e07df)
    for j in range(16):
        stack[disp(0x22e07e4)+j] = "zero"
    wrapper = disp(0x22e0801) + disp(0x299dfe6)
    assert wrapper == disp(0x22e07c7) == 0x250
    p = wrapper + imm(0x2595a0b)
    assert stack[p:p+32] == element[0x10:0x20]+["zero"]*16, "outer payload"
    assert literal(0x459ac8, imm(0x299dff7)) == b"gasPrice"
    return stack[p:p+16]


def digits():
    reuse("writer", 0x29fcd57, 0x29fcd79)
    reuse("writer", 0x29fce4c, 0x29fce52)
    reuse("writer", 0x29fce84, 0x29fce87)
    seq(0x29fce60, "mov edx, eax", "and edx, 0xf", "shr rax, 4",
        "movzx edx, byte ptr [rdx + rcx]", "mov byte ptr [rsp + r9 + 0xf], dl",
        "dec r9", "test rax, rax", "jne 0x29fce60")
    seq(0x29fce90, "mov rdi, rax", "shld rdi, rcx, 0x3c", "shr rax, 4", "and ecx, 0xf",
        "movzx ecx, byte ptr [rcx + rdx]", "mov byte ptr [rsp + r9 + 0x1f], cl",
        "dec r9", "mov rcx, rdi", "or rdi, rax", "jne 0x29fce90")
    reuse("writer", 0x29fcebb, 0x29fcec5)
    reuse("writer", 0x29fced4, 0x29fcee1)
    assert literal(0x455d40, 16) == b"0123456789abcdef"
    assert literal(0x4790cd, 2) == b"0x"


def path(*points):
    """Intra-FDE edges only, through ordered fee witnesses. Calls return opaquely."""
    for start, goal in zip(points, points[1:]):
        seen, todo = set(), [start]
        while todo:
            pc = todo.pop()
            if pc == goal:
                break
            if pc in seen or owner.get(pc) != owner[start]:
                continue
            seen.add(pc)
            i = code[pc]
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                todo.append(i.operands[0].imm)
            if i.mnemonic not in ("jmp", "ret", "ud2", "int3"):
                todo.append(pc+i.size)
        else:
            raise AssertionError(("no path", hex(start), hex(goal)))


def preserved(start, stop, spans, regs=()):
    """Reject direct stack overwrites and named register clobbers in a fee gap."""
    pc = start
    while pc < stop:
        i = code[pc]
        for op in i.operands:
            if (op.type == cs.CS_OP_MEM and op.access & cs.CS_AC_WRITE
                    and op.mem.base == cs.x86.X86_REG_RSP and not op.mem.index):
                for lo, hi in spans:
                    assert op.mem.disp >= hi or op.mem.disp+op.size <= lo, ("stack write", hex(pc))
        for reg in i.regs_access()[1]:
            assert i.reg_name(reg) not in regs, ("register write", hex(pc))
        pc += i.size
    assert pc == stop
    regions = ",".join(f"{lo:x}..{hi:x}" for lo, hi in spans)
    print(f"PRESERVED {start:x}..{stop:x} direct_rsp={regions or '-'}", *regs)


def fee_gaps():
    # Direct stores only. Calls and indexed aliases require the assumptions in README.
    preserved(0x232e1c0, 0x232e1eb, [(0x610, 0x630)])
    preserved(0x232e1f7, 0x232e46e,
              [(0, 8), (0x18, 0x20), (0x40, 0x48), (0x98, 0xa0), (0x190, 0x198), (0x1e0, 0x200)])
    preserved(0x232e27c, 0x232e61e, [(0x98, 0xa0)], ("rbx", "ebx", "bx", "bl", "bh"))
    preserved(0x232e462, 0x232e5e3, [(0x128, 0x130)])
    preserved(0x176d713, 0x176d75d, [(0x58, 0x60)], ("rbx", "ebx", "r12", "r12d", "r10", "r10d"))
    preserved(0x176da19, 0x176da31, [], ("r10", "r10d"))
    preserved(0x176de02, 0x176de6e, [], ("r10", "r10d"))
    preserved(0x176e0dd, 0x176e177, [], ("r10", "r10d"))
    preserved(0x176da39, 0x176db49, [(0x370, 0x378)])
    for a, b in ((0x176da19, 0x176db2c), (0x176de02, 0x176de5e), (0x176e0dd, 0x176e167)):
        preserved(a, b, [(0x58, 0x60)], ("rbx", "ebx", "bx", "bl", "bh", "r12", "r12d", "r12w", "r12b"))
    preserved(0x22e0728, 0x22e07df, [(0x60, 0x70)], ("r13", "r13d", "r15", "r15d"))


def links():
    path(0x232e004, 0x232e057, 0x232e0c3, 0x232e113, 0x232e132, 0x232e16c,
         0x232e17f, 0x232e1aa, 0x232e1bd, 0x232e1f1, 0x232e21d)
    for start, restore in ((0x232e256, 0x232e278), (0x232e239, 0x232e250),
                           (0x232e231, 0x232e250)):
        path(start, restore, 0x232e456, 0x232e46e, 0x232e4a4)
    path(0x232e5e3, 0x232e5f9, 0x232e613, 0x232e619, 0x232e0f0, 0x232e113)
    path(0x232e5e3, 0x232e5f2, 0x232e5ff, 0x232e613, 0x232e0f0, 0x232e64d, 0x232e67a)
    path(0x232e648, 0x232e652, 0x232e666)
    path(0x176d6c0, 0x176d6fe, 0x176d71c, 0x176d75d)
    path(0x16ef450, 0x16ef47f, 0x16ef4b3, 0x16ef4d4)
    path(0x16ef545, 0x16ef58e, 0x16ef5d3, 0x16ef5da, 0x16ef5de, 0x16ef5fb)
    path(0x255bc60, 0x255bc98, 0x255bcc0, 0x255bce0, 0x255bcc0, 0x255bcfa)
    path(0x22b3322, 0x22b333b, 0x22b36ec, 0x22b3744)
    for present in (0x22e0623, 0x22e067c):
        for zero_pair in (0x22e0703, 0x22e0718):
            path(0x22e0590, 0x22e05d1, present, 0x22e0686, 0x22e06e4, zero_pair,
                 0x22e0723, 0x22e07cf, 0x22e07e4, 0x22e080e)
    path(0x299df00, 0x299dfdc, 0x299dffc)
    path(0x2595980, 0x2595999, 0x2595a0b, 0x2595a20, 0x2595a44)
    for loop in (0x29fce60, 0x29fce90):
        path(0x29fcd50, loop, 0x29fcebb, 0x29fcee1)


def project(types, alt, stride, width):
    # Offsets into two distinct vectors. Track only fee bytes, even for the first item.
    labels = [None]*(len(types)*stride)
    output = [None]*(len(types)*width)
    tags = []
    end = len(labels)
    cursor = imm(0x232e0c3)
    if end == 0:
        return []
    while True:
        at = cursor+disp(0x232e132)
        assert 0 <= at < end and at == len(tags)*stride
        k = types[len(tags)]
        if struct.pack("<QQ", k, 0) == data[0x4507f0]:
            break
        labels[at+0x50:at+0x70] = range(at+0x50, at+0x70)
        row, tag = build(k, at, labels, alt)
        copy(output, len(tags)*imm(0x232e5ff), row, 0, imm(0x232e60b))
        tags.append(tag)
        if at + imm(0x232e0ff) == end:
            break
        cursor += imm(0x232e0f0)
    if not tags:
        return []
    items = []
    remaining = len(tags)*imm(0x255bca2)
    start = 0
    while remaining:
        assert 0 <= start < len(output) and remaining > 0
        elem = output[start:start+width]
        price = outer(elem, tags[len(items)])
        items.append((start, elem[0xa0:0xb0], elem[0xb0:0xc0], price))
        first = start == 0
        start += imm(0x255bca9 if first else 0x255bce5)
        remaining += imm(0x255bcb0 if first else 0x255bcec)
    return items


def quantity(value):
    # Static consequences of the two digit loops with zero high extension.
    low, high = value & ((1 << 64)-1), value >> 64
    wide = high != 0
    mask = imm(0x29fce9c if wide else 0x29fce62)
    shift = imm(0x29fce98 if wide else 0x29fce65)
    out = []
    while True:
        out.append(data[0x455d40][low & mask])
        low = (low >> shift) | ((high & mask) << imm(0x29fce93))
        high >>= shift
        if not (low or high):
            return data[0x4790cd].decode() + bytes(reversed(out)).decode()


def check():
    stride, width = input_loop(), append_and_read()
    digits()
    links()
    lines = []
    for types, n in (((), 0), ((5, 2), 0), ((2,), 1), ((2, 5), 1), ((2, 3, 5), 2)):
        items = project(types, False, stride, width)
        assert len(items) == n
        lines.append(f"BOUNDARY types={types} outputs={n} offsets={[hex(i[0]) for i in items]}")
    b, top = 1 << 64, (1 << 128)-1
    for k, cap, tip in ((2, 0, 0), (2, b, 1), (3, b-1, 0), (3, b+7, b+1),
                        (4, 1 << 127, b+3), (4, top, top-1)):
        types = (3 if k == 2 else 2, k)
        items = project(types, False, stride, width)
        assert items == project(types, True, stride, width)
        assert len(items) == 2
        for j, (at, c, t, price) in enumerate(items):
            a = 0x120*j + 0x50
            assert at == j*0x230 and c == price == list(range(a, a+16))
            assert t == list(range(a+16, a+32))
        # Apply the proved origin maps to numeric examples, including a distinct first fee.
        raw = {}
        for start, num in ((0x50, 0x123), (0x60, 0x45), (0x170, cap), (0x180, tip)):
            raw.update(enumerate(num.to_bytes(16, "little"), start))
        values = [int.from_bytes(bytes(raw[i] for i in origin), "little") for origin in (c, t, price)]
        assert values == [cap, tip, cap]
        assert quantity(values[2]) == hex(cap)
        lines.append(f"INFER second type={k} cap={values[0]:#x} tip={values[1]:#x} "
                     f'outer gasPrice="{quantity(values[2])}"')
    return lines


def main():
    open_target()
    fee_gaps()
    baseline = check()
    for who, a, b in sorted(shared):
        print(f"RECHECK {who} offline.log {a:x}..{b:x} inclusive")
    for a, raw in sorted(data.items()):
        print(f"DATA {a:x} {raw.hex()}")
    for pc in sorted(witness):
        i = code[pc]
        print(f"{pc:x} {i.bytes.hex()} {asm(i)}")
    print("ORIGINS second input +170..17f -> vector +2d0..2df and +240..24f -> outer +1c8..1d7")
    print("ORIGINS second input +180..18f -> vector +2e0..2ef, outer +1d8..1e7 zero")
    print(*baseline, sep="\n")
    controls = (
        (0x232e0f0, 3, 0x10, "cursor increment"),
        (0x232e10d, 1, 1, "end polarity"),
        (0x232e12c, 1, 1, "prefix stop polarity"),
        (0x232e153, -1, 8, "wire tail"),
        (0x232e1f1, 2, 8, "typed slot"),
        (0x176d702, -1, 0x30, "cap sourced from tip", "typed limbs"),
        (0x176de66, 4, 8, "type 2 high cap", "typed limbs"),
        (0x176e184, 4, 8, "type 3 high tip", "typed limbs"),
        (0x176db49, 4, 8, "type 4 low tip spill", "typed limbs"),
        (0x176e78b, 1, 0x80, "alternate type 3 copy"),
        (0x232e58f, 4, 8, "type 3 repack"),
        (0x232e456, -4, 1, "base present"),
        (0x16ef4f1, -1, 1, "type 3 selector"),
        (0x16ef4d6, 1, 0x30, "cap offset"),
        (0x16ef5da, -1, 8, "price high word", "stored price"),
        (0x16e0b85, 2, 5, "initial capacity"),
        (0x232e5ff, 3, 0x10, "output stride"),
        (0x255bcb0, 3, 0x10, "remaining bytes"),
        (0x22e068f, -1, 8, "later high read", "outer payload"),
        (0x22e07cf, 4, 8, "outer low store", "outer payload"),
        (0x22e07e4, 4, 8, "upper zero placement"),
        (0x29fce93, -1, 1, "cross-word shift"),
    )
    for pc, index, mask, name, *reason in controls:
        old = code[pc]
        altered = bytearray(old.bytes)
        altered[index] ^= mask
        new, = md.disasm(bytes(altered), pc)
        assert new.size == old.size and asm(new) != asm(old)
        code[pc] = new
        try:
            check()
        except AssertionError as exc:
            if reason:
                assert str(exc) == reason[0], (name, exc)
            else:
                assert hex(pc) in str(exc), (name, exc)
            print(f"REJECT {name} {pc:x} {old.bytes.hex()}->{altered.hex()} {asm(new)} | {exc}")
        else:
            raise AssertionError(("accepted mutation", name))
        finally:
            code[pc] = old
    assert check() == baseline
    print(f"PASS {len(controls)} single-byte controls rejected and clean replay equal")


if __name__ == "__main__":
    main()
