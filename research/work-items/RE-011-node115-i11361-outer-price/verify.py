#!/usr/bin/env python3
"""MIT. Offline #115 block metadata to JSON gasPrice, successful paths only."""
from hashlib import sha256
from itertools import product
from pathlib import Path
import re
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
ENDS = {
    0x16ef450: 0x16ef624, 0x171fb30: 0x1720361, 0x1720370: 0x1721581,
    0x22e0590: 0x22e084c, 0x232dff0: 0x232e7c5, 0x2595980: 0x2595afa,
    0x299df00: 0x299e067, 0x29fcd50: 0x29fcefc, 0x2a0b330: 0x2a0b969,
    0x2a0b970: 0x2a0bf44, 0x2a0c920: 0x2a0ced9,
}
MEMCPY = "call qword ptr [@64df508]"
LIMIT = 2**64 - 1
MAX = 2**128 - 1


def load(f):
    digest = sha256()
    while chunk := f.read(1 << 20):
        digest.update(chunk)
    assert digest.hexdigest() == SHA
    print("RE-011-node115-i11361-outer-price Linux x86-64 #115", SHA)
    print("Python", sys.version.split()[0], "Capstone", cs.__version__)
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
    sec = {s.name: s for s in elf.iter_sections()}

    def read(name, va, size):
        s = sec[name]
        pos = va - s["sh_addr"]
        assert 0 <= pos <= s["sh_size"] - size
        f.seek(s["sh_offset"] + pos)
        result = f.read(size)
        assert len(result) == size
        return result

    hdr = sec[".eh_frame_hdr"]
    base, table = hdr["sh_addr"], hdr.data()
    assert table[:4] == bytes.fromhex("011b033b")
    assert len(table) == 12 + 8*struct.unpack_from("<I", table, 8)[0]
    hits = [(base+a, base+b) for a, b in struct.iter_unpack("<ii", table[12:]) if base+a in ENDS]
    assert sorted(a for a, _ in hits) == sorted(ENDS)
    code = {}
    for pc, va in hits:
        length, back, off, size = struct.unpack("<IIiI", read(".eh_frame", va, 16))
        assert length >= 12 and va+8+off == pc and pc+size == ENDS[pc]
        cie = va+4-back
        c = read(".eh_frame", cie, 25)
        assert c[4:8] == bytes(4) and (c[9:12] == b"zR\0" and c[16] == 27 or
                                      c[9:14] == b"zPLR\0" and c[24] == 27)
        body = read(".text", pc, size)
        print(f"FDE {va:x} CIE {cie:x} {pc:x}..{pc+size:x}", sha256(body).hexdigest())
        for i in MD.disasm(body, pc):
            code[i.address] = i
        assert i.address + i.size == pc+size
    slots = {0x64df508: "memcpy", 0x64e2250: 0x171fb30, 0x64e2258: 0x1720370,
             0x64df6f0: 0x1680500, 0x64dfa00: 0x167e9d0}
    bound = {}
    for addr, info, add in struct.iter_unpack("<QQq", sec[".rela.dyn"].data()):
        if addr not in slots:
            continue
        assert addr not in bound
        if addr == 0x64df508:
            assert info & 0xffffffff == 6 and add == 0
            bound[addr] = sec[".dynsym"].get_symbol(info >> 32).name
        else:
            assert info == 8
            bound[addr] = add
        print(f"RELA {addr:x} info={info:#x} addend={add:#x}", "memcpy" if add == 0 else "RELATIVE")
    assert bound == slots
    constants = {0x47d430: 20, 0x47d444: 20, 0x47d458: 20, 0x47ed18: 20,
                 0x47ed2c: 20, 0x5ea76c: 20, 0x459f2c: 4, 0x459ac8: 8,
                 0x455d40: 16, 0x4790cd: 2, 0x6021e2: 6}
    return code, {a: read(".rodata", a, n) for a, n in constants.items()}


def intel(i):
    target = i.address + i.size + i.disp
    args = re.sub(r"\[rip[^]]+\]", f"[@{target:x}]", i.op_str)
    return (i.mnemonic + " " + args).strip()


def witnesses(code, raw):
    selected = set()

    def seq(at, expected):
        for text in expected.split("|"):
            i = code[at]
            assert intel(i) == text, (at, text, intel(i))
            selected.add(at)
            at += i.size

    def stable(a, b, slot, n=16):
        # Check for direct writes in the whole interval, including skipped
        # arms. Stack aliases, calls and their copy contracts are separate.
        for pc, ins in code.items():
            if a < pc < b:
                for op in ins.operands:
                    if (op.type == cs.x86.X86_OP_MEM and op.access & cs.CS_AC_WRITE
                            and op.mem.base == cs.x86.X86_REG_RSP and not op.mem.index):
                        assert op.mem.disp+op.size <= slot or op.mem.disp >= slot+n, (a, b, pc)

    def retained(a, b, reg, *aliases):
        # Direct writes only. A call must preserve any watched register
        # under the SysV ABI, or the interval fails.
        for pc, ins in code.items():
            if a < pc < b:
                if ins.group(cs.CS_GRP_CALL):
                    assert reg in ("r15", "r12", "r13"), (pc, reg)
                written = {ins.reg_name(r) for r in ins.regs_access()[1]}
                assert written.isdisjoint((reg, *aliases)), (pc, reg)

    def table(base, expected):
        dest = [base+x for x in struct.unpack("<5i", raw[base])]
        assert dest == expected and all(a in code for a in dest), (base, dest)

    # The first two ordinary store answer words go through different
    # staging slots before an identical prefix copy to each converter.
    for call, src, low, spill, take, store, dst, join, copy, dest in (
        (0x2a0c9ce, 0x490, 0x2a0ca26, 0x2a0ca55, 0x2a0cb38, 0x2a0cb63,
         0xb0, 0x2a0cb8e, 0x2a0cbb1, 0x490),
        (0x2a0b3f2, 0x80, 0x2a0b442, 0x2a0b471, 0x2a0b544, 0x2a0b56f,
         0x460, 0x2a0b59a, 0x2a0b5b1, 0xcd8)):
        seq(call, f"lea rdi, [rsp + {src:#x}]|call 0x2a0bf50|mov r15, qword ptr [rsp + {src:#x}]|cmp r15, 4")
        retained(call+13, store+8, "r15", "r15d", "r15w", "r15b")
        retained(low, spill, "xmm0", "ymm0", "zmm0")
        retained(take, store, "xmm0", "ymm0", "zmm0")
        stable(store+8, copy, dst)
        seq(low, f"movups xmm0, xmmword ptr [rsp + {src+8:#x}]")
        seq(spill, "movaps xmmword ptr [rsp], xmm0")
        stable(spill, take, 0, 8)
        seq(take, "movaps xmm0, xmmword ptr [rsp]")
        seq(store, f"movups xmmword ptr [rsp + {dst+8:#x}], xmm0|mov qword ptr [rsp + {dst:#x}], r15")
        seq(join, f"cmp r15, 2|jne {copy:#x}")
        seq(copy, f"lea rdi, [rsp + {dest:#x}]|lea rsi, [rsp + {dst:#x}]|mov edx, 0x378|{MEMCPY}")
    seq(0x2a0c9e7, "jne 0x2a0c9ff")
    seq(0x2a0b40b, "jne 0x2a0b41b")
    seq(0x2a0ca86, "cmp r15d, 3|jne 0x2a0cb11")
    seq(0x2a0b4a2, "cmp r15d, 3|jne 0x2a0b51d")
    seq(0x2a0cd5d, "mov rdx, qword ptr [rbx + 0x28]|lea rdi, [rsp + 0x870]|"
        "lea rsi, [rsp + 0x490]|call qword ptr [@64e2250]")
    seq(0x2a0b76d, "movzx edx, byte ptr [rbx + 0x12b]|lea rdi, [rsp + 0x80]|"
        "lea rsi, [rsp + 0xcd8]|call qword ptr [@64e2258]")
    stable(0x2a0cbc6, 0x2a0cd71, 0x490)
    stable(0x2a0b5c6, 0x2a0b784, 0xcd8)

    # Selected single result. The optional fee survives as a 16-byte pair.
    seq(0x171fb47, f"lea rdi, [rsp + 0x780]|mov edx, 0x378|{MEMCPY}")
    retained(0x171fb30, 0x171fb54, "rsi", "esi", "si", "sil")
    stable(0x171fb54, 0x171fb99, 0x780)
    seq(0x171fb99, "movaps xmm0, xmmword ptr [rsp + 0x780]|movaps xmmword ptr [rsp + 0xb0], xmm0")
    stable(0x171fba1, 0x171ffe9, 0xb0)
    seq(0x171ffe9, "movaps xmm0, xmmword ptr [rsp + 0xb0]|movups xmmword ptr [rsp + 0x108], xmm0")
    stable(0x171fff1, 0x17201a5, 0x108)
    seq(0x1720192, "lea rsi, [rsp + 0x2c0]|lea rdx, [rsp + 0xe8]|mov rdi, rbx|call 0x16ef450")

    # Full block only. The saved 16 bytes are outside per-item scratch.
    seq(0x1720397, f"lea rdi, [rsp + 0x578]|mov edx, 0x378|{MEMCPY}")
    retained(0x1720370, 0x17203a4, "rsi", "esi", "si", "sil")
    stable(0x17203a4, 0x17206ba, 0x578)
    stable(0x17206ba, 0x1720748, 0xa40)
    seq(0x17206a5, f"lea rdi, [rsp + 0xa40]|lea rsi, [rsp + 0x578]|mov edx, 0x300|{MEMCPY}")
    seq(0x1720713, "cmp byte ptr [rsp], 0|je 0x172079e")
    seq(0x1720748, "movaps xmm0, xmmword ptr [rsp + 0xa40]|movaps xmmword ptr [rsp + 0x160], xmm0")
    stable(0x1720750, 0x1720bf7, 0x160)
    seq(0x1720a40, "movaps xmm0, xmmword ptr [rsp + 0x160]|movups xmmword ptr [rsp + 0x198], xmm0")
    stable(0x1720a48, 0x1720bf7, 0x198)
    seq(0x1720be4, "mov rdi, r15|lea rsi, [rsp + 0x200]|lea rdx, [rsp + 0x178]|call 0x16ef450")

    # System lists clear the metadata discriminant explicitly.
    seq(0x2a0bdc8, "call 0x232dff0")
    seq(0x232e456, "mov qword ptr [rsp + 0x128], 0|mov qword ptr [rsp + 0x138], 0")
    stable(0x232e456, 0x232e5e3, 0x128, 8)
    seq(0x232e5d0, "mov rdi, r12|lea rsi, [rsp + 0x2e0]|lea rdx, [rsp + 0x108]|call 0x16ef450")
    for offset, operand in [(0x108, 0xe8), (0x198, 0x178), (0x128, 0x108)]:
        assert offset-operand == 0x20

    # All three switches map the dynamic arms to the same tags.
    for pc, base, stack, jumps, stores in (
        (0x1720041, 0x47ed18, 0x2c0, [0x1720051, 0x1720173, 0x1720099, 0x17200bd, 0x1720075],
         (0x17200ac, 0x1720146, 0x1720088)),
        (0x1720a99, 0x47ed2c, 0x200, [0x1720aa9, 0x1720bb3, 0x1720af1, 0x1720b15, 0x1720acd],
         (0x1720b04, 0x1720b8a, 0x1720ae0)),
        (0x232e496, 0x5ea76c, 0x2e0, [0x232e4a6, 0x232e5a6, 0x232e4f8, 0x232e521, 0x232e4cf],
         (0x232e510, 0x232e57e, 0x232e4e7))):
        seq(pc, f"lea rcx, [@{base:x}]|movsxd rax, dword ptr [rcx + rax*4]|add rax, rcx|jmp rax")
        table(base, jumps)
        for arm, site, tag in zip(jumps[2:], stores, (5, 2, 7), strict=True):
            assert arm < site
            assert not any(i.group(cs.CS_GRP_JUMP) for a, i in code.items() if arm <= a < site)
            seq(site, f"mov qword ptr [rsp + {stack:#x}], {tag}")

    # Constructor. The cap and priority use limb pairs. Base is a single
    # u64. Check both outcomes, including base above the cap.
    table(0x47d430, [0x16ef540, 0x16ef4d6, 0x16ef4d6, 0x16ef4ef, 0x16ef4d6])
    table(0x47d444, [0x16ef500, 0x16ef4ac, 0x16ef4ac, 0x16ef4dd, 0x16ef4ac])
    table(0x47d458, [0x16ef579, 0x16ef579, 0x16ef539, 0x16ef550, 0x16ef539])
    seq(0x16ef45d, "mov r15, rdx|mov r14, rsi|mov rbx, rdi")
    index = "mov rcx, qword ptr [r14]|mov rax, rcx|sub rax, 3|mov edx, 3|cmovae rdx, rax"
    seq(0x16ef47f, f"cmp dword ptr [rdx + 0x20], 1|jne 0x16ef4b3|{index}|"
        "mov rax, qword ptr [r15 + 0x28]|lea rsi, [@47d444]|movsxd rdi, dword ptr [rsi + rdx*4]|"
        "add rdi, rsi|jmp rdi|mov esi, 0x50|jmp 0x16ef505")
    seq(0x16ef4b3, f"{index}|lea rax, [@47d430]|movsxd rdx, dword ptr [rax + rdx*4]|"
        "add rdx, rax|jmp rdx|mov eax, 0x50|jmp 0x16ef545")
    for pc, reg, byte, offset in [(0x16ef4dd, "si", "sil", 0x50), (0x16ef4ef, "ax", "al", 0x50),
                                  (0x16ef550, "dx", "dl", 0x60)]:
        seq(pc, f"xor e{reg}, e{reg}|cmp ecx, 2|setne {byte}|shl e{reg}, 6|add r{reg}, {offset:#x}")
    seq(0x16ef4ed, "jmp 0x16ef505")
    seq(0x16ef4fe, "jmp 0x16ef545")
    seq(0x16ef505, "mov r12, qword ptr [r14 + rsi]|mov r13, qword ptr [r14 + rsi + 8]|"
        "cmp r12, rax|mov rsi, r13|sbb rsi, 0|jae 0x16ef522|xor r13d, r13d|mov r12, rax|"
        "jmp 0x16ef582|sub r12, rax|sbb r13, 0|lea rsi, [@47d458]|"
        "movsxd rdx, dword ptr [rsi + rdx*4]|add rdx, rsi|jmp rdx|mov edx, 0x60|jmp 0x16ef55f")
    seq(0x16ef545, "mov r12, qword ptr [r14 + rax]|mov r13, qword ptr [r14 + rax + 8]|jmp 0x16ef582")
    seq(0x16ef55f, "mov rcx, qword ptr [r14 + rdx]|mov rdx, qword ptr [r14 + rdx + 8]|"
        "cmp rcx, r12|mov rsi, rdx|sbb rsi, r13|cmovb r13, rdx|cmovb r12, rcx|"
        "add r12, rax|adc r13, 0|jb 0x16ef5fc|lea rdi, [rbx + 0x50]|"
        f"mov edx, 0x1b0|mov rsi, r14|{MEMCPY}")
    retained(0x16ef57c, 0x16ef5da, "r13", "r13d", "r13w", "r13b")
    retained(0x16ef579, 0x16ef5de, "r12", "r12d", "r12w", "r12b")
    seq(0x16ef5cb, "mov qword ptr [rbx + 8], 0|mov qword ptr [rbx], 1|"
        "mov qword ptr [rbx + 0x18], r13|mov qword ptr [rbx + 0x10], r12")

    # Check the selected row-to-formatting link, including the high-limb path.
    seq(0x22e05a6, "mov r14, rdi|lea rsi, [rdi + 0x50]")
    seq(0x22e05c9, "lea rdi, [rsp + 0x90]|call 0x22b32a0")
    seq(0x22e0623, "movzx r12d, byte ptr [r14]|test r12b, 1|jne 0x22e0686")
    seq(0x22e067c, "movzx r12d, byte ptr [r14]|test r12b, 1|je 0x22e062d|"
        "mov rax, qword ptr [r14 + 0x10]|mov qword ptr [rsp + 8], rax|mov r13, qword ptr [r14 + 0x18]")
    seq(0x22e06b0, "mov rbx, qword ptr [rsp + 0x90]")
    seq(0x22e06e4, "lea rax, [rbx - 5]|cmp rax, -2|setae al|not r12b|or r12b, al|"
        "test r12b, 1|jne 0x22e0713|xorps xmm0, xmm0|test r13, r13|jne 0x22e0718|"
        "movaps xmmword ptr [rsp + 0x60], xmm0|mov r12d, 1|xor r13d, r13d|jmp 0x22e0723|"
        "xor r12d, r12d|jmp 0x22e0728|movaps xmmword ptr [rsp + 0x60], xmm0|mov r12d, 1|"
        "mov r15, qword ptr [rsp + 8]")
    seq(0x22e07c7, "mov qword ptr [rsp + 0x250], r12|mov qword ptr [rsp + 0x258], r15|"
        "mov qword ptr [rsp + 0x260], r13|movaps xmm0, xmmword ptr [rsp + 0x60]|"
        "movups xmmword ptr [rsp + 0x268], xmm0")
    seq(0x22e0801, "lea rdi, [rsp + 0x90]|mov rsi, qword ptr [rsp + 0x38]|call 0x299df00")
    seq(0x299df0a, "mov rbx, rdi")
    seq(0x299dfbf, "lea rsi, [@459f2c]|mov rdi, rsp|mov edx, 4|call 0x25b65a0|"
        "test rax, rax|jne 0x299df46|cmp qword ptr [rbx + 0x1c0], 0|je 0x299e00a|"
        "lea rcx, [rbx + 0x1c0]|lea rsi, [@459ac8]|mov rdi, rsp|mov edx, 8|call 0x2595980")
    seq(0x2595999, "mov r14, rcx")
    seq(0x2595a05, "cmp byte ptr [r14], 0|je 0x2595a77|add r14, 8|mov qword ptr [rsp + 0x118], 0|"
        "mov qword ptr [rsp + 8], r14|lea rax, [@29fcd50]|mov qword ptr [rsp + 0x10], rax|"
        "lea rsi, [@644a780]|lea rdx, [@6021e2]|lea rdi, [rsp + 0x18]|lea rcx, [rsp + 8]|"
        "call qword ptr [@64df6f0]|test al, al|jne 0x2595ad5|mov rcx, qword ptr [rsp + 0x118]|"
        "lea rdx, [rsp + 0x18]|mov rdi, rbx|call 0x25bf160")
    seq(0x29fcd57, "mov rdx, qword ptr [rdi + 0x10]|mov r8, qword ptr [rdi + 0x18]|"
        "mov rax, qword ptr [rdi + 8]|or rax, rdx|or rax, r8|je 0x29fce4c|"
        "mov rcx, qword ptr [rdi]|mov rax, qword ptr [rdi + 8]|or r8, rdx|je 0x29fce84")
    seq(0x29fce4c, "mov rax, qword ptr [rdi]|xor r9d, r9d|lea rcx, [@455d40]")
    seq(0x29fce60, "mov edx, eax|and edx, 0xf|shr rax, 4|movzx edx, byte ptr [rdx + rcx]|"
        "mov byte ptr [rsp + r9 + 0xf], dl|dec r9|test rax, rax|jne 0x29fce60")
    seq(0x29fce84, "xor r9d, r9d|lea rdx, [@455d40]")
    seq(0x29fce90, "mov rdi, rax|shld rdi, rcx, 0x3c|shr rax, 4|and ecx, 0xf|"
        "movzx ecx, byte ptr [rcx + rdx]|mov byte ptr [rsp + r9 + 0x1f], cl|dec r9|"
        "mov rcx, rdi|or rdi, rax|jne 0x29fce90")
    seq(0x29fcebb, "neg r9|lea rdx, [@4790cd]|jmp 0x29fced4")
    seq(0x29fced4, "mov ecx, 2|mov rdi, rsi|mov esi, 1|call qword ptr [@64dfa00]")
    for a, expected in [(0x459f2c, b"from"), (0x459ac8, b"gasPrice"),
                        (0x455d40, b"0123456789abcdef"), (0x4790cd, b"0x"),
                        (0x6021e2, bytes.fromhex("c12000806000"))]:
        assert raw[a] == expected, (a, expected)
    return selected


def low_high(cap, priority, base):
    """Manual two-limb transcription for admitted dynamic tags."""
    if base is None:
        return cap
    low, high = cap & LIMIT, cap >> 64
    borrow = low < base
    if high < borrow:
        return base
    low = (low-base) & LIMIT
    high -= borrow
    tip_lo, tip_hi = priority & LIMIT, priority >> 64
    if tip_hi < high + (tip_lo < low):
        low, high = tip_lo, tip_hi
    low += base
    high += low >> 64
    assert high <= LIMIT
    return (high << 64) | (low & LIMIT)


def models():
    caps = [0, 1, 2, 15, 16, 99, 100, 105, 106, LIMIT, LIMIT+1, 2**127, MAX]
    tips = [0, 1, 5, 100, LIMIT, LIMIT+1, 2**127, MAX]
    bases = [None, 0, 1, 10, 100, LIMIT-1, LIMIT]
    total = 0
    for cap, tip, base in product(caps, tips, bases):
        value = low_high(cap, tip, base)
        expected = cap if base is None else max(base, min(cap, base+tip))
        assert value == expected
        total += 1
    for tag in (3, 4, 5, 2, 7):
        for present in (0, 1):
            suppress = ((tag-5) & LIMIT) >= LIMIT-1
            enabled = not ((~present | int(suppress)) & 1)
            assert enabled == bool(present and tag in (5, 2, 7))
    print(f"Arithmetic models agree {total}/{total}, outer presence 10/10")
    for cap, tip, base, text in [
        (0, 0, None, "0x0"), (0, 0, 0, "0x0"), (40, 3, None, "0x28"),
        (40, 3, 0, "0x3"), (40, 3, 10, "0xd"), (40, 3, 38, "0x28"),
        (40, 3, 40, "0x28"), (40, 3, 41, "0x29"),
        (LIMIT+1, 1, LIMIT, "0x10000000000000000"),
        (MAX, MAX, LIMIT, "0xffffffffffffffffffffffffffffffff"),
    ]:
        assert hex(low_high(cap, tip, base)) == text
        print(f'EXPECTED cap={cap} tip={tip} base={base} gasPrice="{text}"')


def controls(code, raw):
    def reject(ops, data, va, orig, bad):
        try:
            witnesses(ops, data)
        except AssertionError as err:
            assert err.args[0][0] == va, (va, err)
            print(f"REJECT {va:x} {orig.hex()} -> {bad.hex()}")
        else:
            raise AssertionError(("accepted mutation", va))

    ops = [
        (0x2a0ca26, 4, 8), (0x2a0cb6b, 4, 8), (0x2a0b442, 4, 8), (0x2a0b577, 4, 8),
        (0x171fb99, 4, 16), (0x171fff1, 4, 16), (0x17206b5, 2, 1), (0x1720748, 4, 16),
        (0x1720a48, 4, 16), (0x232e456, 8, 1), (0x16ef47f, 2, 8), (0x16ef498, 3, 8),
        (0x16ef518, 0, 1), (0x16ef51d, 2, 8), (0x16ef539, 1, 0x30),
        (0x16ef571, 2, 1), (0x16ef575, 2, 1), (0x16ef57c, 2, 0x10),
        (0x16ef5d3, 3, 1), (0x16ef5da, 3, 8), (0x16ef5de, 3, 8),
        (0x22e0686, 3, 8), (0x22e068f, 3, 8), (0x22e06e8, 3, 1),
        (0x22e071d, 2, 1), (0x22e07e4, 4, 8), (0x299dfdc, 7, 1), (0x29fce93, 4, 4),
    ]
    for va, pos, mask in ops:
        original = code[va].bytes
        edited = bytearray(original)
        edited[pos] ^= mask
        alt, = MD.disasm(bytes(edited), va)
        assert alt.size == len(original)
        reject({**code, va: alt}, raw, va, original, edited)
    data = [(0x47d430, 8), (0x47d444, 12), (0x47d458, 16), (0x459ac8, 3),
            (0x4790cd, 1), (0x455d40, 10), (0x6021e2, 3)]
    for va, pos in data:
        edited = bytearray(raw[va])
        edited[pos] ^= 1
        reject(code, {**raw, va: bytes(edited)}, va, raw[va], edited)
    return len(ops) + len(data)


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    with NODE.open("rb") as f:
        code, raw = load(f)
    selected = witnesses(code, raw)
    for a in sorted(raw):
        print(f"DATA {a:x} {raw[a].hex()}")
    for a in sorted(selected):
        print(f"{a:x} {code[a].bytes.hex()} {intel(code[a])}")
    models()
    count = controls(code, raw)
    assert witnesses(code, raw) == selected
    print("PASS", len(ENDS), "FDEs,", len(selected), "instructions,", count, "mutations rejected")


if __name__ == "__main__":
    main()
