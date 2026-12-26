"""Bind #115 deque rows through the group helper to nested value fields."""
import hashlib
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, "tools")
from elf_index import sections

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Map entry, address of first descriptor LEA, descriptors in group order.
MAPS = (
    (0x2d50040, 0x2d501ee, 0x6451500, 0x6451528),
    (0x2d54010, 0x2d541be, 0x64518c0, 0x6451730),
    (0x2d54b50, 0x2d54cf2, 0x6451758, 0x64515c8),
    (0x2d50f50, 0x2d510fe, 0x6451618, 0x64515c8),
)
# Size, alignment, visitor, constructor.
DESCRIPTORS = {
    0x6451500: (8, 8, 0x14199b0, 0x14196d0),
    0x6451528: (72, 8, 0x285f1a0, 0x285ef70),
    0x64518c0: (32, 1, 0x150d9a0, 0x150d990),
    0x6451730: (64, 8, 0x285e7e0, 0x285e6e0),
    0x6451758: (32, 1, 0x44eade0, 0x44e7ec0),
    0x6451618: (20, 1, 0x41f8050, 0x41f8040),
    0x64515c8: (72, 8, 0x153e250, 0x153e1f0),
    0x6451488: (8, 8, 0x14199b0, 0x14196d0),
}
FRAMES = {
    0x2d50040: (0x119d694, 951),
    0x2d54010: (0x119dc28, 951),
    0x2d54b50: (0x119dd24, 951),
    0x2d50f50: (0x119d7e4, 951),
    0x26304c0: (0xd31108, 458),
    0x285f1a0: (0xd6285c, 227),
    0x285e7e0: (0xd626bc, 162),
}


def check(ok, at):
    if not ok:
        raise ValueError(hex(at))


def verify(code, desc):
    def expect(pc, *ops):
        for text in ops:
            i = code[pc]
            check(f"{i.mnemonic} {i.op_str}".strip() == text, pc)
            pc += i.size

    for base, row in DESCRIPTORS.items():
        check(desc[base] == row, base)
    for start, first, key, value in MAPS:
        for pc, reg, base in ((first, "r14", key), (first + 7, "r15", value),
                              (start + 0x2c4, "rax", 0x6451488)):
            i = code[pc]
            check(i.mnemonic == "lea" and i.op_str.startswith(reg + ", [rip + ") and
                  pc + i.size + i.operands[1].mem.disp == base, pc)
        # Infer the value offset independently of the two LEAs in the loop.
        size, align = desc[value][:2]
        offset = (desc[key][0] + align - 1) // align * align
        disp = str(offset) if offset < 10 else hex(offset)
        expect(start + 0x219, f"lea rax, [r13 + {hex(offset + size)}]",
               "mov qword ptr [rsp + 0x48], rax", f"lea rbp, [r13 + {disp}]",
               "test r13, r13", f"jne {hex(start + 0x245)}")
        expect(start + 0x258, "mov rax, qword ptr [rsp + 0x10]", "mov rcx, r12",
               "shl rcx, 4", "mov qword ptr [rax + rcx], r13",
               "mov qword ptr [rax + rcx + 8], r14", "inc r12",
               "mov qword ptr [rsp + 0x18], r12", "mov r12, qword ptr [rsp + 0x30]",
               "cmp r12, qword ptr [rsp + 0x20]", f"jne {hex(start + 0x1c0)}")
        expect(start + 0x1c0, "mov rax, qword ptr [rsp + 0x28]", "mov rcx, r12",
               "shl rcx, 4", "mov qword ptr [rax + rcx], rbp",
               "mov qword ptr [rax + rcx + 8], r15", "inc r12",
               "mov qword ptr [rsp + 0x30], r12")
        expect(start + 0x29d, "movups xmm0, xmmword ptr [rsp + 0x10]",
               "movups xmm1, xmmword ptr [rsp + 0x28]")
        expect(start + 0x2cb, "mov qword ptr [rsp + 0xa0], rax",
               "movups xmmword ptr [rsp + 0x40], xmm0",
               "movups xmmword ptr [rsp + 0x50], xmm1", "lea rax, [rsp + 0x98]",
               "mov qword ptr [rsp + 0x60], rax", "mov qword ptr [rsp + 0x68], 1",
               "lea rsi, [rsp + 0x40]", "mov rdi, qword ptr [rsp + 0x88]",
               "call 0x26304c0", "mov ebx, eax")
        expect(start + 0x33d, "mov eax, ebx")
    expect(0x26304ff, "mov r15, qword ptr [rsi + 0x10]", "mov r13, qword ptr [rsi + 0x18]")
    expect(0x26305cf, "mov r12, qword ptr [r15]", "mov r14, qword ptr [r15 + 8]")
    expect(0x26305b0, "add r15, 0x10", "mov rdi, r12", "mov rsi, rbx",
           "call qword ptr [r14 + 0x18]", "add r13, -0x10", "cmp al, 4",
           "jne 0x263067b", "test r13, r13", "je 0x2630602")
    expect(0x26305eb, "call qword ptr [r14 + 0x20]")
    expect(0x2630600, "jmp 0x26305b0")
    expect(0x263067b, "add rsp, 0x38", "pop rbx", "pop r12", "pop r13",
           "pop r14", "pop r15", "pop rbp", "ret")
    for pc, end in ((0x285f1c4, 0x285f269), (0x285e800, 0x285e878)):
        expect(pc, "cmp qword ptr [rsi + 0x10], 2", f"jne {hex(end)}",
               "mov rbx, rdi", "mov r14, qword ptr [rsi + 8]")
        expect(end, "add rsp, 0x20", "pop rbx", "pop r14", "pop r15", "ret")
    expect(0x285f226, "lea rdi, [rbx + 0x20]", "mov rsi, r14", "call 0x283af20",
           "cmp al, 4", "jne 0x285f269", "add r14, 0x18")
    expect(0x285f25e, "mov rdi, rbx", "mov rsi, r14", "call 0x2d54010")
    expect(0x285e832, "mov rdi, rbx", "mov rsi, r14", "call 0x2d54b50",
           "cmp al, 4", "jne 0x285e878", "add rbx, 0x20", "add r14, 0x18")
    expect(0x285e86d, "mov rdi, rbx", "mov rsi, r14", "call 0x2d50f50")


def main():
    blob = Path("artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(blob).hexdigest() != NODE:
        raise ValueError("wrong capture")
    print(NODE)
    sec = {s["name"]: s for s in sections(blob)}

    def read(name, addr, length):
        s = sec[name]
        delta = addr - s["address"]
        check(0 <= delta <= s["size"] - length, addr)
        pos = delta + s["offset"]
        return memoryview(blob)[pos:pos + length]

    engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    engine.detail = True
    code = {}
    for start, (fde, size) in FRAMES.items():
        disp, span = struct.unpack("<iI", read(".eh_frame", fde + 8, 8))
        check(fde + 8 + disp == start and span == size, fde)
        raw = read(".text", start, size)
        ins = list(engine.disasm(raw, start))
        check(sum(i.size for i in ins) == size, start)
        code.update((i.address, i) for i in ins)
        print("frame", hex(start), size, hashlib.sha256(raw).hexdigest())

    rela = sec[".rela.dyn"]
    slots = {base + n for base in DESCRIPTORS for n in (24, 32)}
    targets = {}
    for addr, info, dest in struct.iter_unpack("<QQq", read(".rela.dyn", rela["address"], rela["size"])):
        if addr in slots:
            check(info == 8 and addr not in targets, addr)
            targets[addr] = dest
    desc = {}
    for base in DESCRIPTORS:
        raw = read(".data.rel.ro", base + 8, 16)
        desc[base] = (*struct.unpack("<QQ", raw), targets[base + 24], targets[base + 32])
        print("descriptor", hex(base), raw.hex(), hex(targets[base + 24]), hex(targets[base + 32]))
    verify(code, desc)
    pcs = [first + n for _, first, _, _ in MAPS for n in (0, 7)]
    pcs += [start + n for start, *_ in MAPS for n in (0x219, 0x222, 0x300)]
    pcs += [0x2d5020c, 0x2d50210, 0x2d502a4, 0x2d502a8, 0x26305ba, 0x26305c4,
            0x285f226, 0x285f22d, 0x285f234, 0x285f264, 0x285e838, 0x285e83f,
            0x285e841, 0x285e873]
    for pc in pcs:
        i = code[pc]
        print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
    # Mutate authenticated operands or one resolved method at a time.
    for pc in (0x2d501f5, 0x2d51172, 0x26305ba, 0x285f226, 0x285f234, 0x285e841, 0x285e873,
               0x64515c8):
        changed, table = code.copy(), desc.copy()
        if pc in desc:
            table[pc] = (*desc[pc][:2], desc[0x6451528][2], desc[pc][3])
        else:
            raw = bytearray(code[pc].bytes)
            raw[-1] ^= 1
            changed[pc] = next(engine.disasm(raw, pc))
        try:
            verify(changed, table)
        except ValueError as exc:
            check(str(exc) == hex(pc), pc)
            print("rejected", hex(pc))
        else:
            raise ValueError("control accepted")


if __name__ == "__main__":
    main()
