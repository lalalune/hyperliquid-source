"""Offline #115 proposal context edges. Run from the repository root."""
import hashlib
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROWS = [(0x59daa80, 0x139e360, 0xb9a), (0x59daf10, 0x139e3b4, 0x170a)]
SLOT = 0x64e5bd0


def require(condition, label):
    if not condition:
        raise ValueError(label)


def extent(eh, va, fde, start, size):
    length, back, delta, count = struct.unpack_from("<IIiI", eh, fde - va)
    cie = fde + 4 - back
    require(length >= 12 and cie == 0x103d604, "CIE link")
    # zPLR, FDE pointer encoding DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    pos = cie - va
    require(eh[pos+8:pos+14] == b"\x01zPLR\0" and eh[pos+24] == 0x1b, "encoding")
    require((fde + 8 + delta, count) == (start, size), "FDE range")


def inspect(code, base, mode):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    ins = {i.address-base: i for i in decoder.disasm(bytes(code), base)}
    require(sum(i.size for i in ins.values()) == len(code), "decode")
    edges = {}
    for off, i in ins.items():
        targets = []
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM, "indirect branch")
            targets.append(i.operands[0].imm-base)
        if i.mnemonic not in ("jmp", "ret", "ud2") and off+i.size < len(code):
            targets.append(off+i.size)
        require(all(t in ins for t in targets), "branch boundary")
        edges[off] = targets

    def reaches(src, dst, avoid=()):
        seen = set(avoid)
        todo = [src]
        while todo:
            x = todo.pop()
            if x in seen:
                continue
            if x == dst:
                return True
            seen.add(x)
            todo.extend(edges[x])
        return False

    def block(offset, end, expected):
        for line in expected.strip().splitlines():
            i = ins[offset]
            actual = (i.mnemonic + " " + i.op_str).strip()
            require(actual == line.strip(), f"instruction +{offset:x}")
            offset += i.size
        require(offset == end, "block end")

    block(0x11, 0x5c, f"""
        mov rbx, rdi
        movzx ebp, byte ptr [rcx + {mode:#x}]
        cmp bpl, 3
        jne {base+0x2f:#x}
        mov word ptr [rbx + 0x10], 0x91
        mov byte ptr [rbx], 0xf
        jmp {base+0x282:#x}
        mov r12, rcx
        cmp dword ptr [rcx], 1
        mov qword ptr [rsp + 0x18], rsi
        mov qword ptr [rsp + 0x38], rdx
        jne {base+0x93:#x}
        mov rcx, qword ptr [r12 + 8]
        mov rdx, qword ptr [r12 + 0x28]
        movzx esi, bpl
        lea rdi, [rsp + 0x40]
        xor r8d, r8d
        call 0x421dc00
    """)
    block(0x93, 0xa0, """
        xorps xmm0, xmm0
        movaps xmmword ptr [rsp + 0x50], xmm0
        movaps xmmword ptr [rsp + 0x40], xmm0
    """)
    block(0x31f, 0x339, """
        movaps xmm0, xmmword ptr [rsp + 0x40]
        movaps xmm1, xmmword ptr [rsp + 0x50]
        movups xmmword ptr [rsp + 0x120], xmm0
        movups xmmword ptr [rsp + 0x130], xmm1
    """)
    block(0x381, 0x391, """
        lea rdi, [rsp + 0x60]
        lea rdx, [rsp + 0xf0]
        mov rsi, r14
    """)
    call = ins[0x391]
    mem = call.operands[0].mem
    require(call.mnemonic == "call" and mem.base == cs.x86.X86_REG_RIP
            and call.address + call.size + mem.disp == SLOT, "proposal slot")
    block(0x397, 0x3bf, f"""
        cmp word ptr [rsp + 0x60], 0x1a2
        mov rdi, qword ptr [rsp + 0x10]
        mov rsi, qword ptr [rsp + 8]
        jne {base+0x3cd:#x}
        movaps xmm0, xmmword ptr [rsp + 0x40]
        movaps xmm1, xmmword ptr [rsp + 0x50]
        movups xmmword ptr [rbx + 0x11], xmm1
        movups xmmword ptr [rbx + 1], xmm0
        mov byte ptr [rbx], 0xb
    """)
    require(reaches(0, 0x57) and reaches(0, 0x93) and reaches(0x21, 0x296)
            and ins[0x296].mnemonic == "ret" and not reaches(0x21, 0x57)
            and not reaches(0x93, 0x57), "mode/tag split")
    for src in (0x57, 0x93):
        require(reaches(src, 0x3bc), "response path")
    for guard in (0x31f, 0x391, 0x397, 0x3aa):
        require(not reaches(0, 0x3bc, [guard]), "response dominance")
    require(not reaches(0, 0x391, [0x57, 0x93]), "missing producer")
    return len(ins)


def main():
    target = Path("artifacts/node/115/hl-node")
    with target.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == SHA, "digest")
        elf = ELFFile(f)
        eh = elf.get_section_by_name(".eh_frame")
        data = eh.data()
        section = elf.get_section_by_name(".text")
        rel = elf.get_section_by_name(".rela.dyn").data()
        require([(t, a) for p, t, a in struct.iter_unpack("<QQq", rel) if p == SLOT]
                == [(8, 0x3c348b0)], "relative relocation")
        print(SHA, "capstone", cs.__version__)
        for start, fde, size in [(0x421dc00, 0x1297afc, 1393), (0x3c348b0, 0x1243fe8, 1818)]:
            extent(data, eh["sh_addr"], fde, start, size)
        for base, fde, mode in ROWS:
            extent(data, eh["sh_addr"], fde, base, 1154)
            f.seek(section["sh_offset"] + base - section["sh_addr"])
            code = bytearray(f.read(1154))
            count = inspect(code, base, mode)
            print(f"{base:#x}..{base+1154:#x} instructions={count} mode=+{mode:#x}",
                  f"call={base+0x57:#x}->0x421dc00 slot={base+0x391:#x}->0x64e5bd0->0x3c348b0")
            for index, offset in [(0x58, 0x57), (0x3b7, 0x3b4)]:
                bad = code.copy()
                bad[index] ^= 1
                try:
                    inspect(bad, base, mode)
                except ValueError as error:
                    require(str(error) == f"instruction +{offset:x}", "unexpected rejection")
                    print(f"rejected XOR 1 at {base+index:#x}", error)
                else:
                    raise ValueError("accepted corruption")


if __name__ == "__main__":
    main()
