"""Static checkpoint path dispatch and link-following checks for RE-009."""
import hashlib
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ELF = ROOT / "artifacts/node/115/hl-node"
EXTENTS = {
    0x4468e30: 0x44699c0, 0x1500a60: 0x1500b83, 0x1500d20: 0x1500e43,
    0x5c9c810: 0x5c9ca28, 0x5c78cd0: 0x5c78d82, 0x141e960: 0x141eada,
    0x5cad670: 0x5cad748, 0x5c9f780: 0x5c9fa97,
}


def require(ok, what):
    if not ok:
        raise ValueError(what)


def inspect(bodies, slots, verbose=False):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = {}
    for start, body in bodies.items():
        ins = list(md.disasm(body, start))
        require(ins[-1].address + ins[-1].size == EXTENTS[start], "decode")
        starts = {i.address for i in ins}
        for i in ins:
            code[i.address] = i
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                dest = i.operands[0].imm
                if start <= dest < EXTENTS[start]:
                    require(dest in starts, "branch alignment")
        if verbose:
            print(f"FDE {start:x}..{EXTENTS[start]:x} insns={len(ins)}")

    def check(pc, expected):
        i = code[pc]
        actual = i.mnemonic + " " + i.op_str
        require(actual == expected, f"{pc:x} {actual} expected {expected}")
        if verbose:
            print(f"{pc:x} {actual}")

    def rip(pc, mnemonic, target):
        i = code[pc]
        require(i.mnemonic == mnemonic and i.operands[-1].type == cs.CS_OP_MEM
                and i.operands[-1].mem.base == cs.x86.X86_REG_RIP, "RIP instruction")
        addr = pc + i.size + i.disp
        resolved = slots.get(addr) if mnemonic == "call" else addr
        require(resolved == target, f"{pc:x} wrong binding")
        if verbose:
            print(f"{pc:x} {mnemonic} {i.op_str} -> {addr:x} "
                  + (hex(target) if isinstance(target, int) else target))

    for pc in (0x4468e8f, 0x44692a6, 0x4469308):
        rip(pc, "call", 0x1500a60 if pc == 0x4468e8f else 0x1500d20)
    for base, mode in [(0x1500a60, 0x4000), (0x1500d20, 0x8000)]:
        for off in (0x1d, 0x92):
            rip(base + off, "call", 0x5c9c810)
        check(base + 0x23, "cmp dword ptr [rsp + 0x10], 2")
        check(base + 0x28, f"jne {base + 0x45:#x}")
        check(base + 0x43, f"jmp {base + 0x6b:#x}")
        check(base + 0x78, "xor eax, eax")
        check(base + 0x98, "cmp dword ptr [rsp + 0x10], 2")
        check(base + 0x9d, f"jne {base + 0xba:#x}")
        check(base + 0xba, "mov eax, 0xf000")
        check(base + 0xbf, "and eax, dword ptr [rsp + 0x48]")
        check(base + 0xc3, f"cmp eax, {mode:#x}")
        check(base + 0xc8, "sete al")

    check(0x5c9c826, "cmp rdx, 0x17f")
    check(0x5c9c82d, "ja 0x5c9ca14")
    check(0x5c9c846, "mov byte ptr [rbp + r14 - 0x250], 0")
    check(0x5c9c910, "cmp byte ptr [rbp + rcx - 0x250], 0")
    check(0x5c9c918, "je 0x5c9c927")
    check(0x5c9c927, "mov rdx, rcx")
    check(0x5c9c92a, "cmp rdx, r14")
    check(0x5c9c92d, "jne 0x5c9c9c8")
    rip(0x5c9c9c8, "lea", 0x64c2fb8)
    check(0x5c9c9d3, "mov qword ptr [rbx], 2")
    rip(0x5c9ca14, "lea", 0x5cad670)
    require(code[0x5c9ca14].op_str.startswith("rcx,"), "callback register")
    check(0x5c9ca21, "call 0x5c78cd0")
    check(0x5c78cdf, "mov r15, rcx")
    rip(0x5c78ce9, "call", 0x141e960)
    check(0x141ea60, "cmp byte ptr [r13 + rax], 0")
    check(0x141ea66, "je 0x141ea9d")
    check(0x141eaa0, "mov qword ptr [rbx], r14")
    check(0x141eaab, "mov qword ptr [rbx + 0x18], rcx")
    check(0x141ea8e, "movabs rax, 0x8000000000000000")
    check(0x141ea98, "mov qword ptr [rbx], rax")
    check(0x5c78cf6, "neg rax")
    check(0x5c78cf9, "jno 0x5c78d25")
    rip(0x5c78d25, "lea", 0x64c2fb8)
    check(0x5c78d31, "mov qword ptr [r12], 2")
    check(0x5c78d11, "call r15")
    for pc, disp, dest, fallback in [(0x5c9c941, "0xd0", 0x5c9c9eb, 0x5c9c99e),
                                     (0x5cad68b, "0xc0", 0x5cad707, 0x5cad6dd)]:
        check(pc, "mov esi, 0xffffff9c")
        check(pc + 5, "xor ecx, ecx")
        check(pc + 7, "call 0x5c9f780")
        check(pc + 12, f"cmp dword ptr [rbp - {disp}], 3")
        check(pc + 19, f"jne {dest:#x}")
        rip(fallback, "call", "stat64")
    check(0x5c9f826, "mov edi, esi")
    check(0x5c9f828, "mov rsi, rdx")
    check(0x5c9f82b, "mov edx, ecx")
    check(0x5c9f82d, "mov ecx, 0xfff")
    rip(0x5c9f832, "call", "statx")
    check(0x5c9f905, "movzx eax, word ptr [rbp - 0x114]")
    check(0x5c9f90c, "mov dword ptr [rbx + 0x38], eax")


def main():
    data = ELF.read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, "target")
    print("RE-009 Linux AMD64 #115", SHA, "capstone", cs.__version__, "elftools", elftools.__version__)
    fdes = {(f["start"], f["end"]) for f in eh_frame_records(data)[1]}
    require(set(EXTENTS.items()) <= fdes, "unwind extents")
    with ELF.open("rb") as stream:
        elf = ELFFile(stream)
        section = elf.get_section_by_name(".text")
        delta = section["sh_offset"] - section["sh_addr"]
        bodies = {a: data[a + delta:b + delta] for a, b in EXTENTS.items()}
        dyn = elf.get_section_by_name(".dynsym")
        slots = {}
        for rel in elf.get_section_by_name(".rela.dyn").iter_relocations():
            if rel["r_info_type"] == 8:
                slots[rel["r_offset"]] = rel["r_addend"]
            elif rel["r_info_type"] == 6:
                slots[rel["r_offset"]] = dyn.get_symbol(rel["r_info_sym"]).name
    inspect(bodies, slots, True)
    for pc in (0x5c9c829, 0x5c9c92e, 0x5c78cf9, 0x5cad691, 0x5c9f82c):
        start = next(a for a, b in EXTENTS.items() if a <= pc < b)
        changed = bytearray(bodies[start])
        changed[pc - start] ^= 1
        try:
            inspect({**bodies, start: bytes(changed)}, slots)
        except ValueError as exc:
            print(f"rejected flip {pc:x}: {exc}")
        else:
            raise ValueError("accepted mutation")


if __name__ == "__main__":
    main()
