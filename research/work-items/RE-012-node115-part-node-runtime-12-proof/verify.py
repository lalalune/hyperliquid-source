"""Read only the authenticated ELF. No target code runs."""
import hashlib
import struct
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = ROOT / "artifacts/node/115/hl-node"
# ELF VA -> (.eh_frame record VA, extent)
FDE = {
    0x15b5b00: (0x1057610, 242), 0x1539ce0: (0x104ed60, 247),
    0x14994f0: (0x1045ad8, 2330), 0x15b58c0: (0x1057598, 274),
    0x15b59e0: (0x10575d4, 274), 0x153f470: (0x104f514, 832),
    0x1540a40: (0x104f748, 832), 0x14cac50: (0xcae9a0, 142),
}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_windows():
    with TARGET.open("rb") as f:
        require(hashlib.sha256(f.read()).hexdigest() == SHA, "wrong ELF")
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        eh = elf.get_section_by_name(".eh_frame")
        rel = elf.get_section_by_name(".rela.dyn")
        symbols = elf.get_section(rel["sh_link"])
        row = next(r for r in rel.iter_relocations() if r["r_offset"] == 0x64df9f8)
        require(symbols.get_symbol(row["r_info_sym"]).name == "bcmp", "bcmp")
        print("RE-012 #3927 node115", SHA, "0x64df9f8 bcmp")
        windows = {}
        for start, (record, size) in FDE.items():
            # This digest uses signed PC-relative 32-bit initial locations.
            f.seek(eh["sh_offset"] + record - eh["sh_addr"] + 8)
            delta, length = struct.unpack("<iI", f.read(8))
            require((record + 8 + delta, length) == (start, size), "FDE")
            f.seek(text["sh_offset"] + start - text["sh_addr"])
            windows[start] = f.read(size)
            print(f"FDE {record:x} [{start:x},{start+size:x}) {size}")
        return windows


def verify(windows, log=False):
    ins = {}
    for start, data in windows.items():
        rows = {i.address: i for i in md.disasm(data, start)}
        require(sum(i.size for i in rows.values()) == len(data), "decode")
        for i in rows.values():
            if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
                dest = i.operands[0].imm
                if start <= dest < start + len(data):
                    require(dest in rows, "branch into instruction")
        ins.update(rows)

    def check(addr, expected):
        i = ins[addr]
        actual = f"{i.mnemonic} {i.op_str}"
        require(actual == expected, f"{addr:x}: {actual} != {expected}")
        if log:
            print(f"{addr:x} {i.bytes.hex()} {actual}")

    def slot(addr, target):
        i = ins[addr]
        require(i.mnemonic == "call" and i.operands[0].mem.base == capstone.x86.X86_REG_RIP
                and addr + i.size + i.operands[0].mem.disp == target, "slot")
        if log:
            print(f"{addr:x} {i.bytes.hex()} call [rip+disp] -> {target:x}")

    check(0x15b5b69, "call 0x1539ce0")
    check(0x1539d8e, "call 0x14994f0")
    check(0x1499764, "cmp rdx, qword ptr [rsp + 0x60]")
    check(0x1499769, "jne 0x14997d3")
    slot(0x1499786, 0x64df9f8)
    check(0x149978c, "test eax, eax")
    check(0x149978e, "jne 0x14997e2")
    check(0x1499790, "cmp r15b, byte ptr [rsp + 0x68]")
    check(0x149979f, "jne 0x14997da")
    slot(0x14997b5, 0x64df4a0)
    check(0x14997c5, "jmp 0x1499690")
    for base, caller, predicate in [(0x153f470, 0x15b5902, "test"),
                                    (0x1540a40, 0x15b5a22, "cmp")]:
        check(caller, f"call 0x{base:x}")
        for off in (0x36, 0x196):
            check(base + off, "call 0x153b6d0")
        for off, dest in ((0x68, 0xf8), (0x1d0, 0x1e7)):
            check(base + off, predicate + " byte ptr [rax + 0x18], 1")
            check(base + off + 4, f"jne 0x{base+dest:x}")
        for off, op in {
            0x83: "mov qword ptr [rbp], 0",
            0x93: "mov qword ptr [rbp + 0x10], 0",
            0x101: "mov edi, 0x60",
            0x118: "mov qword ptr [rax], r12",
            0x11b: "mov qword ptr [rax + 8], r13",
            0x11f: "mov qword ptr [rax + 0x10], rbp",
            0x123: "mov qword ptr [rsp + 0x10], 4",
            0x131: "mov qword ptr [rsp + 0x20], 1",
            0x1f5: "cmp rsi, qword ptr [rsp + 0x10]",
            0x1fa: f"jne 0x{base+0x220:x}",
            0x1fc: "mov edx, 1", 0x201: "mov ecx, 8", 0x206: "mov r8d, 0x18",
            0x211: "call 0x14cac50",
            0x220: "lea rax, [rsi + rsi*2]",
            0x224: "mov qword ptr [r15 + rax*8], rbp",
            0x228: "mov qword ptr [r15 + rax*8 + 8], r14",
            0x232: "mov qword ptr [r15 + rax*8 + 0x10], rcx",
            0x237: "inc rsi", 0x244: f"jmp 0x{base+0x190:x}",
        }.items():
            check(base + off, op)
        slot(base + 0x106, 0x64df480)
    check(0x14cac67, "add rdx, rsi")
    check(0x14cac72, "lea rax, [rsi + rsi]")
    check(0x14cac76, "cmp rdx, rax")
    check(0x14cac79, "cmova rax, rdx")
    check(0x14cac7f, "cmp r9, 0x401")
    check(0x14cac86, "setb cl")
    check(0x14cac89, "cmp r9, 1")
    check(0x14cac8d, "lea rcx, [rcx + rcx*2 + 1]")
    check(0x14cac97, "cmovne rbx, rcx")
    check(0x14cac9b, "cmp rax, rbx")
    check(0x14cac9e, "cmova rbx, rax")
    check(0x14cacc3, "mov qword ptr [r14], rbx")


if __name__ == "__main__":
    print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
    windows = read_windows()
    verify(windows, True)
    for base, addr in [(0x14994f0, 0x149979f), (0x153f470, 0x153f66a),
                       (0x1540a40, 0x1540c14)]:
        data = bytearray(windows[base])
        require(data[addr-base] == 0x75, "expected short jne")
        data[addr-base] = 0x74
        try:
            verify({**windows, base: bytes(data)})
        except ValueError as exc:
            require(str(exc).startswith(f"{addr:x}: je "), str(exc))
            print("rejected", exc)
        else:
            raise ValueError("accepted mutated branch")
