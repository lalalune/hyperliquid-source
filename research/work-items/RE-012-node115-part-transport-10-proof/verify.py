"""Offline static checks. Run from repository root."""
import hashlib
import io
from pathlib import Path
import subprocess

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
SOURCE = Path("src/node115-h2-framing")
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
B = 0x1716C60


def require(ok, message):
    if not ok:
        raise ValueError(message)


def inspect_reader(base, body, literal):
    # Use B coordinates for the same instruction offsets in both readers.
    delta = base - B
    ins = {i.address - delta: i for i in md.disasm(body, base)}
    require(sum(i.size for i in ins.values()) == len(body), "short decode")
    for i in ins.values():
        if i.group(capstone.CS_GRP_JUMP):
            require(i.operands[0].imm - delta in ins, "branch outside boundaries")

    def check(pc, expected):
        i = ins[pc]
        actual = i.mnemonic + " " + i.op_str
        require(actual == expected, f"{i.address:x}: {actual} expected {expected}")

    def edge(pc, op, dest):
        check(pc, f"{op} {dest + delta:#x}")

    def rip(pc, op, dest):
        i = ins[pc]
        require(i.mnemonic == op and "rip" in i.op_str and
                i.address + i.size + i.disp == dest, f"bad xref at {i.address:x}")

    check(0x1716C74, "cmp byte ptr [rsi + 0x1ca], 0")
    edge(0x1716C7B, "je", 0x1716C93)
    check(0x1716C7D, "mov word ptr [r14 + 0x1c9], 0")
    check(0x1716C87, "mov qword ptr [rbx], 0")
    edge(0x1716C8E, "jmp", 0x1716F2A)
    check(0x1716C9D, "cmp byte ptr [r14 + 0x1c9], 1")
    edge(0x1716CA5, "jne", 0x1716DC4)
    check(0x1716CAB, "cmp byte ptr [r14 + 0x1c8], 0")
    edge(0x1716CB3, "je", 0x1716CD9)
    for pc in (0x1716CBE, 0x1716CE4, 0x1716E7F):
        rip(pc, "call", 0x64E0C00)
    check(0x1716CC4, "mov rax, qword ptr [rsp + 8]")
    check(0x1716CC9, "cmp dword ptr [rsp], 1")
    edge(0x1716CCD, "jne", 0x1716D16)
    check(0x1716CCF, "mov byte ptr [r14 + 0x1ca], 1")
    edge(0x1716CD7, "jmp", 0x1716CFE)
    check(0x1716CFE, "mov qword ptr [rbx], 1")
    check(0x1716D05, "mov qword ptr [rbx + 8], 0")
    check(0x1716D0D, "mov qword ptr [rbx + 0x10], rax")
    check(0x1716D2A, "test rax, rax")
    edge(0x1716D2D, "je", 0x1716D92)
    check(0x1716D42, "mov ecx, 1")
    check(0x1716D47, "mov qword ptr [rbx], rcx")
    check(0x1716D92, "cmp qword ptr [r14 + 0x1b0], 0")
    edge(0x1716D9A, "je", 0x1716F3C)
    rip(0x1716DA0, "lea", literal)
    check(0x1716DA7, "mov edx, 0x19")
    check(0x1716DAC, "mov edi, 0x28")
    rip(0x1716DB1, "call", 0x64E0750)
    edge(0x1716DB7, "jmp", 0x1716CCF)
    check(0x1716F3C, "mov byte ptr [r14 + 0x1c9], 0")
    check(0x1716F44, "xor ecx, ecx")
    edge(0x1716F46, "jmp", 0x1716D47)
    check(0x1716E12, "test rdx, rdx")
    edge(0x1716E15, "je", 0x1716E1B)
    check(0x1716E1B, "mov al, 1")
    check(0x1716E2B, "mov byte ptr [r14 + 0x1c8], al")
    check(0x1716E32, "mov byte ptr [r14 + 0x1c9], 1")
    edge(0x1716E70, "jne", 0x1716CB5)
    for pc, i in ins.items():
        if (pc in (0x1716C74, 0x1716C7D, 0x1716CBE, 0x1716CCF, 0x1716D2D,
                   0x1716F3C, 0x1716E70) or 0x1716D92 <= pc <= 0x1716DB7):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
with TARGET.open("rb") as stream:
    require(hashlib.file_digest(stream, "sha256").hexdigest() == SHA, "wrong capture")
    print(SHA)
    elf = ELFFile(stream)
    eh = elf.get_section_by_name(".eh_frame")
    frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                           DWARFStructs(True, 32, 8), True)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def read(va, size):
        stream.seek(next(elf.address_offsets(va, size)))
        return stream.read(size)

    slots = {0x64E0750: 0x5C700A0, 0x64E0C00: 0x5CFF0B0}
    writers = [(r["r_offset"], r["r_info"], r["r_addend"])
               for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_offset"] in slots]
    require(sorted(writers) == [(k, 8, v) for k, v in slots.items()], "writers")
    for slot, target in slots.items():
        print(f"RELATIVE {slot:x} -> {target:x}")
    for base, fde, literal in [(0x159A6E0, 0xCB91D4, 0x46619E), (B, 0xCC9864, 0x47D1FA)]:
        entry = frames._parse_entry_at(fde - eh["sh_addr"])
        require((entry["initial_location"], entry["address_range"]) == (base, 760), "FDE")
        message = read(literal, 25)
        require(message == b"bytes remaining on stream", repr(message))
        print(f"FDE {fde:x} {base:x}+760 literal {literal:x}", message)
        body = read(base, 760)
        inspect_reader(base, body, literal)
        damaged = bytearray(body)
        damaged[0x1716D9A - B + 1] ^= 1  # JE -> JNE, still a valid branch target
        try:
            inspect_reader(base, damaged, literal)
        except ValueError as error:
            require("jne" in str(error) and "expected je " in str(error), str(error))
            print("rejected", error)
        else:
            raise ValueError("accepted inverted EOF length branch")

for path in ("src/lib.rs", "src/eof.rs", "tests/eof.rs"):
    print(hashlib.sha256((SOURCE / path).read_bytes()).hexdigest(), path)
for args in (["rustc", "+1.95.0", "-V"],
             ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
              "--manifest-path", str(SOURCE / "Cargo.toml")]):
    print(" ".join(args), flush=True)
    subprocess.run(args, check=True)
