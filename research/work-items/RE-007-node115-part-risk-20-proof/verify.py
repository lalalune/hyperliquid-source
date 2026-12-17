"""Static #115 control-flow checks and offline execution of reconstructed Rust only."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack
from subprocess import check_output
import sys

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = Path("artifacts/node/115/hl-node")
SRC = Path("src/node115-portfolio-split-entries")
SPLIT, ENTRY, INSERT = 0x3f10c10, 0x3cd0da0, 0x3cde300
FDE = {
    0x2c64870: (0x118d6ac, 0x2c6597a),
    SPLIT: (0x1271f50, 0x3f10ecf),
    ENTRY: (0x124dd30, 0x3cd1183),
    INSERT: (0x124ebec, 0x3cde73d),
    0x45547e0: (0xed01f0, 0x4554901),
    0x3f14f20: (0xe72dac, 0x3f14fee),
}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(start, raw):
    ins = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == len(raw)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins, hex(i.address)
    return ins


def sequence(ins, pc, expected, log=True):
    start = pc
    actual = []
    for _ in expected.split("|"):
        i = ins[pc]
        actual.append(i.mnemonic + " " + i.op_str)
        pc += i.size
    line = "|".join(actual)
    if log:
        print(hex(start), line)
    if line != expected:
        raise ValueError(f"{start:#x} expected {expected}, got {line}")


def promotion(ins, log=True):
    sequence(ins, 0x3cd0f0c, "cmp qword ptr [r15 + 0x18], 0x3f|jbe 0x3cd0fa3", log)


def inspect():
    assert sha256(TARGET.read_bytes()).hexdigest() == SHA
    print("RE-007 #3916 node #115", SHA, "python", sys.version.split()[0],
          "capstone", cs.__version__, "pyelftools", elftools.__version__)
    ins = {}
    with TARGET.open("rb") as f:
        elf = ELFFile(f)
        dwarf = elf.get_dwarf_info()
        eh = dwarf.eh_frame_sec
        frames = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, True)
        text = elf.get_section_by_name(".text")
        for start, (addr, end) in FDE.items():
            frame = frames._parse_entry_at(addr - eh.address)
            assert (frame["initial_location"], frame["address_range"]) == (start, end-start)
            off = start - text["sh_addr"]
            assert 0 <= off < off + end-start <= text["sh_size"]
            f.seek(text["sh_offset"] + off)
            raw = f.read(end-start)
            print(f"FDE {addr:#x} [{start:#x},{end:#x}) {len(raw)}", sha256(raw).hexdigest())
            ins.update(decode(start, raw))
            if start == ENTRY:
                entry = bytearray(raw)
        rel = {slot: dest for slot, info, dest in iter_unpack(
            "<QQq", elf.get_section_by_name(".rela.dyn").data()) if info == 8}
        for pc, dest in [(0x2c64e40, SPLIT), (0x3f10e13, 0x4524e40)]:
            i = ins[pc]
            assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
            slot = pc + i.size + i.disp
            assert rel[slot] == dest
            print(f"{pc:#x} call [{slot:#x}] -> {dest:#x}")
    checks = {
        0x3f10c45: "neg rcx|mov qword ptr [rsp + 8], rsi|mov qword ptr [rsp + 0x58], rdi|jno 0x3f10c76",
        0x3f10c98: "sub rcx, r9|ja 0x3f10cad",
        0x3f10d0e: "mov r15d, 0x64",
        0x3f10d51: "call 0x3cde300",
        0x3f10d5b: "cmp rdi, 2|jne 0x3f10db0",
        0x3f10d6b: "cmp rax, rcx|jne 0x3f10d92|lea rdx, [rsp + 0x18]|movups xmm0, xmmword ptr [rdx + 0x10]|movups xmmword ptr [rdx], xmm0",
        0x3f10d92: "lea rcx, [rax + 0x10]|mov qword ptr [rsp + 0x18], rcx|lea rdx, [rax + 8]|jmp 0x3f10db8",
        0x3f10db3: "call 0x37c3750|test rax, rax|je 0x3f10e2c|mov rsi, qword ptr [rdx]|test rsi, rsi|je 0x3f10d56|mov rcx, qword ptr [rax]|js 0x3f10d30|mov rax, rsi|mul r15|jo 0x3f10d56",
        0x3f10de3: "call 0x3cd0da0|mov rdi, r13|call 0x3f14f20|mov rbx, rax|mov r12, qword ptr [rax]|mov rax, r12|add rax, r14|jb 0x3f10e0a|mov qword ptr [rbx], rax|jmp 0x3f10d56",
        0x3f10e0a: "xor edi, edi|lea rsi, [rip + 0x257664d]",
        0x3f10e19: "add r12, r14|mov rax, 0xffffffffffffffff|cmovb r12, rax|mov rax, r12|jmp 0x3f10dfe",
        0x3cd0dc2: "mov rax, qword ptr [rsi + 0x18]|mov rcx, rbp|neg rcx|seto cl|cmp rax, 0x20|setb dl|and dl, cl|cmp dl, 1|jne 0x3cd0ee0",
        0x3cd0e69: "call 0x3dab3e0",
        0x3cd0ecf: "mov qword ptr [r15 + 0x10], 0",
        0x3cd0efe: "call 0x45547e0|test rax, rax|je 0x3cd0fa3",
        0x45548db: "cmp qword ptr [rcx + rdx], rsi|jne 0x45548e5|xor eax, eax",
        0x3cd0f4f: "call 0x388bc80",
        0x3cd1036: "mov qword ptr [r15], rbp",
        0x3cde331: "cmp rax, 0x20|setb dl|and dl, cl|cmp dl, 1|jne 0x3cde46b",
        0x3cde3c8: "call 0x3db9c40",
        0x3cde486: "call 0x45547e0|test rax, rax|setne cl|mov rsi, qword ptr [rbx + 0x18]|cmp rsi, 0x40|setae dil|test cl, dil|je 0x3cde529",
        0x3cde4db: "call 0x387dc00",
        0x3cde5d6: "mov qword ptr [rbx], rbp",
    }
    for pc, expected in checks.items():
        sequence(ins, pc, expected)
    promotion(ins)
    # Keep the instruction length and CFG intact, delaying promotion one miss.
    offset = 0x3cd0f0c - ENTRY + ins[0x3cd0f0c].imm_offset
    assert entry[offset] == 63
    entry[offset] = 64
    mutant = decode(ENTRY, entry)
    try:
        promotion(mutant, False)
    except ValueError as error:
        print("corrupt threshold rejected:", error)
    else:
        raise RuntimeError("mutation survived")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    inspect()
    print(check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    for flags in [[], ["--all-features"], ["--all-features", "--release"]]:
        cmd = ["cargo", "+1.95.0", "test", "-j2", "--locked", "--offline",
               "--manifest-path", str(SRC / "Cargo.toml"), *flags, "--", "--test-threads=1"]
        print(" ".join(cmd))
        print(check_output(cmd, text=True).strip())
