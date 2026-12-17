"""Static #115 replay status and output-owner proof. Run at checkout root."""
import hashlib
import platform
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLE = 0x935D60
# .eh_frame record VA -> expected half-open range
RECORDS = {
    0x13A9C94: (0x5A63100, 0x5A6434F),
    0x13137FC: (0x4FBA210, 0x4FBA2EE),
    0x13842DC: (0x5861530, 0x58616AF),
    0x13039BC: (0x4E45C50, 0x4E45E66),
    0x137EC14: (0x5823480, 0x58235C7),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def index(elf):
    frame = elf.get_section_by_name(".eh_frame")
    text = elf.get_section_by_name(".text")
    code = text.data()
    data = frame.data()
    cie = 0x103D604 - frame["sh_addr"]
    # zPLR, seven augmentation bytes, indirect PC-relative personality,
    # LSDA and FDE pointer encodings PC-relative signed dword.
    require(data[cie+4:cie+19] == bytes.fromhex("00000000 01 7a504c5200 017810 07 9b")
            and data[cie+23:cie+25] == b"\x1b\x1b", "CIE")
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    ins = {}
    for va, bounds in RECORDS.items():
        size, back, disp, span = struct.unpack_from("<IIii", data, va-frame["sh_addr"])
        start = va + 8 + disp
        require(size >= 12 and va+4-back == 0x103D604 and
                (start, start+span) == bounds, "FDE")
        off = start - text["sh_addr"]
        block = list(decoder.disasm(code[off:off+span], start))
        require(sum(i.size for i in block) == span, "incomplete FDE decode")
        ins.update((i.address, i) for i in block)
        print(f"FDE {va:x} [{start:x},{start+span:x}) {span} B")
    return ins


def destinations(raw, ins):
    targets = tuple(TABLE+d for d in struct.unpack("<8i", raw))
    for tag, addr in enumerate(targets):
        require(0x5861530 <= addr < 0x58616AF and addr in ins, f"boundary {tag}")
    require(targets == (0x5861621, 0x5861621, 0x5861621, 0x58615FD,
                        0x5861621, 0x5861619, 0x5861621, 0x5861607), "tag routing")
    return targets


def prove(elf):
    ins = index(elf)
    slots = {0x64EBBA0: 0x4FBA210, 0x64DF480: 0x6355830, 0x64DF4A0: 0x635DE30}
    rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8 and r["r_offset"] in slots}
    require(rel == slots, "relative slots")
    print("RELATIVE", " ".join(f"{a:x}->{b:x}" for a, b in rel.items()))

    def run(pc, expected):
        """Check consecutive decoded operands including resolved RIP references."""
        start = pc
        lines = []
        raw = bytearray()
        for want in expected.split("|"):
            i = ins[pc]
            pc += i.size
            raw.extend(i.bytes)
            line = (i.mnemonic + " " + i.op_str).strip()
            if i.disp and "rip" in line:
                line = line[:line.index("[")] + f"[{pc+i.disp:#x}]"
            require(line == want, f"{i.address:x}: {line} != {want}")
            lines.append(line)
        print(f"{start:x} {raw.hex()} {' / '.join(lines)}")

    run(0x5A63111, "mov r15, rsi|mov r14, rdi|mov byte ptr [rsp + 0xf], dl")
    run(0x5A63129, "lea rdi, [rsp + 0x140]|mov rsi, r15|xor edx, edx|xor ecx, ecx|call 0x5861530")
    run(0x5A6319D, "mov rdi, r15|call qword ptr [0x64ebba0]")
    run(0x4FBA215, "mov rax, qword ptr [rdi]|test rax, rax|je 0x4fba29a|lock inc qword ptr [rax]|"
        "jle 0x4fba2b5")
    run(0x4FBA227, "mov qword ptr [rsp + 8], rax|mov qword ptr [rsp + 0x10], 0|lea rdi, [rsp + 0x28]|"
        "lea rsi, [rsp + 8]|xor edx, edx|xor ecx, ecx|call 0x5861530")
    run(0x4FBA29A, "xor ebx, ebx|mov rax, rbx|add rsp, 0x40|pop rbx|ret")
    run(0x586153C, "mov ebp, edx|mov rbx, rdi|mov qword ptr [rsp + 0x20], rsi|mov edi, 1|call 0x5c842e0")
    run(0x5861550, "mov r14, rax|mov r15d, edx|mov rdi, rsp|lea rsi, [rsp + 0x20]|mov edx, ebp|"
        "call 0x4e45c50")
    run(0x4E45C5C, "mov rbx, rdi|mov r15, qword ptr [rsi]|test edx, edx|je 0x4e45cdb")
    run(0x4E45CDB, "mov rdi, rbx|mov rsi, r15|xor edx, edx|call 0x5823480|mov rax, rbx|add rsp, 0x30|"
        "pop rbx|pop r12|pop r14|pop r15|pop rbp|ret")

    # Count and write failures copy different stack records to the same result.
    run(0x5823491, "mov rbx, rdi|mov qword ptr [rsp + 8], rsi")
    run(0x58234AC, "lea rdi, [rsp + 0x10]|lea rsi, [rsp + 8]|lea rdx, [rsp + 0x38]|call 0x4fb5ae0|"
        "cmp dword ptr [rsp + 0x10], 8|jne 0x58234f3")
    run(0x582352B, "lea rdi, [rsp + 0x38]|lea rsi, [rsp + 8]|lea rdx, [rsp + 0x10]|call 0x4fb5ce0|"
        "cmp dword ptr [rsp + 0x38], 8|jne 0x5823563")
    for pc, src in ((0x58234F3, 0x10), (0x5823563, 0x38)):
        run(pc, f"movups xmm0, xmmword ptr [rsp + {src:#x}]|movups xmm1, xmmword ptr [rsp + {src+16:#x}]|"
                "movups xmmword ptr [rbx + 0x10], xmm1|movups xmmword ptr [rbx], xmm0")
    run(0x5823504, "jmp 0x582358b")
    run(0x5823574, "mov rsi, qword ptr [rsp + 0x20]|test rsi, rsi|je 0x582358b|"
        "mov rdi, qword ptr [rsp + 0x28]|xor edx, edx|call qword ptr [0x64df4a0]")
    run(0x582358B, "mov rax, rbx|add rsp, 0x58|pop rbx|pop r12|pop r14|pop r15|ret")
    run(0x5861565, "mov r12b, 1|mov edi, 1|call 0x5c842e0|mov qword ptr [rsp + 0x38], rax|"
        "mov dword ptr [rsp + 0x40], edx|mov qword ptr [rsp + 0x28], r14|mov dword ptr [rsp + 0x30], r15d|"
        "lea rdi, [rsp + 0x48]|lea rsi, [rsp + 0x38]|lea r14, [rsp + 0x28]|mov rdx, r14")
    run(0x5861597, "call 0x5c84210|test bpl, bpl|je 0x58615af")
    run(0x58615AF, "mov rcx, qword ptr [rsp]|cmp rcx, 8|jne 0x58615cc")
    run(0x58615B9, "mov rax, qword ptr [rsp + 0x18]|mov qword ptr [rbx + 0x10], rax|"
        "movups xmm0, xmmword ptr [rsp + 8]|movups xmmword ptr [rbx], xmm0|jmp 0x5861621")
    run(0x58615CC, "mov rax, qword ptr [rsp + 8]|mov rdi, qword ptr [rsp + 0x10]|"
        "mov qword ptr [rbx], 0|mov qword ptr [rbx + 8], 1|mov qword ptr [rbx + 0x10], 0|"
        "lea rdx, [0x935d60]|movsxd rcx, dword ptr [rdx + rcx*4]|add rcx, rdx|jmp rcx")
    ro = elf.get_section_by_name(".rodata")
    off = TABLE - ro["sh_addr"]
    raw = ro.data()[off:off+32]
    targets = destinations(raw, ins)
    print(f"{TABLE:x} {raw.hex()} tags", " ".join(f"{t}->{a:x}" for t, a in enumerate(targets)))
    run(0x58615FD, "test rax, rax|je 0x5861621|mov rsi, rax|jmp 0x586160f")
    run(0x5861607, "mov esi, 0x10|mov rdi, rax")
    run(0x586160F, "xor edx, edx|call qword ptr [0x64df4a0]|jmp 0x5861621")
    run(0x5861619, "xor r12d, r12d|call 0x57e1970")
    run(0x5861621, "mov rax, rbx|add rsp, 0x60|pop rbx|pop r12|pop r14|pop r15|pop rbp|ret")

    run(0x5A6313D, "mov qword ptr [rsp + 0x130], 1|mov qword ptr [rsp + 0x138], 1|mov edi, 0x28|"
        "call qword ptr [0x64df480]|test rax, rax|je 0x5a64109")
    run(0x5A63169, "mov rcx, qword ptr [rsp + 0x150]|mov qword ptr [rax + 0x20], rcx|"
        "movupd xmm0, xmmword ptr [rsp + 0x130]|movupd xmm1, xmmword ptr [rsp + 0x140]|"
        "movupd xmmword ptr [rax + 0x10], xmm1|movupd xmmword ptr [rax], xmm0|"
        "mov qword ptr [rsp + 0x10], rax|mov qword ptr [rsp + 0xe0], rax")
    run(0x4FBA248, "mov qword ptr [rsp + 0x18], 1|mov qword ptr [rsp + 0x20], 1|mov edi, 0x28|"
        "call qword ptr [0x64df480]|test rax, rax|je 0x4fba2a5")
    run(0x4FBA26A, "mov rbx, rax|mov rax, qword ptr [rsp + 0x38]|mov qword ptr [rbx + 0x20], rax|"
        "movups xmm0, xmmword ptr [rsp + 0x18]|movups xmm1, xmmword ptr [rsp + 0x28]|"
        "movups xmmword ptr [rbx + 0x10], xmm1|movups xmmword ptr [rbx], xmm0")
    for delta, reason in ((1, "boundary 3"), (targets[7]-targets[3], "tag routing")):
        corrupt = bytearray(raw)
        struct.pack_into("<i", corrupt, 12, targets[3]-TABLE+delta)
        try:
            destinations(corrupt, ins)
        except ValueError as exc:
            require(str(exc) == reason, "unrelated failure")
            print(f"REJECT tag 3 -> {targets[3]+delta:x}: {exc}")
        else:
            raise ValueError("accepted damaged table")


if __name__ == "__main__":
    with TARGET.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == SHA, "wrong node")
        stream.seek(0)
        print("RE-012 Linux x86-64 #115", SHA, "Python", platform.python_version(), "Capstone", cs.__version__)
        prove(ELFFile(stream))
        print("PASS replay owner status binding")
