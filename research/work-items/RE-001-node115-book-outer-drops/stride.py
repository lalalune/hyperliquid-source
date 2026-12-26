"""Book JSON Result cleanup and enclosing element size, static only."""
import hashlib
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

sys.path.insert(0, str(Path.cwd() / "tools"))
from unwind_compare_115 import Image, SHA256, TARGET, require

RESULT = 0x1da01a0
READER = 0x1f71600
VISITOR = 0x2677580
FREE, COPY, GROW = 0x64df4a0, 0x64df508, 0x64e6010


def load():
    data = Path(TARGET).read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA256, "node #115 digest")
    return Image(data)


def evidence(image):
    lines = [f"node #115 {SHA256}"]
    decode = Cs(CS_ARCH_X86, CS_MODE_64)
    decode.detail = True
    code = {}
    for start, end in [(RESULT, 0x1da01f5), (READER, 0x1f74a1e), (VISITOR, 0x26777d1),
                       (0x43bce50, 0x43bceb4), (0x1db8440, 0x1db8785)]:
        require(image.fdes[start]["end"] == end, f"FDE {start:#x}")
        cursor = start
        for op in decode.disasm(image.body(start, end - start), start):
            require(op.address == cursor, "instruction gap")
            code[cursor] = op
            cursor += op.size
        require(cursor == end, "truncated decode")

    def block(start, *items):
        pc = start
        for item in items:
            op = code.get(pc)
            require(op is not None, f"boundary {pc:#x}")
            if isinstance(item, tuple):
                prefix, target = item
                require((op.mnemonic + " " + op.op_str).startswith(prefix + " [rip ") and
                        pc + op.size + op.disp == target, f"RIP at {pc:#x}")
            else:
                require(f"{op.mnemonic} {op.op_str}" == item, f"{pc:#x} expected {item}")
            pc += op.size
        lines.append(f"{start:#x}..{pc:#x} {image.body(start, pc-start).hex()}")

    def landing(base, lo, hi, pad, action=0):
        frame = image.frame(base)
        rows = [s for s in frame["sites"] if base + s[0] < hi and base + s[0] + s[1] > lo]
        require(rows == [(lo-base, hi-lo, pad-base, action)], f"LSDA {lo:#x}")
        if action:
            require(frame["filters"].get(action) == (-1,), "cleanup filter")
        lines.append(f"LSDA {lo:#x}..{hi:#x} -> {pad:#x} action {action}")

    for slot, va in [(FREE, 0x635de30), (GROW, 0x43bce50), (0x64df4c0, 0x1680cab)]:
        require(image.slots.get(slot) == hex(va), f"slot {slot:#x}")
    section = image.secs[".rela.dyn"]
    data = image.data[section["offset"]:section["offset"] + section["size"]]
    entries = [(info, add) for at, info, add in struct.iter_unpack("<QQq", data) if at == COPY]
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    require(entries == [(symbols.index(("memcpy", 2, 0)) << 32 | 6, 0)], "memcpy GLOB_DAT")
    call = "call qword ptr"
    block(RESULT, "push r14", "push rbx", "push rax", "xor eax, eax", "cmp rax, qword ptr [rdi]",
          "jno 0x1da01ce", "mov rbx, qword ptr [rdi + 8]", "mov rdi, rbx", "call 0x1daeb80",
          "mov esi, 0x28", "mov rdi, rbx", "xor edx, edx", "add rsp, 8", "pop rbx", "pop r14",
          ("jmp qword ptr", FREE), "add rsp, 8", "pop rbx", "pop r14", "jmp 0x1db8440",
          "mov r14, rax", "mov esi, 0x28", "mov rdi, rbx", "xor edx, edx", (call, FREE),
          "mov rdi, r14", "call 0x63f0a50")
    landing(RESULT, 0x1da01af, 0x1da01b7, 0x1da01da)
    for slot, finish, target, pad, other, cold in [
        (0x4b8, 0x1f72848, 0x1d77cf0, 0x1f748a3, 0x1f74379, 0x1f747b4),
        (0x398, 0x1f73220, 0x1d77b70, 0x1f7488c, 0x1f7438b, 0x1f7479d),
    ]:
        block(finish, "mov rdi, r14", f"call {target:#x}", "mov r15, rax",
              "lea rdi, [rsp + 0x180]", f"lea rsi, [rsp + {slot:#x}]",
              "mov edx, 0x120", (call, COPY))
        landing(READER, finish, finish + 8, pad)
        landing(READER, other, other + 13, cold)
        block(other + 7, (call, 0x64df520))
        for at in [pad, cold]:
            block(at, "mov qword ptr [rsp + 0x40], rax", f"lea rdi, [rsp + {slot:#x}]",
                  "call 0x1da01a0", "jmp 0x1f74a08")
    landing(READER, 0x1f747a2, 0x1f747c6, 0x1f748ba, 1)
    landing(READER, 0x1f74891, 0x1f748b5, 0x1f748ba, 1)
    block(0x1f748ba, (call, 0x64df4c0))
    block(0x1f74a08, "mov rdi, qword ptr [rsp + 0x40]", "call 0x63f0a50")
    block(0x1f73295, "lea rdi, [rsp + 0x180]", "call 0x1db8440")

    # Independent evidence for element size in the caller, both on push and on abort.
    name = image._offset(".rodata", 0x45a118)
    require(image.data[name:name+4] == b"Book", "Book literal")
    block(0x26775ba, "lea r12, [rsp + 0x38]", "lea r13, [rsp + 0x28]",
          ("mov r15, qword ptr", COPY), "lea r14, [rsp + 0x158]", "jmp 0x2677607")
    block(0x2677628, "mov rsi, qword ptr [rsp + 0x28]", "mov ecx, 4", "mov r9d, 8",
          "mov rdi, r12", ("lea rdx,", 0x45a118), ("lea r8,", 0x642f918), "call 0x1f71600",
          "mov rbx, qword ptr [rsp + 0x38]", "mov rbp, qword ptr [rsp + 0x40]",
          "movabs rax, 0x8000000000000000", "cmp rbx, rax", "je 0x26776b1",
          "mov edx, 0x110", "lea rdi, [rsp + 0x168]", "lea rsi, [rsp + 0x48]", "call r15",
          "mov qword ptr [rsp + 0x158], rbx", "mov qword ptr [rsp + 0x160], rbp",
          "mov rbp, qword ptr [rsp + 0x18]", "cmp rbp, qword ptr [rsp + 8]",
          "jne 0x26775e0", "lea rdi, [rsp + 8]", (call, GROW), "jmp 0x26775e0")
    block(0x26775e0, "lea rdi, [rbp*8]", "add rdi, rbp", "shl rdi, 5",
          "add rdi, qword ptr [rsp + 0x10]", "mov edx, 0x120", "mov rsi, r14",
          "call r15", "inc rbp", "mov qword ptr [rsp + 0x18], rbp")
    block(0x43bce76, "mov r8d, 8", "mov r9d, 0x120", "mov rcx, r14", "call 0x43bd550")
    for at, reg, src in [(0x26776e6, "r14", "rdi"), (0x2677775, "r12", "r14")]:
        block(at, f"lea {reg}, [{src} + 0x120]", "dec r15" if src == "rdi" else "mov rdi, r14",
              "call 0x2315540")
    landing(VISITOR, 0x26776f0, 0x26776f5, 0x267775e)
    for at in [0x2677704, 0x2677793]:
        block(at, "mov rdi, qword ptr [rsp + 0x10]", "shl rax, 5",
              "lea rsi, [rax + rax*8]", "xor edx, edx", (call, FREE))
    lines.append("Book stride 9*32 = 288, boxed error allocation 40")
    return "\n".join(lines)


if __name__ == "__main__":
    print(evidence(load()))
