"""Bind the consensus RPC timer's name, deadline and final report to #115."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from unwind_compare_115 import Image, SHA256, TARGET, ROOT
from deadline import verify_deadline

POLL = 0x5a77350
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def check(ok, message):
    if not ok:
        raise ValueError(message)


def decode(image, start):
    size = image.fdes[start]["end"] - start
    code = {op.address: op for op in decoder.disasm(image.body(start, size), start)}
    check(sum(op.size for op in code.values()) == size, "incomplete FDE decode")
    return code


def block(code, start, *expected):
    pc = start
    for text in expected:
        op = code[pc]
        check(f"{op.mnemonic} {op.op_str}" == text, f"instruction {pc:#x}")
        pc += op.size
    return pc


def relative(op):
    mem = op.operands[-1]
    check(mem.type == capstone.CS_OP_MEM and op.reg_name(mem.mem.base) == "rip"
          and not mem.mem.index, "RIP-relative operand")
    return op.address + op.size + mem.mem.disp


def data(image, address, length):
    pos = image._offset(".rodata", address)
    image._offset(".rodata", address + length - 1)
    return image.data[pos:pos + length]


def dispatch(image, code, start, table, first, suspended):
    op = code[start]
    check(op.mnemonic == "lea" and op.op_str.startswith("rcx, ") and
          relative(op) == table, "dispatch base")
    pc = block(code, start + op.size, "movsxd rax, dword ptr [rcx + rax*4]", "add rax, rcx")
    if table != 0x9398b0:
        slot = 0x88 if table == 0x9398c0 else 0x90
        pc = block(code, pc, f"mov qword ptr [rsp + {slot:#x}], rdx")
    block(code, pc, "jmp rax")
    entries = [table + delta for delta in struct.unpack("<4i", data(image, table, 16))]
    check(all(dst in code for dst in entries) and (entries[0], entries[3]) == (first, suspended),
          "dispatch targets")


def init(image, code):
    block(code, 0x5a77378, "mov rbx, rdi", "movzx eax, byte ptr [rdi + 0x14a0]")
    dispatch(image, code, 0x5a77382, 0x9398b0, 0x5a77392, 0x5a77411)
    block(code, 0x5a77392, "mov byte ptr [rbx + 0x14a1], 1", "lea rsi, [rbx + 0x48]",
          "lea rax, [rbx + 0x528]", "mov qword ptr [rsp + 0x88], rax",
          "lea r14, [rip - 0x513bd64]", "mov qword ptr [rbx + 0x528], r14",
          "mov qword ptr [rbx + 0x530], 0x14", "lea rdi, [rbx + 0x538]",
          "mov edx, 0x4e0", "call qword ptr [rip + 0xa68131]",
          "movabs rax, 0x4014000000000000", "mov qword ptr [rbx + 0xa18], rax",
          "lea rax, [rbx + 0x1498]", "mov qword ptr [rsp + 0x78], rax",
          "mov byte ptr [rbx + 0x1498], 0", "movsd xmm0, qword ptr [rip - 0x561e033]",
          "movsd qword ptr [rsp + 0x18], xmm0", "mov r15d, 0x14", "jmp 0x5a7745f")
    name = data(image, relative(code[0x5a773ac]), code[0x5a773ba].operands[1].imm)
    check(name == b"consensus_handle_rpc", "operation label")
    seconds, = struct.unpack("<d", data(image, relative(code[0x5a773fb]), 8))
    check(seconds == 5.0, "duration in rodata")
    block(code, 0x5a77411, "lea rax, [rbx + 0x1498]", "mov qword ptr [rsp + 0x78], rax",
          "movzx eax, byte ptr [rbx + 0x1498]", "lea rdx, [rbx + 0x528]")
    dispatch(image, code, 0x5a7742b, 0x9398c0, 0x5a77443, 0x5a77a52)
    block(code, 0x5a77443, "movsd xmm0, qword ptr [rbx + 0xa18]",
          "movsd qword ptr [rsp + 0x18], xmm0", "mov r14, qword ptr [rbx + 0x528]",
          "mov r15, qword ptr [rbx + 0x530]", "lea rsi, [rbx + 0x538]",
          "lea r12, [rbx + 0xa20]", "mov edx, 0x4e0", "mov rdi, r12",
          "call qword ptr [rip + 0xa6808d]", "mov qword ptr [rbx + 0x1470], r14",
          "mov qword ptr [rbx + 0x1478], r15", "movsd xmm0, qword ptr [rsp + 0x18]",
          "movsd qword ptr [rbx + 0x1480], xmm0", "lea rax, [rbx + 0x1492]",
          "mov qword ptr [rsp + 0x90], rax", "mov word ptr [rbx + 0x1492], 0x100",
          "mov bpl, 1")
    block(code, 0x5a77a52, "lea rdx, [rbx + 0x1492]", "movzx eax, byte ptr [rbx + 0x1492]",
          "lea r12, [rbx + 0xa20]")
    dispatch(image, code, 0x5a77a67, 0x9398d0, 0x5a77a7f, 0x5a776bf)
    block(code, 0x5a77a7f, "movsd xmm0, qword ptr [rbx + 0x1480]",
          "movsd qword ptr [rsp + 0x18], xmm0", "mov r14, qword ptr [rbx + 0x1470]",
          "mov r15, qword ptr [rbx + 0x1478]", "movzx ebp, byte ptr [rbx + 0x1493]",
          "jmp 0x5a774b2")
    block(code, 0x5a774b2, "mov byte ptr [rbx + 0x1491], 1", "lea rdi, [rsp + 0xba0]",
          "mov edx, 0x4e0", "mov qword ptr [rsp + 0x28], r12", "mov rsi, r12",
          "call qword ptr [rip + 0xa68034]", "movsd xmm0, qword ptr [rsp + 0x18]",
          "movsd qword ptr [rbx + 0x1488], xmm0", "mov qword ptr [rbx + 0xf00], r14",
          "mov qword ptr [rbx + 0xf08], r15", "mov byte ptr [rbx + 0x1490], bpl")
    for pc in (0x5a773d1, 0x5a77475, 0x5a774ce):
        check(relative(code[pc]) == 0x64df508, "work copy")
    return name


def outcomes(image, code):
    block(code, 0x5a776bf, "mov qword ptr [rsp + 0x28], r12", "lea r12, [rbx + 0xf20]")
    block(code, 0x5a77de2, "mov byte ptr [rbx + 0x10d0], 1", "xor ebp, ebp", "jmp 0x5a781e7")
    block(code, 0x5a781b2, "mov rsi, r12", "mov rdx, qword ptr [rsp + 0x80]",
          "call qword ptr [rip + 0xa69195]", "mov bpl, 1", "test al, al", "je 0x5a781e7",
          "mov rax, qword ptr [rsp + 0x90]", "mov byte ptr [rax], 3",
          "mov rax, qword ptr [rsp + 0x78]", "mov byte ptr [rax], 3", "mov bpl, 3",
          "mov al, 1", "jmp 0x5a7844f")
    check(image.slots[relative(code[0x5a781bd])] == "0x5ce94c0", "poll_delay")
    block(code, 0x5a7844f, "mov byte ptr [rbx + 0x14a0], bpl")
    block(code, 0x5a781e7, "mov rdi, r12", "call 0x5a41a80", "test bpl, bpl", "je 0x5a783a3")
    block(code, 0x5a783a3, "mov r14, qword ptr [rbx + 0xf10]", "mov ebp, dword ptr [rbx + 0xf18]",
          "mov edi, 1", "call 0x5c842e0", "mov qword ptr [rsp + 0x6c0], rax",
          "mov dword ptr [rsp + 0x6c8], edx", "mov qword ptr [rsp + 0x1080], r14",
          "mov dword ptr [rsp + 0x1088], ebp", "lea rdi, [rsp + 0x170]",
          "lea rsi, [rsp + 0x6c0]", "lea rdx, [rsp + 0x1080]", "call 0x5c84210")


def message(image, code, name):
    block(code, 0x5a781f8, "lea rax, [rbx + 0xf00]", "mov qword ptr [rsp + 0x170], rax",
          "lea rax, [rip - 0x461eee]", "mov qword ptr [rsp + 0x178], rax",
          "lea rax, [rsp + 0x17]", "mov qword ptr [rsp + 0x180], rax",
          "mov rax, qword ptr [rip + 0xa67f4e]", "mov qword ptr [rsp + 0x188], rax",
          "lea rdi, [rip - 0x5645b69]", "lea rsi, [rsp + 0x170]", "call 0x5aa9050")
    first = relative(code[0x5a78207])
    second = int(image.slots[relative(code[0x5a78223])], 16)
    check((first, second) == (0x5616320, 0x5ce9840), "formatter pair")
    left, right = decode(image, first), decode(image, second)
    block(left, first, "mov rax, rsi", "mov rsi, qword ptr [rdi]",
          "mov rdx, qword ptr [rdi + 8]", "mov rdi, rax", "jmp qword ptr [rip + 0xec93ed]")
    block(right, second, "mov rdi, rsi", "lea rsi, [rip - 0x539c518]", "mov edx, 0x14",
          "jmp qword ptr [rip + 0x7f5ecb]")
    for op in (left[0x561632d], right[0x5ce984f]):
        check(image.slots[relative(op)] == "0x167fa70", "string sink")
    elapsed = data(image, relative(right[0x5ce9843]), right[0x5ce984a].operands[1].imm)
    check(elapsed == b"deadline has elapsed", "elapsed text")
    template = data(image, relative(code[0x5a78232]), 19)
    check(template == b"\x0clu::timeout \xc0\x02: \xc0\x00", "format template")
    next_label = relative(code[0x5a7831a])
    check(next_label == relative(code[0x5a773ac]) + len(name) and
          data(image, next_label, 24) == b"Rpc connection timed out", "adjacent report label")
    return (template[1:13] + name + template[15:17] + elapsed).decode()


def replay(image, code):
    name = init(image, code)
    clocks = verify_deadline(code, image)
    outcomes(image, code)
    block(code, 0x5a7831a, "lea rax, [rip - 0x513ccbe]", "mov qword ptr [rsp + 0x190], rax",
          "mov qword ptr [rsp + 0x198], 0x18", "movaps xmm0, xmmword ptr [rsp + 0x1080]",
          "movaps xmm1, xmmword ptr [rsp + 0x1090]", "movaps xmmword ptr [rsp + 0x170], xmm0",
          "movaps xmmword ptr [rsp + 0x180], xmm1", "lea rdi, [rsp + 0xb0]",
          "lea rdx, [rsp + 0x170]", "mov rsi, r12", "call 0x4e3f110")
    return name, clocks, message(image, code, name)


def main():
    elf = (ROOT / TARGET).read_bytes()
    check(hashlib.sha256(elf).hexdigest() == SHA256 ==
          "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node #115 digest")
    image = Image(elf)
    check(image.fdes[POLL]["end"] == 0x5a7903b, "poll extent")
    code = decode(image, POLL)
    name, clocks, text = replay(image, code)
    for pc in (0x5a773ac, 0x5a773ba, 0x5a773d7, 0x5a773fb, 0x5a77458, 0x5a77a94,
               0x5a774fc, 0x5a77516, 0x5a77549, 0x5a775d2, 0x5a7767d, 0x5a776af,
               0x5a781bd, 0x5a781c8, 0x5a78207, 0x5a78232, 0x5a78329, 0x5a783a3):
        op = code[pc]
        print(f"{pc:#x} {op.bytes.hex()} {op.mnemonic} {op.op_str}", flush=True)
    print(f"node #115 {SHA256} poll {POLL:#x}", flush=True)
    print(f"{name.decode()} ({len(name)} bytes) +0x528 -> +0x1470 -> +0xf00", flush=True)
    print("5.0 f64 +0xa18 -> +0x1480 -> +0x1488", flush=True)
    print(clocks, flush=True)
    print("pending: tags 3/3/3 -> 0x5a776bf, bypass initialization", flush=True)
    print("work completion: +0xf10/+0xf18 vs 0x5a783b5 via 0x5c84210", flush=True)
    print(f"timeout format inputs predict: {text}", flush=True)
    print("adjacent label: Rpc connection timed out (24 bytes)", flush=True)
    for pc, index in (
        (0x5a773ba, "imm"), (0x5a77458, "disp"), (0x5a77a94, "disp"),
        (0x5a77a67, "disp"), (0x5a77549, "imm"), (0x5a7755f, "last"),
        (0x5a77573, "last"), (0x5a775d2, "last"), (0x5a7767d, "last"),
        (0x5a776af, "last"), (0x5a781c8, "opcode"), (0x5a783a3, "disp"),
        (0x5a78207, "disp"), (0x5a78329, "imm"),
    ):
        op = code[pc]
        raw = bytearray(op.bytes)
        offset = {"imm": op.imm_offset, "disp": op.disp_offset, "last": -1, "opcode": 0}[index]
        check(offset != 0 or index == "opcode", "missing mutable operand")
        raw[offset] ^= 1
        changed = next(decoder.disasm(raw, pc))
        check(changed.size == op.size, "mutation changed instruction length")
        try:
            replay(image, {**code, pc: changed})
        except ValueError as err:
            print(f"rejected {pc:#x} {err}", flush=True)
        else:
            raise ValueError(f"accepted corruption at {pc:#x}")


if __name__ == "__main__":
    main()
