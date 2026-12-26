"""RE-001 #3906. Resolve nested L1Map row widths from users of the rows."""
import hashlib
from pathlib import Path
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

sys.path.insert(0, str(Path.cwd() / "tools"))
from unwind_compare_115 import Image, SHA256, TARGET, require

# FDE starts and exclusive ends. Decode from the starts, including omitted blocks.
EXTENTS = {
    0x5988230: 0x59886ec, 0x4db49d0: 0x4db4c0c, 0x5b12c20: 0x5b12d8a,
    0x4a5f2b0: 0x4a60808, 0x4b6b7f0: 0x4b6c009, 0x48d96f0: 0x48d9f09,
    0x596de30: 0x596e0d2, 0x59804d0: 0x59807be,
    0x4dba990: 0x4dbab4c, 0x4dba260: 0x4dba422,
    0x2a89500: 0x2a8a000, 0x3ce3400: 0x3ce365e, 0x369a210: 0x369a3c2,
    0x455b7b0: 0x455b8cc, 0x35bd800: 0x35bd892,
    0x3d0d780: 0x3d0d82b, 0x3f3cce0: 0x3f3cd8b,
}


def load():
    data = Path(TARGET).read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA256, "Linux node #115 SHA-256")
    return Image(data)


def verify(image):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    code = {}
    for start, end in EXTENTS.items():
        require(image.fdes[start]["end"] == end, f"FDE {start:#x}")
        pc = start
        for op in decoder.disasm(image.body(start, end - start), start):
            require(op.address == pc, "decode gap")
            code[pc] = op
            pc += op.size
        require(pc == end, "short decode")

    lines = [f"Linux #115 {SHA256}"]

    def check(start, *instructions):
        pc = start
        for expected in instructions:
            op = code.get(pc)
            require(op is not None, f"boundary {pc:#x}")
            actual = f"{op.mnemonic} {op.op_str}"
            if isinstance(expected, tuple):
                prefix, at, literal = expected
                require(actual.startswith(prefix + " [rip ") and pc + op.size + op.disp == at,
                        f"RIP target {pc:#x}")
                if isinstance(literal, bytes):
                    offset = image._offset(".rodata", at)
                    require(image.data[offset:offset + len(literal)] == literal, f"name {at:#x}")
                else:
                    require(image.slots.get(at) == hex(literal), f"slot {at:#x}")
            else:
                require(expected == actual, f"{pc:#x} expected {expected}")
            pc += op.size
        lines.append(f"{start:#x}..{pc:#x} {image.body(start, pc - start).hex()}")

    tagged(check)
    inserted(check)
    return "\n".join(lines + ["vks 32+0, hvs 20+0, replacement inner ring 8+32"])


def tagged(check):
    check(0x59882eb, "mov ecx, 0x10", "mov r9d, 0x72", "lea rdi, [rsp + 0xb8]",
          "mov rsi, r12", ("lea rdx,", 0x454da0, b"VoteGlobalAction"))
    check(0x5988366, "lea rdi, [rsp + 0x78]", "mov rsi, r13", "xor edx, edx", "call 0x4a5f2b0")
    check(0x59884d4, "call 0x4db49d0")
    check(0x59885c4, "lea rdi, [r14 + 0xf0]", "lea r12, [r14 + 0x130]", "call 0x5b12c20")
    check(0x4db4a64, "lea rdi, [r13 + 0xf0]", "lea rbx, [r13 + 0x130]", "call 0x5b12c20")
    check(0x5b12cb6, "call 0x51e48d0")

    # The duplicate-field arms and the two readers share the respective presence tests.
    for test, slot, duplicate, label, address, name, wrapper, rows in [
        (0x4a5f564, 0x50, 0x4a605d7, 0x4a605fd, 0x911790, b"vks", 0x4b6b7f0, 0x596de30),
        (0x4a5f49b, 0x70, 0x4a60551, 0x4a60572, 0x91070d, b"hvs", 0x48d96f0, 0x59804d0),
    ]:
        check(test, f"cmp qword ptr [rsp + {slot:#x}], rax", f"jne {duplicate:#x}",
              "mov rsi, qword ptr [rsp + 0x1d0]", "movzx edx, byte ptr [rsi + 0x24]",
              "mov rdi, r13", f"call {wrapper:#x}")
        check(label, ("lea rax,", address, name), "mov qword ptr [rsp + 0x130], rax",
              "mov qword ptr [rsp + 0x138], 3")
        check(wrapper + 0x12b, "lea rdi, [rsp + 0x28]", "lea rsi, [rsp + 0x50]", f"call {rows:#x}")

    check(0x596de91, "lea rbx, [rsp + 0x29]", "dec ebp", "lea r13, [rsp + 0x28]")
    check(0x596deda, "mov ecx, 0xf", "mov rdi, r13", "mov rsi, r15",
          ("lea rdx,", 0x924d21, b"BridgeValidator"), "call 0x479ba60",
          "cmp byte ptr [rsp + 0x28], 1", "je 0x596dfdf", "movups xmm0, xmmword ptr [rbx]",
          "movups xmm1, xmmword ptr [rbx + 0x10]", "movaps xmmword ptr [rsp + 0x60], xmm1",
          "movaps xmmword ptr [rsp + 0x50], xmm0", "mov rdi, r13", "mov rsi, r15",
          "mov edx, 1", "call 0x4c0d500", "cmp byte ptr [rsp + 0x28], 9", "jne 0x596e005",
          "movaps xmm0, xmmword ptr [rsp + 0x50]", "movaps xmm1, xmmword ptr [rsp + 0x60]",
          "movaps xmmword ptr [rsp + 0x80], xmm0", "movaps xmmword ptr [rsp + 0x90], xmm1",
          "mov r12, qword ptr [rsp + 0x18]", "cmp r12, qword ptr [rsp + 8]", "jne 0x596dea0")
    check(0x596dea0, "mov rax, qword ptr [rsp + 0x10]", "mov rcx, r12", "shl rcx, 5",
          "movaps xmm0, xmmword ptr [rsp + 0x80]", "movaps xmm1, xmmword ptr [rsp + 0x90]",
          "movups xmmword ptr [rax + rcx + 0x10], xmm1", "movups xmmword ptr [rax + rcx], xmm0")
    check(0x596dfa1, "call 0x4dba990")
    check(0x4dba9d9, "movdqu xmm0, xmmword ptr [rcx]", "movdqu xmm1, xmmword ptr [rcx + 0x10]",
          "movdqu xmm2, xmmword ptr [rcx + 0x20]", "pcmpeqb xmm2, xmm0",
          "movdqu xmm0, xmmword ptr [rcx + 0x30]", "add rcx, 0x20", "pcmpeqb xmm0, xmm1",
          "pand xmm0, xmm2", "pmovmskb edx, xmm0", "cmp edx, 0xffff", "jne 0x4dba9d0")

    check(0x5980533, "lea rbx, [rsp + 0x31]", "dec ebp", "lea r13, [rsp + 0x30]")
    check(0x5980582, "mov ecx, 0xd", "mov rdi, r13", "mov rsi, r15",
          ("lea rdx,", 0x9254dd, b"ColdHardVoter"), "call 0x479cce0",
          "movzx eax, byte ptr [rsp + 0x30]", "cmp al, 9", "jne 0x5980684",
          "mov eax, dword ptr [rbx + 0x10]", "mov dword ptr [rsp + 0x60], eax",
          "movups xmm0, xmmword ptr [rbx]", "movaps xmmword ptr [rsp + 0x50], xmm0",
          "mov rdi, r13", "mov rsi, r15", "mov edx, 1", "call 0x4c0d500",
          "movzx eax, byte ptr [rsp + 0x30]", "cmp al, 9", "jne 0x59806c0",
          "mov eax, dword ptr [rsp + 0x60]", "movaps xmm0, xmmword ptr [rsp + 0x50]",
          "movaps xmmword ptr [rsp + 0x70], xmm0", "mov dword ptr [rsp + 0x80], eax",
          "mov r12, qword ptr [rsp + 0x18]", "cmp r12, qword ptr [rsp + 8]", "jne 0x5980550")
    check(0x5980550, "mov rax, qword ptr [rsp + 0x10]", "lea rcx, [r12 + r12*4]",
          "mov edx, dword ptr [rsp + 0x80]", "mov dword ptr [rax + rcx*4 + 0x10], edx",
          "movaps xmm0, xmmword ptr [rsp + 0x70]", "movups xmmword ptr [rax + rcx*4], xmm0")
    check(0x5980646, "call 0x4dba260")
    check(0x4dba2a9, "movdqu xmm0, xmmword ptr [rcx]", "movdqu xmm1, xmmword ptr [rcx + 0x14]",
          "pcmpeqb xmm1, xmm0", "movd xmm0, dword ptr [rcx + 0x10]",
          "movd xmm2, dword ptr [rcx + 0x24]", "add rcx, 0x14", "pcmpeqb xmm2, xmm0",
          "pand xmm2, xmm1", "pmovmskb edx, xmm2", "cmp edx, 0xffff", "jne 0x4dba2a0")


def inserted(check):
    check(0x3ce3638, "call 0x3d0d780")
    check(0x3ce364b, "call 0x3f3cce0")
    for base in (0x3d0d780, 0x3f3cce0):
        check(base + 0x56, "shl rax, 3", "lea rsi, [rax + rax*4]")
        check(base + 0x96, "call 0x39077c0")
    check(0x2a89519, "mov dword ptr [rsp + 0xc], ecx", "mov r14, rdx")
    check(0x2a897a1, "lea rsi, [rbx + 0x6f8]")
    check(0x2a897dc, "lea rdi, [rsp + 0x138]", "lea rdx, [rsp + 0x60]", "lea rcx, [rsp + 0x80]",
          "call 0x3ce3400")
    check(0x2a8997e, "mov r15, qword ptr [rsp + 0x138]", "cmp byte ptr [rsp + 0x7c], 0",
          "je 0x2a89999", "cmp r15, r12", "jne 0x2a899d6")
    check(0x2a899d6, "mov qword ptr [rsp + 0x20], r15", "movupd xmm0, xmmword ptr [rsp + 0x140]",
          "movupd xmm1, xmmword ptr [rsp + 0x150]", "movups xmm2, xmmword ptr [rsp + 0x160]",
          "movupd xmmword ptr [rsp + 0x28], xmm0", "movupd xmmword ptr [rsp + 0x38], xmm1",
          "movups xmmword ptr [rsp + 0x48], xmm2", "mov qword ptr [rsp + 0x60], r14",
          "cmp r15, rbp", "jne 0x2a89b42", "mov rsi, qword ptr [rsp + 0x28]",
          "test rsi, rsi", "je 0x2a89a43", "mov rdx, qword ptr [rsp + 0x30]",
          "lea rdi, [rsp + 0x80]", "lea rcx, [rsp + 0x60]", "call 0x35bd800",
          "cmp dword ptr [rsp + 0x80], 1", "jne 0x2a89c48")
    check(0x35bd803, "mov rcx, qword ptr [rcx]", "movzx r8d, word ptr [rsi + 0x1c2]")
    check(0x35bd825, "cmp rcx, qword ptr [rsi + rdi*8 + 0x170]")
    check(0x455b81c, "lea r10, [rsi + rsi*4]", "cmp qword ptr [rdi + r10*8], rcx")
    check(0x2a89b42, "lea rdi, [rsp + 0x20]", "lea rsi, [rsp + 0x60]", "call 0x455b7b0")
    selector = ["movzx ecx, byte ptr [rsp + 0xc]", "and ecx, 1", "shl ecx, 4"]
    check(0x2a89b6f, "lea rax, [rdx + rdx*4]", "shl rax, 3", "add rax, qword ptr [rsp + 0x28]",
          *selector, "mov rbp, qword ptr [rcx + rax + 8]")
    check(0x2a89c48, "mov rax, qword ptr [rsp + 0x98]", "shl rax, 5",
          "add rax, qword ptr [rsp + 0x88]", *selector, "mov rbp, qword ptr [rcx + rax]")

    # The lookup starts 0x88 bytes before the inserted map.
    check(0x2a89cc3, "lea rdi, [rbx + 0x670]", "mov rcx, qword ptr [rsp + 0x18]",
          "mov eax, dword ptr [rcx + 0x10]", "mov dword ptr [rsp + 0x90], eax",
          "movups xmm0, xmmword ptr [rcx]", "movaps xmmword ptr [rsp + 0x80], xmm0",
          "lea rsi, [rsp + 0x80]", ("call qword ptr", 0x64e6498, 0x369a210),
          "mov r15, rax", "mov qword ptr [rsp + 0x20], r14", "mov r12, qword ptr [rax]")
    check(0x369a224, "mov r12, qword ptr [rdi + 0x88]")
    check(0x369a332, "lea rcx, [rdx + rdx*4]", "shl rcx, 4", "lea r15, [rax + rcx]", "add r15, 0x18")
    check(0x2a89d26, "call 0x35bd800", "cmp dword ptr [rsp + 0x80], 1", "jne 0x2a89d74")
    check(0x2a89d41, "call 0x455b7b0")
    check(0x2a89d66, "lea rcx, [rdx + rdx*4]", "lea rax, [rax + rcx*8]", "add rax, 8",
          "jmp 0x2a89d88", "mov rax, qword ptr [rsp + 0x98]", "shl rax, 5",
          "add rax, qword ptr [rsp + 0x88]", *selector, "mov rcx, qword ptr [rax + rcx]",
          "mov rax, rbp", "sub rax, rcx", "sub rcx, rbp", "cmovb rcx, rax",
          "xor r15d, r15d", "mov rax, qword ptr [rsp + 0x10]", "sub rax, rcx", "cmovae r15, rax")


if __name__ == "__main__":
    print(verify(load()))
