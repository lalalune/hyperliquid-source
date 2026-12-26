"""Check the signed byte and two distinct overflow accumulators in #115."""
import hashlib
import sys
from pathlib import Path

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from unwind_compare_115 import Image, ROOT, SHA256, TARGET, require

START, END = 0x2bfd360, 0x2c0045a
LIMIT = 1 << 256
WORD = 1 << 64
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def read():
    data = (ROOT / TARGET).read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA256 ==
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node #115")
    image = Image(data)
    require(image.fdes[START]["end"] == END, "caller extent")
    code = {op.address: op for op in cs.disasm(image.body(START, END - START), START)}
    require(sum(i.size for i in code.values()) == END - START, "complete decode")
    return image, code


def verify(image, code):
    def block(pc, *lines):
        for line in lines:
            op = code[pc]
            require(f"{op.mnemonic} {op.op_str}" == line, f"operand at {pc:#x}")
            pc += op.size
        return pc

    def constant(pc, addr, size, value):
        i = code[pc]
        require(i.address + i.size + i.disp == addr, "constant location")
        off = image._offset(".rodata", addr)
        require(image.data[off:off+size] == value.to_bytes(size, "little"), "constant")

    block(0x2bfec68, "cmp rdx, qword ptr [rbx + 0xb8]", "jae 0x2c00087",
          "mov rbx, qword ptr [rbx + 0xb0]", "imul r14, rdx, 0x158",
          "cmp byte ptr [rbx + r14 + 0x12c], 1", "jne 0x2bfed4f",
          "mov word ptr [rsp + 0xa0], 0x15f", "lea rdi, [rsp + 0xa0]", "call 0x2c94f00",
          "add rbx, r14", "movdqu xmm0, xmmword ptr [rbx + 0x12d]",
          "movdqa xmmword ptr [rsp + 0x350], xmm0", "mov eax, dword ptr [rbx + 0x13d]",
          "mov dword ptr [rsp + 0x360], eax", "movzx edx, byte ptr [rbx + 0x141]",
          "test dl, dl", "js 0x2bfef9c", "pxor xmm0, xmm0",
          "movdqu xmmword ptr [rsp + 0x2b8], xmm0", "mov qword ptr [rsp + 0x2c8], 0",
          "mov qword ptr [rsp + 0x2b0], 0xa", "movups xmm0, xmmword ptr [rip - 0x27a6fd5]",
          "movaps xmmword ptr [rsp + 0x3d0], xmm0", "movdqu xmm0, xmmword ptr [rip - 0x27a6ff5]",
          "movdqa xmmword ptr [rsp + 0x3c0], xmm0", "jne 0x2bfeda8",
          "movups xmm0, xmmword ptr [rip - 0x27a7003]", "movaps xmmword ptr [rsp + 0x5a0], xmm0",
          "mov qword ptr [rsp + 0x5b0], 0", "mov r12b, 1",
          "movq xmm0, qword ptr [rip - 0x27a5aca]", "jmp 0x2bfeed0")
    constant(0x2bfecfe, 0x457d30, 16, 0)
    constant(0x2bfed0d, 0x457d20, 16, 1)
    constant(0x2bfed24, 0x457d28, 16, 0)
    constant(0x2bfed42, 0x459280, 8, 1)

    # Check both arms into the shared loop and both flag updates in order.
    block(0x2bfeda6, "mov dl, 0xa", "xor r12b, 1", "movzx r15d, dl", "xor ebp, ebp",
          "lea r14, [rsp + 0xa0]", "lea r13, [rsp + 0x2e0]", "xor ebx, ebx",
          "test r15b, 1", "je 0x2bfee34", "movups xmm0, xmmword ptr [rsp + 0x2b0]",
          "movups xmm1, xmmword ptr [rsp + 0x2c0]", "movaps xmmword ptr [rsp + 0x2f0], xmm1",
          "movaps xmmword ptr [rsp + 0x2e0], xmm0", "mov rdi, r14",
          "lea rsi, [rsp + 0x3c0]", "mov rdx, r13", "call 0x2ccddc0",
          "movdqu xmm0, xmmword ptr [rsp + 0xa0]", "movupd xmm1, xmmword ptr [rsp + 0xb0]",
          "movdqa xmmword ptr [rsp + 0x3c0], xmm0", "or bpl, byte ptr [rsp + 0xc0]",
          "movapd xmmword ptr [rsp + 0x3d0], xmm1", "setne bpl", "or bpl, bl", "and bpl, 1",
          "movups xmm0, xmmword ptr [rsp + 0x2b0]", "movups xmm1, xmmword ptr [rsp + 0x2c0]",
          "movaps xmmword ptr [rsp + 0x2f0], xmm1", "movaps xmmword ptr [rsp + 0x2e0], xmm0",
          "mov rdi, r14", "mov rsi, r13", "lea rdx, [rsp + 0x2b0]", "call 0x2ccddc0",
          "movdqu xmm0, xmmword ptr [rsp + 0xa0]", "movupd xmm1, xmmword ptr [rsp + 0xb0]",
          "movdqa xmmword ptr [rsp + 0x2b0], xmm0", "movapd xmmword ptr [rsp + 0x2c0], xmm1",
          "or bl, byte ptr [rsp + 0xc0]", "shr r15, 1", "jne 0x2bfedc4",
          "movq xmm0, qword ptr [rsp + 0x3c0]", "movupd xmm1, xmmword ptr [rsp + 0x3c8]",
          "movapd xmmword ptr [rsp + 0x5a0], xmm1", "mov rax, qword ptr [rsp + 0x3d8]",
          "mov qword ptr [rsp + 0x5b0], rax", "cmp bpl, 1", "je 0x2bff04a",
          "mov rax, qword ptr [rsp + 0x5b0]", "mov qword ptr [rsp + 0x6b8], rax",
          "movapd xmm1, xmmword ptr [rsp + 0x5a0]", "movupd xmmword ptr [rsp + 0x6a8], xmm1",
          "movq qword ptr [rsp + 0x6a0], xmm0", "pxor xmm0, xmm0",
          "movdqu xmmword ptr [rsp + 0x2e8], xmm0", "mov qword ptr [rsp + 0x2f8], 0",
          "mov rax, qword ptr [rsp + 0x28]", "mov qword ptr [rsp + 0x2e0], rax",
          "lea rdi, [rsp + 0xa0]", "lea rsi, [rsp + 0x2e0]", "lea rdx, [rsp + 0x6a0]",
          "call 0x2ccddc0", "cmp byte ptr [rsp + 0xc0], 0", "jne 0x2bff04a")

    block(0x2bfef9c, "mov eax, edx", "neg al", "mov ecx, 1", "test al, 1",
          "je 0x2bfefb3", "mov ecx, 0xa", "cmp dl, 0xff", "je 0x2bff018", "movzx esi, al",
          "test al, 2", "je 0x2bfefc8", "imul rcx, rcx, 0x64", "mov edx, esi",
          "and edx, 0xfffffffe", "cmp edx, 2", "je 0x2bff018", "test al, 4",
          "je 0x2bfefdd", "imul rcx, rcx, 0x2710", "mov edx, esi", "and edx, 0xfffffffc",
          "cmp edx, 4", "je 0x2bff018", "test al, 8", "je 0x2bfeff2",
          "imul rcx, rcx, 0x5f5e100", "mov edx, esi", "and edx, 0xfffffff8", "cmp edx, 8",
          "je 0x2bff018", "test al, 0x10", "je 0x2bff04a", "movabs rdx, 0x2386f26fc10000",
          "mov rax, rcx", "mul rdx", "seto dl", "and esi, 0xfffffff0", "cmp esi, 0x10",
          "jne 0x2bff04a", "mov rcx, rax", "test dl, dl", "jne 0x2bff04a",
          "mov rax, qword ptr [rsp + 0x28]", "or rax, rcx", "shr rax, 0x20",
          "je 0x2bff035", "mov rax, qword ptr [rsp + 0x28]", "xor edx, edx", "div rcx",
          "mov r14, rax", "jmp 0x2bff041", "mov rax, qword ptr [rsp + 0x28]", "xor edx, edx",
          "div ecx", "mov r14d, eax", "test rdx, rdx", "je 0x2bff1a5")
    require(code[0x2bff044].size + 0x2bff044 == 0x2bff04a, "remainder exit")


def scale(byte, amount):
    """Arithmetic projection only. None denotes the 0x2bff04a edge."""
    if byte & 128:
        n = (-byte) & 255
        divisor = 1
        for bit, factor in ((1, 10), (2, 100), (4, 10000), (8, 100000000)):
            if n & bit:
                divisor *= factor
                if n & -bit == bit:
                    break
        else:
            if n & 0xf0 != 16:
                return None
            divisor *= 10000000000000000
            if divisor >= WORD:
                return None
        quotient, remainder = divmod(amount, divisor)
        return None if remainder else quotient
    base, acc = 10, 1
    bl = bpl = False
    while byte:
        if byte & 1:
            acc *= base
            bpl |= bl or acc >= LIMIT
            acc %= LIMIT
        base *= base
        bl |= base >= LIMIT
        base %= LIMIT
        byte >>= 1
    return None if bpl or acc * amount >= LIMIT else acc * amount


def oracle(signed, amount):
    factor = 10 ** abs(signed)
    if signed < 0:
        return amount // factor if factor < WORD and amount % factor == 0 else None
    return factor * amount if factor < LIMIT and factor * amount < LIMIT else None


def main():
    image, code = read()
    verify(image, code)
    print(f"node #115 {SHA256} caller [{START:#x},{END:#x})")
    for pc in (0x2bfec7c, 0x2bfecca, 0x2bfecd1, 0x2bfecd3, 0x2bfed1e, 0x2bfedac,
               0x2bfee18, 0x2bfee29, 0x2bfee2d, 0x2bfee8b, 0x2bfeec6, 0x2bfef46,
               0x2bfef9e, 0x2bfeff6, 0x2bff006, 0x2bff02d, 0x2bff03c, 0x2bff044):
        op = code[pc]
        print(f"{pc:#x} {op.bytes.hex()} {op.mnemonic} {op.op_str}")
        raw = bytearray(op.bytes)
        raw[-1] ^= 1
        mutated = next(cs.disasm(raw, pc))
        require(mutated.size == op.size, "same-length control")
        try:
            verify(image, {**code, pc: mutated})
        except ValueError:
            print(f"rejected {pc:#x}")
        else:
            raise ValueError(f"missed mutation at {pc:#x}")

    trials = 0
    for byte in range(256):
        signed = byte if byte < 128 else byte - 256
        factor = 10 ** abs(signed)
        threshold = (LIMIT - 1) // factor
        for value in sorted({0, 1, 2**32-1, 2**32, WORD-1, factor-1, factor, factor+1,
                             threshold, threshold+1, (WORD-1)//factor*factor}):
            if value < WORD:
                require(scale(byte, value) == oracle(signed, value), "decimal oracle")
                trials += 1
    print(f"all 256 byte values, {trials} boundary pairs")
    for n, x in ((-128, 0), (-20, 0), (-19, 10**19), (-1, 9), (0, WORD-1),
                 (64, 1), (77, 1), (77, 2), (78, 0), (127, 1)):
        print(f"{n} {x} -> {scale(n & 255, x)}")


if __name__ == "__main__":
    main()
