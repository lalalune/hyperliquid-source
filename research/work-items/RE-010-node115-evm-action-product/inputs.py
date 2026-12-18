"""Check the operand bounds along the +0x998 path in all three handlers."""
from census import CASES, capstone, check, unwind, x86_115, sha

# Preserve gaps and branch targets, including both arms at +0x9be.
def inputs(ins, va, dest, add):
    expected = {
        0x998: "xor ecx, ecx",
        0x99a: "or rax, qword ptr [rsp + 0x1a8]",
        0x9a2: "setne cl",
        0x9a5: "shl ecx, 4",
        0x9a8: "mov rax, qword ptr [rsp + rcx + 0x1e0]",
        0x9b0: "mov rcx, qword ptr [rsp + rcx + 0x1e8]",
        0x9b8: "xorps xmm0, xmm0",
        0x9bb: "test rcx, rcx",
        0x9be: f"jne {va+0x9d6:#x}",
        0x9c0: "movaps xmmword ptr [rsp + 0xb0], xmm0",
        0x9c8: "xor ecx, ecx",
        0x9ca: f"jmp {va+0x9de:#x}",
        0x9d6: "movaps xmmword ptr [rsp + 0xb0], xmm0",
        0x9de: "mov qword ptr [rsp + 0x40], rax",
        0x9e3: "mov qword ptr [rsp + 0x48], rcx",
        0x9e8: "movaps xmm0, xmmword ptr [rsp + 0xb0]",
        0x9f0: "movups xmmword ptr [rsp + 0x50], xmm0",
        0x9f5: "xorps xmm0, xmm0",
        0x9f8: "movups xmmword ptr [rsp + 0xb8], xmm0",
        0xa00: "mov qword ptr [rsp + 0xc8], 0",
        0xa0c: "mov rax, qword ptr [rsp + 0x18]",
        0xa11: "mov qword ptr [rsp + 0xb0], rax",
        0xa19: "lea rdi, [rsp + 0x130]",
        0xa21: "lea rsi, [rsp + 0x40]",
        0xa26: "lea rdx, [rsp + 0xb0]",
        0xa2e: f"call {dest:#x}",
        0xa33: "lea rax, [rsp + 0x1b0]",
        0xa3b: "lea rdx, [rsp + 0x1f0]",
        0xa43: "mov rcx, qword ptr [rsp + 0x1a0]",
        0xa4b: "or rcx, qword ptr [rsp + 0x1a8]",
        0xa53: "cmovne rdx, rax",
        0xa57: "lea rdi, [rsp + 0xb0]",
        0xa5f: "lea rsi, [rsp + 0x130]",
        0xa67: f"call {add:#x}",
    }
    check(ins == expected, "operand path")


def main():
    image = unwind.load_target()
    check(sha(image.data) == x86_115.SHA256, "node")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    print(x86_115.SHA256)
    for dest, _, _, routes in CASES[1:]:
        for va, _, add in routes:
            code = image.body(va, image.frame(va)["range"])
            ins = {a-va: op + " " + arg for a, _, op, arg in decoder.disasm_lite(code, va)
                   if 0x998 <= a-va < 0x9cc or 0x9d6 <= a-va <= 0xa67}
            inputs(ins, va, dest, add)
            for site in (0x9be, 0x9f0, 0xa00, 0xa53):
                try:
                    inputs({**ins, site: "nop"}, va, dest, add)
                except ValueError:
                    continue
                raise ValueError("accepted changed path")
            print(hex(va), len(ins), "instructions, four mutations rejected",
                  code[0x998:0xa6c].hex())


if __name__ == "__main__":
    main()
