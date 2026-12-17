"""RE-010. Check the order account wrappers and the second-leg compensation path."""
import capstone
from verify import SHA, check, cpu

# Addresses are PCs in the stated FDE. Decode from the function entry so
# that an interior operand cannot satisfy an instruction observation.
SITES = {
    0x2c3a010: """
2c3a04c call 0x2a8a770
2c3a051 movzx r14d, byte ptr [rax + 0x3c]
2c3a056 cmp r14d, 4
2c3a060 test byte ptr [r12 + 0x7b8], 1
2c3a097 call 0x239e390
2c3a11d call 0x2a88af0
2c3a132 call 0x2c3cb80
2c3a15b call 0x2a88380
2c3a165 test byte ptr [r12 + 0x7b9], 1
2c3a170 cmp r14d, 2
2c3a174 jae 0x2c3a23c
2c3a188 call 0x2c3cb80
2c3a23c jne 0x2c3a06f
2c3a245 cmp eax, 2
2c3a248 jb 0x2c3a17a
2c3a24e movzx eax, byte ptr [r12 + 0x42af]
2c3a269 test rsi, rsi
2c3a26c je 0x2c3a17a
2c3a283 mov rcx, qword ptr [rax + 0x58]
2c3a28d sete r8b
2c3a2bd call 0x2a83ef0
2c3a349 call 0x2c3cb80
2c3a34e cmp byte ptr [r12 + 0x42af], 1
2c3a357 jne 0x2c3a4ee
2c3a36e mov rcx, qword ptr [rax + 0x58]
2c3a374 test rcx, rcx
2c3a377 sete al
2c3a39d call 0x2a83ef0
""",
    0x2c3cb80: """
2c3cb97 mov rax, qword ptr [rdx + 0x58]
2c3cb9b inc rax
2c3cb9e mov rcx, 0xffffffffffffffff
2c3cba5 cmovne rcx, rax
2c3cba9 mov qword ptr [rdx + 0x58], rcx
2c3cd21 call 0x23ea310
2c3cd5b call 0x2419810
2c3ce5f mov rax, qword ptr [rbx + 0x58]
2c3ce63 cmp rax, 1
2c3ce67 adc rax, -1
2c3ce6b mov qword ptr [rbx + 0x58], rax
""",
    0x22e7ad0: "22e7c63 call 0x2c3b470",
    0x2c3b470: """
2c3b4bf call 0x2a8a770
2c3b4d1 test byte ptr [r14 + 0x7b8], 1
2c3b501 call 0x239e390
2c3b58c call 0x2a88af0
2c3b675 call 0x22e8390
2c3b691 mov qword ptr [r14 + 0x58], rax
2c3b6bd call 0x2a88380
2c3b6c7 test byte ptr [r14 + 0x7b9], 1
2c3b7c0 call 0x22e8390
""",
    0x2a83ef0: """
2a83f29 mov qword ptr [rsi + 0xab0], rax
2a83f77 mov qword ptr [rax + 0x38], rcx
2a84453 cmp rax, qword ptr [rbx + r15 + 0x58]
2a84466 mov r8d, 1
2a8447a mov r9, r14
2a8447d call 0x2a82ea0
2a84482 cmp word ptr [rsp + 0xe0], 0x1a2
2a8448c jne 0x2a8458b
2a844da cmp rax, qword ptr [rbx + r15 + 0x58]
2a844fa xor r8d, r8d
2a844fd mov r9, r14
2a84500 call 0x2a82ea0
2a84505 cmp word ptr [rsp + 0xe0], 0x1a2
2a8450f jne 0x2a8464a
2a846bb mov r8, r14
2a846be call 0x2a83e50
""",
    0x2a83e50: """
2a83e50 cmp rsi, 1
2a83e54 jne 0x2a83ee5
2a83e61 mov r9, r8
2a83e6d xor r8d, r8d
2a83e70 call 0x2a82ea0
2a83e75 cmp word ptr [rsp], 0x1a2
""",
}


def main():
    image = cpu.load_image(expected=SHA)
    print(SHA, 'Capstone', capstone.__version__, 'x86-64')
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    total = 0
    for start, sites in SITES.items():
        _, end = image.exact_fde(start)
        pos = image.offset(start)
        body = image.blob[pos:pos + end - start]
        insns = {pc: (size, op, args) for pc, size, op, args in decoder.disasm_lite(body, start)}
        print(hex(start), hex(end))
        for line in sites.strip().splitlines():
            addr, text = line.split(' ', 1)
            pc = int(addr, 16)
            size, op, args = insns[pc]
            check(f'{op} {args}' == text, f'changed instruction at {pc:#x}')
            if op == 'call':
                image.exact_fde(int(args, 16))
            print(line, body[pc-start:pc-start+size].hex())
            total += 1
    print(total, 'instructions in', len(SITES), 'FDEs')


if __name__ == '__main__':
    main()
