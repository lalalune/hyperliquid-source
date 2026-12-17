0x0 55                   push rbp
0x1 4157                 push r15
0x3 4156                 push r14
0x5 4155                 push r13
0x7 4154                 push r12
0x9 53                   push rbx
0xa 4883ec48             sub rsp, 0x48
0xe 488b5e10             mov rbx, qword ptr [rsi + 0x10]
0x12 4885db               test rbx, rbx
0x15 0f8818010000         js 0x133
0x1b 4989d5               mov r13, rdx
0x1e 48895c2408           mov qword ptr [rsp + 8], rbx
0x23 48897c2410           mov qword ptr [rsp + 0x10], rdi
0x28 742b                 je 0x55
0x2a 4c8b6608             mov r12, qword ptr [rsi + 8]
0x2e 4889df               mov rdi, rbx
0x31 ff1500000000         call qword ptr [rip]
0x37 4885c0               test rax, rax
0x3a 0f8410010000         je 0x150
0x40 48890424             mov qword ptr [rsp], rax
0x44 4889c7               mov rdi, rax
0x47 4c89e6               mov rsi, r12
0x4a 4889da               mov rdx, rbx
0x4d ff1500000000         call qword ptr [rip]
0x53 eb09                 jmp 0x5e
0x55 b801000000           mov eax, 1
0x5a 48890424             mov qword ptr [rsp], rax
0x5e 4d8b7d18             mov r15, qword ptr [r13 + 0x18]
0x62 4d8b7510             mov r14, qword ptr [r13 + 0x10]
0x66 498b6d00             mov rbp, qword ptr [r13]
0x6a 498b5d08             mov rbx, qword ptr [r13 + 8]
0x6e bf34000000           mov edi, 0x34
0x73 ff1500000000         call qword ptr [rip]
0x79 4885c0               test rax, rax
0x7c 0f84bc000000         je 0x13e
0x82 4989c4               mov r12, rax
0x85 480fcd               bswap rbp
0x88 480fcb               bswap rbx
0x8b 490fce               bswap r14
0x8e 490fcf               bswap r15
0x91 418b4530             mov eax, dword ptr [r13 + 0x30]
0x95 4189442410           mov dword ptr [r12 + 0x10], eax
0x9a 410f104520           movups xmm0, xmmword ptr [r13 + 0x20]
0x9f 410f110424           movups xmmword ptr [r12], xmm0
0xa4 4d897c2414           mov qword ptr [r12 + 0x14], r15
0xa9 4d8974241c           mov qword ptr [r12 + 0x1c], r14
0xae 49895c2424           mov qword ptr [r12 + 0x24], rbx
0xb3 49896c242c           mov qword ptr [r12 + 0x2c], rbp
0xb8 488b5c2408           mov rbx, qword ptr [rsp + 8]
0xbd 48895c2418           mov qword ptr [rsp + 0x18], rbx
0xc2 4c8b3c24             mov r15, qword ptr [rsp]
0xc6 4c897c2420           mov qword ptr [rsp + 0x20], r15
0xcb 48895c2428           mov qword ptr [rsp + 0x28], rbx
0xd0 48c744243034000000   mov qword ptr [rsp + 0x30], 0x34
0xd9 4c89642438           mov qword ptr [rsp + 0x38], r12
0xde 48c744244034000000   mov qword ptr [rsp + 0x40], 0x34
0xe7 488d742418           lea rsi, [rsp + 0x18]
0xec ba02000000           mov edx, 2
0xf1 4c8b742410           mov r14, qword ptr [rsp + 0x10]
0xf6 4c89f7               mov rdi, r14
0xf9 e800000000           call 0xfe
0xfe 4885db               test rbx, rbx
0x101 740e                 je 0x111
0x103 4c89ff               mov rdi, r15
0x106 4889de               mov rsi, rbx
0x109 31d2                 xor edx, edx
0x10b ff1500000000         call qword ptr [rip]
0x111 be34000000           mov esi, 0x34
0x116 4c89e7               mov rdi, r12
0x119 31d2                 xor edx, edx
0x11b ff1500000000         call qword ptr [rip]
0x121 4c89f0               mov rax, r14
0x124 4883c448             add rsp, 0x48
0x128 5b                   pop rbx
0x129 415c                 pop r12
0x12b 415d                 pop r13
0x12d 415e                 pop r14
0x12f 415f                 pop r15
0x131 5d                   pop rbp
0x132 c3                   ret 
0x133 31ff                 xor edi, edi
0x135 4889de               mov rsi, rbx
0x138 ff1500000000         call qword ptr [rip]
0x13e bf01000000           mov edi, 1
0x143 be34000000           mov esi, 0x34
0x148 ff1500000000         call qword ptr [rip]
0x14e 0f0b                 ud2 
0x150 bf01000000           mov edi, 1
0x155 4889de               mov rsi, rbx
0x158 ff1500000000         call qword ptr [rip]
0x15e 4989c6               mov r14, rax
0x161 488d7c2418           lea rdi, [rsp + 0x18]
0x166 e800000000           call 0x16b
0x16b 4c89f7               mov rdi, r14
0x16e e800000000           call 0x173
0x173 4989c6               mov r14, rax
0x176 48837c240800         cmp qword ptr [rsp + 8], 0
0x17c 7508                 jne 0x186
0x17e 4c89f7               mov rdi, r14
0x181 e800000000           call 0x186
0x186 488b3c24             mov rdi, qword ptr [rsp]
0x18a 488b742408           mov rsi, qword ptr [rsp + 8]
0x18f 31d2                 xor edx, edx
0x191 ff1500000000         call qword ptr [rip]
0x197 4c89f7               mov rdi, r14
0x19a e800000000           call 0x19f
