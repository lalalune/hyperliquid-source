0x2c32960 55                       push rbp
0x2c32961 4157                     push r15
0x2c32963 4156                     push r14
0x2c32965 4155                     push r13
0x2c32967 4154                     push r12
0x2c32969 53                       push rbx
0x2c3296a 4881ece8000000           sub rsp, 0xe8
0x2c32971 4889d3                   mov rbx, rdx
0x2c32974 4989ff                   mov r15, rdi
0x2c32977 400fb6c6                 movzx eax, sil
0x2c3297b 488d0df67d9dfd           lea rcx, [rip - 0x262820a]
0x2c32982 48630481                 movsxd rax, dword ptr [rcx + rax*4]
0x2c32986 4801c8                   add rax, rcx
0x2c32989 ffe0                     jmp rax
0x2c32cb4 4183bf8000000001         cmp dword ptr [r15 + 0x80], 1
0x2c32cbc 0f8543010000             jne 0x2c32e05
0x2c32cc2 4d8ba788000000           mov r12, qword ptr [r15 + 0x88]
0x2c32cc9 498dbf880d0000           lea rdi, [r15 + 0xd88]
0x2c32cd0 8b4310                   mov eax, dword ptr [rbx + 0x10]
0x2c32cd3 89442430                 mov dword ptr [rsp + 0x30], eax
0x2c32cd7 660f1003                 movupd xmm0, xmmword ptr [rbx]
0x2c32cdb 660f29442420             movapd xmmword ptr [rsp + 0x20], xmm0
0x2c32ce1 488d742420               lea rsi, [rsp + 0x20]
0x2c32ce6 ba01000000               mov edx, 1
0x2c32ceb ff155f4e8b03             call qword ptr [rip + 0x38b4e5f]
0x2c32cf1 31db                     xor ebx, ebx
0x2c32cf3 a801                     test al, 1
0x2c32cf5 480f45da                 cmovne rbx, rdx
0x2c32cf9 4d85e4                   test r12, r12
0x2c32cfc 0f8442010000             je 0x2c32e44
0x2c32d02 498dbf80000000           lea rdi, [r15 + 0x80]
0x2c32d09 498d97d83a0000           lea rdx, [r15 + 0x3ad8]
0x2c32d10 4c89e6                   mov rsi, r12
0x2c32d13 ff15b74b8b03             call qword ptr [rip + 0x38b4bb7]
0x2c32d19 4885c0                   test rax, rax
0x2c32d1c 0f84e3000000             je 0x2c32e05
0x2c32d22 4d8d8790000000           lea r8, [r15 + 0x90]
0x2c32d29 4531f6                   xor r14d, r14d
0x2c32d2c 4889df                   mov rdi, rbx
0x2c32d2f 4c89e6                   mov rsi, r12
0x2c32d32 4889c2                   mov rdx, rax
0x2c32d35 31c9                     xor ecx, ecx
0x2c32d37 ff157b448b03             call qword ptr [rip + 0x38b447b]
0x2c32d3d a801                     test al, 1
0x2c32d3f 4c0f45f2                 cmovne r14, rdx
0x2c32d43 4983fc01                 cmp r12, 1
0x2c32d47 0f85a4030000             jne 0x2c330f1
0x2c32d4d 4d85f6                   test r14, r14
0x2c32d50 0f8986030000             jns 0x2c330dc
0x2c32d56 488d3d9dbe9dfd           lea rdi, [rip - 0x2624163]
0x2c32d5d 488d0df4af8103           lea rcx, [rip + 0x381aff4]
0x2c32d64 4c8d0555a98103           lea r8, [rip + 0x381a955]
0x2c32d6b 488d542417               lea rdx, [rsp + 0x17]
0x2c32d70 be2b000000               mov esi, 0x2b
0x2c32d75 ff1525c98a03             call qword ptr [rip + 0x38ac925]
0x2c32e05 4531f6                   xor r14d, r14d
0x2c32e08 e9cf020000               jmp 0x2c330dc
0x2c32e44 48c1eb02                 shr rbx, 2
0x2c32e48 48b9c3f5285c8fc2f528     movabs rcx, 0x28f5c28f5c28f5c3
0x2c32e52 4889d8                   mov rax, rbx
0x2c32e55 48f7e1                   mul rcx
0x2c32e58 4989d6                   mov r14, rdx
0x2c32e5b 49c1ee02                 shr r14, 2
0x2c32e5f e978020000               jmp 0x2c330dc
0x2c330dc 4c89f0                   mov rax, r14
0x2c330df 4881c4e8000000           add rsp, 0xe8
0x2c330e6 5b                       pop rbx
0x2c330e7 415c                     pop r12
0x2c330e9 415d                     pop r13
0x2c330eb 415e                     pop r14
0x2c330ed 415f                     pop r15
0x2c330ef 5d                       pop rbp
0x2c330f0 c3                       ret
0x2c330f1 4d3ba7b8000000           cmp r12, qword ptr [r15 + 0xb8]
0x2c330f8 733e                     jae 0x2c33138
0x2c330fa 498b87b0000000           mov rax, qword ptr [r15 + 0xb0]
0x2c33101 4969cc58010000           imul rcx, r12, 0x158
0x2c33108 48837c084004             cmp qword ptr [rax + rcx + 0x40], 4
0x2c3310e 7515                     jne 0x2c33125
0x2c33110 4801c8                   add rax, rcx
0x2c33113 488b4038                 mov rax, qword ptr [rax + 0x38]
0x2c33117 8b00                     mov eax, dword ptr [rax]
0x2c33119 3b05f16d82fd             cmp eax, dword ptr [rip - 0x27d920f]
0x2c3311f 0f8428fcffff             je 0x2c32d4d
0x2c33125 48b80000c16ff2862300     movabs rax, 0x2386f26fc10000
0x2c3312f 4939c6                   cmp r14, rax
0x2c33132 4c0f43f0                 cmovae r14, rax
0x2c33136 eba4                     jmp 0x2c330dc
0x2c33138 488d3d99378403           lea rdi, [rip + 0x3843799]
0x2c3313f ff15ebc68a03             call qword ptr [rip + 0x38ac6eb]
