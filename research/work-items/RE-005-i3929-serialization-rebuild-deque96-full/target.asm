24e8860 55                             push rbp
24e8861 4157                           push r15
24e8863 4156                           push r14
24e8865 4155                           push r13
24e8867 4154                           push r12
24e8869 53                             push rbx
24e886a 4881eca8000000                 sub rsp, 0xa8
24e8871 4989f4                         mov r12, rsi
24e8874 4889fb                         mov rbx, rdi
24e8877 4c8b6e18                       mov r13, qword ptr [rsi + 0x18]
24e887b 4989d6                         mov r14, rdx
24e887e 488d7210                       lea rsi, [rdx + 0x10]
24e8882 488d7c2460                     lea rdi, [rsp + 0x60]
24e8887 31d2                           xor edx, edx
24e8889 4c89e9                         mov rcx, r13
24e888c e84fd84400                     call 0x29360e0
24e8891 837c246008                     cmp dword ptr [rsp + 0x60], 8
24e8896 753b                           jne 0x24e88d3
24e8898 4d85ed                         test r13, r13
24e889b 48895c2408                     mov qword ptr [rsp + 8], rbx
24e88a0 7447                           je 0x24e88e9
24e88a2 498b1424                       mov rdx, qword ptr [r12]
24e88a6 498b4c2410                     mov rcx, qword ptr [r12 + 0x10]
24e88ab 31c0                           xor eax, eax
24e88ad 4839d1                         cmp rcx, rdx
24e88b0 480f43c2                       cmovae rax, rdx
24e88b4 4829c1                         sub rcx, rax
24e88b7 4889d0                         mov rax, rdx
24e88ba 4829c8                         sub rax, rcx
24e88bd 4c89ee                         mov rsi, r13
24e88c0 4829c6                         sub rsi, rax
24e88c3 4d8d4610                       lea r8, [r14 + 0x10]
24e88c7 772a                           ja 0x24e88f3
24e88c9 4901cd                         add r13, rcx
24e88cc 31f6                           xor esi, esi
24e88ce 4c89ea                         mov rdx, r13
24e88d1 eb20                           jmp 0x24e88f3
24e88d3 0f10442460                     movups xmm0, xmmword ptr [rsp + 0x60]
24e88d8 0f104c2470                     movups xmm1, xmmword ptr [rsp + 0x70]
24e88dd 0f114b10                       movups xmmword ptr [rbx + 0x10], xmm1
24e88e1 0f1103                         movups xmmword ptr [rbx], xmm0
24e88e4 e95f010000                     jmp 0x24e8a48
24e88e9 31c9                           xor ecx, ecx
24e88eb 31d2                           xor edx, edx
24e88ed 31f6                           xor esi, esi
24e88ef 4d8d4610                       lea r8, [r14 + 0x10]
24e88f3 498b442408                     mov rax, qword ptr [r12 + 8]
24e88f8 4c8d3c49                       lea r15, [rcx + rcx*2]
24e88fc 49c1e705                       shl r15, 5
24e8900 4901c7                         add r15, rax
24e8903 488d0c52                       lea rcx, [rdx + rdx*2]
24e8907 48c1e105                       shl rcx, 5
24e890b 4801c1                         add rcx, rax
24e890e 48894c2418                     mov qword ptr [rsp + 0x18], rcx
24e8913 488d0c76                       lea rcx, [rsi + rsi*2]
24e8917 48c1e105                       shl rcx, 5
24e891b 4801c1                         add rcx, rax
24e891e 48894c2410                     mov qword ptr [rsp + 0x10], rcx
24e8923 488d8c2480000000               lea rcx, [rsp + 0x80]
24e892b 4c8d642440                     lea r12, [rsp + 0x40]
24e8930 4d89f5                         mov r13, r14
24e8933 4c3b7c2418                     cmp r15, qword ptr [rsp + 0x18]
24e8938 7416                           je 0x24e8950
24e893a 660f1f440000                   nop word ptr [rax + rax]
24e8940 4c89fb                         mov rbx, r15
24e8943 4989c7                         mov r15, rax
24e8946 eb23                           jmp 0x24e896b
24e8948 0f1f840000000000               nop dword ptr [rax + rax]
24e8950 4889c3                         mov rbx, rax
24e8953 488b6c2410                     mov rbp, qword ptr [rsp + 0x10]
24e8958 4839e8                         cmp rax, rbp
24e895b 48896c2418                     mov qword ptr [rsp + 0x18], rbp
24e8960 4c897c2410                     mov qword ptr [rsp + 0x10], r15
24e8965 0f84f2000000                   je 0x24e8a5d
24e896b 498b00                         mov rax, qword ptr [r8]
24e896e 4883f8ec                       cmp rax, -0x14
24e8972 0f83f3000000                   jae 0x24e8a6b
24e8978 4883c014                       add rax, 0x14
24e897c 49894510                       mov qword ptr [r13 + 0x10], rax
24e8980 488d4358                       lea rax, [rbx + 0x58]
24e8984 0f104338                       movups xmm0, xmmword ptr [rbx + 0x38]
24e8988 0f104b48                       movups xmm1, xmmword ptr [rbx + 0x48]
24e898c 0f114910                       movups xmmword ptr [rcx + 0x10], xmm1
24e8990 0f1101                         movups xmmword ptr [rcx], xmm0
24e8993 0f104318                       movups xmm0, xmmword ptr [rbx + 0x18]
24e8997 0f104b28                       movups xmm1, xmmword ptr [rbx + 0x28]
24e899b 0f294c2470                     movaps xmmword ptr [rsp + 0x70], xmm1
24e89a0 0f29442460                     movaps xmmword ptr [rsp + 0x60], xmm0
24e89a5 48898424a0000000               mov qword ptr [rsp + 0xa0], rax
24e89ad 4c89e7                         mov rdi, r12
24e89b0 488d742460                     lea rsi, [rsp + 0x60]
24e89b5 4c89ea                         mov rdx, r13
24e89b8 4889cd                         mov rbp, rcx
24e89bb e890f62900                     call 0x2788050
24e89c0 488b442440                     mov rax, qword ptr [rsp + 0x40]
24e89c5 4883f808                       cmp rax, 8
24e89c9 754f                           jne 0x24e8a1a
24e89cb 4d89e6                         mov r14, r12
24e89ce 4c89e7                         mov rdi, r12
24e89d1 4889ee                         mov rsi, rbp
24e89d4 4c89ea                         mov rdx, r13
24e89d7 e874f62900                     call 0x2788050
24e89dc 488b442440                     mov rax, qword ptr [rsp + 0x40]
24e89e1 4883f808                       cmp rax, 8
24e89e5 7533                           jne 0x24e8a1a
24e89e7 4d8d4510                       lea r8, [r13 + 0x10]
24e89eb 498b00                         mov rax, qword ptr [r8]
24e89ee 4883f8ff                       cmp rax, -1
24e89f2 7477                           je 0x24e8a6b
24e89f4 4889e9                         mov rcx, rbp
24e89f7 48ffc0                         inc rax
24e89fa 498900                         mov qword ptr [r8], rax
24e89fd 4883c360                       add rbx, 0x60
24e8a01 4c89f8                         mov rax, r15
24e8a04 4989df                         mov r15, rbx
24e8a07 4d89f4                         mov r12, r14
24e8a0a 4c3b7c2418                     cmp r15, qword ptr [rsp + 0x18]
24e8a0f 0f852bffffff                   jne 0x24e8940
24e8a15 e936ffffff                     jmp 0x24e8950
24e8a1a 488b4c2458                     mov rcx, qword ptr [rsp + 0x58]
24e8a1f 48894c2430                     mov qword ptr [rsp + 0x30], rcx
24e8a24 0f10442448                     movups xmm0, xmmword ptr [rsp + 0x48]
24e8a29 0f29442420                     movaps xmmword ptr [rsp + 0x20], xmm0
24e8a2e 488b5c2408                     mov rbx, qword ptr [rsp + 8]
24e8a33 488903                         mov qword ptr [rbx], rax
24e8a36 0f28442420                     movaps xmm0, xmmword ptr [rsp + 0x20]
24e8a3b 0f114308                       movups xmmword ptr [rbx + 8], xmm0
24e8a3f 488b442430                     mov rax, qword ptr [rsp + 0x30]
24e8a44 48894318                       mov qword ptr [rbx + 0x18], rax
24e8a48 4889d8                         mov rax, rbx
24e8a4b 4881c4a8000000                 add rsp, 0xa8
24e8a52 5b                             pop rbx
24e8a53 415c                           pop r12
24e8a55 415d                           pop r13
24e8a57 415e                           pop r14
24e8a59 415f                           pop r15
24e8a5b 5d                             pop rbp
24e8a5c c3                             ret
24e8a5d 488b5c2408                     mov rbx, qword ptr [rsp + 8]
24e8a62 48c70308000000                 mov qword ptr [rbx], 8
24e8a69 ebdd                           jmp 0x24e8a48
24e8a6b 488d3d162cf503                 lea rdi, [rip + 0x3f52c16]
24e8a72 ff15a86aff03                   call qword ptr [rip + 0x3ff6aa8]
