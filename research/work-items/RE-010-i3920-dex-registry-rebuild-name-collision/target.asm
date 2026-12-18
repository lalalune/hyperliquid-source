446a8e0: 55                   push rbp
446a8e1: 4157                 push r15
446a8e3: 4156                 push r14
446a8e5: 4155                 push r13
446a8e7: 4154                 push r12
446a8e9: 53                   push rbx
446a8ea: 4881ecf8000000       sub rsp, 0xf8
446a8f1: 4989cf               mov r15, rcx
446a8f4: 4989d4               mov r12, rdx
446a8f7: 4889f3               mov rbx, rsi
446a8fa: 4989fe               mov r14, rdi
446a8fd: 48893c24             mov qword ptr [rsp], rdi
446a901: 4889742408           mov qword ptr [rsp + 8], rsi
446a906: 488d3d83f7fefb       lea rdi, [rip - 0x401087d]
446a90d: be04000000           mov esi, 4
446a912: 4c89f2               mov rdx, r14
446a915: 4889d9               mov rcx, rbx
446a918: e8932cf6ff           call 0x43cd5b0
446a91d: 84c0                 test al, al
446a91f: 0f857b010000         jne 0x446aaa0
446a925: 488d7c2410           lea rdi, [rsp + 0x10]
446a92a: 4c89e6               mov rsi, r12
446a92d: 4c89f2               mov rdx, r14
446a930: 4889d9               mov rcx, rbx
446a933: ff152fc10702         call qword ptr [rip + 0x207c12f]
446a939: 66817c2410a201       cmp word ptr [rsp + 0x10], 0x1a2
446a940: 0f845a010000         je 0x446aaa0
446a946: 0f28442410           movaps xmm0, xmmword ptr [rsp + 0x10]
446a94b: 0f284c2420           movaps xmm1, xmmword ptr [rsp + 0x20]
446a950: 0f28542430           movaps xmm2, xmmword ptr [rsp + 0x30]
446a955: 0f285c2440           movaps xmm3, xmmword ptr [rsp + 0x40]
446a95a: 0f29842480000000     movaps xmmword ptr [rsp + 0x80], xmm0
446a962: 0f28442470           movaps xmm0, xmmword ptr [rsp + 0x70]
446a967: 0f298424e0000000     movaps xmmword ptr [rsp + 0xe0], xmm0
446a96f: 0f28442460           movaps xmm0, xmmword ptr [rsp + 0x60]
446a974: 0f298424d0000000     movaps xmmword ptr [rsp + 0xd0], xmm0
446a97c: 0f28442450           movaps xmm0, xmmword ptr [rsp + 0x50]
446a981: 0f298424c0000000     movaps xmmword ptr [rsp + 0xc0], xmm0
446a989: 0f299c24b0000000     movaps xmmword ptr [rsp + 0xb0], xmm3
446a991: 0f299424a0000000     movaps xmmword ptr [rsp + 0xa0], xmm2
446a999: 0f298c2490000000     movaps xmmword ptr [rsp + 0x90], xmm1
446a9a1: 6681bc2480000000a201 cmp word ptr [rsp + 0x80], 0x1a2
446a9ab: 0f84ef000000         je 0x446aaa0
446a9b1: 488dbc2480000000     lea rdi, [rsp + 0x80]
446a9b9: e8525e0700           call 0x44e0810
446a9be: 498b8788010000       mov rax, qword ptr [r15 + 0x188]
446a9c5: 4889c1               mov rcx, rax
446a9c8: 48f7d9               neg rcx
446a9cb: 712d                 jno 0x446a9fa
446a9cd: 498b8790010000       mov rax, qword ptr [r15 + 0x190]
446a9d4: 31c9                 xor ecx, ecx
446a9d6: 4889c6               mov rsi, rax
446a9d9: 4885c0               test rax, rax
446a9dc: 400f95c7             setne dil
446a9e0: 7407                 je 0x446a9e9
446a9e2: 498bb7a0010000       mov rsi, qword ptr [r15 + 0x1a0]
446a9e9: 498b9798010000       mov rdx, qword ptr [r15 + 0x198]
446a9f0: 4088f9               mov cl, dil
446a9f3: 31ff                 xor edi, edi
446a9f5: 4989c8               mov r8, rcx
446a9f8: eb5f                 jmp 0x446aa59
446a9fa: 498b97a0010000       mov rdx, qword ptr [r15 + 0x1a0]
446aa01: 4885d2               test rdx, rdx
446aa04: 742b                 je 0x446aa31
446aa06: 498b8f98010000       mov rcx, qword ptr [r15 + 0x198]
446aa0d: 31f6                 xor esi, esi
446aa0f: 4839c1               cmp rcx, rax
446aa12: 480f43f0             cmovae rsi, rax
446aa16: 4829f1               sub rcx, rsi
446aa19: 4889c7               mov rdi, rax
446aa1c: 4829cf               sub rdi, rcx
446aa1f: 4889d6               mov rsi, rdx
446aa22: 4829fe               sub rsi, rdi
446aa25: 7710                 ja 0x446aa37
446aa27: 4801ca               add rdx, rcx
446aa2a: 31f6                 xor esi, esi
446aa2c: 4889d0               mov rax, rdx
446aa2f: eb06                 jmp 0x446aa37
446aa31: 31c9                 xor ecx, ecx
446aa33: 31c0                 xor eax, eax
446aa35: 31f6                 xor esi, esi
446aa37: 498b9790010000       mov rdx, qword ptr [r15 + 0x190]
446aa3e: 486bf968             imul rdi, rcx, 0x68
446aa42: 4801d7               add rdi, rdx
446aa45: 486bc068             imul rax, rax, 0x68
446aa49: 4801d0               add rax, rdx
446aa4c: 486bce68             imul rcx, rsi, 0x68
446aa50: 4801d1               add rcx, rdx
446aa53: 41b802000000         mov r8d, 2
446aa59: 4c89442410           mov qword ptr [rsp + 0x10], r8
446aa5e: 48897c2418           mov qword ptr [rsp + 0x18], rdi
446aa63: 4889442420           mov qword ptr [rsp + 0x20], rax
446aa68: 4889542428           mov qword ptr [rsp + 0x28], rdx
446aa6d: 48894c2430           mov qword ptr [rsp + 0x30], rcx
446aa72: 48c744243800000000   mov qword ptr [rsp + 0x38], 0
446aa7b: 4889442440           mov qword ptr [rsp + 0x40], rax
446aa80: 4889542448           mov qword ptr [rsp + 0x48], rdx
446aa85: 4889742450           mov qword ptr [rsp + 0x50], rsi
446aa8a: 488d542458           lea rdx, [rsp + 0x58]
446aa8f: 488d7c2410           lea rdi, [rsp + 0x10]
446aa94: 4889e6               mov rsi, rsp
446aa97: e8646f35ff           call 0x37c1a00
446aa9c: 84c0                 test al, al
446aa9e: 7414                 je 0x446aab4
446aaa0: b001                 mov al, 1
446aaa2: 4881c4f8000000       add rsp, 0xf8
446aaa9: 5b                   pop rbx
446aaaa: 415c                 pop r12
446aaac: 415d                 pop r13
446aaae: 415e                 pop r14
446aab0: 415f                 pop r15
446aab2: 5d                   pop rbp
446aab3: c3                   ret
446aab4: 498b8730020000       mov rax, qword ptr [r15 + 0x230]
446aabb: 4885c0               test rax, rax
446aabe: 7445                 je 0x446ab05
446aac0: 4d8bbf28020000       mov r15, qword ptr [r15 + 0x228]
446aac7: 4c6be038             imul r12, rax, 0x38
446aacb: 4531ed               xor r13d, r13d
446aace: 488b2d234f0702       mov rbp, qword ptr [rip + 0x2074f23]
446aad5: eb14                 jmp 0x446aaeb
446aad7: 660f1f840000000000   nop word ptr [rax + rax]
446aae0: 4983c538             add r13, 0x38
446aae4: 31c0                 xor eax, eax
446aae6: 4d39ec               cmp r12, r13
446aae9: 74b7                 je 0x446aaa2
446aaeb: 4b395c2f10           cmp qword ptr [r15 + r13 + 0x10], rbx
446aaf0: 75ee                 jne 0x446aae0
446aaf2: 4b8b7c2f08           mov rdi, qword ptr [r15 + r13 + 8]
446aaf7: 4c89f6               mov rsi, r14
446aafa: 4889da               mov rdx, rbx
446aafd: ffd5                 call rbp
446aaff: 85c0                 test eax, eax
446ab01: 75dd                 jne 0x446aae0
446ab03: eb9b                 jmp 0x446aaa0
446ab05: 31c0                 xor eax, eax
446ab07: eb99                 jmp 0x446aaa2
