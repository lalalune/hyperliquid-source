5823210: 55                     push rbp
5823211: 4157                   push r15
5823213: 4156                   push r14
5823215: 4155                   push r13
5823217: 4154                   push r12
5823219: 53                     push rbx
582321a: 4881ec88000000         sub rsp, 0x88
5823221: 4989cf                 mov r15, rcx
5823224: 4989d4                 mov r12, rdx
5823227: 4989fe                 mov r14, rdi
582322a: 488d442410             lea rax, [rsp + 0x10]
582322f: 48c744241000000000     mov qword ptr [rsp + 0x10], 0
5823238: 48891424               mov qword ptr [rsp], rdx
582323c: 48894c2408             mov qword ptr [rsp + 8], rcx
5823241: 4c8b6e08               mov r13, qword ptr [rsi + 8]
5823245: 488b5e10               mov rbx, qword ptr [rsi + 0x10]
5823249: 488d7c2418             lea rdi, [rsp + 0x18]
582324e: 4889c6                 mov rsi, rax
5823251: 4889da                 mov rdx, rbx
5823254: e837f9ffff             call 0x5822b90
5823259: 488b442418             mov rax, qword ptr [rsp + 0x18]
582325e: 4883f808               cmp rax, 8
5823262: 0f858d000000           jne 0x58232f5
5823268: 4c89642470             mov qword ptr [rsp + 0x70], r12
582326d: 4c897c2478             mov qword ptr [rsp + 0x78], r15
5823272: 4c89742468             mov qword ptr [rsp + 0x68], r14
5823277: 4c69fb78010000         imul r15, rbx, 0x178
582327e: 48899c2480000000       mov qword ptr [rsp + 0x80], rbx
5823286: 4885db                 test rbx, rbx
5823289: 743e                   je 0x58232c9
582328b: 488d6c2418             lea rbp, [rsp + 0x18]
5823290: 4989e4                 mov r12, rsp
5823293: 4c89fb                 mov rbx, r15
5823296: 4d89ee                 mov r14, r13
5823299: 0f1f8000000000         nop dword ptr [rax]
58232a0: 4889ef                 mov rdi, rbp
58232a3: 4c89f6                 mov rsi, r14
58232a6: 4c89e2                 mov rdx, r12
58232a9: e882a9ffff             call 0x581dc30
58232ae: 488b442418             mov rax, qword ptr [rsp + 0x18]
58232b3: 4883f808               cmp rax, 8
58232b7: 7552                   jne 0x582330b
58232b9: 4981c678010000         add r14, 0x178
58232c0: 4881c388feffff         add rbx, -0x178
58232c7: 75d7                   jne 0x58232a0
58232c9: 488b6c2410             mov rbp, qword ptr [rsp + 0x10]
58232ce: 4885ed                 test rbp, rbp
58232d1: 0f8877010000           js 0x582344e
58232d7: 7476                   je 0x582334f
58232d9: 4889ef                 mov rdi, rbp
58232dc: ff159ec1cb00           call qword ptr [rip + 0xcbc19e]
58232e2: 4885c0                 test rax, rax
58232e5: 756d                   jne 0x5823354
58232e7: bf01000000             mov edi, 1
58232ec: 4889ee                 mov rsi, rbp
58232ef: ff15a3c1cb00           call qword ptr [rip + 0xcbc1a3]
58232f5: 488b4c2430             mov rcx, qword ptr [rsp + 0x30]
58232fa: 48894c2450             mov qword ptr [rsp + 0x50], rcx
58232ff: 0f10442420             movups xmm0, xmmword ptr [rsp + 0x20]
5823304: 0f29442440             movaps xmmword ptr [rsp + 0x40], xmm0
5823309: eb19                   jmp 0x5823324
582330b: 488b4c2430             mov rcx, qword ptr [rsp + 0x30]
5823310: 48894c2450             mov qword ptr [rsp + 0x50], rcx
5823315: 0f10442420             movups xmm0, xmmword ptr [rsp + 0x20]
582331a: 0f29442440             movaps xmmword ptr [rsp + 0x40], xmm0
582331f: 4c8b742468             mov r14, qword ptr [rsp + 0x68]
5823324: 498906                 mov qword ptr [r14], rax
5823327: 0f28442440             movaps xmm0, xmmword ptr [rsp + 0x40]
582332c: 410f114608             movups xmmword ptr [r14 + 8], xmm0
5823331: 488b442450             mov rax, qword ptr [rsp + 0x50]
5823336: 49894618               mov qword ptr [r14 + 0x18], rax
582333a: 4c89f0                 mov rax, r14
582333d: 4881c488000000         add rsp, 0x88
5823344: 5b                     pop rbx
5823345: 415c                   pop r12
5823347: 415d                   pop r13
5823349: 415e                   pop r14
582334b: 415f                   pop r15
582334d: 5d                     pop rbp
582334e: c3                     ret
582334f: b801000000             mov eax, 1
5823354: 488d4c2428             lea rcx, [rsp + 0x28]
5823359: 48896c2428             mov qword ptr [rsp + 0x28], rbp
582335e: 4889cd                 mov rbp, rcx
5823361: 4889442430             mov qword ptr [rsp + 0x30], rax
5823366: 48c744243800000000     mov qword ptr [rsp + 0x38], 0
582336f: 488b442470             mov rax, qword ptr [rsp + 0x70]
5823374: 4889442418             mov qword ptr [rsp + 0x18], rax
5823379: 488b442478             mov rax, qword ptr [rsp + 0x78]
582337e: 4889442420             mov qword ptr [rsp + 0x20], rax
5823383: 488d7c2440             lea rdi, [rsp + 0x40]
5823388: 4889ce                 mov rsi, rcx
582338b: 488b9c2480000000       mov rbx, qword ptr [rsp + 0x80]
5823393: 4889da                 mov rdx, rbx
5823396: e875f5ffff             call 0x5822910
582339b: 488b442440             mov rax, qword ptr [rsp + 0x40]
58233a0: 4883f808               cmp rax, 8
58233a4: 4c8b742468             mov r14, qword ptr [rsp + 0x68]
58233a9: 755b                   jne 0x5823406
58233ab: 4885db                 test rbx, rbx
58233ae: 7439                   je 0x58233e9
58233b0: 488d5c2440             lea rbx, [rsp + 0x40]
58233b5: 4c8d642418             lea r12, [rsp + 0x18]
58233ba: 660f1f440000           nop word ptr [rax + rax]
58233c0: 4889df                 mov rdi, rbx
58233c3: 4c89ee                 mov rsi, r13
58233c6: 4c89e2                 mov rdx, r12
58233c9: e8929fffff             call 0x581d360
58233ce: 488b442440             mov rax, qword ptr [rsp + 0x40]
58233d3: 4883f808               cmp rax, 8
58233d7: 752d                   jne 0x5823406
58233d9: 4981c578010000         add r13, 0x178
58233e0: 4981c788feffff         add r15, -0x178
58233e7: 75d7                   jne 0x58233c0
58233e9: 488b4510               mov rax, qword ptr [rbp + 0x10]
58233ed: 49894618               mov qword ptr [r14 + 0x18], rax
58233f1: 0f104500               movups xmm0, xmmword ptr [rbp]
58233f5: 410f114608             movups xmmword ptr [r14 + 8], xmm0
58233fa: 49c70608000000         mov qword ptr [r14], 8
5823401: e934ffffff             jmp 0x582333a
5823406: 488b4c2458             mov rcx, qword ptr [rsp + 0x58]
582340b: 48894c2410             mov qword ptr [rsp + 0x10], rcx
5823410: 0f10442448             movups xmm0, xmmword ptr [rsp + 0x48]
5823415: 0f290424               movaps xmmword ptr [rsp], xmm0
5823419: 498906                 mov qword ptr [r14], rax
582341c: 488b442410             mov rax, qword ptr [rsp + 0x10]
5823421: 49894618               mov qword ptr [r14 + 0x18], rax
5823425: 0f280424               movaps xmm0, xmmword ptr [rsp]
5823429: 410f114608             movups xmmword ptr [r14 + 8], xmm0
582342e: 488b742428             mov rsi, qword ptr [rsp + 0x28]
5823433: 4885f6                 test rsi, rsi
5823436: 0f84fefeffff           je 0x582333a
582343c: 488b7c2430             mov rdi, qword ptr [rsp + 0x30]
5823441: 31d2                   xor edx, edx
5823443: ff1557c0cb00           call qword ptr [rip + 0xcbc057]
5823449: e9ecfeffff             jmp 0x582333a
582344e: 31ff                   xor edi, edi
5823450: 4889ee                 mov rsi, rbp
5823453: ff153fc0cb00           call qword ptr [rip + 0xcbc03f]
5823459: eb00                   jmp 0x582345b
582345b: 4889c3                 mov rbx, rax
582345e: 488b742428             mov rsi, qword ptr [rsp + 0x28]
5823463: 4885f6                 test rsi, rsi
5823466: 740d                   je 0x5823475
5823468: 488b7c2430             mov rdi, qword ptr [rsp + 0x30]
582346d: 31d2                   xor edx, edx
582346f: ff152bc0cb00           call qword ptr [rip + 0xcbc02b]
5823475: 4889df                 mov rdi, rbx
5823478: e8d3d5bc00             call 0x63f0a50
