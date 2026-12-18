232b9b0: 4157                     push r15
232b9b2: 4156                     push r14
232b9b4: 53                       push rbx
232b9b5: 4883ec50                 sub rsp, 0x50
232b9b9: 4989ce                   mov r14, rcx
232b9bc: 4989d7                   mov r15, rdx
232b9bf: 4889fb                   mov rbx, rdi
232b9c2: 4889742428               mov qword ptr [rsp + 0x28], rsi
232b9c7: bf03000000               mov edi, 3
232b9cc: ff15ae3a1b04             call qword ptr [rip + 0x41b3aae]
232b9d2: 4885c0                   test rax, rax
232b9d5: 0f848b000000             je 0x232ba66
232b9db: 48c744241003000000       mov qword ptr [rsp + 0x10], 3
232b9e4: 4889442418               mov qword ptr [rsp + 0x18], rax
232b9e9: 48c744242000000000       mov qword ptr [rsp + 0x20], 0
232b9f2: 4c893c24                 mov qword ptr [rsp], r15
232b9f6: 4c89742408               mov qword ptr [rsp + 8], r14
232b9fb: 488d7c2430               lea rdi, [rsp + 0x30]
232ba00: 488d742428               lea rsi, [rsp + 0x28]
232ba05: 4889e2                   mov rdx, rsp
232ba08: e863c89a00               call 0x2cd8270
232ba0d: 837c243008               cmp dword ptr [rsp + 0x30], 8
232ba12: 751d                     jne 0x232ba31
232ba14: 488d442410               lea rax, [rsp + 0x10]
232ba19: 488b4810                 mov rcx, qword ptr [rax + 0x10]
232ba1d: 48894b18                 mov qword ptr [rbx + 0x18], rcx
232ba21: 0f1000                   movups xmm0, xmmword ptr [rax]
232ba24: 0f114308                 movups xmmword ptr [rbx + 8], xmm0
232ba28: 48c70308000000           mov qword ptr [rbx], 8
232ba2f: eb28                     jmp 0x232ba59
232ba31: 0f10442430               movups xmm0, xmmword ptr [rsp + 0x30]
232ba36: 0f104c2440               movups xmm1, xmmword ptr [rsp + 0x40]
232ba3b: 0f114b10                 movups xmmword ptr [rbx + 0x10], xmm1
232ba3f: 0f1103                   movups xmmword ptr [rbx], xmm0
232ba42: 488b742410               mov rsi, qword ptr [rsp + 0x10]
232ba47: 4885f6                   test rsi, rsi
232ba4a: 740d                     je 0x232ba59
232ba4c: 488b7c2418               mov rdi, qword ptr [rsp + 0x18]
232ba51: 31d2                     xor edx, edx
232ba53: ff15473a1b04             call qword ptr [rip + 0x41b3a47]
232ba59: 4889d8                   mov rax, rbx
232ba5c: 4883c450                 add rsp, 0x50
232ba60: 5b                       pop rbx
232ba61: 415e                     pop r14
232ba63: 415f                     pop r15
232ba65: c3                       ret
232ba66: bf01000000               mov edi, 1
232ba6b: be03000000               mov esi, 3
232ba70: ff15223a1b04             call qword ptr [rip + 0x41b3a22]
232ba76: 4889c3                   mov rbx, rax
232ba79: 488b742410               mov rsi, qword ptr [rsp + 0x10]
232ba7e: 4885f6                   test rsi, rsi
232ba81: 740d                     je 0x232ba90
232ba83: 488b7c2418               mov rdi, qword ptr [rsp + 0x18]
232ba88: 31d2                     xor edx, edx
232ba8a: ff15103a1b04             call qword ptr [rip + 0x41b3a10]
232ba90: 4889df                   mov rdi, rbx
232ba93: e8b84f0c04               call 0x63f0a50
2cd8270: 55                       push rbp
2cd8271: 4157                     push r15
2cd8273: 4156                     push r14
2cd8275: 53                       push rbx
2cd8276: 50                       push rax
2cd8277: 4889f8                   mov rax, rdi
2cd827a: 488b1e                   mov rbx, qword ptr [rsi]
2cd827d: 0fb62b                   movzx ebp, byte ptr [rbx]
2cd8280: 488b7220                 mov rsi, qword ptr [rdx + 0x20]
2cd8284: 48397210                 cmp qword ptr [rdx + 0x10], rsi
2cd8288: 7448                     je 0x2cd82d2
2cd828a: 488b4a18                 mov rcx, qword ptr [rdx + 0x18]
2cd828e: 40882c31                 mov byte ptr [rcx + rsi], bpl
2cd8292: 48ffc6                   inc rsi
2cd8295: 48897220                 mov qword ptr [rdx + 0x20], rsi
2cd8299: 0fb65b01                 movzx ebx, byte ptr [rbx + 1]
2cd829d: 4c8b4a10                 mov r9, qword ptr [rdx + 0x10]
2cd82a1: 4939f1                   cmp r9, rsi
2cd82a4: 7457                     je 0x2cd82fd
2cd82a6: 881c31                   mov byte ptr [rcx + rsi], bl
2cd82a9: 48ffc6                   inc rsi
2cd82ac: 48897220                 mov qword ptr [rdx + 0x20], rsi
2cd82b0: 4939f1                   cmp r9, rsi
2cd82b3: 747e                     je 0x2cd8333
2cd82b5: c6043100                 mov byte ptr [rcx + rsi], 0
2cd82b9: 48ffc6                   inc rsi
2cd82bc: 48897220                 mov qword ptr [rdx + 0x20], rsi
2cd82c0: 48c70008000000           mov qword ptr [rax], 8
2cd82c7: 4883c408                 add rsp, 8
2cd82cb: 5b                       pop rbx
2cd82cc: 415e                     pop r14
2cd82ce: 415f                     pop r15
2cd82d0: 5d                       pop rbp
2cd82d1: c3                       ret
2cd82d2: 488d7a10                 lea rdi, [rdx + 0x10]
2cd82d6: 4989d6                   mov r14, rdx
2cd82d9: ba01000000               mov edx, 1
2cd82de: b901000000               mov ecx, 1
2cd82e3: 41b801000000             mov r8d, 1
2cd82e9: 4989c7                   mov r15, rax
2cd82ec: e85f5d64ff               call 0x231e050
2cd82f1: 4c89f8                   mov rax, r15
2cd82f4: 4c89f2                   mov rdx, r14
2cd82f7: 498b7620                 mov rsi, qword ptr [r14 + 0x20]
2cd82fb: eb8d                     jmp 0x2cd828a
2cd82fd: 488d7a10                 lea rdi, [rdx + 0x10]
2cd8301: 4989d6                   mov r14, rdx
2cd8304: ba01000000               mov edx, 1
2cd8309: b901000000               mov ecx, 1
2cd830e: 41b801000000             mov r8d, 1
2cd8314: 4989c7                   mov r15, rax
2cd8317: e8345d64ff               call 0x231e050
2cd831c: 4c89f8                   mov rax, r15
2cd831f: 4c89f2                   mov rdx, r14
2cd8322: 498b7620                 mov rsi, qword ptr [r14 + 0x20]
2cd8326: 4d8b4e10                 mov r9, qword ptr [r14 + 0x10]
2cd832a: 498b4e18                 mov rcx, qword ptr [r14 + 0x18]
2cd832e: e973ffffff               jmp 0x2cd82a6
2cd8333: 488d7a10                 lea rdi, [rdx + 0x10]
2cd8337: 4889d3                   mov rbx, rdx
2cd833a: ba01000000               mov edx, 1
2cd833f: b901000000               mov ecx, 1
2cd8344: 41b801000000             mov r8d, 1
2cd834a: 4c89ce                   mov rsi, r9
2cd834d: 4989c6                   mov r14, rax
2cd8350: e8fb5c64ff               call 0x231e050
2cd8355: 4c89f0                   mov rax, r14
2cd8358: 4889da                   mov rdx, rbx
2cd835b: 488b4b18                 mov rcx, qword ptr [rbx + 0x18]
2cd835f: 488b7320                 mov rsi, qword ptr [rbx + 0x20]
2cd8363: e94dffffff               jmp 0x2cd82b5
