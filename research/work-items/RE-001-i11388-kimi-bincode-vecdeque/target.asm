## target/main 0x24e8860..0x24e8a78
0x024e8860: 55                       push     rbp
0x024e8861: 4157                     push     r15
0x024e8863: 4156                     push     r14
0x024e8865: 4155                     push     r13
0x024e8867: 4154                     push     r12
0x024e8869: 53                       push     rbx
0x024e886a: 4881eca8000000           sub      rsp, 0xa8
0x024e8871: 4989f4                   mov      r12, rsi
0x024e8874: 4889fb                   mov      rbx, rdi
0x024e8877: 4c8b6e18                 mov      r13, qword ptr [rsi + 0x18]
0x024e887b: 4989d6                   mov      r14, rdx
0x024e887e: 488d7210                 lea      rsi, [rdx + 0x10]
0x024e8882: 488d7c2460               lea      rdi, [rsp + 0x60]
0x024e8887: 31d2                     xor      edx, edx
0x024e8889: 4c89e9                   mov      rcx, r13
0x024e888c: e84fd84400               call     0x29360e0
0x024e8891: 837c246008               cmp      dword ptr [rsp + 0x60], 8
0x024e8896: 753b                     jne      0x24e88d3
0x024e8898: 4d85ed                   test     r13, r13
0x024e889b: 48895c2408               mov      qword ptr [rsp + 8], rbx
0x024e88a0: 7447                     je       0x24e88e9
0x024e88a2: 498b1424                 mov      rdx, qword ptr [r12]
0x024e88a6: 498b4c2410               mov      rcx, qword ptr [r12 + 0x10]
0x024e88ab: 31c0                     xor      eax, eax
0x024e88ad: 4839d1                   cmp      rcx, rdx
0x024e88b0: 480f43c2                 cmovae   rax, rdx
0x024e88b4: 4829c1                   sub      rcx, rax
0x024e88b7: 4889d0                   mov      rax, rdx
0x024e88ba: 4829c8                   sub      rax, rcx
0x024e88bd: 4c89ee                   mov      rsi, r13
0x024e88c0: 4829c6                   sub      rsi, rax
0x024e88c3: 4d8d4610                 lea      r8, [r14 + 0x10]
0x024e88c7: 772a                     ja       0x24e88f3
0x024e88c9: 4901cd                   add      r13, rcx
0x024e88cc: 31f6                     xor      esi, esi
0x024e88ce: 4c89ea                   mov      rdx, r13
0x024e88d1: eb20                     jmp      0x24e88f3
0x024e88d3: 0f10442460               movups   xmm0, xmmword ptr [rsp + 0x60]
0x024e88d8: 0f104c2470               movups   xmm1, xmmword ptr [rsp + 0x70]
0x024e88dd: 0f114b10                 movups   xmmword ptr [rbx + 0x10], xmm1
0x024e88e1: 0f1103                   movups   xmmword ptr [rbx], xmm0
0x024e88e4: e95f010000               jmp      0x24e8a48
0x024e88e9: 31c9                     xor      ecx, ecx
0x024e88eb: 31d2                     xor      edx, edx
0x024e88ed: 31f6                     xor      esi, esi
0x024e88ef: 4d8d4610                 lea      r8, [r14 + 0x10]
0x024e88f3: 498b442408               mov      rax, qword ptr [r12 + 8]
0x024e88f8: 4c8d3c49                 lea      r15, [rcx + rcx*2]
0x024e88fc: 49c1e705                 shl      r15, 5
0x024e8900: 4901c7                   add      r15, rax
0x024e8903: 488d0c52                 lea      rcx, [rdx + rdx*2]
0x024e8907: 48c1e105                 shl      rcx, 5
0x024e890b: 4801c1                   add      rcx, rax
0x024e890e: 48894c2418               mov      qword ptr [rsp + 0x18], rcx
0x024e8913: 488d0c76                 lea      rcx, [rsi + rsi*2]
0x024e8917: 48c1e105                 shl      rcx, 5
0x024e891b: 4801c1                   add      rcx, rax
0x024e891e: 48894c2410               mov      qword ptr [rsp + 0x10], rcx
0x024e8923: 488d8c2480000000         lea      rcx, [rsp + 0x80]
0x024e892b: 4c8d642440               lea      r12, [rsp + 0x40]
0x024e8930: 4d89f5                   mov      r13, r14
0x024e8933: 4c3b7c2418               cmp      r15, qword ptr [rsp + 0x18]
0x024e8938: 7416                     je       0x24e8950
0x024e893a: 660f1f440000             nop      word ptr [rax + rax]
0x024e8940: 4c89fb                   mov      rbx, r15
0x024e8943: 4989c7                   mov      r15, rax
0x024e8946: eb23                     jmp      0x24e896b
0x024e8948: 0f1f840000000000         nop      dword ptr [rax + rax]
0x024e8950: 4889c3                   mov      rbx, rax
0x024e8953: 488b6c2410               mov      rbp, qword ptr [rsp + 0x10]
0x024e8958: 4839e8                   cmp      rax, rbp
0x024e895b: 48896c2418               mov      qword ptr [rsp + 0x18], rbp
0x024e8960: 4c897c2410               mov      qword ptr [rsp + 0x10], r15
0x024e8965: 0f84f2000000             je       0x24e8a5d
0x024e896b: 498b00                   mov      rax, qword ptr [r8]
0x024e896e: 4883f8ec                 cmp      rax, -0x14
0x024e8972: 0f83f3000000             jae      0x24e8a6b
0x024e8978: 4883c014                 add      rax, 0x14
0x024e897c: 49894510                 mov      qword ptr [r13 + 0x10], rax
0x024e8980: 488d4358                 lea      rax, [rbx + 0x58]
0x024e8984: 0f104338                 movups   xmm0, xmmword ptr [rbx + 0x38]
0x024e8988: 0f104b48                 movups   xmm1, xmmword ptr [rbx + 0x48]
0x024e898c: 0f114910                 movups   xmmword ptr [rcx + 0x10], xmm1
0x024e8990: 0f1101                   movups   xmmword ptr [rcx], xmm0
0x024e8993: 0f104318                 movups   xmm0, xmmword ptr [rbx + 0x18]
0x024e8997: 0f104b28                 movups   xmm1, xmmword ptr [rbx + 0x28]
0x024e899b: 0f294c2470               movaps   xmmword ptr [rsp + 0x70], xmm1
0x024e89a0: 0f29442460               movaps   xmmword ptr [rsp + 0x60], xmm0
0x024e89a5: 48898424a0000000         mov      qword ptr [rsp + 0xa0], rax
0x024e89ad: 4c89e7                   mov      rdi, r12
0x024e89b0: 488d742460               lea      rsi, [rsp + 0x60]
0x024e89b5: 4c89ea                   mov      rdx, r13
0x024e89b8: 4889cd                   mov      rbp, rcx
0x024e89bb: e890f62900               call     0x2788050
0x024e89c0: 488b442440               mov      rax, qword ptr [rsp + 0x40]
0x024e89c5: 4883f808                 cmp      rax, 8
0x024e89c9: 754f                     jne      0x24e8a1a
0x024e89cb: 4d89e6                   mov      r14, r12
0x024e89ce: 4c89e7                   mov      rdi, r12
0x024e89d1: 4889ee                   mov      rsi, rbp
0x024e89d4: 4c89ea                   mov      rdx, r13
0x024e89d7: e874f62900               call     0x2788050
0x024e89dc: 488b442440               mov      rax, qword ptr [rsp + 0x40]
0x024e89e1: 4883f808                 cmp      rax, 8
0x024e89e5: 7533                     jne      0x24e8a1a
0x024e89e7: 4d8d4510                 lea      r8, [r13 + 0x10]
0x024e89eb: 498b00                   mov      rax, qword ptr [r8]
0x024e89ee: 4883f8ff                 cmp      rax, -1
0x024e89f2: 7477                     je       0x24e8a6b
0x024e89f4: 4889e9                   mov      rcx, rbp
0x024e89f7: 48ffc0                   inc      rax
0x024e89fa: 498900                   mov      qword ptr [r8], rax
0x024e89fd: 4883c360                 add      rbx, 0x60
0x024e8a01: 4c89f8                   mov      rax, r15
0x024e8a04: 4989df                   mov      r15, rbx
0x024e8a07: 4d89f4                   mov      r12, r14
0x024e8a0a: 4c3b7c2418               cmp      r15, qword ptr [rsp + 0x18]
0x024e8a0f: 0f852bffffff             jne      0x24e8940
0x024e8a15: e936ffffff               jmp      0x24e8950
0x024e8a1a: 488b4c2458               mov      rcx, qword ptr [rsp + 0x58]
0x024e8a1f: 48894c2430               mov      qword ptr [rsp + 0x30], rcx
0x024e8a24: 0f10442448               movups   xmm0, xmmword ptr [rsp + 0x48]
0x024e8a29: 0f29442420               movaps   xmmword ptr [rsp + 0x20], xmm0
0x024e8a2e: 488b5c2408               mov      rbx, qword ptr [rsp + 8]
0x024e8a33: 488903                   mov      qword ptr [rbx], rax
0x024e8a36: 0f28442420               movaps   xmm0, xmmword ptr [rsp + 0x20]
0x024e8a3b: 0f114308                 movups   xmmword ptr [rbx + 8], xmm0
0x024e8a3f: 488b442430               mov      rax, qword ptr [rsp + 0x30]
0x024e8a44: 48894318                 mov      qword ptr [rbx + 0x18], rax
0x024e8a48: 4889d8                   mov      rax, rbx
0x024e8a4b: 4881c4a8000000           add      rsp, 0xa8
0x024e8a52: 5b                       pop      rbx
0x024e8a53: 415c                     pop      r12
0x024e8a55: 415d                     pop      r13
0x024e8a57: 415e                     pop      r14
0x024e8a59: 415f                     pop      r15
0x024e8a5b: 5d                       pop      rbp
0x024e8a5c: c3                       ret
0x024e8a5d: 488b5c2408               mov      rbx, qword ptr [rsp + 8]
0x024e8a62: 48c70308000000           mov      qword ptr [rbx], 8
0x024e8a69: ebdd                     jmp      0x24e8a48
0x024e8a6b: 488d3d162cf503           lea      rdi, [rip + 0x3f52c16]
0x024e8a72: ff15a86aff03             call     qword ptr [rip + 0x3ff6aa8]

## target/array 0x2788050..0x27880e7
0x02788050: 4157                     push     r15
0x02788052: 4156                     push     r14
0x02788054: 53                       push     rbx
0x02788055: 4883ec20                 sub      rsp, 0x20
0x02788059: 4989d6                   mov      r14, rdx
0x0278805c: 4989f7                   mov      r15, rsi
0x0278805f: 4889fb                   mov      rbx, rdi
0x02788062: 4983c610                 add      r14, 0x10
0x02788066: 488b0e                   mov      rcx, qword ptr [rsi]
0x02788069: 4889e7                   mov      rdi, rsp
0x0278806c: 4c89f6                   mov      rsi, r14
0x0278806f: 31d2                     xor      edx, edx
0x02788071: e86ae01a00               call     0x29360e0
0x02788076: 833c2408                 cmp      dword ptr [rsp], 8
0x0278807a: 754e                     jne      0x27880ca
0x0278807c: 498b4f08                 mov      rcx, qword ptr [r15 + 8]
0x02788080: 4889e7                   mov      rdi, rsp
0x02788083: 4c89f6                   mov      rsi, r14
0x02788086: 31d2                     xor      edx, edx
0x02788088: e853e01a00               call     0x29360e0
0x0278808d: 833c2408                 cmp      dword ptr [rsp], 8
0x02788091: 7537                     jne      0x27880ca
0x02788093: 498b4f10                 mov      rcx, qword ptr [r15 + 0x10]
0x02788097: 4889e7                   mov      rdi, rsp
0x0278809a: 4c89f6                   mov      rsi, r14
0x0278809d: 31d2                     xor      edx, edx
0x0278809f: e83ce01a00               call     0x29360e0
0x027880a4: 833c2408                 cmp      dword ptr [rsp], 8
0x027880a8: 7520                     jne      0x27880ca
0x027880aa: 498b4f18                 mov      rcx, qword ptr [r15 + 0x18]
0x027880ae: 4889e7                   mov      rdi, rsp
0x027880b1: 4c89f6                   mov      rsi, r14
0x027880b4: 31d2                     xor      edx, edx
0x027880b6: e825e01a00               call     0x29360e0
0x027880bb: 833c2408                 cmp      dword ptr [rsp], 8
0x027880bf: 7509                     jne      0x27880ca
0x027880c1: 48c70308000000           mov      qword ptr [rbx], 8
0x027880c8: eb10                     jmp      0x27880da
0x027880ca: 0f100424                 movups   xmm0, xmmword ptr [rsp]
0x027880ce: 0f104c2410               movups   xmm1, xmmword ptr [rsp + 0x10]
0x027880d3: 0f114b10                 movups   xmmword ptr [rbx + 0x10], xmm1
0x027880d7: 0f1103                   movups   xmmword ptr [rbx], xmm0
0x027880da: 4889d8                   mov      rax, rbx
0x027880dd: 4883c420                 add      rsp, 0x20
0x027880e1: 5b                       pop      rbx
0x027880e2: 415e                     pop      r14
0x027880e4: 415f                     pop      r15
0x027880e6: c3                       ret

## target/varint 0x29360e0..0x293617b
0x029360e0: 50                       push     rax
0x029360e1: 4881f9fb000000           cmp      rcx, 0xfb
0x029360e8: 730e                     jae      0x29360f8
0x029360ea: 488b06                   mov      rax, qword ptr [rsi]
0x029360ed: 4883f8ff                 cmp      rax, -1
0x029360f1: 747b                     je       0x293616e
0x029360f3: 48ffc0                   inc      rax
0x029360f6: eb67                     jmp      0x293615f
0x029360f8: 4881f900000100           cmp      rcx, 0x10000
0x029360ff: 731e                     jae      0x293611f
0x02936101: 488b0e                   mov      rcx, qword ptr [rsi]
0x02936104: 4883f9ff                 cmp      rcx, -1
0x02936108: 7464                     je       0x293616e
0x0293610a: 488d4101                 lea      rax, [rcx + 1]
0x0293610e: 488906                   mov      qword ptr [rsi], rax
0x02936111: 488d4103                 lea      rax, [rcx + 3]
0x02936115: 84d2                     test     dl, dl
0x02936117: 4883f9fd                 cmp      rcx, -3
0x0293611b: 7242                     jb       0x293615f
0x0293611d: eb4f                     jmp      0x293616e
0x0293611f: 48c1e920                 shr      rcx, 0x20
0x02936123: 751e                     jne      0x2936143
0x02936125: 488b0e                   mov      rcx, qword ptr [rsi]
0x02936128: 4883f9ff                 cmp      rcx, -1
0x0293612c: 7440                     je       0x293616e
0x0293612e: 488d4101                 lea      rax, [rcx + 1]
0x02936132: 488906                   mov      qword ptr [rsi], rax
0x02936135: 488d4105                 lea      rax, [rcx + 5]
0x02936139: 84d2                     test     dl, dl
0x0293613b: 4883f9fb                 cmp      rcx, -5
0x0293613f: 721e                     jb       0x293615f
0x02936141: eb2b                     jmp      0x293616e
0x02936143: 488b0e                   mov      rcx, qword ptr [rsi]
0x02936146: 4883f9ff                 cmp      rcx, -1
0x0293614a: 7422                     je       0x293616e
0x0293614c: 488d4101                 lea      rax, [rcx + 1]
0x02936150: 488906                   mov      qword ptr [rsi], rax
0x02936153: 488d4109                 lea      rax, [rcx + 9]
0x02936157: 84d2                     test     dl, dl
0x02936159: 4883f9f7                 cmp      rcx, -9
0x0293615d: 730f                     jae      0x293616e
0x0293615f: 488906                   mov      qword ptr [rsi], rax
0x02936162: 48c70708000000           mov      qword ptr [rdi], 8
0x02936169: 4889f8                   mov      rax, rdi
0x0293616c: 59                       pop      rcx
0x0293616d: c3                       ret
0x0293616e: 488d3d63aab003           lea      rdi, [rip + 0x3b0aa63]
0x02936175: ff15a593ba03             call     qword ptr [rip + 0x3ba93a5]
