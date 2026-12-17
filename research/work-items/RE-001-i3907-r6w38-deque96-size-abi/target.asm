24e8860: 55                     push rbp
24e8861: 4157                   push r15
24e8863: 4156                   push r14
24e8865: 4155                   push r13
24e8867: 4154                   push r12
24e8869: 53                     push rbx
24e886a: 4881eca8000000         sub rsp, 0xa8
24e8871: 4989f4                 mov r12, rsi
24e8874: 4889fb                 mov rbx, rdi
24e8877: 4c8b6e18               mov r13, qword ptr [rsi + 0x18]
24e887b: 4989d6                 mov r14, rdx
24e887e: 488d7210               lea rsi, [rdx + 0x10]
24e8882: 488d7c2460             lea rdi, [rsp + 0x60]
24e8887: 31d2                   xor edx, edx
24e8889: 4c89e9                 mov rcx, r13
24e888c: e84fd84400             call 0x29360e0
24e8891: 837c246008             cmp dword ptr [rsp + 0x60], 8
24e8896: 753b                   jne 0x24e88d3
24e8898: 4d85ed                 test r13, r13
24e889b: 48895c2408             mov qword ptr [rsp + 8], rbx
24e88a0: 7447                   je 0x24e88e9
24e88a2: 498b1424               mov rdx, qword ptr [r12]
24e88a6: 498b4c2410             mov rcx, qword ptr [r12 + 0x10]
24e88ab: 31c0                   xor eax, eax
24e88ad: 4839d1                 cmp rcx, rdx
24e88b0: 480f43c2               cmovae rax, rdx
24e88b4: 4829c1                 sub rcx, rax
24e88b7: 4889d0                 mov rax, rdx
24e88ba: 4829c8                 sub rax, rcx
24e88bd: 4c89ee                 mov rsi, r13
24e88c0: 4829c6                 sub rsi, rax
24e88c3: 4d8d4610               lea r8, [r14 + 0x10]
24e88c7: 772a                   ja 0x24e88f3
24e88c9: 4901cd                 add r13, rcx
24e88cc: 31f6                   xor esi, esi
24e88ce: 4c89ea                 mov rdx, r13
24e88d1: eb20                   jmp 0x24e88f3
24e88d3: 0f10442460             movups xmm0, xmmword ptr [rsp + 0x60]
24e88d8: 0f104c2470             movups xmm1, xmmword ptr [rsp + 0x70]
24e88dd: 0f114b10               movups xmmword ptr [rbx + 0x10], xmm1
24e88e1: 0f1103                 movups xmmword ptr [rbx], xmm0
24e88e4: e95f010000             jmp 0x24e8a48
24e88e9: 31c9                   xor ecx, ecx
24e88eb: 31d2                   xor edx, edx
24e88ed: 31f6                   xor esi, esi
24e88ef: 4d8d4610               lea r8, [r14 + 0x10]
24e88f3: 498b442408             mov rax, qword ptr [r12 + 8]
24e88f8: 4c8d3c49               lea r15, [rcx + rcx*2]
24e88fc: 49c1e705               shl r15, 5
24e8900: 4901c7                 add r15, rax
24e8903: 488d0c52               lea rcx, [rdx + rdx*2]
24e8907: 48c1e105               shl rcx, 5
24e890b: 4801c1                 add rcx, rax
24e890e: 48894c2418             mov qword ptr [rsp + 0x18], rcx
24e8913: 488d0c76               lea rcx, [rsi + rsi*2]
24e8917: 48c1e105               shl rcx, 5
24e891b: 4801c1                 add rcx, rax
24e891e: 48894c2410             mov qword ptr [rsp + 0x10], rcx
24e8923: 488d8c2480000000       lea rcx, [rsp + 0x80]
24e892b: 4c8d642440             lea r12, [rsp + 0x40]
24e8930: 4d89f5                 mov r13, r14
24e8933: 4c3b7c2418             cmp r15, qword ptr [rsp + 0x18]
24e8938: 7416                   je 0x24e8950
24e893a: 660f1f440000           nop word ptr [rax + rax]
24e8940: 4c89fb                 mov rbx, r15
24e8943: 4989c7                 mov r15, rax
24e8946: eb23                   jmp 0x24e896b
24e8948: 0f1f840000000000       nop dword ptr [rax + rax]
24e8950: 4889c3                 mov rbx, rax
24e8953: 488b6c2410             mov rbp, qword ptr [rsp + 0x10]
24e8958: 4839e8                 cmp rax, rbp
24e895b: 48896c2418             mov qword ptr [rsp + 0x18], rbp
24e8960: 4c897c2410             mov qword ptr [rsp + 0x10], r15
24e8965: 0f84f2000000           je 0x24e8a5d
24e896b: 498b00                 mov rax, qword ptr [r8]
24e896e: 4883f8ec               cmp rax, -0x14
24e8972: 0f83f3000000           jae 0x24e8a6b
24e8978: 4883c014               add rax, 0x14
24e897c: 49894510               mov qword ptr [r13 + 0x10], rax
24e8980: 488d4358               lea rax, [rbx + 0x58]
24e8984: 0f104338               movups xmm0, xmmword ptr [rbx + 0x38]
24e8988: 0f104b48               movups xmm1, xmmword ptr [rbx + 0x48]
24e898c: 0f114910               movups xmmword ptr [rcx + 0x10], xmm1
24e8990: 0f1101                 movups xmmword ptr [rcx], xmm0
24e8993: 0f104318               movups xmm0, xmmword ptr [rbx + 0x18]
24e8997: 0f104b28               movups xmm1, xmmword ptr [rbx + 0x28]
24e899b: 0f294c2470             movaps xmmword ptr [rsp + 0x70], xmm1
24e89a0: 0f29442460             movaps xmmword ptr [rsp + 0x60], xmm0
24e89a5: 48898424a0000000       mov qword ptr [rsp + 0xa0], rax
24e89ad: 4c89e7                 mov rdi, r12
24e89b0: 488d742460             lea rsi, [rsp + 0x60]
24e89b5: 4c89ea                 mov rdx, r13
24e89b8: 4889cd                 mov rbp, rcx
24e89bb: e890f62900             call 0x2788050
24e89c0: 488b442440             mov rax, qword ptr [rsp + 0x40]
24e89c5: 4883f808               cmp rax, 8
24e89c9: 754f                   jne 0x24e8a1a
24e89cb: 4d89e6                 mov r14, r12
24e89ce: 4c89e7                 mov rdi, r12
24e89d1: 4889ee                 mov rsi, rbp
24e89d4: 4c89ea                 mov rdx, r13
24e89d7: e874f62900             call 0x2788050
24e89dc: 488b442440             mov rax, qword ptr [rsp + 0x40]
24e89e1: 4883f808               cmp rax, 8
24e89e5: 7533                   jne 0x24e8a1a
24e89e7: 4d8d4510               lea r8, [r13 + 0x10]
24e89eb: 498b00                 mov rax, qword ptr [r8]
24e89ee: 4883f8ff               cmp rax, -1
24e89f2: 7477                   je 0x24e8a6b
24e89f4: 4889e9                 mov rcx, rbp
24e89f7: 48ffc0                 inc rax
24e89fa: 498900                 mov qword ptr [r8], rax
24e89fd: 4883c360               add rbx, 0x60
24e8a01: 4c89f8                 mov rax, r15
24e8a04: 4989df                 mov r15, rbx
24e8a07: 4d89f4                 mov r12, r14
24e8a0a: 4c3b7c2418             cmp r15, qword ptr [rsp + 0x18]
24e8a0f: 0f852bffffff           jne 0x24e8940
24e8a15: e936ffffff             jmp 0x24e8950
24e8a1a: 488b4c2458             mov rcx, qword ptr [rsp + 0x58]
24e8a1f: 48894c2430             mov qword ptr [rsp + 0x30], rcx
24e8a24: 0f10442448             movups xmm0, xmmword ptr [rsp + 0x48]
24e8a29: 0f29442420             movaps xmmword ptr [rsp + 0x20], xmm0
24e8a2e: 488b5c2408             mov rbx, qword ptr [rsp + 8]
24e8a33: 488903                 mov qword ptr [rbx], rax
24e8a36: 0f28442420             movaps xmm0, xmmword ptr [rsp + 0x20]
24e8a3b: 0f114308               movups xmmword ptr [rbx + 8], xmm0
24e8a3f: 488b442430             mov rax, qword ptr [rsp + 0x30]
24e8a44: 48894318               mov qword ptr [rbx + 0x18], rax
24e8a48: 4889d8                 mov rax, rbx
24e8a4b: 4881c4a8000000         add rsp, 0xa8
24e8a52: 5b                     pop rbx
24e8a53: 415c                   pop r12
24e8a55: 415d                   pop r13
24e8a57: 415e                   pop r14
24e8a59: 415f                   pop r15
24e8a5b: 5d                     pop rbp
24e8a5c: c3                     ret
24e8a5d: 488b5c2408             mov rbx, qword ptr [rsp + 8]
24e8a62: 48c70308000000         mov qword ptr [rbx], 8
24e8a69: ebdd                   jmp 0x24e8a48
24e8a6b: 488d3d162cf503         lea rdi, [rip + 0x3f52c16]
24e8a72: ff15a86aff03           call qword ptr [rip + 0x3ff6aa8]
2788050: 4157                   push r15
2788052: 4156                   push r14
2788054: 53                     push rbx
2788055: 4883ec20               sub rsp, 0x20
2788059: 4989d6                 mov r14, rdx
278805c: 4989f7                 mov r15, rsi
278805f: 4889fb                 mov rbx, rdi
2788062: 4983c610               add r14, 0x10
2788066: 488b0e                 mov rcx, qword ptr [rsi]
2788069: 4889e7                 mov rdi, rsp
278806c: 4c89f6                 mov rsi, r14
278806f: 31d2                   xor edx, edx
2788071: e86ae01a00             call 0x29360e0
2788076: 833c2408               cmp dword ptr [rsp], 8
278807a: 754e                   jne 0x27880ca
278807c: 498b4f08               mov rcx, qword ptr [r15 + 8]
2788080: 4889e7                 mov rdi, rsp
2788083: 4c89f6                 mov rsi, r14
2788086: 31d2                   xor edx, edx
2788088: e853e01a00             call 0x29360e0
278808d: 833c2408               cmp dword ptr [rsp], 8
2788091: 7537                   jne 0x27880ca
2788093: 498b4f10               mov rcx, qword ptr [r15 + 0x10]
2788097: 4889e7                 mov rdi, rsp
278809a: 4c89f6                 mov rsi, r14
278809d: 31d2                   xor edx, edx
278809f: e83ce01a00             call 0x29360e0
27880a4: 833c2408               cmp dword ptr [rsp], 8
27880a8: 7520                   jne 0x27880ca
27880aa: 498b4f18               mov rcx, qword ptr [r15 + 0x18]
27880ae: 4889e7                 mov rdi, rsp
27880b1: 4c89f6                 mov rsi, r14
27880b4: 31d2                   xor edx, edx
27880b6: e825e01a00             call 0x29360e0
27880bb: 833c2408               cmp dword ptr [rsp], 8
27880bf: 7509                   jne 0x27880ca
27880c1: 48c70308000000         mov qword ptr [rbx], 8
27880c8: eb10                   jmp 0x27880da
27880ca: 0f100424               movups xmm0, xmmword ptr [rsp]
27880ce: 0f104c2410             movups xmm1, xmmword ptr [rsp + 0x10]
27880d3: 0f114b10               movups xmmword ptr [rbx + 0x10], xmm1
27880d7: 0f1103                 movups xmmword ptr [rbx], xmm0
27880da: 4889d8                 mov rax, rbx
27880dd: 4883c420               add rsp, 0x20
27880e1: 5b                     pop rbx
27880e2: 415e                   pop r14
27880e4: 415f                   pop r15
27880e6: c3                     ret
29360e0: 50                     push rax
29360e1: 4881f9fb000000         cmp rcx, 0xfb
29360e8: 730e                   jae 0x29360f8
29360ea: 488b06                 mov rax, qword ptr [rsi]
29360ed: 4883f8ff               cmp rax, -1
29360f1: 747b                   je 0x293616e
29360f3: 48ffc0                 inc rax
29360f6: eb67                   jmp 0x293615f
29360f8: 4881f900000100         cmp rcx, 0x10000
29360ff: 731e                   jae 0x293611f
2936101: 488b0e                 mov rcx, qword ptr [rsi]
2936104: 4883f9ff               cmp rcx, -1
2936108: 7464                   je 0x293616e
293610a: 488d4101               lea rax, [rcx + 1]
293610e: 488906                 mov qword ptr [rsi], rax
2936111: 488d4103               lea rax, [rcx + 3]
2936115: 84d2                   test dl, dl
2936117: 4883f9fd               cmp rcx, -3
293611b: 7242                   jb 0x293615f
293611d: eb4f                   jmp 0x293616e
293611f: 48c1e920               shr rcx, 0x20
2936123: 751e                   jne 0x2936143
2936125: 488b0e                 mov rcx, qword ptr [rsi]
2936128: 4883f9ff               cmp rcx, -1
293612c: 7440                   je 0x293616e
293612e: 488d4101               lea rax, [rcx + 1]
2936132: 488906                 mov qword ptr [rsi], rax
2936135: 488d4105               lea rax, [rcx + 5]
2936139: 84d2                   test dl, dl
293613b: 4883f9fb               cmp rcx, -5
293613f: 721e                   jb 0x293615f
2936141: eb2b                   jmp 0x293616e
2936143: 488b0e                 mov rcx, qword ptr [rsi]
2936146: 4883f9ff               cmp rcx, -1
293614a: 7422                   je 0x293616e
293614c: 488d4101               lea rax, [rcx + 1]
2936150: 488906                 mov qword ptr [rsi], rax
2936153: 488d4109               lea rax, [rcx + 9]
2936157: 84d2                   test dl, dl
2936159: 4883f9f7               cmp rcx, -9
293615d: 730f                   jae 0x293616e
293615f: 488906                 mov qword ptr [rsi], rax
2936162: 48c70708000000         mov qword ptr [rdi], 8
2936169: 4889f8                 mov rax, rdi
293616c: 59                     pop rcx
293616d: c3                     ret
293616e: 488d3d63aab003         lea rdi, [rip + 0x3b0aa63]
2936175: ff15a593ba03           call qword ptr [rip + 0x3ba93a5]
2702730: 4157                   push r15
2702732: 4156                   push r14
2702734: 53                     push rbx
2702735: 4883ec20               sub rsp, 0x20
2702739: 488b4210               mov rax, qword ptr [rdx + 0x10]
270273d: 4883f8e0               cmp rax, -0x20
2702741: 0f83a9000000           jae 0x27027f0
2702747: 4989d6                 mov r14, rdx
270274a: 4989f7                 mov r15, rsi
270274d: 4889fb                 mov rbx, rdi
2702750: 4883c020               add rax, 0x20
2702754: 48894210               mov qword ptr [rdx + 0x10], rax
2702758: 31c0                   xor eax, eax
270275a: 483b06                 cmp rax, qword ptr [rsi]
270275d: 7117                   jno 0x2702776
270275f: 498d7708               lea rsi, [r15 + 8]
2702763: 4889e7                 mov rdi, rsp
2702766: 4c89f2                 mov rdx, r14
2702769: e89234d5ff             call 0x2455c00
270276e: 833c2408               cmp dword ptr [rsp], 8
2702772: 7416                   je 0x270278a
2702774: eb3c                   jmp 0x27027b2
2702776: 4889e7                 mov rdi, rsp
2702779: 4c89fe                 mov rsi, r15
270277c: 4c89f2                 mov rdx, r14
270277f: e81c5bdeff             call 0x24e82a0
2702784: 833c2408               cmp dword ptr [rsp], 8
2702788: 7528                   jne 0x27027b2
270278a: 48b80000000000000080   movabs rax, 0x8000000000000000
2702794: 49394720               cmp qword ptr [r15 + 0x20], rax
2702798: 752a                   jne 0x27027c4
270279a: 4983c728               add r15, 0x28
270279e: 4889e7                 mov rdi, rsp
27027a1: 4c89fe                 mov rsi, r15
27027a4: 4c89f2                 mov rdx, r14
27027a7: e8c430d5ff             call 0x2455870
27027ac: 833c2408               cmp dword ptr [rsp], 8
27027b0: 742a                   je 0x27027dc
27027b2: 0f100424               movups xmm0, xmmword ptr [rsp]
27027b6: 0f104c2410             movups xmm1, xmmword ptr [rsp + 0x10]
27027bb: 0f114b10               movups xmmword ptr [rbx + 0x10], xmm1
27027bf: 0f1103                 movups xmmword ptr [rbx], xmm0
27027c2: eb1f                   jmp 0x27027e3
27027c4: 4983c720               add r15, 0x20
27027c8: 4889e7                 mov rdi, rsp
27027cb: 4c89fe                 mov rsi, r15
27027ce: 4c89f2                 mov rdx, r14
27027d1: e88a60deff             call 0x24e8860
27027d6: 833c2408               cmp dword ptr [rsp], 8
27027da: 75d6                   jne 0x27027b2
27027dc: 48c70308000000         mov qword ptr [rbx], 8
27027e3: 4889d8                 mov rax, rbx
27027e6: 4883c420               add rsp, 0x20
27027ea: 5b                     pop rbx
27027eb: 415e                   pop r14
27027ed: 415f                   pop r15
27027ef: c3                     ret
27027f0: 488d3d918ed303         lea rdi, [rip + 0x3d38e91]
27027f7: ff1523cddd03           call qword ptr [rip + 0x3ddcd23]
