0x1d6caf1 448d47a5                 lea r8d, [rdi - 0x5b]
0x1d6caf5 4183f820                 cmp r8d, 0x20
0x1d6caf9 0f87b9000000             ja 0x1d6cbb8
0x1d6caff 488d35ba2186fe           lea rsi, [rip - 0x179de46]
0x1d6cb06 4e630486                 movsxd r8, dword ptr [rsi + r8*4]
0x1d6cb0a 4901f0                   add r8, rsi
0x1d6cb0d 41ffe0                   jmp r8
0x1d6cb41 488d7c2438               lea rdi, [rsp + 0x38]
0x1d6cb46 4c89f6                   mov rsi, r14
0x1d6cb49 ba01000000               mov edx, 1
0x1d6cb4e e8bd4b4700               call 0x21e1710
0x1d6cb78 0f10442438               movups xmm0, xmmword ptr [rsp + 0x38]
0x1d6cb7d 0f104c2448               movups xmm1, xmmword ptr [rsp + 0x48]
0x1d6cb82 0f290424                 movaps xmmword ptr [rsp], xmm0
0x1d6cb86 0f294c2410               movaps xmmword ptr [rsp + 0x10], xmm1
0x1d6cb8b 4889442420               mov qword ptr [rsp + 0x20], rax
0x1d6cb90 803c2416                 cmp byte ptr [rsp], 0x16
0x1d6cb94 0f853d030000             jne 0x1d6ced7
0x1d6cbdd 31d2                     xor edx, edx
0x1d6cbdf e89c970000               call 0x1d76380
0x1d6cbe4 488b0c24                 mov rcx, qword ptr [rsp]
0x1d6cbe8 4883f903                 cmp rcx, 3
0x1d6cbec 743e                     je 0x1d6cc2c
0x1d6cbee 4c8b7c2408               mov r15, qword ptr [rsp + 8]
0x1d6cbf3 c1e103                   shl ecx, 3
0x1d6cbf6 41bc0a040800             mov r12d, 0x8040a
0x1d6cbfc 41d3ec                   shr r12d, cl
0x1d6cbff e937010000               jmp 0x1d6cd3b
0x1d6cc04 4080c7d0                 add dil, 0xd0
0x1d6cc08 4080ff0a                 cmp dil, 0xa
0x1d6cc0c 0f83ff030000             jae 0x1d6d011
0x1d6cc12 4889e7                   mov rdi, rsp
0x1d6cc15 4c89f6                   mov rsi, r14
0x1d6cc18 ba01000000               mov edx, 1
0x1d6cc1d e85e970000               call 0x1d76380
0x1d6cc22 488b0c24                 mov rcx, qword ptr [rsp]
0x1d6cc26 4883f903                 cmp rcx, 3
0x1d6cc2a 75c2                     jne 0x1d6cbee
0x1d6ced7 4885ed                   test rbp, rbp
0x1d6ceda 753c                     jne 0x1d6cf18
0x1d6cedc 440fb6642438             movzx r12d, byte ptr [rsp + 0x38]
0x1d6cee2 0fb6442439               movzx eax, byte ptr [rsp + 0x39]
0x1d6cee7 8b4c243a                 mov ecx, dword ptr [rsp + 0x3a]
0x1d6ceeb 894c2430                 mov dword ptr [rsp + 0x30], ecx
0x1d6ceef 0fb74c243e               movzx ecx, word ptr [rsp + 0x3e]
0x1d6cef4 66894c2434               mov word ptr [rsp + 0x34], cx
0x1d6cef9 4c8b7c2440               mov r15, qword ptr [rsp + 0x40]
0x1d6cefe 4c8b6c2448               mov r13, qword ptr [rsp + 0x48]
0x1d6cf03 488b742450               mov rsi, qword ptr [rsp + 0x50]
0x1d6cf08 4180fc16                 cmp r12b, 0x16
0x1d6cf0c 757b                     jne 0x1d6cf89
0x1d6cf0e e914010000               jmp 0x1d6d027
0x1d6cf70 4c8b7c2460               mov r15, qword ptr [rsp + 0x60]
0x1d6cf75 4c8b6c2468               mov r13, qword ptr [rsp + 0x68]
0x1d6cf7a 488b742470               mov rsi, qword ptr [rsp + 0x70]
0x1d6cf7f 4180fc16                 cmp r12b, 0x16
0x1d6cf83 0f849e000000             je 0x1d6d027
0x1d6cf89 448823                   mov byte ptr [rbx], r12b
0x1d6cf8c 884301                   mov byte ptr [rbx + 1], al
0x1d6cf8f 8b442430                 mov eax, dword ptr [rsp + 0x30]
0x1d6cf93 894302                   mov dword ptr [rbx + 2], eax
0x1d6cf96 0fb7442434               movzx eax, word ptr [rsp + 0x34]
0x1d6cf9b 66894306                 mov word ptr [rbx + 6], ax
0x1d6cf9f 4c897b08                 mov qword ptr [rbx + 8], r15
0x1d75ec3 83f82e                   cmp eax, 0x2e
0x1d75ec6 0f849d000000             je 0x1d75f69
0x1d75ecc 83f845                   cmp eax, 0x45
0x1d75ecf 7405                     je 0x1d75ed6
0x1d75ed1 83f865                   cmp eax, 0x65
0x1d75ed4 752f                     jne 0x1d75f05
0x1d75f05 be01000000               mov esi, 1
0x1d75f0a 84d2                     test dl, dl
0x1d75f0c 7408                     je 0x1d75f16
0x1d75f0e 4889c8                   mov rax, rcx
0x1d75f11 e951020000               jmp 0x1d76167
0x1d75f16 4889c8                   mov rax, rcx
0x1d75f19 48f7d8                   neg rax
0x1d75f1c 0f88e6000000             js 0x1d76008
0x1d76008 be02000000               mov esi, 2
0x1d7600d e955010000               jmp 0x1d76167
0x1d76160 488b442408               mov rax, qword ptr [rsp + 8]
0x1d76165 31f6                     xor esi, esi
0x1d76167 488937                   mov qword ptr [rdi], rsi
0x1d7616a 48894708                 mov qword ptr [rdi + 8], rax
0x1d763a9 80f930                   cmp cl, 0x30
0x1d763ac 7536                     jne 0x1d763e4
0x1d763ae 4d39d0                   cmp r8, r10
0x1d763b1 0f83db000000             jae 0x1d76492
0x1d763b7 420fb60407               movzx eax, byte ptr [rdi + r8]
0x1d763bc 04d0                     add al, 0xd0
0x1d763be 3c0a                     cmp al, 0xa
0x1d763c0 0f83cc000000             jae 0x1d76492
0x1d763c6 48c74424080d000000       mov qword ptr [rsp + 8], 0xd
0x1d76455 4c39c1                   cmp rcx, r8
0x1d76458 76c6                     jbe 0x1d76420
0x1d7645a 4c39d1                   cmp rcx, r10
0x1d7645d 7506                     jne 0x1d76465
0x1d7645f 4180fb05                 cmp r11b, 5
0x1d76463 76bb                     jbe 0x1d76420
0x1d76465 0fb6d2                   movzx edx, dl
0x1d76468 488d7c2408               lea rdi, [rsp + 8]
0x1d7646d ff15cdae7604             call qword ptr [rip + 0x476aecd]
0x1d76473 807c240800               cmp byte ptr [rsp + 8], 0
0x1d76478 745b                     je 0x1d764d5
0x1d764d5 f20f10442410             movsd xmm0, qword ptr [rsp + 0x10]
0x1d764db f20f114308               movsd qword ptr [rbx + 8], xmm0
0x1d764e0 31c0                     xor eax, eax
0x1d764e2 488903                   mov qword ptr [rbx], rax
0x1fb0b0a 0fb608                   movzx ecx, byte ptr [rax]
0x1fb0b0d ffc9                     dec ecx
0x1fb0b0f 83f907                   cmp ecx, 7
0x1fb0b12 0f87aa000000             ja 0x1fb0bc2
0x1fb0b18 488d15c58062fe           lea rdx, [rip - 0x19d7f3b]
0x1fb0b1f 48630c8a                 movsxd rcx, dword ptr [rdx + rcx*4]
0x1fb0b23 4801d1                   add rcx, rdx
0x1fb0b26 ffe1                     jmp rcx
0x1fb0b45 488b4008                 mov rax, qword ptr [rax + 8]
0x1fb0b49 eb0a                     jmp 0x1fb0b55
0x1fb0b4b 488b4008                 mov rax, qword ptr [rax + 8]
0x1fb0b4f eb26                     jmp 0x1fb0b77
0x1fb0b51 0fb74002                 movzx eax, word ptr [rax + 2]
0x1fb0b55 483dff000000             cmp rax, 0xff
0x1fb0b5b 7622                     jbe 0x1fb0b7f
0x1fb0b77 483d00010000             cmp rax, 0x100
0x1fb0b7d 7314                     jae 0x1fb0b93
0x1fb0b7f c6470101                 mov byte ptr [rdi + 1], 1
0x1fb0b83 884702                   mov byte ptr [rdi + 2], al
0x1fb0b86 31c0                     xor eax, eax
0x1fb0b88 8807                     mov byte ptr [rdi], al
0x1fb0b8a 4889f8                   mov rax, rdi
0x1fb0b8d 4883c420                 add rsp, 0x20
0x1fb0b91 5b                       pop rbx
0x1fb0b92 c3                       ret
0x21cf92b 0fb606                   movzx eax, byte ptr [rsi]
0x21cf92e 488d0d7f4c41fe           lea rcx, [rip - 0x1beb381]
0x21cf935 48630481                 movsxd rax, dword ptr [rcx + rax*4]
0x21cf939 4801c8                   add rax, rcx
0x21cf93c ffe0                     jmp rax
0x21cf963 488b4610                 mov rax, qword ptr [rsi + 0x10]
0x21cf967 488b4e18                 mov rcx, qword ptr [rsi + 0x18]
0x21cf96b 48c1e105                 shl rcx, 5
0x21cf96f 4801c1                   add rcx, rax
0x21cf972 4889442410               mov qword ptr [rsp + 0x10], rax
0x21cf977 48894c2418               mov qword ptr [rsp + 0x18], rcx
0x21cf97c 48c744242000000000       mov qword ptr [rsp + 0x20], 0
0x21cf985 488d742410               lea rsi, [rsp + 0x10]
0x21cf98a 4889df                   mov rdi, rbx
0x21cf98d e81e3c4c00               call 0x26935b0
0x21cf992 803b00                   cmp byte ptr [rbx], 0
0x21cf995 7514                     jne 0x21cf9ab
0x21cf997 488b7c2418               mov rdi, qword ptr [rsp + 0x18]
0x21cf99c 482b7c2410               sub rdi, qword ptr [rsp + 0x10]
0x21cf9a1 0f8521020000             jne 0x21cfbc8
0x21cf9a7 31c0                     xor eax, eax
0x21cf9a9 8803                     mov byte ptr [rbx], al
0x21cfb28 488b4608                 mov rax, qword ptr [rsi + 8]
0x21cfb2c eb2f                     jmp 0x21cfb5d
0x21cfb77 f20f104608               movsd xmm0, qword ptr [rsi + 8]
0x21cfb7c f20f11442418             movsd qword ptr [rsp + 0x18], xmm0
0x21cfb82 c644241003               mov byte ptr [rsp + 0x10], 3
0x21cfb87 eb0e                     jmp 0x21cfb97
0x21cfb89 488b4608                 mov rax, qword ptr [rsi + 8]
0x21cfb8d 4889442418               mov qword ptr [rsp + 0x18], rax
0x21cfe1c 0fb606                   movzx eax, byte ptr [rsi]
0x21cfe1f 488d0d3e4841fe           lea rcx, [rip - 0x1beb7c2]
0x21cfe26 48630481                 movsxd rax, dword ptr [rcx + rax*4]
0x21cfe2a 4801c8                   add rax, rcx
0x21cfe2d ffe0                     jmp rax
0x21cfe2f 0fb64601                 movzx eax, byte ptr [rsi + 1]
0x21cfe33 e99f000000               jmp 0x21cfed7
0x21cfe6e 488b4608                 mov rax, qword ptr [rsi + 8]
0x21cfe72 eb63                     jmp 0x21cfed7
0x21cfed7 0f57c0                   xorps xmm0, xmm0
0x21cfeda 0f114310                 movups xmmword ptr [rbx + 0x10], xmm0
0x21cfede 48c7432000000000         mov qword ptr [rbx + 0x20], 0
0x21cfee6 48894308                 mov qword ptr [rbx + 8], rax
0x21cfeea 48c70300000000           mov qword ptr [rbx], 0
0x21cfef1 e991010000               jmp 0x21d0087
0x21d0008 f20f104608               movsd xmm0, qword ptr [rsi + 8]
0x21d000d eb16                     jmp 0x21d0025
0x21d000f c644241007               mov byte ptr [rsp + 0x10], 7
0x21d0014 eb4f                     jmp 0x21d0065
0x21d0044 4889442418               mov qword ptr [rsp + 0x18], rax
0x21d0049 c644241002               mov byte ptr [rsp + 0x10], 2
0x21d0065 488d15bc0e2704           lea rdx, [rip + 0x4270ebc]
0x21d006c 488d7c2410               lea rdi, [rsp + 0x10]
0x21d0071 488d74240b               lea rsi, [rsp + 0xb]
0x21d0076 ff1584083104             call qword ptr [rip + 0x4310884]
0x21d007c 48894308                 mov qword ptr [rbx + 8], rax
0x21d0080 48c70301000000           mov qword ptr [rbx], 1
0x21d0087 4889d8                   mov rax, rbx
0x21d008a 4883c450                 add rsp, 0x50
0x21d008e 5b                       pop rbx
0x21d008f 415e                     pop r14
0x21d0091 415f                     pop r15
0x21d0093 c3                       ret
0x21e17b4 488b742448               mov rsi, qword ptr [rsp + 0x48]
0x21e17b9 4c89f7                   mov rdi, r14
0x21e17bc e8afb2b8ff               call 0x1d6ca70
0x21e17c1 0fb6442420               movzx eax, byte ptr [rsp + 0x20]
0x21e17c6 3c16                     cmp al, 0x16
0x21e17c8 7441                     je 0x21e180b
0x21e1864 488b442418               mov rax, qword ptr [rsp + 0x18]
0x21e1869 4889442437               mov qword ptr [rsp + 0x37], rax
0x21e186e 0f10442408               movups xmm0, xmmword ptr [rsp + 8]
0x21e1873 0f11442427               movups xmmword ptr [rsp + 0x27], xmm0
0x21e1878 488b5c2440               mov rbx, qword ptr [rsp + 0x40]
0x21e187d c60314                   mov byte ptr [rbx], 0x14
0x21e1880 0f10442420               movups xmm0, xmmword ptr [rsp + 0x20]
0x21e1885 488b44242f               mov rax, qword ptr [rsp + 0x2f]
0x21e188a 488b4c2437               mov rcx, qword ptr [rsp + 0x37]
0x21e188f 0f114301                 movups xmmword ptr [rbx + 1], xmm0
0x21e1893 48894310                 mov qword ptr [rbx + 0x10], rax
0x21e1897 48894b18                 mov qword ptr [rbx + 0x18], rcx
0x2666d27 4889fb                   mov rbx, rdi
0x2666d2a 4889e7                   mov rdi, rsp
0x2666d2d e83e5d70ff               call 0x1d6ca70
0x2666d32 0fb60424                 movzx eax, byte ptr [rsp]
0x2666d36 3c16                     cmp al, 0x16
0x2666d38 7511                     jne 0x2666d4b
0x2666d3a 488b442408               mov rax, qword ptr [rsp + 8]
0x2666d3f 48894308                 mov qword ptr [rbx + 8], rax
0x2666d73 4889e7                   mov rdi, rsp
0x2666d76 488d742428               lea rsi, [rsp + 0x28]
0x2666d7b e8a08bb6ff               call 0x21cf920
0x2666d80 803c2401                 cmp byte ptr [rsp], 1
0x2666d84 752a                     jne 0x2666db0
0x2666df1 4889e7                   mov rdi, rsp
0x2666df4 488d742428               lea rsi, [rsp + 0x28]
0x2666df9 e81290b6ff               call 0x21cfe10
0x2666dfe 4c8b742408               mov r14, qword ptr [rsp + 8]
0x2666e03 833c2401                 cmp dword ptr [rsp], 1
0x2666e07 7525                     jne 0x2666e2e
0x26935e0 4c89e7                   mov rdi, r12
0x26935e3 4c89f6                   mov rsi, r14
0x26935e6 e8f5d491ff               call 0x1fb0ae0
0x26935eb 803c2400                 cmp byte ptr [rsp], 0
0x26935ef 7566                     jne 0x2693657
0x26935f1 807c240101               cmp byte ptr [rsp + 1], 1
0x26935f6 0f85a6000000             jne 0x26936a2
0x26935fc 0fb6442402               movzx eax, byte ptr [rsp + 2]
0x2693601 4288443c10               mov byte ptr [rsp + r15 + 0x10], al
0x2693606 49ffc7                   inc r15
0x2693609 4983ff20                 cmp r15, 0x20
0x269360d 75d1                     jne 0x26935e0
0x269360f 4889e7                   mov rdi, rsp
0x2693612 4c89f6                   mov rsi, r14
0x2693615 e8c6d491ff               call 0x1fb0ae0
0x269361a 0fb60424                 movzx eax, byte ptr [rsp]
0x269361e 84c0                     test al, al
0x2693620 7507                     jne 0x2693629
0x2693622 807c240100               cmp byte ptr [rsp + 1], 0
0x2693627 757e                     jne 0x26936a7
0x2693629 84c0                     test al, al
0x269362b 7451                     je 0x269367e
0x269367e 0f28442410               movaps xmm0, xmmword ptr [rsp + 0x10]
0x2693683 0f284c2420               movaps xmm1, xmmword ptr [rsp + 0x20]
0x2693688 0f114b11                 movups xmmword ptr [rbx + 0x11], xmm1
0x269368c 0f114301                 movups xmmword ptr [rbx + 1], xmm0
0x2693690 c60300                   mov byte ptr [rbx], 0
