3ce6720: 55                       push rbp
3ce6721: 4157                     push r15
3ce6723: 4156                     push r14
3ce6725: 4155                     push r13
3ce6727: 4154                     push r12
3ce6729: 53                       push rbx
3ce672a: 4881ecf8000000           sub rsp, 0xf8
3ce6731: 4889f3                   mov rbx, rsi
3ce6734: 4989fe                   mov r14, rdi
3ce6737: 31c0                     xor eax, eax
3ce6739: 483b06                   cmp rax, qword ptr [rsi]
3ce673c: 7113                     jno 0x3ce6751
3ce673e: 488d7308                 lea rsi, [rbx + 8]
3ce6742: 488d7c241b               lea rdi, [rsp + 0x1b]
3ce6747: e824afc1ff               call 0x3901670
3ce674c: e9f9000000               jmp 0x3ce684a
3ce6751: 4889df                   mov rdi, rbx
3ce6754: 4889d6                   mov rsi, rdx
3ce6757: e8b4228700               call 0x4558a10
3ce675c: 4883f801                 cmp rax, 1
3ce6760: 7509                     jne 0x3ce676b
3ce6762: 41c60600                 mov byte ptr [r14], 0
3ce6766: e98f020000               jmp 0x3ce69fa
3ce676b: 4989d1                   mov r9, rdx
3ce676e: 4c8b6b18                 mov r13, qword ptr [rbx + 0x18]
3ce6772: 4939d5                   cmp r13, rdx
3ce6775: 0f86c9000000             jbe 0x3ce6844
3ce677b: 488b5310                 mov rdx, qword ptr [rbx + 0x10]
3ce677f: 4a8d0c0a                 lea rcx, [rdx + r9]
3ce6783: 488b3b                   mov rdi, qword ptr [rbx]
3ce6786: 488b7308                 mov rsi, qword ptr [rbx + 8]
3ce678a: 31c0                     xor eax, eax
3ce678c: 4839f9                   cmp rcx, rdi
3ce678f: 480f43c7                 cmovae rax, rdi
3ce6793: 4829c1                   sub rcx, rax
3ce6796: 488d0449                 lea rax, [rcx + rcx*2]
3ce679a: 48c1e004                 shl rax, 4
3ce679e: 4c8b3c06                 mov r15, qword ptr [rsi + rax]
3ce67a2: 4c8b640608               mov r12, qword ptr [rsi + rax + 8]
3ce67a7: 0f1044061c               movups xmm0, xmmword ptr [rsi + rax + 0x1c]
3ce67ac: 0f1184249c000000         movups xmmword ptr [rsp + 0x9c], xmm0
3ce67b4: 0f10440610               movups xmm0, xmmword ptr [rsi + rax + 0x10]
3ce67b9: 0f29842490000000         movaps xmmword ptr [rsp + 0x90], xmm0
3ce67c1: 4d89c8                   mov r8, r9
3ce67c4: 49f7d0                   not r8
3ce67c7: 4d01e8                   add r8, r13
3ce67ca: 4d39c8                   cmp r8, r9
3ce67cd: 7318                     jae 0x3ce67e7
3ce67cf: 488d4101                 lea rax, [rcx + 1]
3ce67d3: 31d2                     xor edx, edx
3ce67d5: 4839f8                   cmp rax, rdi
3ce67d8: 480f43d7                 cmovae rdx, rdi
3ce67dc: 48f7da                   neg rdx
3ce67df: 4801ca                   add rdx, rcx
3ce67e2: 48ffc2                   inc rdx
3ce67e5: eb1d                     jmp 0x3ce6804
3ce67e7: 488d4201                 lea rax, [rdx + 1]
3ce67eb: 31c9                     xor ecx, ecx
3ce67ed: 4839f8                   cmp rax, rdi
3ce67f0: 480f43cf                 cmovae rcx, rdi
3ce67f4: 48f7d9                   neg rcx
3ce67f7: 4801d1                   add rcx, rdx
3ce67fa: 48ffc1                   inc rcx
3ce67fd: 48894b10                 mov qword ptr [rbx + 0x10], rcx
3ce6801: 4d89c8                   mov r8, r9
3ce6804: e897028900               call 0x4576aa0
3ce6809: 49ffcd                   dec r13
3ce680c: 4c896b18                 mov qword ptr [rbx + 0x18], r13
3ce6810: 4c89f8                   mov rax, r15
3ce6813: 48f7d8                   neg rax
3ce6816: 702c                     jo 0x3ce6844
3ce6818: 730e                     jae 0x3ce6828
3ce681a: 4c89e7                   mov rdi, r12
3ce681d: 4c89fe                   mov rsi, r15
3ce6820: 31d2                     xor edx, edx
3ce6822: ff15788c7f02             call qword ptr [rip + 0x27f8c78]
3ce6828: 8b8424a8000000           mov eax, dword ptr [rsp + 0xa8]
3ce682f: 8944242c                 mov dword ptr [rsp + 0x2c], eax
3ce6833: 0f10842498000000         movups xmm0, xmmword ptr [rsp + 0x98]
3ce683b: 0f1144241c               movups xmmword ptr [rsp + 0x1c], xmm0
3ce6840: b001                     mov al, 1
3ce6842: eb02                     jmp 0x3ce6846
3ce6844: 31c0                     xor eax, eax
3ce6846: 8844241b                 mov byte ptr [rsp + 0x1b], al
3ce684a: 48b90000000000000080     movabs rcx, 0x8000000000000000
3ce6854: 488b4318                 mov rax, qword ptr [rbx + 0x18]
3ce6858: 48390b                   cmp qword ptr [rbx], rcx
3ce685b: 0f94c1                   sete cl
3ce685e: 4883f820                 cmp rax, 0x20
3ce6862: 0f92c2                   setb dl
3ce6865: 20ca                     and dl, cl
3ce6867: 80fa01                   cmp dl, 1
3ce686a: 0f8578010000             jne 0x3ce69e8
3ce6870: 488b4b08                 mov rcx, qword ptr [rbx + 8]
3ce6874: 488b5310                 mov rdx, qword ptr [rbx + 0x10]
3ce6878: 48c7430800000000         mov qword ptr [rbx + 8], 0
3ce6880: 48c7431800000000         mov qword ptr [rbx + 0x18], 0
3ce6888: 4885c9                   test rcx, rcx
3ce688b: 743f                     je 0x3ce68cc
3ce688d: 48c78424b800000000000000 mov qword ptr [rsp + 0xb8], 0
3ce6899: 48898c24c0000000         mov qword ptr [rsp + 0xc0], rcx
3ce68a1: 48899424c8000000         mov qword ptr [rsp + 0xc8], rdx
3ce68a9: 48c78424d800000000000000 mov qword ptr [rsp + 0xd8], 0
3ce68b5: 48898c24e0000000         mov qword ptr [rsp + 0xe0], rcx
3ce68bd: 48899424e8000000         mov qword ptr [rsp + 0xe8], rdx
3ce68c5: b901000000               mov ecx, 1
3ce68ca: eb04                     jmp 0x3ce68d0
3ce68cc: 31c9                     xor ecx, ecx
3ce68ce: 31c0                     xor eax, eax
3ce68d0: 48898c24b0000000         mov qword ptr [rsp + 0xb0], rcx
3ce68d8: 48898c24d0000000         mov qword ptr [rsp + 0xd0], rcx
3ce68e0: 48898424f0000000         mov qword ptr [rsp + 0xf0], rax
3ce68e8: 488d7c2430               lea rdi, [rsp + 0x30]
3ce68ed: 488db424b0000000         lea rsi, [rsp + 0xb0]
3ce68f5: e8965a0e00               call 0x3dcc390
3ce68fa: 488b442438               mov rax, qword ptr [rsp + 0x38]
3ce68ff: 4889442408               mov qword ptr [rsp + 8], rax
3ce6904: 488b442440               mov rax, qword ptr [rsp + 0x40]
3ce6909: 4889442410               mov qword ptr [rsp + 0x10], rax
3ce690e: 488b4b08                 mov rcx, qword ptr [rbx + 8]
3ce6912: 4885c9                   test rcx, rcx
3ce6915: 7435                     je 0x3ce694c
3ce6917: 488b5310                 mov rdx, qword ptr [rbx + 0x10]
3ce691b: 488b4318                 mov rax, qword ptr [rbx + 0x18]
3ce691f: 48c744243800000000       mov qword ptr [rsp + 0x38], 0
3ce6928: 48894c2440               mov qword ptr [rsp + 0x40], rcx
3ce692d: 4889542448               mov qword ptr [rsp + 0x48], rdx
3ce6932: 48c744245800000000       mov qword ptr [rsp + 0x58], 0
3ce693b: 48894c2460               mov qword ptr [rsp + 0x60], rcx
3ce6940: 4889542468               mov qword ptr [rsp + 0x68], rdx
3ce6945: b901000000               mov ecx, 1
3ce694a: eb04                     jmp 0x3ce6950
3ce694c: 31c9                     xor ecx, ecx
3ce694e: 31c0                     xor eax, eax
3ce6950: 4c8b6c2430               mov r13, qword ptr [rsp + 0x30]
3ce6955: 48894c2430               mov qword ptr [rsp + 0x30], rcx
3ce695a: 48894c2450               mov qword ptr [rsp + 0x50], rcx
3ce695f: 4889442470               mov qword ptr [rsp + 0x70], rax
3ce6964: 488d7c2478               lea rdi, [rsp + 0x78]
3ce6969: 488d742430               lea rsi, [rsp + 0x30]
3ce696e: e80de2c1ff               call 0x3904b80
3ce6973: 488b442478               mov rax, qword ptr [rsp + 0x78]
3ce6978: 4885c0                   test rax, rax
3ce697b: 744e                     je 0x3ce69cb
3ce697d: 4c8d7c2478               lea r15, [rsp + 0x78]
3ce6982: 4c8d642430               lea r12, [rsp + 0x30]
3ce6987: 488b2d128b7f02           mov rbp, qword ptr [rip + 0x27f8b12]
3ce698e: 6690                     nop
3ce6990: 488b8c2488000000         mov rcx, qword ptr [rsp + 0x88]
3ce6998: 488d0c49                 lea rcx, [rcx + rcx*2]
3ce699c: 488b74c808               mov rsi, qword ptr [rax + rcx*8 + 8]
3ce69a1: 4885f6                   test rsi, rsi
3ce69a4: 7410                     je 0x3ce69b6
3ce69a6: 488d04c8                 lea rax, [rax + rcx*8]
3ce69aa: 4883c008                 add rax, 8
3ce69ae: 488b7808                 mov rdi, qword ptr [rax + 8]
3ce69b2: 31d2                     xor edx, edx
3ce69b4: ffd5                     call rbp
3ce69b6: 4c89ff                   mov rdi, r15
3ce69b9: 4c89e6                   mov rsi, r12
3ce69bc: e8bfe1c1ff               call 0x3904b80
3ce69c1: 488b442478               mov rax, qword ptr [rsp + 0x78]
3ce69c6: 4885c0                   test rax, rax
3ce69c9: 75c5                     jne 0x3ce6990
3ce69cb: 4c892b                   mov qword ptr [rbx], r13
3ce69ce: 488b442408               mov rax, qword ptr [rsp + 8]
3ce69d3: 48894308                 mov qword ptr [rbx + 8], rax
3ce69d7: 48c7431000000000         mov qword ptr [rbx + 0x10], 0
3ce69df: 488b442410               mov rax, qword ptr [rsp + 0x10]
3ce69e4: 48894318                 mov qword ptr [rbx + 0x18], rax
3ce69e8: 488b442428               mov rax, qword ptr [rsp + 0x28]
3ce69ed: 4989460d                 mov qword ptr [r14 + 0xd], rax
3ce69f1: 0f1044241b               movups xmm0, xmmword ptr [rsp + 0x1b]
3ce69f6: 410f1106                 movups xmmword ptr [r14], xmm0
3ce69fa: 4881c4f8000000           add rsp, 0xf8
3ce6a01: 5b                       pop rbx
3ce6a02: 415c                     pop r12
3ce6a04: 415d                     pop r13
3ce6a06: 415e                     pop r14
3ce6a08: 415f                     pop r15
3ce6a0a: 5d                       pop rbp
3ce6a0b: c3                       ret
3ce6a0c: eb00                     jmp 0x3ce6a0e
3ce6a0e: 4c892b                   mov qword ptr [rbx], r13
3ce6a11: 488b4c2408               mov rcx, qword ptr [rsp + 8]
3ce6a16: 48894b08                 mov qword ptr [rbx + 8], rcx
3ce6a1a: 48c7431000000000         mov qword ptr [rbx + 0x10], 0
3ce6a22: 488b4c2410               mov rcx, qword ptr [rsp + 0x10]
3ce6a27: 48894b18                 mov qword ptr [rbx + 0x18], rcx
3ce6a2b: 4889c7                   mov rdi, rax
3ce6a2e: e81da07002               call 0x63f0a50
3901670: 55                       push rbp
3901671: 4157                     push r15
3901673: 4156                     push r14
3901675: 4155                     push r13
3901677: 4154                     push r12
3901679: 53                       push rbx
390167a: 4883ec78                 sub rsp, 0x78
390167e: 4989fe                   mov r14, rdi
3901681: 488b0e                   mov rcx, qword ptr [rsi]
3901684: 4885c9                   test rcx, rcx
3901687: 0f84ff000000             je 0x390178c
390168d: 4c89742408               mov qword ptr [rsp + 8], r14
3901692: 4889742418               mov qword ptr [rsp + 0x18], rsi
3901697: 488b4608                 mov rax, qword ptr [rsi + 8]
390169b: 48890424                 mov qword ptr [rsp], rax
390169f: 4c8b7a08                 mov r15, qword ptr [rdx + 8]
39016a3: 488b5a10                 mov rbx, qword ptr [rdx + 0x10]
39016a7: 488d4108                 lea rax, [rcx + 8]
39016ab: 48894c2410               mov qword ptr [rsp + 0x10], rcx
39016b0: 0fb789ee010000           movzx ecx, word ptr [rcx + 0x1ee]
39016b7: 48894c2420               mov qword ptr [rsp + 0x20], rcx
39016bc: 8d0ccd00000000           lea ecx, [rcx*8]
39016c3: 4c8d2449                 lea r12, [rcx + rcx*2]
39016c7: 49c7c6ffffffff           mov r14, 0xffffffffffffffff
39016ce: 6690                     nop
39016d0: 4d85e4                   test r12, r12
39016d3: 744b                     je 0x3901720
39016d5: 4c8d6818                 lea r13, [rax + 0x18]
39016d9: 488b7008                 mov rsi, qword ptr [rax + 8]
39016dd: 488b5010                 mov rdx, qword ptr [rax + 0x10]
39016e1: 4889dd                   mov rbp, rbx
39016e4: 4829d5                   sub rbp, rdx
39016e7: 480f42d3                 cmovb rdx, rbx
39016eb: 4c89ff                   mov rdi, r15
39016ee: ff155ce4bd02             call qword ptr [rip + 0x2bde45c]
39016f4: 4898                     cdqe
39016f6: 85c0                     test eax, eax
39016f8: 480f45e8                 cmovne rbp, rax
39016fc: 4885ed                   test rbp, rbp
39016ff: 0f98c0                   sets al
3901702: 0f9fc1                   setg cl
3901705: 28c1                     sub cl, al
3901707: 49ffc6                   inc r14
390170a: 4983c4e8                 add r12, -0x18
390170e: 4c89e8                   mov rax, r13
3901711: 80f901                   cmp cl, 1
3901714: 74ba                     je 0x39016d0
3901716: 0fb6c1                   movzx eax, cl
3901719: 85c0                     test eax, eax
390171b: 7428                     je 0x3901745
390171d: eb06                     jmp 0x3901725
390171f: 90                       nop
3901720: 4c8b742420               mov r14, qword ptr [rsp + 0x20]
3901725: 488b4c2410               mov rcx, qword ptr [rsp + 0x10]
390172a: 488b0424                 mov rax, qword ptr [rsp]
390172e: 4883e801                 sub rax, 1
3901732: 724f                     jb 0x3901783
3901734: 48890424                 mov qword ptr [rsp], rax
3901738: 4a8b8cf1f0010000         mov rcx, qword ptr [rcx + r14*8 + 0x1f0]
3901740: e962ffffff               jmp 0x39016a7
3901745: 488b442410               mov rax, qword ptr [rsp + 0x10]
390174a: 4889442428               mov qword ptr [rsp + 0x28], rax
390174f: 488b0424                 mov rax, qword ptr [rsp]
3901753: 4889442430               mov qword ptr [rsp + 0x30], rax
3901758: 4c89742438               mov qword ptr [rsp + 0x38], r14
390175d: 488b442418               mov rax, qword ptr [rsp + 0x18]
3901762: 4889442440               mov qword ptr [rsp + 0x40], rax
3901767: 488d7c2448               lea rdi, [rsp + 0x48]
390176c: 488d742428               lea rsi, [rsp + 0x28]
3901771: e8aa14e1ff               call 0x3712c20
3901776: 488b742448               mov rsi, qword ptr [rsp + 0x48]
390177b: 4889f0                   mov rax, rsi
390177e: 48f7d8                   neg rax
3901781: 710d                     jno 0x3901790
3901783: 31c0                     xor eax, eax
3901785: 4c8b742408               mov r14, qword ptr [rsp + 8]
390178a: eb2e                     jmp 0x39017ba
390178c: 31c0                     xor eax, eax
390178e: eb2a                     jmp 0x39017ba
3901790: 488d5c2460               lea rbx, [rsp + 0x60]
3901795: 4c8b742408               mov r14, qword ptr [rsp + 8]
390179a: 730d                     jae 0x39017a9
390179c: 488b7c2450               mov rdi, qword ptr [rsp + 0x50]
39017a1: 31d2                     xor edx, edx
39017a3: ff15f7dcbd02             call qword ptr [rip + 0x2bddcf7]
39017a9: 8b4310                   mov eax, dword ptr [rbx + 0x10]
39017ac: 41894611                 mov dword ptr [r14 + 0x11], eax
39017b0: 0f1003                   movups xmm0, xmmword ptr [rbx]
39017b3: 410f114601               movups xmmword ptr [r14 + 1], xmm0
39017b8: b001                     mov al, 1
39017ba: 418806                   mov byte ptr [r14], al
39017bd: 4c89f0                   mov rax, r14
39017c0: 4883c478                 add rsp, 0x78
39017c4: 5b                       pop rbx
39017c5: 415c                     pop r12
39017c7: 415d                     pop r13
39017c9: 415e                     pop r14
39017cb: 415f                     pop r15
39017cd: 5d                       pop rbp
39017ce: c3                       ret
3dcc390: 55                       push rbp
3dcc391: 4157                     push r15
3dcc393: 4156                     push r14
3dcc395: 4155                     push r13
3dcc397: 4154                     push r12
3dcc399: 53                       push rbx
3dcc39a: 4881ecf8000000           sub rsp, 0xf8
3dcc3a1: 4989f6                   mov r14, rsi
3dcc3a4: 4c8b7e40                 mov r15, qword ptr [rsi + 0x40]
3dcc3a8: 4c89f8                   mov rax, r15
3dcc3ab: 48c1e004                 shl rax, 4
3dcc3af: 488d3440                 lea rsi, [rax + rax*2]
3dcc3b3: 48b8aaaaaaaaaaaaaa02     movabs rax, 0x2aaaaaaaaaaaaaa
3dcc3bd: 4939c7                   cmp r15, rax
3dcc3c0: 760a                     jbe 0x3dcc3cc
3dcc3c2: 31ff                     xor edi, edi
3dcc3c4: ff15ce307102             call qword ptr [rip + 0x27130ce]
3dcc3ca: 0f0b                     ud2
3dcc3cc: 4889fb                   mov rbx, rdi
3dcc3cf: 4885f6                   test rsi, rsi
3dcc3d2: 741b                     je 0x3dcc3ef
3dcc3d4: 4989f4                   mov r12, rsi
3dcc3d7: 4889f7                   mov rdi, rsi
3dcc3da: ff15a0307102             call qword ptr [rip + 0x27130a0]
3dcc3e0: 4885c0                   test rax, rax
3dcc3e3: 7512                     jne 0x3dcc3f7
3dcc3e5: bf08000000               mov edi, 8
3dcc3ea: 4c89e6                   mov rsi, r12
3dcc3ed: ebd5                     jmp 0x3dcc3c4
3dcc3ef: b808000000               mov eax, 8
3dcc3f4: 4531ff                   xor r15d, r15d
3dcc3f7: 4c893c24                 mov qword ptr [rsp], r15
3dcc3fb: 4889442408               mov qword ptr [rsp + 8], rax
3dcc400: 48c744241000000000       mov qword ptr [rsp + 0x10], 0
3dcc409: 498b5640                 mov rdx, qword ptr [r14 + 0x40]
3dcc40d: 48899424f0000000         mov qword ptr [rsp + 0xf0], rdx
3dcc415: 410f1006                 movups xmm0, xmmword ptr [r14]
3dcc419: 410f104e10               movups xmm1, xmmword ptr [r14 + 0x10]
3dcc41e: 410f105620               movups xmm2, xmmword ptr [r14 + 0x20]
3dcc423: 410f105e30               movups xmm3, xmmword ptr [r14 + 0x30]
3dcc428: 0f299c24e0000000         movaps xmmword ptr [rsp + 0xe0], xmm3
3dcc430: 0f299424d0000000         movaps xmmword ptr [rsp + 0xd0], xmm2
3dcc438: 0f298c24c0000000         movaps xmmword ptr [rsp + 0xc0], xmm1
3dcc440: 0f298424b0000000         movaps xmmword ptr [rsp + 0xb0], xmm0
3dcc448: 4c39fa                   cmp rdx, r15
3dcc44b: 0f876d010000             ja 0x3dcc5be
3dcc451: 4531e4                   xor r12d, r12d
3dcc454: 498b4e40                 mov rcx, qword ptr [r14 + 0x40]
3dcc458: 48898c24a0000000         mov qword ptr [rsp + 0xa0], rcx
3dcc460: 410f1006                 movups xmm0, xmmword ptr [r14]
3dcc464: 410f104e10               movups xmm1, xmmword ptr [r14 + 0x10]
3dcc469: 410f105620               movups xmm2, xmmword ptr [r14 + 0x20]
3dcc46e: 410f105e30               movups xmm3, xmmword ptr [r14 + 0x30]
3dcc473: 0f299c2490000000         movaps xmmword ptr [rsp + 0x90], xmm3
3dcc47b: 0f29942480000000         movaps xmmword ptr [rsp + 0x80], xmm2
3dcc483: 0f294c2470               movaps xmmword ptr [rsp + 0x70], xmm1
3dcc488: 0f29442460               movaps xmmword ptr [rsp + 0x60], xmm0
3dcc48d: 4c8d6c2440               lea r13, [rsp + 0x40]
3dcc492: 4b8d0c64                 lea rcx, [r12 + r12*2]
3dcc496: 48c1e104                 shl rcx, 4
3dcc49a: 488d2c01                 lea rbp, [rcx + rax]
3dcc49e: 4883c508                 add rbp, 8
3dcc4a2: 4c8d742418               lea r14, [rsp + 0x18]
3dcc4a7: 4c8d7c2460               lea r15, [rsp + 0x60]
3dcc4ac: 0f1f4000                 nop dword ptr [rax]
3dcc4b0: 4c89f7                   mov rdi, r14
3dcc4b3: 4c89fe                   mov rsi, r15
3dcc4b6: e8c586b3ff               call 0x3904b80
3dcc4bb: 488b442418               mov rax, qword ptr [rsp + 0x18]
3dcc4c0: 4885c0                   test rax, rax
3dcc4c3: 7462                     je 0x3dcc527
3dcc4c5: 488b542428               mov rdx, qword ptr [rsp + 0x28]
3dcc4ca: 488d3452                 lea rsi, [rdx + rdx*2]
3dcc4ce: 488b4cf008               mov rcx, qword ptr [rax + rsi*8 + 8]
3dcc4d3: 0f1044f010               movups xmm0, xmmword ptr [rax + rsi*8 + 0x10]
3dcc4d8: 0f29442430               movaps xmmword ptr [rsp + 0x30], xmm0
3dcc4dd: 488d1492                 lea rdx, [rdx + rdx*4]
3dcc4e1: 8bb49020010000           mov esi, dword ptr [rax + rdx*4 + 0x120]
3dcc4e8: 41897510                 mov dword ptr [r13 + 0x10], esi
3dcc4ec: 0f10849010010000         movups xmm0, xmmword ptr [rax + rdx*4 + 0x110]
3dcc4f4: 410f114500               movups xmmword ptr [r13], xmm0
3dcc4f9: 4889c8                   mov rax, rcx
3dcc4fc: 48f7d8                   neg rax
3dcc4ff: 7026                     jo 0x3dcc527
3dcc501: 48894df8                 mov qword ptr [rbp - 8], rcx
3dcc505: 0f28442430               movaps xmm0, xmmword ptr [rsp + 0x30]
3dcc50a: 0f284c2440               movaps xmm1, xmmword ptr [rsp + 0x40]
3dcc50f: 0f114500                 movups xmmword ptr [rbp], xmm0
3dcc513: 0f114d10                 movups xmmword ptr [rbp + 0x10], xmm1
3dcc517: 8b442450                 mov eax, dword ptr [rsp + 0x50]
3dcc51b: 894520                   mov dword ptr [rbp + 0x20], eax
3dcc51e: 49ffc4                   inc r12
3dcc521: 4883c530                 add rbp, 0x30
3dcc525: eb89                     jmp 0x3dcc4b0
3dcc527: 4c89642410               mov qword ptr [rsp + 0x10], r12
3dcc52c: 488d7c2418               lea rdi, [rsp + 0x18]
3dcc531: 488d742460               lea rsi, [rsp + 0x60]
3dcc536: e84586b3ff               call 0x3904b80
3dcc53b: 488b442418               mov rax, qword ptr [rsp + 0x18]
3dcc540: 4885c0                   test rax, rax
3dcc543: 7454                     je 0x3dcc599
3dcc545: 4c8d742418               lea r14, [rsp + 0x18]
3dcc54a: 4c8d7c2460               lea r15, [rsp + 0x60]
3dcc54f: 4c8b254a2f7102           mov r12, qword ptr [rip + 0x2712f4a]
3dcc556: 662e0f1f840000000000     nop word ptr cs:[rax + rax]
3dcc560: 488b4c2428               mov rcx, qword ptr [rsp + 0x28]
3dcc565: 488d0c49                 lea rcx, [rcx + rcx*2]
3dcc569: 488b74c808               mov rsi, qword ptr [rax + rcx*8 + 8]
3dcc56e: 4885f6                   test rsi, rsi
3dcc571: 7411                     je 0x3dcc584
3dcc573: 488d04c8                 lea rax, [rax + rcx*8]
3dcc577: 4883c008                 add rax, 8
3dcc57b: 488b7808                 mov rdi, qword ptr [rax + 8]
3dcc57f: 31d2                     xor edx, edx
3dcc581: 41ffd4                   call r12
3dcc584: 4c89f7                   mov rdi, r14
3dcc587: 4c89fe                   mov rsi, r15
3dcc58a: e8f185b3ff               call 0x3904b80
3dcc58f: 488b442418               mov rax, qword ptr [rsp + 0x18]
3dcc594: 4885c0                   test rax, rax
3dcc597: 75c7                     jne 0x3dcc560
3dcc599: 488b442410               mov rax, qword ptr [rsp + 0x10]
3dcc59e: 48894310                 mov qword ptr [rbx + 0x10], rax
3dcc5a2: 0f100424                 movups xmm0, xmmword ptr [rsp]
3dcc5a6: 0f1103                   movups xmmword ptr [rbx], xmm0
3dcc5a9: 4889d8                   mov rax, rbx
3dcc5ac: 4881c4f8000000           add rsp, 0xf8
3dcc5b3: 5b                       pop rbx
3dcc5b4: 415c                     pop r12
3dcc5b6: 415d                     pop r13
3dcc5b8: 415e                     pop r14
3dcc5ba: 415f                     pop r15
3dcc5bc: 5d                       pop rbp
3dcc5bd: c3                       ret
3dcc5be: 4889e7                   mov rdi, rsp
3dcc5c1: b908000000               mov ecx, 8
3dcc5c6: 41b830000000             mov r8d, 0x30
3dcc5cc: 31f6                     xor esi, esi
3dcc5ce: e83d135f00               call 0x43bd910
3dcc5d3: 488b442408               mov rax, qword ptr [rsp + 8]
3dcc5d8: 4c8b642410               mov r12, qword ptr [rsp + 0x10]
3dcc5dd: e972feffff               jmp 0x3dcc454
3dcc5e2: 4889c3                   mov rbx, rax
3dcc5e5: 488dbc24b0000000         lea rdi, [rsp + 0xb0]
3dcc5ed: e88e04b7ff               call 0x393ca80
3dcc5f2: eb25                     jmp 0x3dcc619
3dcc5f4: ff15c62e7102             call qword ptr [rip + 0x2712ec6]
3dcc5fa: eb1a                     jmp 0x3dcc616
3dcc5fc: 4889c3                   mov rbx, rax
3dcc5ff: 4c89642410               mov qword ptr [rsp + 0x10], r12
3dcc604: 488d7c2460               lea rdi, [rsp + 0x60]
3dcc609: e87204b7ff               call 0x393ca80
3dcc60e: eb09                     jmp 0x3dcc619
3dcc610: ff15aa2e7102             call qword ptr [rip + 0x2712eaa]
3dcc616: 4889c3                   mov rbx, rax
3dcc619: 4889e7                   mov rdi, rsp
3dcc61c: e86f93fcff               call 0x3d95990
3dcc621: 4889df                   mov rdi, rbx
3dcc624: e827446202               call 0x63f0a50
3dcc629: 4889c3                   mov rbx, rax
3dcc62c: 4c89f7                   mov rdi, r14
3dcc62f: e84c04b7ff               call 0x393ca80
3dcc634: 4889df                   mov rdi, rbx
3dcc637: e814446202               call 0x63f0a50
3dcc63c: ff157e2e7102             call qword ptr [rip + 0x2712e7e]
3c48ff1: e81a0f2d00               call 0x3f19f10
3c48ff6: 488d7c2460               lea rdi, [rsp + 0x60]
3c48ffb: e850172d00               call 0x3f1a750
3c49000: 498db6a8020000           lea rsi, [r14 + 0x2a8]
3c49007: 488dbc24a0000000         lea rdi, [rsp + 0xa0]
3c4900f: 488d542410               lea rdx, [rsp + 0x10]
3c49014: e807d70900               call 0x3ce6720
