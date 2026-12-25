03c48b40  55                             push rbp
03c48b41  4157                           push r15
03c48b43  4156                           push r14
03c48b45  4155                           push r13
03c48b47  4154                           push r12
03c48b49  53                             push rbx
03c48b4a  4881ec18020000                 sub rsp, 0x218
03c48b51  4889fb                         mov rbx, rdi
03c48b54  8b4258                         mov eax, dword ptr [rdx + 0x58]
03c48b57  89442450                       mov dword ptr [rsp + 0x50], eax
03c48b5b  488b4250                       mov rax, qword ptr [rdx + 0x50]
03c48b5f  4889442448                     mov qword ptr [rsp + 0x48], rax
03c48b64  0fb66a5c                       movzx ebp, byte ptr [rdx + 0x5c]
03c48b68  f30f6f5228                     movdqu xmm2, xmmword ptr [rdx + 0x28]
03c48b6d  f30f6f02                       movdqu xmm0, xmmword ptr [rdx]
03c48b71  f30f6f4a10                     movdqu xmm1, xmmword ptr [rdx + 0x10]
03c48b76  660f7f4c2420                   movdqa xmmword ptr [rsp + 0x20], xmm1
03c48b7c  660f7f442410                   movdqa xmmword ptr [rsp + 0x10], xmm0
03c48b82  4c8b6a38                       mov r13, qword ptr [rdx + 0x38]
03c48b86  4c8b7a40                       mov r15, qword ptr [rdx + 0x40]
03c48b8a  4d85ed                         test r13, r13
03c48b8d  0f95c0                         setne al
03c48b90  498d4fcd                       lea rcx, [r15 - 0x33]
03c48b94  4883f9ce                       cmp rcx, -0x32
03c48b98  0f92c1                         setb cl
03c48b9b  84c8                           test al, cl
03c48b9d  741d                           je 0x3c48bbc
03c48b9f  66c703ee00                     mov word ptr [rbx], 0xee
03c48ba4  488d05e334b7fc                 lea rax, [rip - 0x348cb1d]
03c48bab  48894308                       mov qword ptr [rbx + 8], rax
03c48baf  48c7431038000000               mov qword ptr [rbx + 0x10], 0x38
03c48bb7  e988030000                     jmp 0x3c48f44
03c48bbc  4989d4                         mov r12, rdx
03c48bbf  488b4248                       mov rax, qword ptr [rdx + 0x48]
03c48bc3  483da0860100                   cmp rax, 0x186a0
03c48bc9  761d                           jbe 0x3c48be8
03c48bcb  66c703ee00                     mov word ptr [rbx], 0xee
03c48bd0  488d05fe35b7fc                 lea rax, [rip - 0x348ca02]
03c48bd7  48894308                       mov qword ptr [rbx + 8], rax
03c48bdb  48c7431033000000               mov qword ptr [rbx + 0x10], 0x33
03c48be3  e95c030000                     jmp 0x3c48f44
03c48be8  4989f6                         mov r14, rsi
03c48beb  4889442458                     mov qword ptr [rsp + 0x58], rax
03c48bf0  660f7f942480000000             movdqa xmmword ptr [rsp + 0x80], xmm2
03c48bf9  498b4c2420                     mov rcx, qword ptr [r12 + 0x20]
03c48bfe  488b742418                     mov rsi, qword ptr [rsp + 0x18]
03c48c03  488b542420                     mov rdx, qword ptr [rsp + 0x20]
03c48c08  488dbc24a0000000               lea rdi, [rsp + 0xa0]
03c48c10  ff15a2dd8902                   call qword ptr [rip + 0x289dda2]
03c48c16  6681bc24a0000000a201           cmp word ptr [rsp + 0xa0], 0x1a2
03c48c20  751d                           jne 0x3c48c3f
03c48c22  66c703ee00                     mov word ptr [rbx], 0xee
03c48c27  488d058135b7fc                 lea rax, [rip - 0x348ca7f]
03c48c2e  48894308                       mov qword ptr [rbx + 8], rax
03c48c32  48c7431026000000               mov qword ptr [rbx + 0x10], 0x26
03c48c3a  e905030000                     jmp 0x3c48f44
03c48c3f  488dbc24a0000000               lea rdi, [rsp + 0xa0]
03c48c47  e884945e00                     call 0x42320d0
03c48c4c  498b7628                       mov rsi, qword ptr [r14 + 0x28]
03c48c50  4885f6                         test rsi, rsi
03c48c53  744b                           je 0x3c48ca0
03c48c55  0fb6442428                     movzx eax, byte ptr [rsp + 0x28]
03c48c5a  3c05                           cmp al, 5
03c48c5c  761d                           jbe 0x3c48c7b
03c48c5e  66c703ee00                     mov word ptr [rbx], 0xee
03c48c63  488d053135b7fc                 lea rax, [rip - 0x348cacf]
03c48c6a  48894308                       mov qword ptr [rbx + 8], rax
03c48c6e  48c7431014000000               mov qword ptr [rbx + 0x10], 0x14
03c48c76  e9c9020000                     jmp 0x3c48f44
03c48c7b  0405                           add al, 5
03c48c7d  38442429                       cmp byte ptr [rsp + 0x29], al
03c48c81  731d                           jae 0x3c48ca0
03c48c83  66c703ee00                     mov word ptr [rbx], 0xee
03c48c88  488d05e134b7fc                 lea rax, [rip - 0x348cb1f]
03c48c8f  48894308                       mov qword ptr [rbx + 8], rax
03c48c93  48c743102b000000               mov qword ptr [rbx + 0x10], 0x2b
03c48c9b  e9a4020000                     jmp 0x3c48f44
03c48ca0  488b442418                     mov rax, qword ptr [rsp + 0x18]
03c48ca5  488b542420                     mov rdx, qword ptr [rsp + 0x20]
03c48caa  4883fa04                       cmp rdx, 4
03c48cae  752b                           jne 0x3c48cdb
03c48cb0  813848595045                   cmp dword ptr [rax], 0x45505948
03c48cb6  0f94c1                         sete cl
03c48cb9  4084e9                         test cl, bpl
03c48cbc  741f                           je 0x3c48cdd
03c48cbe  66c703ee00                     mov word ptr [rbx], 0xee
03c48cc3  488d05fc33b7fc                 lea rax, [rip - 0x348cc04]
03c48cca  48894308                       mov qword ptr [rbx + 8], rax
03c48cce  48c7431013000000               mov qword ptr [rbx + 0x10], 0x13
03c48cd6  e969020000                     jmp 0x3c48f44
03c48cdb  31c9                           xor ecx, ecx
03c48cdd  4983c45d                       add r12, 0x5d
03c48ce1  4885f6                         test rsi, rsi
03c48ce4  7439                           je 0x3c48d1f
03c48ce6  4883fe01                       cmp rsi, 1
03c48cea  0f85c1000000                   jne 0x3c48db1
03c48cf0  4883fa04                       cmp rdx, 4
03c48cf4  750c                           jne 0x3c48d02
03c48cf6  813850555252                   cmp dword ptr [rax], 0x52525550
03c48cfc  0f84bf010000                   je 0x3c48ec1
03c48d02  66c703ee00                     mov word ptr [rbx], 0xee
03c48d07  488d05e133b7fc                 lea rax, [rip - 0x348cc1f]
03c48d0e  48894308                       mov qword ptr [rbx + 8], rax
03c48d12  48c7431017000000               mov qword ptr [rbx + 0x10], 0x17
03c48d1a  e925020000                     jmp 0x3c48f44
03c48d1f  488dbc24a0000000               lea rdi, [rsp + 0xa0]
03c48d27  ff153b098a02                   call qword ptr [rip + 0x28a093b]
03c48d2d  488bb424a0000000               mov rsi, qword ptr [rsp + 0xa0]
03c48d35  488b8424a8000000               mov rax, qword ptr [rsp + 0xa8]
03c48d3d  807c242808                     cmp byte ptr [rsp + 0x28], 8
03c48d42  7540                           jne 0x3c48d84
03c48d44  807c242908                     cmp byte ptr [rsp + 0x29], 8
03c48d49  7539                           jne 0x3c48d84
03c48d4b  488b9424b0000000               mov rdx, qword ptr [rsp + 0xb0]
03c48d53  4839542420                     cmp qword ptr [rsp + 0x20], rdx
03c48d58  752a                           jne 0x3c48d84
03c48d5a  488b7c2418                     mov rdi, qword ptr [rsp + 0x18]
03c48d5f  4889742408                     mov qword ptr [rsp + 8], rsi
03c48d64  4889c6                         mov rsi, rax
03c48d67  4889442430                     mov qword ptr [rsp + 0x30], rax
03c48d6c  ff15866c8902                   call qword ptr [rip + 0x2896c86]
03c48d72  488b742408                     mov rsi, qword ptr [rsp + 8]
03c48d77  85c0                           test eax, eax
03c48d79  488b442430                     mov rax, qword ptr [rsp + 0x30]
03c48d7e  0f842d010000                   je 0x3c48eb1
03c48d84  4885f6                         test rsi, rsi
03c48d87  740b                           je 0x3c48d94
03c48d89  4889c7                         mov rdi, rax
03c48d8c  31d2                           xor edx, edx
03c48d8e  ff150c678902                   call qword ptr [rip + 0x289670c]
03c48d94  66c703ee00                     mov word ptr [rbx], 0xee
03c48d99  488d053933b7fc                 lea rax, [rip - 0x348ccc7]
03c48da0  48894308                       mov qword ptr [rbx + 8], rax
03c48da4  48c7431016000000               mov qword ptr [rbx + 0x10], 0x16
03c48dac  e993010000                     jmp 0x3c48f44
03c48db1  4883fa04                       cmp rdx, 4
03c48db5  7522                           jne 0x3c48dd9
03c48db7  813850555252                   cmp dword ptr [rax], 0x52525550
03c48dbd  7470                           je 0x3c48e2f
03c48dbf  813855534443                   cmp dword ptr [rax], 0x43445355
03c48dc5  7468                           je 0x3c48e2f
03c48dc7  813855534454                   cmp dword ptr [rax], 0x54445355
03c48dcd  7460                           je 0x3c48e2f
03c48dcf  813855534448                   cmp dword ptr [rax], 0x48445355
03c48dd5  7529                           jne 0x3c48e00
03c48dd7  eb56                           jmp 0x3c48e2f
03c48dd9  4883fa03                       cmp rdx, 3
03c48ddd  7517                           jne 0x3c48df6
03c48ddf  0fb730                         movzx esi, word ptr [rax]
03c48de2  81f655530000                   xor esi, 0x5355
03c48de8  0fb67802                       movzx edi, byte ptr [rax + 2]
03c48dec  83f744                         xor edi, 0x44
03c48def  6609f7                         or di, si
03c48df2  750c                           jne 0x3c48e00
03c48df4  eb39                           jmp 0x3c48e2f
03c48df6  4883fa02                       cmp rdx, 2
03c48dfa  0f82c1000000                   jb 0x3c48ec1
03c48e00  668138484c                     cmp word ptr [rax], 0x4c48
03c48e05  7428                           je 0x3c48e2f
03c48e07  4883fa03                       cmp rdx, 3
03c48e0b  0f82b0000000                   jb 0x3c48ec1
03c48e11  0fb710                         movzx edx, word ptr [rax]
03c48e14  81f248590000                   xor edx, 0x5948
03c48e1a  0fb64002                       movzx eax, byte ptr [rax + 2]
03c48e1e  83f050                         xor eax, 0x50
03c48e21  6609d0                         or ax, dx
03c48e24  0f95c0                         setne al
03c48e27  08c1                           or cl, al
03c48e29  0f8592000000                   jne 0x3c48ec1
03c48e2f  498dbea8020000                 lea rdi, [r14 + 0x2a8]
03c48e36  488d742410                     lea rsi, [rsp + 0x10]
03c48e3b  e840d90700                     call 0x3cc6780
03c48e40  4885c0                         test rax, rax
03c48e43  744f                           je 0x3c48e94
03c48e45  8b4810                         mov ecx, dword ptr [rax + 0x10]
03c48e48  898c24b0000000                 mov dword ptr [rsp + 0xb0], ecx
03c48e4f  f30f6f00                       movdqu xmm0, xmmword ptr [rax]
03c48e53  660f7f8424a0000000             movdqa xmmword ptr [rsp + 0xa0], xmm0
03c48e5c  4080fd01                       cmp bpl, 1
03c48e60  7532                           jne 0x3c48e94
03c48e62  f3410f6f0424                   movdqu xmm0, xmmword ptr [r12]
03c48e68  660f6e8c24b0000000             movd xmm1, dword ptr [rsp + 0xb0]
03c48e71  66410f6e542410                 movd xmm2, dword ptr [r12 + 0x10]
03c48e78  660f748424a0000000             pcmpeqb xmm0, xmmword ptr [rsp + 0xa0]
03c48e81  660f74d1                       pcmpeqb xmm2, xmm1
03c48e85  660fdbc2                       pand xmm0, xmm2
03c48e89  660fd7c0                       pmovmskb eax, xmm0
03c48e8d  3dffff0000                     cmp eax, 0xffff
03c48e92  742d                           je 0x3c48ec1
03c48e94  66c703ee00                     mov word ptr [rbx], 0xee
03c48e99  488d05b732b7fc                 lea rax, [rip - 0x348cd49]
03c48ea0  48894308                       mov qword ptr [rbx + 8], rax
03c48ea4  48c7431019000000               mov qword ptr [rbx + 0x10], 0x19
03c48eac  e993000000                     jmp 0x3c48f44
03c48eb1  4885f6                         test rsi, rsi
03c48eb4  740b                           je 0x3c48ec1
03c48eb6  4889c7                         mov rdi, rax
03c48eb9  31d2                           xor edx, edx
03c48ebb  ff15df658902                   call qword ptr [rip + 0x28965df]
03c48ec1  498b5628                       mov rdx, qword ptr [r14 + 0x28]
03c48ec5  4180be5803000000               cmp byte ptr [r14 + 0x358], 0
03c48ecd  7554                           jne 0x3c48f23
03c48ecf  498b4620                       mov rax, qword ptr [r14 + 0x20]
03c48ed3  4869ca58010000                 imul rcx, rdx, 0x158
03c48eda  4801c1                         add rcx, rax
03c48edd  48898424a0000000               mov qword ptr [rsp + 0xa0], rax
03c48ee5  48898c24a8000000               mov qword ptr [rsp + 0xa8], rcx
03c48eed  488b742418                     mov rsi, qword ptr [rsp + 0x18]
03c48ef2  4889542408                     mov qword ptr [rsp + 8], rdx
03c48ef7  488b542420                     mov rdx, qword ptr [rsp + 0x20]
03c48efc  488dbc24a0000000               lea rdi, [rsp + 0xa0]
03c48f04  e8a7170e00                     call 0x3d2a6b0
03c48f09  488b542408                     mov rdx, qword ptr [rsp + 8]
03c48f0e  84c0                           test al, al
03c48f10  7411                           je 0x3c48f23
03c48f12  66c703ee00                     mov word ptr [rbx], 0xee
03c48f17  488d05e831b7fc                 lea rax, [rip - 0x348ce18]
03c48f1e  e96cfdffff                     jmp 0x3c48c8f
03c48f23  4881fa9e860100                 cmp rdx, 0x1869e
03c48f2a  7644                           jbe 0x3c48f70
03c48f2c  66c703ee00                     mov word ptr [rbx], 0xee
03c48f31  488d051032b7fc                 lea rax, [rip - 0x348cdf0]
03c48f38  48894308                       mov qword ptr [rbx + 8], rax
03c48f3c  48c743100f000000               mov qword ptr [rbx + 0x10], 0xf
03c48f44  488b742410                     mov rsi, qword ptr [rsp + 0x10]
03c48f49  4885f6                         test rsi, rsi
03c48f4c  740d                           je 0x3c48f5b
03c48f4e  488b7c2418                     mov rdi, qword ptr [rsp + 0x18]
03c48f53  31d2                           xor edx, edx
03c48f55  ff1545658902                   call qword ptr [rip + 0x2896545]
03c48f5b  4889d8                         mov rax, rbx
03c48f5e  4881c418020000                 add rsp, 0x218
03c48f65  5b                             pop rbx
03c48f66  415c                           pop r12
03c48f68  415d                           pop r13
03c48f6a  415e                           pop r14
03c48f6c  415f                           pop r15
03c48f6e  5d                             pop rbp
03c48f6f  c3                             ret
03c48f70  488d442410                     lea rax, [rsp + 0x10]
03c48f75  4889442460                     mov qword ptr [rsp + 0x60], rax
03c48f7a  4889542408                     mov qword ptr [rsp + 8], rdx
03c48f7f  4889542468                     mov qword ptr [rsp + 0x68], rdx
03c48f84  488dbc24a0000000               lea rdi, [rsp + 0xa0]
03c48f8c  488d742460                     lea rsi, [rsp + 0x60]
03c48f91  e84a9dc8ff                     call 0x38d2ce0
03c48f96  f30f6f8424a0000000             movdqu xmm0, xmmword ptr [rsp + 0xa0]
03c48f9f  660f7f842490000000             movdqa xmmword ptr [rsp + 0x90], xmm0
03c48fa8  498db668020000                 lea rsi, [r14 + 0x268]
03c48faf  488dbc24a0000000               lea rdi, [rsp + 0xa0]
03c48fb7  488d942490000000               lea rdx, [rsp + 0x90]
03c48fbf  e8eca90800                     call 0x3cd39b0
03c48fc4  83bc24a000000001               cmp dword ptr [rsp + 0xa0], 1
03c48fcc  7511                           jne 0x3c48fdf
03c48fce  66c703ee00                     mov word ptr [rbx], 0xee
03c48fd3  488d055731b7fc                 lea rax, [rip - 0x348cea9]
03c48fda  e92ffdffff                     jmp 0x3c48d0e
03c48fdf  488db424a8000000               lea rsi, [rsp + 0xa8]
03c48fe7  488d7c2460                     lea rdi, [rsp + 0x60]
03c48fec  488b542408                     mov rdx, qword ptr [rsp + 8]
03c48ff1  e81a0f2d00                     call 0x3f19f10
03c48ff6  488d7c2460                     lea rdi, [rsp + 0x60]
03c48ffb  e850172d00                     call 0x3f1a750
03c49000  498db6a8020000                 lea rsi, [r14 + 0x2a8]
03c49007  488dbc24a0000000               lea rdi, [rsp + 0xa0]
03c4900f  488d542410                     lea rdx, [rsp + 0x10]
03c49014  e807d70900                     call 0x3ce6720
03c49019  488d442420                     lea rax, [rsp + 0x20]
03c4901e  48ba0000000000000080           movabs rdx, 0x8000000000000000
03c49028  488b4c2410                     mov rcx, qword ptr [rsp + 0x10]
03c4902d  48894c2430                     mov qword ptr [rsp + 0x30], rcx
03c49032  488b4c2418                     mov rcx, qword ptr [rsp + 0x18]
03c49037  48894c2440                     mov qword ptr [rsp + 0x40], rcx
03c4903c  f30f6f00                       movdqu xmm0, xmmword ptr [rax]
03c49040  660f7f442460                   movdqa xmmword ptr [rsp + 0x60], xmm0
03c49046  4d85ed                         test r13, r13
03c49049  660f6f8c2480000000             movdqa xmm1, xmmword ptr [rsp + 0x80]
03c49052  7412                           je 0x3c49066
03c49054  4d85ff                         test r15, r15
03c49057  7912                           jns 0x3c4906b
03c49059  31ff                           xor edi, edi
03c4905b  4c89fe                         mov rsi, r15
03c4905e  ff1534648902                   call qword ptr [rip + 0x2896434]
03c49064  0f0b                           ud2
03c49066  4989d7                         mov r15, rdx
03c49069  eb4c                           jmp 0x3c490b7
03c4906b  7442                           je 0x3c490af
03c4906d  4c89ff                         mov rdi, r15
03c49070  ff150a648902                   call qword ptr [rip + 0x289640a]
03c49076  4885c0                         test rax, rax
03c49079  0f8453010000                   je 0x3c491d2
03c4907f  4889442438                     mov qword ptr [rsp + 0x38], rax
03c49084  488b7c2438                     mov rdi, qword ptr [rsp + 0x38]
03c49089  4c89ee                         mov rsi, r13
03c4908c  4c89fa                         mov rdx, r15
03c4908f  ff1573648902                   call qword ptr [rip + 0x2896473]
03c49095  488b4c2438                     mov rcx, qword ptr [rsp + 0x38]
03c4909a  660f6f8c2480000000             movdqa xmm1, xmmword ptr [rsp + 0x80]
03c490a3  48ba0000000000000080           movabs rdx, 0x8000000000000000
03c490ad  eb08                           jmp 0x3c490b7
03c490af  b901000000                     mov ecx, 1
03c490b4  4531ff                         xor r15d, r15d
03c490b7  4983c618                       add r14, 0x18
03c490bb  4088ac24e2010000               mov byte ptr [rsp + 0x1e2], bpl
03c490c3  410f100424                     movups xmm0, xmmword ptr [r12]
03c490c8  0f118424e3010000               movups xmmword ptr [rsp + 0x1e3], xmm0
03c490d0  418b442410                     mov eax, dword ptr [r12 + 0x10]
03c490d5  898424f3010000                 mov dword ptr [rsp + 0x1f3], eax
03c490dc  488b442430                     mov rax, qword ptr [rsp + 0x30]
03c490e1  48898424d0000000               mov qword ptr [rsp + 0xd0], rax
03c490e9  488b442440                     mov rax, qword ptr [rsp + 0x40]
03c490ee  48898424d8000000               mov qword ptr [rsp + 0xd8], rax
03c490f6  660f6f442460                   movdqa xmm0, xmmword ptr [rsp + 0x60]
03c490fc  f30f7f8424e0000000             movdqu xmmword ptr [rsp + 0xe0], xmm0
03c49105  48c78424f000000000000000       mov qword ptr [rsp + 0xf0], 0
03c49111  48c78424f800000008000000       mov qword ptr [rsp + 0xf8], 8
03c4911d  48c784240001000000000000       mov qword ptr [rsp + 0x100], 0
03c49129  488b442448                     mov rax, qword ptr [rsp + 0x48]
03c4912e  48898424c0010000               mov qword ptr [rsp + 0x1c0], rax
03c49136  8b442450                       mov eax, dword ptr [rsp + 0x50]
03c4913a  898424c8010000                 mov dword ptr [rsp + 0x1c8], eax
03c49141  f30f7f8c2490010000             movdqu xmmword ptr [rsp + 0x190], xmm1
03c4914a  c68424cc01000000               mov byte ptr [rsp + 0x1cc], 0
03c49152  4c89bc2408010000               mov qword ptr [rsp + 0x108], r15
03c4915a  48898c2410010000               mov qword ptr [rsp + 0x110], rcx
03c49162  4c89bc2418010000               mov qword ptr [rsp + 0x118], r15
03c4916a  48c78424a000000000000000       mov qword ptr [rsp + 0xa0], 0
03c49176  48c78424a001000000000000       mov qword ptr [rsp + 0x1a0], 0
03c49182  48c78424b001000000000000       mov qword ptr [rsp + 0x1b0], 0
03c4918e  488b442458                     mov rax, qword ptr [rsp + 0x58]
03c49193  48898424b8010000               mov qword ptr [rsp + 0x1b8], rax
03c4919b  48c78424b000000000000000       mov qword ptr [rsp + 0xb0], 0
03c491a7  4889942420010000               mov qword ptr [rsp + 0x120], rdx
03c491af  488db424a0000000               lea rsi, [rsp + 0xa0]
03c491b7  4c89f7                         mov rdi, r14
03c491ba  e8d1d90c00                     call 0x3d16b90
03c491bf  488b442408                     mov rax, qword ptr [rsp + 8]
03c491c4  48894308                       mov qword ptr [rbx + 8], rax
03c491c8  66c703a201                     mov word ptr [rbx], 0x1a2
03c491cd  e989fdffff                     jmp 0x3c48f5b
03c491d2  bf01000000                     mov edi, 1
03c491d7  e97ffeffff                     jmp 0x3c4905b
03c491dc  4889c3                         mov rbx, rax
03c491df  488b742410                     mov rsi, qword ptr [rsp + 0x10]
03c491e4  4885f6                         test rsi, rsi
03c491e7  7421                           je 0x3c4920a
03c491e9  488b7c2418                     mov rdi, qword ptr [rsp + 0x18]
03c491ee  eb12                           jmp 0x3c49202
03c491f0  4889c3                         mov rbx, rax
03c491f3  488b742430                     mov rsi, qword ptr [rsp + 0x30]
03c491f8  4885f6                         test rsi, rsi
03c491fb  740d                           je 0x3c4920a
03c491fd  488b7c2440                     mov rdi, qword ptr [rsp + 0x40]
03c49202  31d2                           xor edx, edx
03c49204  ff1596628902                   call qword ptr [rip + 0x2896296]
03c4920a  4889df                         mov rdi, rbx
03c4920d  e83e787a02                     call 0x63f0a50
