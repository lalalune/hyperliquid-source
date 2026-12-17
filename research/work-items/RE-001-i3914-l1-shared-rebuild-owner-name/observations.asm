03cc6780  55                               push rbp
03cc6781  4157                             push r15
03cc6783  4156                             push r14
03cc6785  4155                             push r13
03cc6787  4154                             push r12
03cc6789  53                               push rbx
03cc678a  4883ec28                         sub rsp, 0x28
03cc678e  4889fb                           mov rbx, rdi
03cc6791  4c8b3f                           mov r15, qword ptr [rdi]
03cc6794  4c89f8                           mov rax, r15
03cc6797  48f7d8                           neg rax
03cc679a  0f81e7000000                     jno 0x3cc6887
03cc67a0  488b4b08                         mov rcx, qword ptr [rbx + 8]
03cc67a4  4885c9                           test rcx, rcx
03cc67a7  0f8415010000                     je 0x3cc68c2
03cc67ad  488b4310                         mov rax, qword ptr [rbx + 0x10]
03cc67b1  4889442408                       mov qword ptr [rsp + 8], rax
03cc67b6  488b4608                         mov rax, qword ptr [rsi + 8]
03cc67ba  4889442420                       mov qword ptr [rsp + 0x20], rax
03cc67bf  488b5e10                         mov rbx, qword ptr [rsi + 0x10]
03cc67c3  488d4108                         lea rax, [rcx + 8]
03cc67c7  0fb791ee010000                   movzx edx, word ptr [rcx + 0x1ee]
03cc67ce  48894c2418                       mov qword ptr [rsp + 0x18], rcx
03cc67d3  4c8db1fc000000                   lea r14, [rcx + 0xfc]
03cc67da  4889542410                       mov qword ptr [rsp + 0x10], rdx
03cc67df  8d0cd500000000                   lea ecx, [rdx*8]
03cc67e6  4c8d3c49                         lea r15, [rcx + rcx*2]
03cc67ea  49c7c4ffffffff                   mov r12, 0xffffffffffffffff
03cc67f1  6666666666662e0f1f840000000000   nop word ptr cs:[rax + rax]
03cc6800  4d85ff                           test r15, r15
03cc6803  745b                             je 0x3cc6860
03cc6805  488d6818                         lea rbp, [rax + 0x18]
03cc6809  488b7008                         mov rsi, qword ptr [rax + 8]
03cc680d  488b5010                         mov rdx, qword ptr [rax + 0x10]
03cc6811  4989dd                           mov r13, rbx
03cc6814  4929d5                           sub r13, rdx
03cc6817  480f42d3                         cmovb rdx, rbx
03cc681b  488b7c2420                       mov rdi, qword ptr [rsp + 0x20]
03cc6820  ff152a938102                     call qword ptr [rip + 0x281932a]
03cc6826  4898                             cdqe
03cc6828  85c0                             test eax, eax
03cc682a  4c0f45e8                         cmovne r13, rax
03cc682e  4d85ed                           test r13, r13
03cc6831  0f98c0                           sets al
03cc6834  0f9fc1                           setg cl
03cc6837  28c1                             sub cl, al
03cc6839  4983c614                         add r14, 0x14
03cc683d  49ffc4                           inc r12
03cc6840  4983c7e8                         add r15, -0x18
03cc6844  4889e8                           mov rax, rbp
03cc6847  80f901                           cmp cl, 1
03cc684a  74b4                             je 0x3cc6800
03cc684c  0fb6c1                           movzx eax, cl
03cc684f  85c0                             test eax, eax
03cc6851  7472                             je 0x3cc68c5
03cc6853  eb10                             jmp 0x3cc6865
03cc6855  66662e0f1f840000000000           nop word ptr cs:[rax + rax]
03cc6860  4c8b642410                       mov r12, qword ptr [rsp + 0x10]
03cc6865  488b442408                       mov rax, qword ptr [rsp + 8]
03cc686a  4883e801                         sub rax, 1
03cc686e  7252                             jb 0x3cc68c2
03cc6870  4889442408                       mov qword ptr [rsp + 8], rax
03cc6875  488b4c2418                       mov rcx, qword ptr [rsp + 0x18]
03cc687a  4a8b8ce1f0010000                 mov rcx, qword ptr [rcx + r12*8 + 0x1f0]
03cc6882  e93cffffff                       jmp 0x3cc67c3
03cc6887  4889df                           mov rdi, rbx
03cc688a  e881218900                       call 0x4558a10
03cc688f  4531f6                           xor r14d, r14d
03cc6892  a801                             test al, 1
03cc6894  752f                             jne 0x3cc68c5
03cc6896  483b5318                         cmp rdx, qword ptr [rbx + 0x18]
03cc689a  7329                             jae 0x3cc68c5
03cc689c  48035310                         add rdx, qword ptr [rbx + 0x10]
03cc68a0  31c0                             xor eax, eax
03cc68a2  4c39fa                           cmp rdx, r15
03cc68a5  490f43c7                         cmovae rax, r15
03cc68a9  4829c2                           sub rdx, rax
03cc68ac  488b4308                         mov rax, qword ptr [rbx + 8]
03cc68b0  488d0c52                         lea rcx, [rdx + rdx*2]
03cc68b4  48c1e104                         shl rcx, 4
03cc68b8  4c8d3408                         lea r14, [rax + rcx]
03cc68bc  4983c618                         add r14, 0x18
03cc68c0  eb03                             jmp 0x3cc68c5
03cc68c2  4531f6                           xor r14d, r14d
03cc68c5  4c89f0                           mov rax, r14
03cc68c8  4883c428                         add rsp, 0x28
03cc68cc  5b                               pop rbx
03cc68cd  415c                             pop r12
03cc68cf  415d                             pop r13
03cc68d1  415e                             pop r14
03cc68d3  415f                             pop r15
03cc68d5  5d                               pop rbp
03cc68d6  c3                               ret
04558a10  55                               push rbp
04558a11  4157                             push r15
04558a13  4156                             push r14
04558a15  4155                             push r13
04558a17  4154                             push r12
04558a19  53                               push rbx
04558a1a  4883ec28                         sub rsp, 0x28
04558a1e  488b4718                         mov rax, qword ptr [rdi + 0x18]
04558a22  4885c0                           test rax, rax
04558a25  0f84af000000                     je 0x4558ada
04558a2b  4c8b3f                           mov r15, qword ptr [rdi]
04558a2e  4c8b6710                         mov r12, qword ptr [rdi + 0x10]
04558a32  31c9                             xor ecx, ecx
04558a34  4d39fc                           cmp r12, r15
04558a37  490f43cf                         cmovae rcx, r15
04558a3b  4929cc                           sub r12, rcx
04558a3e  4d29e7                           sub r15, r12
04558a41  4889c3                           mov rbx, rax
04558a44  4c29fb                           sub rbx, r15
04558a47  0f8695000000                     jbe 0x4558ae2
04558a4d  488b6f08                         mov rbp, qword ptr [rdi + 8]
04558a51  488b7d08                         mov rdi, qword ptr [rbp + 8]
04558a55  4c8b7510                         mov r14, qword ptr [rbp + 0x10]
04558a59  488b4608                         mov rax, qword ptr [rsi + 8]
04558a5d  4889742408                       mov qword ptr [rsp + 8], rsi
04558a62  488b4e10                         mov rcx, qword ptr [rsi + 0x10]
04558a66  4d89f5                           mov r13, r14
04558a69  4929cd                           sub r13, rcx
04558a6c  48894c2418                       mov qword ptr [rsp + 0x18], rcx
04558a71  4c0f43f1                         cmovae r14, rcx
04558a75  48897c2420                       mov qword ptr [rsp + 0x20], rdi
04558a7a  4889442410                       mov qword ptr [rsp + 0x10], rax
04558a7f  4889c6                           mov rsi, rax
04558a82  4c89f2                           mov rdx, r14
04558a85  ff15c570f801                     call qword ptr [rip + 0x1f870c5]
04558a8b  4898                             cdqe
04558a8d  85c0                             test eax, eax
04558a8f  4c89ea                           mov rdx, r13
04558a92  490f44c5                         cmove rax, r13
04558a96  4885c0                           test rax, rax
04558a99  0f98c0                           sets al
04558a9c  0f9fc1                           setg cl
04558a9f  28c1                             sub cl, al
04558aa1  440fb6e9                         movzx r13d, cl
04558aa5  4584ed                           test r13b, r13b
04558aa8  0f840f020000                     je 0x4558cbd
04558aae  4181fdff000000                   cmp r13d, 0xff
04558ab5  0f852b010000                     jne 0x4558be6
04558abb  4531e4                           xor r12d, r12d
04558abe  4883fb01                         cmp rbx, 1
04558ac2  0f8542010000                     jne 0x4558c0a
04558ac8  488b742410                       mov rsi, qword ptr [rsp + 0x10]
04558acd  4889d3                           mov rbx, rdx
04558ad0  488b7c2420                       mov rdi, qword ptr [rsp + 0x20]
04558ad5  e9b6010000                       jmp 0x4558c90
04558ada  4531ff                           xor r15d, r15d
04558add  4531e4                           xor r12d, r12d
04558ae0  eb06                             jmp 0x4558ae8
04558ae2  4c01e0                           add rax, r12
04558ae5  4989c7                           mov r15, rax
04558ae8  4b8d2c64                         lea rbp, [r12 + r12*2]
04558aec  48c1e504                         shl rbp, 4
04558af0  48036f08                         add rbp, qword ptr [rdi + 8]
04558af4  4d29e7                           sub r15, r12
04558af7  41bd01000000                     mov r13d, 1
04558afd  4d85ff                           test r15, r15
04558b00  0f84b7010000                     je 0x4558cbd
04558b06  4983ff01                         cmp r15, 1
04558b0a  7510                             jne 0x4558b1c
04558b0c  488b4e08                         mov rcx, qword ptr [rsi + 8]
04558b10  4c8b4610                         mov r8, qword ptr [rsi + 0x10]
04558b14  4531ff                           xor r15d, r15d
04558b17  e981000000                       jmp 0x4558b9d
04558b1c  488b4e08                         mov rcx, qword ptr [rsi + 8]
04558b20  4c8b4610                         mov r8, qword ptr [rsi + 0x10]
04558b24  4531f6                           xor r14d, r14d
04558b27  48896c2408                       mov qword ptr [rsp + 8], rbp
04558b2c  0f1f4000                         nop dword ptr [rax]
04558b30  4c89742410                       mov qword ptr [rsp + 0x10], r14
04558b35  4c89fb                           mov rbx, r15
04558b38  48d1eb                           shr rbx, 1
04558b3b  4901de                           add r14, rbx
04558b3e  4b8d0476                         lea rax, [r14 + r14*2]
04558b42  48c1e004                         shl rax, 4
04558b46  488b7c0508                       mov rdi, qword ptr [rbp + rax + 8]
04558b4b  488b540510                       mov rdx, qword ptr [rbp + rax + 0x10]
04558b50  4889d5                           mov rbp, rdx
04558b53  4c29c5                           sub rbp, r8
04558b56  490f43d0                         cmovae rdx, r8
04558b5a  4889ce                           mov rsi, rcx
04558b5d  4d89fc                           mov r12, r15
04558b60  4989cf                           mov r15, rcx
04558b63  4d89c5                           mov r13, r8
04558b66  ff15e46ff801                     call qword ptr [rip + 0x1f86fe4]
04558b6c  4d89e8                           mov r8, r13
04558b6f  4c89f9                           mov rcx, r15
04558b72  4d89e7                           mov r15, r12
04558b75  4898                             cdqe
04558b77  85c0                             test eax, eax
04558b79  480f45e8                         cmovne rbp, rax
04558b7d  4885ed                           test rbp, rbp
04558b80  488b6c2408                       mov rbp, qword ptr [rsp + 8]
04558b85  4c0f4f742410                     cmovg r14, qword ptr [rsp + 0x10]
04558b8b  4929df                           sub r15, rbx
04558b8e  4983ff01                         cmp r15, 1
04558b92  779c                             ja 0x4558b30
04558b94  4d89f7                           mov r15, r14
04558b97  41bd01000000                     mov r13d, 1
04558b9d  4b8d047f                         lea rax, [r15 + r15*2]
04558ba1  48c1e004                         shl rax, 4
04558ba5  488b7c0508                       mov rdi, qword ptr [rbp + rax + 8]
04558baa  488b440510                       mov rax, qword ptr [rbp + rax + 0x10]
04558baf  4989c6                           mov r14, rax
04558bb2  4d29c6                           sub r14, r8
04558bb5  4c0f42c0                         cmovb r8, rax
04558bb9  4889ce                           mov rsi, rcx
04558bbc  4c89c2                           mov rdx, r8
04558bbf  ff158b6ff801                     call qword ptr [rip + 0x1f86f8b]
04558bc5  4898                             cdqe
04558bc7  85c0                             test eax, eax
04558bc9  4c0f45f0                         cmovne r14, rax
04558bcd  4d85f6                           test r14, r14
04558bd0  740c                             je 0x4558bde
04558bd2  49c1ee3f                         shr r14, 0x3f
04558bd6  4d01f7                           add r15, r14
04558bd9  e9df000000                       jmp 0x4558cbd
04558bde  4531ed                           xor r13d, r13d
04558be1  e9d7000000                       jmp 0x4558cbd
04558be6  4b8d0464                         lea rax, [r12 + r12*2]
04558bea  48c1e004                         shl rax, 4
04558bee  4801c5                           add rbp, rax
04558bf1  488b742408                       mov rsi, qword ptr [rsp + 8]
04558bf6  41bd01000000                     mov r13d, 1
04558bfc  4d85ff                           test r15, r15
04558bff  0f8501ffffff                     jne 0x4558b06
04558c05  e9b3000000                       jmp 0x4558cbd
04558c0a  48896c2408                       mov qword ptr [rsp + 8], rbp
04558c0f  90                               nop
04558c10  4c89e5                           mov rbp, r12
04558c13  4989de                           mov r14, rbx
04558c16  49d1ee                           shr r14, 1
04558c19  4d01f4                           add r12, r14
04558c1c  4b8d0464                         lea rax, [r12 + r12*2]
04558c20  48c1e004                         shl rax, 4
04558c24  488b4c2408                       mov rcx, qword ptr [rsp + 8]
04558c29  488b7c0108                       mov rdi, qword ptr [rcx + rax + 8]
04558c2e  488b540110                       mov rdx, qword ptr [rcx + rax + 0x10]
04558c33  4989d5                           mov r13, rdx
04558c36  488b442418                       mov rax, qword ptr [rsp + 0x18]
04558c3b  4929c5                           sub r13, rax
04558c3e  480f43d0                         cmovae rdx, rax
04558c42  488b742410                       mov rsi, qword ptr [rsp + 0x10]
04558c47  ff15036ff801                     call qword ptr [rip + 0x1f86f03]
04558c4d  488b742410                       mov rsi, qword ptr [rsp + 0x10]
04558c52  4898                             cdqe
04558c54  85c0                             test eax, eax
04558c56  4c0f45e8                         cmovne r13, rax
04558c5a  4d85ed                           test r13, r13
04558c5d  4c0f4fe5                         cmovg r12, rbp
04558c61  4c29f3                           sub rbx, r14
04558c64  4883fb01                         cmp rbx, 1
04558c68  77a6                             ja 0x4558c10
04558c6a  4b8d0464                         lea rax, [r12 + r12*2]
04558c6e  48c1e004                         shl rax, 4
04558c72  488b4c2408                       mov rcx, qword ptr [rsp + 8]
04558c77  488b7c0108                       mov rdi, qword ptr [rcx + rax + 8]
04558c7c  488b440110                       mov rax, qword ptr [rcx + rax + 0x10]
04558c81  4889c3                           mov rbx, rax
04558c84  4c8b742418                       mov r14, qword ptr [rsp + 0x18]
04558c89  4c29f3                           sub rbx, r14
04558c8c  4c0f42f0                         cmovb r14, rax
04558c90  4c89f2                           mov rdx, r14
04558c93  ff15b76ef801                     call qword ptr [rip + 0x1f86eb7]
04558c99  4898                             cdqe
04558c9b  85c0                             test eax, eax
04558c9d  480f45d8                         cmovne rbx, rax
04558ca1  4885db                           test rbx, rbx
04558ca4  740a                             je 0x4558cb0
04558ca6  4889d8                           mov rax, rbx
04558ca9  48c1e83f                         shr rax, 0x3f
04558cad  4901c4                           add r12, rax
04558cb0  4531ed                           xor r13d, r13d
04558cb3  4885db                           test rbx, rbx
04558cb6  410f95c5                         setne r13b
04558cba  4d01e7                           add r15, r12
04558cbd  4c89e8                           mov rax, r13
04558cc0  4c89fa                           mov rdx, r15
04558cc3  4883c428                         add rsp, 0x28
04558cc7  5b                               pop rbx
04558cc8  415c                             pop r12
04558cca  415d                             pop r13
04558ccc  415e                             pop r14
04558cce  415f                             pop r15
04558cd0  5d                               pop rbp
04558cd1  c3                               ret
03c48e2f  498dbea8020000                   lea rdi, [r14 + 0x2a8]
03c48e36  488d742410                       lea rsi, [rsp + 0x10]
03c48e3b  e840d90700                       call 0x3cc6780
03c48e40  4885c0                           test rax, rax
03c48e43  744f                             je 0x3c48e94
03c48e45  8b4810                           mov ecx, dword ptr [rax + 0x10]
03c48e48  898c24b0000000                   mov dword ptr [rsp + 0xb0], ecx
03c48e4f  f30f6f00                         movdqu xmm0, xmmword ptr [rax]
03c48e53  660f7f8424a0000000               movdqa xmmword ptr [rsp + 0xa0], xmm0
03c48e5c  4080fd01                         cmp bpl, 1
03c48e60  7532                             jne 0x3c48e94
03c48e62  f3410f6f0424                     movdqu xmm0, xmmword ptr [r12]
03c48e68  660f6e8c24b0000000               movd xmm1, dword ptr [rsp + 0xb0]
03c48e71  66410f6e542410                   movd xmm2, dword ptr [r12 + 0x10]
03c48e78  660f748424a0000000               pcmpeqb xmm0, xmmword ptr [rsp + 0xa0]
03c48e81  660f74d1                         pcmpeqb xmm2, xmm1
03c48e85  660fdbc2                         pand xmm0, xmm2
03c48e89  660fd7c0                         pmovmskb eax, xmm0
03c48e8d  3dffff0000                       cmp eax, 0xffff
03c48e92  742d                             je 0x3c48ec1
03c48e94  66c703ee00                       mov word ptr [rbx], 0xee
03c48e99  488d05b732b7fc                   lea rax, [rip - 0x348cd49]
03c48ea0  48894308                         mov qword ptr [rbx + 8], rax
03c48ea4  48c7431019000000                 mov qword ptr [rbx + 0x10], 0x19
03c48eac  e993000000                       jmp 0x3c48f44
