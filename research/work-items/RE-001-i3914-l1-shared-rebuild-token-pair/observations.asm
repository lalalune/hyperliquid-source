
event-triple target ELF VA
41d4eb0 4157                     push r15
41d4eb2 4156                     push r14
41d4eb4 4154                     push r12
41d4eb6 53                       push rbx
41d4eb7 4883ec58                 sub rsp, 0x58
41d4ebb 4989d6                   mov r14, rdx
41d4ebe 4889fb                   mov rbx, rdi
41d4ec1 49bc0400000000000080     movabs r12, 0x8000000000000004
41d4ecb 4889742448               mov qword ptr [rsp + 0x48], rsi
41d4ed0 c744245000040001         mov dword ptr [rsp + 0x50], 0x1000400
41d4ed8 c644245400               mov byte ptr [rsp + 0x54], 0
41d4edd 488d7c2408               lea rdi, [rsp + 8]
41d4ee2 4c8d7c2448               lea r15, [rsp + 0x48]
41d4ee7 4c89fe                   mov rsi, r15
41d4eea ba03000000               mov edx, 3
41d4eef e87cb3b7ff               call 0x3d50270
41d4ef4 488b442408               mov rax, qword ptr [rsp + 8]
41d4ef9 4883f802                 cmp rax, 2
41d4efd 0f8585000000             jne 0x41d4f88
41d4f03 498d4424fc               lea rax, [r12 - 4]
41d4f08 4889442420               mov qword ptr [rsp + 0x20], rax
41d4f0d 48c744242801000000       mov qword ptr [rsp + 0x28], 1
41d4f16 48c744243000000000       mov qword ptr [rsp + 0x30], 0
41d4f1f 4c897c2438               mov qword ptr [rsp + 0x38], r15
41d4f24 c744244003000000         mov dword ptr [rsp + 0x40], 3
41d4f2c 498b16                   mov rdx, qword ptr [r14]
41d4f2f 488d7c2408               lea rdi, [rsp + 8]
41d4f34 488d742420               lea rsi, [rsp + 0x20]
41d4f39 e832d7ffff               call 0x41d2670
41d4f3e 4c39642408               cmp qword ptr [rsp + 8], r12
41d4f43 7559                     jne 0x41d4f9e
41d4f45 498b5608                 mov rdx, qword ptr [r14 + 8]
41d4f49 488d7c2408               lea rdi, [rsp + 8]
41d4f4e 488d742420               lea rsi, [rsp + 0x20]
41d4f53 e818d7ffff               call 0x41d2670
41d4f58 4c39642408               cmp qword ptr [rsp + 8], r12
41d4f5d 753f                     jne 0x41d4f9e
41d4f5f 498b5610                 mov rdx, qword ptr [r14 + 0x10]
41d4f63 488d7c2408               lea rdi, [rsp + 8]
41d4f68 488d742420               lea rsi, [rsp + 0x20]
41d4f6d e8fed6ffff               call 0x41d2670
41d4f72 4c39642408               cmp qword ptr [rsp + 8], r12
41d4f77 7525                     jne 0x41d4f9e
41d4f79 488d742420               lea rsi, [rsp + 0x20]
41d4f7e 4889df                   mov rdi, rbx
41d4f81 e8daefffff               call 0x41d3f60
41d4f86 eb3e                     jmp 0x41d4fc6
41d4f88 488b4c2410               mov rcx, qword ptr [rsp + 0x10]
41d4f8d 4983c4fc                 add r12, -4
41d4f91 4c8923                   mov qword ptr [rbx], r12
41d4f94 48894308                 mov qword ptr [rbx + 8], rax
41d4f98 48894b10                 mov qword ptr [rbx + 0x10], rcx
41d4f9c eb28                     jmp 0x41d4fc6
41d4f9e 488b442418               mov rax, qword ptr [rsp + 0x18]
41d4fa3 48894310                 mov qword ptr [rbx + 0x10], rax
41d4fa7 0f10442408               movups xmm0, xmmword ptr [rsp + 8]
41d4fac 0f1103                   movups xmmword ptr [rbx], xmm0
41d4faf 488b742420               mov rsi, qword ptr [rsp + 0x20]
41d4fb4 4885f6                   test rsi, rsi
41d4fb7 7e0d                     jle 0x41d4fc6
41d4fb9 488b7c2428               mov rdi, qword ptr [rsp + 0x28]
41d4fbe 31d2                     xor edx, edx
41d4fc0 ff15daa43002             call qword ptr [rip + 0x230a4da]
41d4fc6 4889d8                   mov rax, rbx
41d4fc9 4883c458                 add rsp, 0x58
41d4fcd 5b                       pop rbx
41d4fce 415c                     pop r12
41d4fd0 415e                     pop r14
41d4fd2 415f                     pop r15
41d4fd4 c3                       ret
41d4fd5 4889c3                   mov rbx, rax
41d4fd8 488b742420               mov rsi, qword ptr [rsp + 0x20]
41d4fdd 4885f6                   test rsi, rsi
41d4fe0 7e0d                     jle 0x41d4fef
41d4fe2 488b7c2428               mov rdi, qword ptr [rsp + 0x28]
41d4fe7 31d2                     xor edx, edx
41d4fe9 ff15b1a43002             call qword ptr [rip + 0x230a4b1]
41d4fef 4889df                   mov rdi, rbx
41d4ff2 e859ba2102               call 0x63f0a50

unsigned-element target ELF VA
41d2670 55                       push rbp
41d2671 4157                     push r15
41d2673 4156                     push r14
41d2675 4155                     push r13
41d2677 4154                     push r12
41d2679 53                       push rbx
41d267a 4883ec28                 sub rsp, 0x28
41d267e 4989f7                   mov r15, rsi
41d2681 4889fb                   mov rbx, rdi
41d2684 49bc0000000000000080     movabs r12, 0x8000000000000000
41d268e 4c8b2e                   mov r13, qword ptr [rsi]
41d2691 4c89e8                   mov rax, r13
41d2694 48f7d8                   neg rax
41d2697 7109                     jno 0x41d26a2
41d2699 4d8b7718                 mov r14, qword ptr [r15 + 0x18]
41d269d e99d000000               jmp 0x41d273f
41d26a2 4889542420               mov qword ptr [rsp + 0x20], rdx
41d26a7 4d8b7718                 mov r14, qword ptr [r15 + 0x18]
41d26ab 418b5720                 mov edx, dword ptr [r15 + 0x20]
41d26af 4889e7                   mov rdi, rsp
41d26b2 4c89f6                   mov rsi, r14
41d26b5 e8b6dbb7ff               call 0x3d50270
41d26ba 488b0424                 mov rax, qword ptr [rsp]
41d26be 4883f802                 cmp rax, 2
41d26c2 0f85a4000000             jne 0x41d276c
41d26c8 4c896c2418               mov qword ptr [rsp + 0x18], r13
41d26cd 48895c2410               mov qword ptr [rsp + 0x10], rbx
41d26d2 4d8b6f08                 mov r13, qword ptr [r15 + 8]
41d26d6 498b5f10                 mov rbx, qword ptr [r15 + 0x10]
41d26da 4885db                   test rbx, rbx
41d26dd 7434                     je 0x41d2713
41d26df 4531e4                   xor r12d, r12d
41d26e2 4889e5                   mov rbp, rsp
41d26e5 66662e0f1f840000000000   nop word ptr cs:[rax + rax]
41d26f0 430fb6542500             movzx edx, byte ptr [r13 + r12]
41d26f6 4889ef                   mov rdi, rbp
41d26f9 4c89f6                   mov rsi, r14
41d26fc e8dff0b7ff               call 0x3d517e0
41d2701 488b0424                 mov rax, qword ptr [rsp]
41d2705 4883f802                 cmp rax, 2
41d2709 7573                     jne 0x41d277e
41d270b 49ffc4                   inc r12
41d270e 4c39e3                   cmp rbx, r12
41d2711 75dd                     jne 0x41d26f0
41d2713 488b742418               mov rsi, qword ptr [rsp + 0x18]
41d2718 4885f6                   test rsi, rsi
41d271b 740b                     je 0x41d2728
41d271d 4c89ef                   mov rdi, r13
41d2720 31d2                     xor edx, edx
41d2722 ff1578cd3002             call qword ptr [rip + 0x230cd78]
41d2728 49bc0000000000000080     movabs r12, 0x8000000000000000
41d2732 4d8927                   mov qword ptr [r15], r12
41d2735 488b542420               mov rdx, qword ptr [rsp + 0x20]
41d273a 488b5c2410               mov rbx, qword ptr [rsp + 0x10]
41d273f 4889e7                   mov rdi, rsp
41d2742 4c89f6                   mov rsi, r14
41d2745 e896f0b7ff               call 0x3d517e0
41d274a 488b0424                 mov rax, qword ptr [rsp]
41d274e 4883f802                 cmp rax, 2
41d2752 7506                     jne 0x41d275a
41d2754 4983c404                 add r12, 4
41d2758 eb0d                     jmp 0x41d2767
41d275a 488b4c2408               mov rcx, qword ptr [rsp + 8]
41d275f 48894308                 mov qword ptr [rbx + 8], rax
41d2763 48894b10                 mov qword ptr [rbx + 0x10], rcx
41d2767 4c8923                   mov qword ptr [rbx], r12
41d276a eb31                     jmp 0x41d279d
41d276c 488b4c2408               mov rcx, qword ptr [rsp + 8]
41d2771 4c8923                   mov qword ptr [rbx], r12
41d2774 48894308                 mov qword ptr [rbx + 8], rax
41d2778 48894b10                 mov qword ptr [rbx + 0x10], rcx
41d277c eb1f                     jmp 0x41d279d
41d277e 488b4c2408               mov rcx, qword ptr [rsp + 8]
41d2783 488b542410               mov rdx, qword ptr [rsp + 0x10]
41d2788 48be0000000000000080     movabs rsi, 0x8000000000000000
41d2792 488932                   mov qword ptr [rdx], rsi
41d2795 48894208                 mov qword ptr [rdx + 8], rax
41d2799 48894a10                 mov qword ptr [rdx + 0x10], rcx
41d279d 4883c428                 add rsp, 0x28
41d27a1 5b                       pop rbx
41d27a2 415c                     pop r12
41d27a4 415d                     pop r13
41d27a6 415e                     pop r14
41d27a8 415f                     pop r15
41d27aa 5d                       pop rbp
41d27ab c3                       ret

token-pair target ELF VA
41d4b30 4157                     push r15
41d4b32 4156                     push r14
41d4b34 4155                     push r13
41d4b36 4154                     push r12
41d4b38 53                       push rbx
41d4b39 4883ec50                 sub rsp, 0x50
41d4b3d 4889fb                   mov rbx, rdi
41d4b40 49bd0000000000000080     movabs r13, 0x8000000000000000
41d4b4a 4889742440               mov qword ptr [rsp + 0x40], rsi
41d4b4f c744244800040001         mov dword ptr [rsp + 0x48], 0x1000400
41d4b57 c644244c00               mov byte ptr [rsp + 0x4c], 0
41d4b5c 4c8b3a                   mov r15, qword ptr [rdx]
41d4b5f 4c8b7208                 mov r14, qword ptr [rdx + 8]
41d4b63 4889e7                   mov rdi, rsp
41d4b66 4c8d642440               lea r12, [rsp + 0x40]
41d4b6b 4c89e6                   mov rsi, r12
41d4b6e ba02000000               mov edx, 2
41d4b73 e8f8b6b7ff               call 0x3d50270
41d4b78 488b0424                 mov rax, qword ptr [rsp]
41d4b7c 4883f802                 cmp rax, 2
41d4b80 7561                     jne 0x41d4be3
41d4b82 4c896c2418               mov qword ptr [rsp + 0x18], r13
41d4b87 48c744242001000000       mov qword ptr [rsp + 0x20], 1
41d4b90 48c744242800000000       mov qword ptr [rsp + 0x28], 0
41d4b99 4c89642430               mov qword ptr [rsp + 0x30], r12
41d4b9e c744243802000000         mov dword ptr [rsp + 0x38], 2
41d4ba6 4889e7                   mov rdi, rsp
41d4ba9 4c89fe                   mov rsi, r15
41d4bac 4c89e2                   mov rdx, r12
41d4baf e83c08a7ff               call 0x3c453f0
41d4bb4 4983c504                 add r13, 4
41d4bb8 4c392c24                 cmp qword ptr [rsp], r13
41d4bbc 7537                     jne 0x41d4bf5
41d4bbe 4889e7                   mov rdi, rsp
41d4bc1 488d742418               lea rsi, [rsp + 0x18]
41d4bc6 4c89f2                   mov rdx, r14
41d4bc9 e8a2daffff               call 0x41d2670
41d4bce 4c392c24                 cmp qword ptr [rsp], r13
41d4bd2 7533                     jne 0x41d4c07
41d4bd4 488d742418               lea rsi, [rsp + 0x18]
41d4bd9 4889df                   mov rdi, rbx
41d4bdc e87ff3ffff               call 0x41d3f60
41d4be1 eb4b                     jmp 0x41d4c2e
41d4be3 488b4c2408               mov rcx, qword ptr [rsp + 8]
41d4be8 4c892b                   mov qword ptr [rbx], r13
41d4beb 48894308                 mov qword ptr [rbx + 8], rax
41d4bef 48894b10                 mov qword ptr [rbx + 0x10], rcx
41d4bf3 eb39                     jmp 0x41d4c2e
41d4bf5 488b442410               mov rax, qword ptr [rsp + 0x10]
41d4bfa 48894310                 mov qword ptr [rbx + 0x10], rax
41d4bfe 0f100424                 movups xmm0, xmmword ptr [rsp]
41d4c02 0f1103                   movups xmmword ptr [rbx], xmm0
41d4c05 eb27                     jmp 0x41d4c2e
41d4c07 488b442410               mov rax, qword ptr [rsp + 0x10]
41d4c0c 48894310                 mov qword ptr [rbx + 0x10], rax
41d4c10 0f100424                 movups xmm0, xmmword ptr [rsp]
41d4c14 0f1103                   movups xmmword ptr [rbx], xmm0
41d4c17 488b742418               mov rsi, qword ptr [rsp + 0x18]
41d4c1c 4885f6                   test rsi, rsi
41d4c1f 7e0d                     jle 0x41d4c2e
41d4c21 488b7c2420               mov rdi, qword ptr [rsp + 0x20]
41d4c26 31d2                     xor edx, edx
41d4c28 ff1572a83002             call qword ptr [rip + 0x230a872]
41d4c2e 4889d8                   mov rax, rbx
41d4c31 4883c450                 add rsp, 0x50
41d4c35 5b                       pop rbx
41d4c36 415c                     pop r12
41d4c38 415d                     pop r13
41d4c3a 415e                     pop r14
41d4c3c 415f                     pop r15
41d4c3e c3                       ret
41d4c3f 4889c3                   mov rbx, rax
41d4c42 488b742418               mov rsi, qword ptr [rsp + 0x18]
41d4c47 4885f6                   test rsi, rsi
41d4c4a 7e0d                     jle 0x41d4c59
41d4c4c 488b7c2420               mov rdi, qword ptr [rsp + 0x20]
41d4c51 31d2                     xor edx, edx
41d4c53 ff1547a83002             call qword ptr [rip + 0x230a847]
41d4c59 4889df                   mov rdi, rbx
41d4c5c e8efbd2102               call 0x63f0a50

token-spec target ELF VA
3c453f0 4157                     push r15
3c453f2 4156                     push r14
3c453f4 4155                     push r13
3c453f6 4154                     push r12
3c453f8 53                       push rbx
3c453f9 4883ec10                 sub rsp, 0x10
3c453fd 4989d6                   mov r14, rdx
3c45400 4989f7                   mov r15, rsi
3c45403 4889fb                   mov rbx, rdi
3c45406 49bd0000000000000080     movabs r13, 0x8000000000000000
3c45410 807a0b00                 cmp byte ptr [rdx + 0xb], 0
3c45414 742f                     je 0x3c45445
3c45416 4889e7                   mov rdi, rsp
3c45419 4c89f6                   mov rsi, r14
3c4541c ba03000000               mov edx, 3
3c45421 e8aaa21000               call 0x3d4f6d0
3c45426 488b0424                 mov rax, qword ptr [rsp]
3c4542a 4883f802                 cmp rax, 2
3c4542e 742f                     je 0x3c4545f
3c45430 488b4c2408               mov rcx, qword ptr [rsp + 8]
3c45435 4c892b                   mov qword ptr [rbx], r13
3c45438 48894308                 mov qword ptr [rbx + 8], rax
3c4543c 48894b10                 mov qword ptr [rbx + 0x10], rcx
3c45440 e9ee000000               jmp 0x3c45533
3c45445 4889e7                   mov rdi, rsp
3c45448 4c89f6                   mov rsi, r14
3c4544b ba03000000               mov edx, 3
3c45450 e81bae1000               call 0x3d50270
3c45455 488b0424                 mov rax, qword ptr [rsp]
3c45459 4883f802                 cmp rax, 2
3c4545d 75d1                     jne 0x3c45430
3c4545f 41807e0b01               cmp byte ptr [r14 + 0xb], 1
3c45464 751e                     jne 0x3c45484
3c45466 488d359b4c81fc           lea rsi, [rip - 0x37eb365]
3c4546d ba04000000               mov edx, 4
3c45472 4c89f7                   mov rdi, r14
3c45475 e8960c5800               call 0x41c6110
3c4547a 4883f802                 cmp rax, 2
3c4547e 0f85a4000000             jne 0x3c45528
3c45484 498b7708                 mov rsi, qword ptr [r15 + 8]
3c45488 498b5710                 mov rdx, qword ptr [r15 + 0x10]
3c4548c 4c89f7                   mov rdi, r14
3c4548f e87c0c5800               call 0x41c6110
3c45494 4883f802                 cmp rax, 2
3c45498 0f858a000000             jne 0x3c45528
3c4549e 450fb66718               movzx r12d, byte ptr [r15 + 0x18]
3c454a3 41807e0b01               cmp byte ptr [r14 + 0xb], 1
3c454a8 751a                     jne 0x3c454c4
3c454aa 488d35de6ab7fc           lea rsi, [rip - 0x3489522]
3c454b1 ba0a000000               mov edx, 0xa
3c454b6 4c89f7                   mov rdi, r14
3c454b9 e8520c5800               call 0x41c6110
3c454be 4883f802                 cmp rax, 2
3c454c2 7564                     jne 0x3c45528
3c454c4 4889e7                   mov rdi, rsp
3c454c7 4c89f6                   mov rsi, r14
3c454ca 4c89e2                   mov rdx, r12
3c454cd e80ec31000               call 0x3d517e0
3c454d2 488b0424                 mov rax, qword ptr [rsp]
3c454d6 4883f802                 cmp rax, 2
3c454da 7547                     jne 0x3c45523
3c454dc 450fb67f19               movzx r15d, byte ptr [r15 + 0x19]
3c454e1 41807e0b01               cmp byte ptr [r14 + 0xb], 1
3c454e6 751a                     jne 0x3c45502
3c454e8 488d35aa6ab7fc           lea rsi, [rip - 0x3489556]
3c454ef ba0b000000               mov edx, 0xb
3c454f4 4c89f7                   mov rdi, r14
3c454f7 e8140c5800               call 0x41c6110
3c454fc 4883f802                 cmp rax, 2
3c45500 7526                     jne 0x3c45528
3c45502 4889e7                   mov rdi, rsp
3c45505 4c89f6                   mov rsi, r14
3c45508 4c89fa                   mov rdx, r15
3c4550b e8d0c21000               call 0x3d517e0
3c45510 488b0424                 mov rax, qword ptr [rsp]
3c45514 4883f802                 cmp rax, 2
3c45518 7509                     jne 0x3c45523
3c4551a 4983c504                 add r13, 4
3c4551e 4c892b                   mov qword ptr [rbx], r13
3c45521 eb10                     jmp 0x3c45533
3c45523 488b542408               mov rdx, qword ptr [rsp + 8]
3c45528 4c892b                   mov qword ptr [rbx], r13
3c4552b 48894308                 mov qword ptr [rbx + 8], rax
3c4552f 48895310                 mov qword ptr [rbx + 0x10], rdx
3c45533 4889d8                   mov rax, rbx
3c45536 4883c410                 add rsp, 0x10
3c4553a 5b                       pop rbx
3c4553b 415c                     pop r12
3c4553d 415d                     pop r13
3c4553f 415e                     pop r14
3c45541 415f                     pop r15
3c45543 c3                       ret

tuple-end target ELF VA
41d3f60 55                       push rbp
41d3f61 4157                     push r15
41d3f63 4156                     push r14
41d3f65 4155                     push r13
41d3f67 4154                     push r12
41d3f69 53                       push rbx
41d3f6a 4883ec38                 sub rsp, 0x38
41d3f6e 4889fb                   mov rbx, rdi
41d3f71 48bd0000000000000080     movabs rbp, 0x8000000000000000
41d3f7b 488b0e                   mov rcx, qword ptr [rsi]
41d3f7e 4889c8                   mov rax, rcx
41d3f81 48f7d8                   neg rax
41d3f84 710c                     jno 0x41d3f92
41d3f86 4883c504                 add rbp, 4
41d3f8a 48892b                   mov qword ptr [rbx], rbp
41d3f8d e944010000               jmp 0x41d40d6
41d3f92 48894c2408               mov qword ptr [rsp + 8], rcx
41d3f97 4c8b7e08                 mov r15, qword ptr [rsi + 8]
41d3f9b 4c8b6610                 mov r12, qword ptr [rsi + 0x10]
41d3f9f 8b5620                   mov edx, dword ptr [rsi + 0x20]
41d3fa2 83fa10                   cmp edx, 0x10
41d3fa5 7319                     jae 0x41d3fc0
41d3fa7 31c0                     xor eax, eax
41d3fa9 0f1f8000000000           nop dword ptr [rax]
41d3fb0 4939c4                   cmp r12, rax
41d3fb3 741e                     je 0x41d3fd3
41d3fb5 41803c0700               cmp byte ptr [r15 + rax], 0
41d3fba 488d4001                 lea rax, [rax + 1]
41d3fbe 79f0                     jns 0x41d3fb0
41d3fc0 4c8b6e18                 mov r13, qword ptr [rsi + 0x18]
41d3fc4 488d7c2410               lea rdi, [rsp + 0x10]
41d3fc9 4c89ee                   mov rsi, r13
41d3fcc e85f1dffff               call 0x41c5d30
41d3fd1 eb11                     jmp 0x41d3fe4
41d3fd3 4c8b6e18                 mov r13, qword ptr [rsi + 0x18]
41d3fd7 488d7c2410               lea rdi, [rsp + 0x10]
41d3fdc 4c89ee                   mov rsi, r13
41d3fdf e88cc2b7ff               call 0x3d50270
41d3fe4 4c8b742410               mov r14, qword ptr [rsp + 0x10]
41d3fe9 4983fe02                 cmp r14, 2
41d3fed 0f85be000000             jne 0x41d40b1
41d3ff3 4d8b7500                 mov r14, qword ptr [r13]
41d3ff7 498b36                   mov rsi, qword ptr [r14]
41d3ffa 498b7e10                 mov rdi, qword ptr [r14 + 0x10]
41d3ffe 4889f0                   mov rax, rsi
41d4001 4829f8                   sub rax, rdi
41d4004 4939c4                   cmp r12, rax
41d4007 0f86db000000             jbe 0x41d40e8
41d400d 4c89f1                   mov rcx, r14
41d4010 49bd0300000026000000     movabs r13, 0x2600000003
41d401a 41be01000000             mov r14d, 1
41d4020 4c01e7                   add rdi, r12
41d4023 0f828d000000             jb 0x41d40b6
41d4029 488d0436                 lea rax, [rsi + rsi]
41d402d 4839c7                   cmp rdi, rax
41d4030 480f47c7                 cmova rax, rdi
41d4034 4883f809                 cmp rax, 9
41d4038 41ba08000000             mov r10d, 8
41d403e 4c0f43d0                 cmovae r10, rax
41d4042 48894c2428               mov qword ptr [rsp + 0x28], rcx
41d4047 488b5108                 mov rdx, qword ptr [rcx + 8]
41d404b 488d7c2410               lea rdi, [rsp + 0x10]
41d4050 41b801000000             mov r8d, 1
41d4056 41b901000000             mov r9d, 1
41d405c 4c89542430               mov qword ptr [rsp + 0x30], r10
41d4061 4c89d1                   mov rcx, r10
41d4064 e8e7941e00               call 0x43bd550
41d4069 837c241001               cmp dword ptr [rsp + 0x10], 1
41d406e 7446                     je 0x41d40b6
41d4070 488b442418               mov rax, qword ptr [rsp + 0x18]
41d4075 4c8b742428               mov r14, qword ptr [rsp + 0x28]
41d407a 49894608                 mov qword ptr [r14 + 8], rax
41d407e 488b442430               mov rax, qword ptr [rsp + 0x30]
41d4083 498906                   mov qword ptr [r14], rax
41d4086 498b7e10                 mov rdi, qword ptr [r14 + 0x10]
41d408a 4829f8                   sub rax, rdi
41d408d 4939c4                   cmp r12, rax
41d4090 765b                     jbe 0x41d40ed
41d4092 b901000000               mov ecx, 1
41d4097 41b801000000             mov r8d, 1
41d409d 4889fe                   mov rsi, rdi
41d40a0 4c89f7                   mov rdi, r14
41d40a3 4c89e2                   mov rdx, r12
41d40a6 e865981e00               call 0x43bd910
41d40ab 498b7e10                 mov rdi, qword ptr [r14 + 0x10]
41d40af eb3c                     jmp 0x41d40ed
41d40b1 4c8b6c2418               mov r13, qword ptr [rsp + 0x18]
41d40b6 48892b                   mov qword ptr [rbx], rbp
41d40b9 4c897308                 mov qword ptr [rbx + 8], r14
41d40bd 4c896b10                 mov qword ptr [rbx + 0x10], r13
41d40c1 488b742408               mov rsi, qword ptr [rsp + 8]
41d40c6 4885f6                   test rsi, rsi
41d40c9 740b                     je 0x41d40d6
41d40cb 4c89ff                   mov rdi, r15
41d40ce 31d2                     xor edx, edx
41d40d0 ff15cab33002             call qword ptr [rip + 0x230b3ca]
41d40d6 4889d8                   mov rax, rbx
41d40d9 4883c438                 add rsp, 0x38
41d40dd 5b                       pop rbx
41d40de 415c                     pop r12
41d40e0 415d                     pop r13
41d40e2 415e                     pop r14
41d40e4 415f                     pop r15
41d40e6 5d                       pop rbp
41d40e7 c3                       ret
41d40e8 4d85e4                   test r12, r12
41d40eb 7414                     je 0x41d4101
41d40ed 49037e08                 add rdi, qword ptr [r14 + 8]
41d40f1 4c89fe                   mov rsi, r15
41d40f4 4c89e2                   mov rdx, r12
41d40f7 ff150bb43002             call qword ptr [rip + 0x230b40b]
41d40fd 498b7e10                 mov rdi, qword ptr [r14 + 0x10]
41d4101 4c01e7                   add rdi, r12
41d4104 49897e10                 mov qword ptr [r14 + 0x10], rdi
41d4108 488b742408               mov rsi, qword ptr [rsp + 8]
41d410d 4885f6                   test rsi, rsi
41d4110 0f8470feffff             je 0x41d3f86
41d4116 4c89ff                   mov rdi, r15
41d4119 31d2                     xor edx, edx
41d411b ff157fb33002             call qword ptr [rip + 0x230b37f]
41d4121 e960feffff               jmp 0x41d3f86
41d4126 4889c3                   mov rbx, rax
41d4129 48837c240800             cmp qword ptr [rsp + 8], 0
41d412f 7410                     je 0x41d4141
41d4131 4c89ff                   mov rdi, r15
41d4134 488b742408               mov rsi, qword ptr [rsp + 8]
41d4139 31d2                     xor edx, edx
41d413b ff155fb33002             call qword ptr [rip + 0x230b35f]
41d4141 4889df                   mov rdi, rbx
41d4144 e807c92102               call 0x63f0a50
