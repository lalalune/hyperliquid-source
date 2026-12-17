0x24e5fd0 4c8d7d48                 lea r15, [rbp + 0x48]
0x24e5fd4 488b442440               mov rax, qword ptr [rsp + 0x40]
0x24e5fd9 488b30                   mov rsi, qword ptr [rax]
0x24e5fdc 488b4d54                 mov rcx, qword ptr [rbp + 0x54]
0x24e5fe0 4889c8                   mov rax, rcx
0x24e5fe3 48bacdcccccccccccccc     movabs rdx, 0xcccccccccccccccd
0x24e5fed 48f7e2                   mul rdx
0x24e5ff0 488b06                   mov rax, qword ptr [rsi]
0x24e5ff3 48c1ea02                 shr rdx, 2
0x24e5ff7 4883e2f8                 and rdx, 0xfffffffffffffff8
0x24e5ffb 488d1492                 lea rdx, [rdx + rdx*4]
0x24e5fff 4829d1                   sub rcx, rdx
0x24e6002 483b08                   cmp rcx, qword ptr [rax]
0x24e6005 0f85b5000000             jne 0x24e60c0
0x24e600b 498b1e                   mov rbx, qword ptr [r14]
0x24e600e 4d8b6608                 mov r12, qword ptr [r14 + 8]
0x24e6012 4c8b6e08                 mov r13, qword ptr [rsi + 8]
0x24e6016 418b4710                 mov eax, dword ptr [r15 + 0x10]
0x24e601a 89442410                 mov dword ptr [rsp + 0x10], eax
0x24e601e 410f1007                 movups xmm0, xmmword ptr [r15]
0x24e6022 0f290424                 movaps xmmword ptr [rsp], xmm0
0x24e6026 4c89ef                   mov rdi, r13
0x24e6029 31f6                     xor esi, esi
0x24e602b 4889e2                   mov rdx, rsp
0x24e602e e82dc97400               call 0x2c32960
0x24e6033 4885c0                   test rax, rax
0x24e6036 0f8584000000             jne 0x24e60c0
0x24e603c 4c89ef                   mov rdi, r13
0x24e603f be01000000               mov esi, 1
0x24e6044 4889e2                   mov rdx, rsp
0x24e6047 e814c97400               call 0x2c32960
0x24e604c 4885c0                   test rax, rax
0x24e604f 756f                     jne 0x24e60c0
0x24e6051 4c89ef                   mov rdi, r13
0x24e6054 be02000000               mov esi, 2
0x24e6059 4889e2                   mov rdx, rsp
0x24e605c e8ffc87400               call 0x2c32960
0x24e6061 4885c0                   test rax, rax
0x24e6064 755a                     jne 0x24e60c0
0x24e6066 4c89ef                   mov rdi, r13
0x24e6069 be03000000               mov esi, 3
0x24e606e 4889e2                   mov rdx, rsp
0x24e6071 e8eac87400               call 0x2c32960
0x24e6076 4885c0                   test rax, rax
0x24e6079 7545                     jne 0x24e60c0
0x24e607b 4c89ef                   mov rdi, r13
0x24e607e be04000000               mov esi, 4
0x24e6083 4889e2                   mov rdx, rsp
0x24e6086 e8d5c87400               call 0x2c32960
0x24e608b 4885c0                   test rax, rax
0x24e608e 7530                     jne 0x24e60c0
0x24e6090 4981c5583c0000           add r13, 0x3c58
0x24e6097 418b4710                 mov eax, dword ptr [r15 + 0x10]
0x24e609b 89442410                 mov dword ptr [rsp + 0x10], eax
0x24e609f 410f1007                 movups xmm0, xmmword ptr [r15]
0x24e60a3 0f290424                 movaps xmmword ptr [rsp], xmm0
0x24e60a7 4c89ef                   mov rdi, r13
0x24e60aa 4889e6                   mov rsi, rsp
0x24e60ad e8ce072302               call 0x4716880
0x24e60b2 4885c0                   test rax, rax
0x24e60b5 0f8484000000             je 0x24e613f
0x24e60bb 0f1f440000               nop dword ptr [rax + rax]
0x24e60c0 418b4710                 mov eax, dword ptr [r15 + 0x10]
0x24e60c4 89442460                 mov dword ptr [rsp + 0x60], eax
0x24e60c8 410f1007                 movups xmm0, xmmword ptr [r15]
0x24e60cc 0f29442450               movaps xmmword ptr [rsp + 0x50], xmm0
0x24e60d1 410f1006                 movups xmm0, xmmword ptr [r14]
0x24e60d5 0f290424                 movaps xmmword ptr [rsp], xmm0
0x24e60d9 498b5e10                 mov rbx, qword ptr [r14 + 0x10]
0x24e60dd 48895c2410               mov qword ptr [rsp + 0x10], rbx
0x24e60e2 483b1c24                 cmp rbx, qword ptr [rsp]
0x24e60e6 7509                     jne 0x24e60f1
0x24e60e8 4889e7                   mov rdi, rsp
0x24e60eb ff153fecff03             call qword ptr [rip + 0x3ffec3f]
0x24e60f1 488b442408               mov rax, qword ptr [rsp + 8]
0x24e60f6 488d0c9b                 lea rcx, [rbx + rbx*4]
0x24e60fa 8b542460                 mov edx, dword ptr [rsp + 0x60]
0x24e60fe 89548810                 mov dword ptr [rax + rcx*4 + 0x10], edx
0x24e6102 0f28442450               movaps xmm0, xmmword ptr [rsp + 0x50]
0x24e6107 0f110488                 movups xmmword ptr [rax + rcx*4], xmm0
0x24e610b 48ffc3                   inc rbx
0x24e610e 48895c2430               mov qword ptr [rsp + 0x30], rbx
0x24e6113 0f280424                 movaps xmm0, xmmword ptr [rsp]
0x24e6117 0f29442420               movaps xmmword ptr [rsp + 0x20], xmm0
0x24e611c 4883c560                 add rbp, 0x60
0x24e6120 488b442430               mov rax, qword ptr [rsp + 0x30]
0x24e6125 49894610                 mov qword ptr [r14 + 0x10], rax
0x24e6129 0f28442420               movaps xmm0, xmmword ptr [rsp + 0x20]
0x24e612e 410f1106                 movups xmmword ptr [r14], xmm0
0x24e6132 483b6c2448               cmp rbp, qword ptr [rsp + 0x48]
0x24e6137 0f8593feffff             jne 0x24e5fd0
0x24e613d eb0f                     jmp 0x24e614e
0x2be3e9c 4c8db3f03a0000           lea r14, [rbx + 0x3af0]
0x2be3ea3 4c8dab68090000           lea r13, [rbx + 0x968]
0x2be3eaa 8b8424c8010000           mov eax, dword ptr [rsp + 0x1c8]
0x2be3eb1 89442468                 mov dword ptr [rsp + 0x68], eax
0x2be3eb5 488b8424c0010000         mov rax, qword ptr [rsp + 0x1c0]
0x2be3ebd 4889442460               mov qword ptr [rsp + 0x60], rax
0x2be3ec2 488d742460               lea rsi, [rsp + 0x60]
0x2be3ec7 4c89f7                   mov rdi, r14
0x2be3eca 4c89ea                   mov rdx, r13
0x2be3ecd ff152d3a9003             call qword ptr [rip + 0x3903a2d]
0x2be3ed3 8b842488040000           mov eax, dword ptr [rsp + 0x488]
0x2be3eda 89442468                 mov dword ptr [rsp + 0x68], eax
0x2be3ede 488b842480040000         mov rax, qword ptr [rsp + 0x480]
0x2be3ee6 4889442460               mov qword ptr [rsp + 0x60], rax
0x2be3eeb 488dbc2430010000         lea rdi, [rsp + 0x130]
0x2be3ef3 488d5c2460               lea rbx, [rsp + 0x60]
0x2be3ef8 ba0a000000               mov edx, 0xa
0x2be3efd 4889de                   mov rsi, rbx
0x2be3f00 31c9                     xor ecx, ecx
0x2be3f02 ff1568d38f03             call qword ptr [rip + 0x38fd368]
0x2be3f08 8b842430010000           mov eax, dword ptr [rsp + 0x130]
0x2be3f0f 85c0                     test eax, eax
0x2be3f11 741a                     je 0x2be3f2d
0x2be3f13 3d1940f600               cmp eax, 0xf64019
0x2be3f18 7e13                     jle 0x2be3f2d
0x2be3f1a 488b8c2434010000         mov rcx, qword ptr [rsp + 0x134]
0x2be3f22 89442460                 mov dword ptr [rsp + 0x60], eax
0x2be3f26 48894c2464               mov qword ptr [rsp + 0x64], rcx
0x2be3f2b eb0f                     jmp 0x2be3f3c
0x2be3f2d c744246000000000         mov dword ptr [rsp + 0x60], 0
0x2be3f35 488d1dfc95bdfd           lea rbx, [rip - 0x2426a04]
0x2be3f3c 8b4308                   mov eax, dword ptr [rbx + 8]
0x2be3f3f 898424f8010000           mov dword ptr [rsp + 0x1f8], eax
0x2be3f46 488b03                   mov rax, qword ptr [rbx]
0x2be3f49 48898424f0010000         mov qword ptr [rsp + 0x1f0], rax
0x2be3f51 488dbc24f0010000         lea rdi, [rsp + 0x1f0]
0x2be3f59 ff15f9cf8f03             call qword ptr [rip + 0x38fcff9]
0x2be3f5f 89c3                     mov ebx, eax
0x2be3f61 488b8c2418010000         mov rcx, qword ptr [rsp + 0x118]
0x2be3f69 8b4108                   mov eax, dword ptr [rcx + 8]
0x2be3f6c 89442468                 mov dword ptr [rsp + 0x68], eax
0x2be3f70 488b01                   mov rax, qword ptr [rcx]
0x2be3f73 4889442460               mov qword ptr [rsp + 0x60], rax
0x2be3f78 488dbc2430010000         lea rdi, [rsp + 0x130]
0x2be3f80 4c8d642460               lea r12, [rsp + 0x60]
0x2be3f85 ba0a000000               mov edx, 0xa
0x2be3f8a 4c89e6                   mov rsi, r12
0x2be3f8d 31c9                     xor ecx, ecx
0x2be3f8f ff15dbd28f03             call qword ptr [rip + 0x38fd2db]
0x2be3f95 8b842430010000           mov eax, dword ptr [rsp + 0x130]
0x2be3f9c 85c0                     test eax, eax
0x2be3f9e 741a                     je 0x2be3fba
0x2be3fa0 3d1940f600               cmp eax, 0xf64019
0x2be3fa5 7e13                     jle 0x2be3fba
0x2be3fa7 488b8c2434010000         mov rcx, qword ptr [rsp + 0x134]
0x2be3faf 89442460                 mov dword ptr [rsp + 0x60], eax
0x2be3fb3 48894c2464               mov qword ptr [rsp + 0x64], rcx
0x2be3fb8 eb0f                     jmp 0x2be3fc9
0x2be3fba c744246000000000         mov dword ptr [rsp + 0x60], 0
0x2be3fc2 4c8d256f95bdfd           lea r12, [rip - 0x2426a91]
0x2be3fc9 418b442408               mov eax, dword ptr [r12 + 8]
0x2be3fce 89842438010000           mov dword ptr [rsp + 0x138], eax
0x2be3fd5 498b0424                 mov rax, qword ptr [r12]
0x2be3fd9 4889842430010000         mov qword ptr [rsp + 0x130], rax
0x2be3fe1 488dbc2430010000         lea rdi, [rsp + 0x130]
0x2be3fe9 ff1569cf8f03             call qword ptr [rip + 0x38fcf69]
0x2be3fef 38c3                     cmp bl, al
0x2be3ff1 0f844c020000             je 0x2be4243
0x2be3ff7 bb01000000               mov ebx, 1
0x2be3ffc bf01000000               mov edi, 1
0x2be4001 e8da020a03               call 0x5c842e0
0x2be4006 4989c4                   mov r12, rax
0x2be4009 89d5                     mov ebp, edx
0x2be400b 4c8b7c2418               mov r15, qword ptr [rsp + 0x18]
0x2be4010 498b8730420000           mov rax, qword ptr [r15 + 0x4230]
0x2be4017 4889842400030000         mov qword ptr [rsp + 0x300], rax
0x2be401f 48ffc0                   inc rax
0x2be4022 48c7c1ffffffff           mov rcx, 0xffffffffffffffff
0x2be4029 480f45c8                 cmovne rcx, rax
0x2be402d 48bacdcccccccccccccc     movabs rdx, 0xcccccccccccccccd
0x2be4037 4889c8                   mov rax, rcx
0x2be403a 48f7e2                   mul rdx
0x2be403d 48c1ea02                 shr rdx, 2
0x2be4041 4883e2f8                 and rdx, 0xfffffffffffffff8
0x2be4045 488d0492                 lea rax, [rdx + rdx*4]
0x2be4049 4829c1                   sub rcx, rax
0x2be404c 49898f30420000           mov qword ptr [r15 + 0x4230], rcx
0x2be4053 488d7c2460               lea rdi, [rsp + 0x60]
0x2be4058 488d942400030000         lea rdx, [rsp + 0x300]
0x2be4060 4c89ee                   mov rsi, r13
0x2be4063 4c89f9                   mov rcx, r15
0x2be4066 e8558ceaff               call 0x2a8ccc0
0x2be4139 488d742460               lea rsi, [rsp + 0x60]
0x2be413e 488d8c24f0030000         lea rcx, [rsp + 0x3f0]
0x2be4146 4c89f7                   mov rdi, r14
0x2be4149 ff15b9379003             call qword ptr [rip + 0x39037b9]
