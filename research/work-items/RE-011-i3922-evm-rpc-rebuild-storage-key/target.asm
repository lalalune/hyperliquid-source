0x3d47d20 55                   push rbp
0x3d47d21 4157                 push r15
0x3d47d23 4156                 push r14
0x3d47d25 4155                 push r13
0x3d47d27 4154                 push r12
0x3d47d29 53                   push rbx
0x3d47d2a 4883ec48             sub rsp, 0x48
0x3d47d2e 488b5e10             mov rbx, qword ptr [rsi + 0x10]
0x3d47d32 4885db               test rbx, rbx
0x3d47d35 790b                 jns 0x3d47d42
0x3d47d37 31ff                 xor edi, edi
0x3d47d39 4889de               mov rsi, rbx
0x3d47d3c ff1556777902         call qword ptr [rip + 0x2797756]
0x3d47d42 4989d5               mov r13, rdx
0x3d47d45 48895c2408           mov qword ptr [rsp + 8], rbx
0x3d47d4a 48897c2410           mov qword ptr [rsp + 0x10], rdi
0x3d47d4f 742b                 je 0x3d47d7c
0x3d47d51 4c8b6608             mov r12, qword ptr [rsi + 8]
0x3d47d55 4889df               mov rdi, rbx
0x3d47d58 ff1522777902         call qword ptr [rip + 0x2797722]
0x3d47d5e 4885c0               test rax, rax
0x3d47d61 0f8405010000         je 0x3d47e6c
0x3d47d67 48890424             mov qword ptr [rsp], rax
0x3d47d6b 4889c7               mov rdi, rax
0x3d47d6e 4c89e6               mov rsi, r12
0x3d47d71 4889da               mov rdx, rbx
0x3d47d74 ff158e777902         call qword ptr [rip + 0x279778e]
0x3d47d7a eb09                 jmp 0x3d47d85
0x3d47d7c b801000000           mov eax, 1
0x3d47d81 48890424             mov qword ptr [rsp], rax
0x3d47d85 4d8b7d18             mov r15, qword ptr [r13 + 0x18]
0x3d47d89 4d8b7510             mov r14, qword ptr [r13 + 0x10]
0x3d47d8d 498b6d00             mov rbp, qword ptr [r13]
0x3d47d91 498b5d08             mov rbx, qword ptr [r13 + 8]
0x3d47d95 bf34000000           mov edi, 0x34
0x3d47d9a ff15e0767902         call qword ptr [rip + 0x27976e0]
0x3d47da0 4885c0               test rax, rax
0x3d47da3 0f84b1000000         je 0x3d47e5a
0x3d47da9 4989c4               mov r12, rax
0x3d47dac 480fcd               bswap rbp
0x3d47daf 480fcb               bswap rbx
0x3d47db2 490fce               bswap r14
0x3d47db5 490fcf               bswap r15
0x3d47db8 418b4530             mov eax, dword ptr [r13 + 0x30]
0x3d47dbc 4189442410           mov dword ptr [r12 + 0x10], eax
0x3d47dc1 410f104520           movups xmm0, xmmword ptr [r13 + 0x20]
0x3d47dc6 410f110424           movups xmmword ptr [r12], xmm0
0x3d47dcb 4d897c2414           mov qword ptr [r12 + 0x14], r15
0x3d47dd0 4d8974241c           mov qword ptr [r12 + 0x1c], r14
0x3d47dd5 49895c2424           mov qword ptr [r12 + 0x24], rbx
0x3d47dda 49896c242c           mov qword ptr [r12 + 0x2c], rbp
0x3d47ddf 488b5c2408           mov rbx, qword ptr [rsp + 8]
0x3d47de4 48895c2418           mov qword ptr [rsp + 0x18], rbx
0x3d47de9 4c8b3c24             mov r15, qword ptr [rsp]
0x3d47ded 4c897c2420           mov qword ptr [rsp + 0x20], r15
0x3d47df2 48895c2428           mov qword ptr [rsp + 0x28], rbx
0x3d47df7 48c744243034000000   mov qword ptr [rsp + 0x30], 0x34
0x3d47e00 4c89642438           mov qword ptr [rsp + 0x38], r12
0x3d47e05 48c744244034000000   mov qword ptr [rsp + 0x40], 0x34
0x3d47e0e 488d742418           lea rsi, [rsp + 0x18]
0x3d47e13 ba02000000           mov edx, 2
0x3d47e18 4c8b742410           mov r14, qword ptr [rsp + 0x10]
0x3d47e1d 4c89f7               mov rdi, r14
0x3d47e20 e8fb690500           call 0x3d9e820
0x3d47e25 4885db               test rbx, rbx
0x3d47e28 740e                 je 0x3d47e38
0x3d47e2a 4c89ff               mov rdi, r15
0x3d47e2d 4889de               mov rsi, rbx
0x3d47e30 31d2                 xor edx, edx
0x3d47e32 ff1568767902         call qword ptr [rip + 0x2797668]
0x3d47e38 be34000000           mov esi, 0x34
0x3d47e3d 4c89e7               mov rdi, r12
0x3d47e40 31d2                 xor edx, edx
0x3d47e42 ff1558767902         call qword ptr [rip + 0x2797658]
0x3d47e48 4c89f0               mov rax, r14
0x3d47e4b 4883c448             add rsp, 0x48
0x3d47e4f 5b                   pop rbx
0x3d47e50 415c                 pop r12
0x3d47e52 415d                 pop r13
0x3d47e54 415e                 pop r14
0x3d47e56 415f                 pop r15
0x3d47e58 5d                   pop rbp
0x3d47e59 c3                   ret 
0x3d47e5a bf01000000           mov edi, 1
0x3d47e5f be34000000           mov esi, 0x34
0x3d47e64 ff152e767902         call qword ptr [rip + 0x279762e]
0x3d47e6a 0f0b                 ud2 
0x3d47e6c bf01000000           mov edi, 1
0x3d47e71 4889de               mov rsi, rbx
0x3d47e74 ff151e767902         call qword ptr [rip + 0x279761e]
0x3d47e7a 4989c6               mov r14, rax
0x3d47e7d 488d7c2418           lea rdi, [rsp + 0x18]
0x3d47e82 e8f9c60000           call 0x3d54580
0x3d47e87 4c89f7               mov rdi, r14
0x3d47e8a e8c18b6a02           call 0x63f0a50
0x3d47e8f 4989c6               mov r14, rax
0x3d47e92 48837c240800         cmp qword ptr [rsp + 8], 0
0x3d47e98 7508                 jne 0x3d47ea2
0x3d47e9a 4c89f7               mov rdi, r14
0x3d47e9d e8ae8b6a02           call 0x63f0a50
0x3d47ea2 488b3c24             mov rdi, qword ptr [rsp]
0x3d47ea6 488b742408           mov rsi, qword ptr [rsp + 8]
0x3d47eab 31d2                 xor edx, edx
0x3d47ead ff15ed757902         call qword ptr [rip + 0x27975ed]
0x3d47eb3 4c89f7               mov rdi, r14
0x3d47eb6 e8958b6a02           call 0x63f0a50
