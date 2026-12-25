46dba10  55                             push rbp
46dba11  4157                           push r15
46dba13  4156                           push r14
46dba15  4155                           push r13
46dba17  4154                           push r12
46dba19  53                             push rbx
46dba1a  4881ec98000000                 sub rsp, 0x98
46dba21  4889d5                         mov rbp, rdx
46dba24  4889742408                     mov qword ptr [rsp + 8], rsi
46dba29  4889fb                         mov rbx, rdi
46dba2c  4c8b7220                       mov r14, qword ptr [rdx + 0x20]
46dba30  41bc01000000                   mov r12d, 1
46dba36  41bf01000000                   mov r15d, 1
46dba3c  4d85f6                         test r14, r14
46dba3f  7428                           je 0x46dba69
46dba41  4c8b6d18                       mov r13, qword ptr [rbp + 0x18]
46dba45  4c89f7                         mov rdi, r14
46dba48  ff15323ae001                   call qword ptr [rip + 0x1e03a32]
46dba4e  4885c0                         test rax, rax
46dba51  0f84f7000000                   je 0x46dbb4e
46dba57  4989c7                         mov r15, rax
46dba5a  4889c7                         mov rdi, rax
46dba5d  4c89ee                         mov rsi, r13
46dba60  4c89f2                         mov rdx, r14
46dba63  ff159f3ae001                   call qword ptr [rip + 0x1e03a9f]
46dba69  4c8b6d38                       mov r13, qword ptr [rbp + 0x38]
46dba6d  4d85ed                         test r13, r13
46dba70  742d                           je 0x46dba9f
46dba72  488b4530                       mov rax, qword ptr [rbp + 0x30]
46dba76  48890424                       mov qword ptr [rsp], rax
46dba7a  4c89ef                         mov rdi, r13
46dba7d  ff15fd39e001                   call qword ptr [rip + 0x1e039fd]
46dba83  4885c0                         test rax, rax
46dba86  0f84d0000000                   je 0x46dbb5c
46dba8c  4989c4                         mov r12, rax
46dba8f  4889c7                         mov rdi, rax
46dba92  488b3424                       mov rsi, qword ptr [rsp]
46dba96  4c89ea                         mov rdx, r13
46dba99  ff15693ae001                   call qword ptr [rip + 0x1e03a69]
46dba9f  4c896c2450                     mov qword ptr [rsp + 0x50], r13
46dbaa4  4c89642458                     mov qword ptr [rsp + 0x58], r12
46dbaa9  4c896c2460                     mov qword ptr [rsp + 0x60], r13
46dbaae  488b4508                       mov rax, qword ptr [rbp + 8]
46dbab2  4c89742438                     mov qword ptr [rsp + 0x38], r14
46dbab7  4c897c2440                     mov qword ptr [rsp + 0x40], r15
46dbabc  4c89742448                     mov qword ptr [rsp + 0x48], r14
46dbac1  488b4c2408                     mov rcx, qword ptr [rsp + 8]
46dbac6  0f1001                         movups xmm0, xmmword ptr [rcx]
46dbac9  0f29442410                     movaps xmmword ptr [rsp + 0x10], xmm0
46dbace  8b4910                         mov ecx, dword ptr [rcx + 0x10]
46dbad1  894c2420                       mov dword ptr [rsp + 0x20], ecx
46dbad5  48c744242800000000             mov qword ptr [rsp + 0x28], 0
46dbade  4889442430                     mov qword ptr [rsp + 0x30], rax
46dbae3  0f104540                       movups xmm0, xmmword ptr [rbp + 0x40]
46dbae7  0f11442468                     movups xmmword ptr [rsp + 0x68], xmm0
46dbaec  488d7c2478                     lea rdi, [rsp + 0x78]
46dbaf1  488d742410                     lea rsi, [rsp + 0x10]
46dbaf6  e8f5731fff                     call 0x38d2ef0
46dbafb  4d85f6                         test r14, r14
46dbafe  740e                           je 0x46dbb0e
46dbb00  4c89ff                         mov rdi, r15
46dbb03  4c89f6                         mov rsi, r14
46dbb06  31d2                           xor edx, edx
46dbb08  ff159239e001                   call qword ptr [rip + 0x1e03992]
46dbb0e  4d85ed                         test r13, r13
46dbb11  740e                           je 0x46dbb21
46dbb13  4c89e7                         mov rdi, r12
46dbb16  4c89ee                         mov rsi, r13
46dbb19  31d2                           xor edx, edx
46dbb1b  ff157f39e001                   call qword ptr [rip + 0x1e0397f]
46dbb21  8b842488000000                 mov eax, dword ptr [rsp + 0x88]
46dbb28  894312                         mov dword ptr [rbx + 0x12], eax
46dbb2b  0f10442478                     movups xmm0, xmmword ptr [rsp + 0x78]
46dbb30  0f114302                       movups xmmword ptr [rbx + 2], xmm0
46dbb34  66c703a201                     mov word ptr [rbx], 0x1a2
46dbb39  4889d8                         mov rax, rbx
46dbb3c  4881c498000000                 add rsp, 0x98
46dbb43  5b                             pop rbx
46dbb44  415c                           pop r12
46dbb46  415d                           pop r13
46dbb48  415e                           pop r14
46dbb4a  415f                           pop r15
46dbb4c  5d                             pop rbp
46dbb4d  c3                             ret
46dbb4e  bf01000000                     mov edi, 1
46dbb53  4c89f6                         mov rsi, r14
46dbb56  ff153c39e001                   call qword ptr [rip + 0x1e0393c]
46dbb5c  bf01000000                     mov edi, 1
46dbb61  4c89ee                         mov rsi, r13
46dbb64  ff152e39e001                   call qword ptr [rip + 0x1e0392e]
46dbb6a  0f0b                           ud2
46dbb6c  4889c3                         mov rbx, rax
46dbb6f  4d85f6                         test r14, r14
46dbb72  740e                           je 0x46dbb82
46dbb74  4c89ff                         mov rdi, r15
46dbb77  4c89f6                         mov rsi, r14
46dbb7a  31d2                           xor edx, edx
46dbb7c  ff151e39e001                   call qword ptr [rip + 0x1e0391e]
46dbb82  4889df                         mov rdi, rbx
46dbb85  e8c64ed101                     call 0x63f0a50
46dbb8a  4889c3                         mov rbx, rax
46dbb8d  488d7c2410                     lea rdi, [rsp + 0x10]
46dbb92  e819300100                     call 0x46eebb0
46dbb97  4889df                         mov rdi, rbx
46dbb9a  e8b14ed101                     call 0x63f0a50
38d2ef0  4157                           push r15
38d2ef2  4156                           push r14
38d2ef4  4154                           push r12
38d2ef6  53                             push rbx
38d2ef7  4881ece8010000                 sub rsp, 0x1e8
38d2efe  4889f2                         mov rdx, rsi
38d2f01  4889fb                         mov rbx, rdi
38d2f04  48c744242000000000             mov qword ptr [rsp + 0x20], 0
38d2f0d  48c744242801000000             mov qword ptr [rsp + 0x28], 1
38d2f16  48c744243000000000             mov qword ptr [rsp + 0x30], 0
38d2f1f  488dbc2408010000               lea rdi, [rsp + 0x108]
38d2f27  488d742420                     lea rsi, [rsp + 0x20]
38d2f2c  e83f1d9000                     call 0x41d4c70
38d2f31  4c8bb42408010000               mov r14, qword ptr [rsp + 0x108]
38d2f39  48b80400000000000080           movabs rax, 0x8000000000000004
38d2f43  4939c6                         cmp r14, rax
38d2f46  0f85f6000000                   jne 0x38d3042
38d2f4c  4c8b742420                     mov r14, qword ptr [rsp + 0x20]
38d2f51  4c8b7c2428                     mov r15, qword ptr [rsp + 0x28]
38d2f56  488b542430                     mov rdx, qword ptr [rsp + 0x30]
38d2f5b  0f57c0                         xorps xmm0, xmm0
38d2f5e  0f29442410                     movaps xmmword ptr [rsp + 0x10], xmm0
38d2f63  0f290424                       movaps xmmword ptr [rsp], xmm0
38d2f67  0f298424e0000000               movaps xmmword ptr [rsp + 0xe0], xmm0
38d2f6f  0f298424d0000000               movaps xmmword ptr [rsp + 0xd0], xmm0
38d2f77  0f298424c0000000               movaps xmmword ptr [rsp + 0xc0], xmm0
38d2f7f  0f298424b0000000               movaps xmmword ptr [rsp + 0xb0], xmm0
38d2f87  0f298424a0000000               movaps xmmword ptr [rsp + 0xa0], xmm0
38d2f8f  0f29842490000000               movaps xmmword ptr [rsp + 0x90], xmm0
38d2f97  0f29842480000000               movaps xmmword ptr [rsp + 0x80], xmm0
38d2f9f  0f29442470                     movaps xmmword ptr [rsp + 0x70], xmm0
38d2fa4  0f29442460                     movaps xmmword ptr [rsp + 0x60], xmm0
38d2fa9  0f29442450                     movaps xmmword ptr [rsp + 0x50], xmm0
38d2fae  0f29442440                     movaps xmmword ptr [rsp + 0x40], xmm0
38d2fb3  0f29442430                     movaps xmmword ptr [rsp + 0x30], xmm0
38d2fb8  0f29442420                     movaps xmmword ptr [rsp + 0x20], xmm0
38d2fbd  48c78424f000000088000000       mov qword ptr [rsp + 0xf0], 0x88
38d2fc9  66c78424f80000000100           mov word ptr [rsp + 0xf8], 1
38d2fd3  488d7c2420                     lea rdi, [rsp + 0x20]
38d2fd8  4c89fe                         mov rsi, r15
38d2fdb  ff1567d1c002                   call qword ptr [rip + 0x2c0d167]
38d2fe1  4c8da42408010000               lea r12, [rsp + 0x108]
38d2fe9  488d742420                     lea rsi, [rsp + 0x20]
38d2fee  bae0000000                     mov edx, 0xe0
38d2ff3  4c89e7                         mov rdi, r12
38d2ff6  ff150cc5c002                   call qword ptr [rip + 0x2c0c50c]
38d2ffc  4889e6                         mov rsi, rsp
38d2fff  ba20000000                     mov edx, 0x20
38d3004  4c89e7                         mov rdi, r12
38d3007  ff1543d1c002                   call qword ptr [rip + 0x2c0d143]
38d300d  0f280424                       movaps xmm0, xmmword ptr [rsp]
38d3011  0f284c2410                     movaps xmm1, xmmword ptr [rsp + 0x10]
38d3016  0f114b10                       movups xmmword ptr [rbx + 0x10], xmm1
38d301a  0f1103                         movups xmmword ptr [rbx], xmm0
38d301d  4d85f6                         test r14, r14
38d3020  740e                           je 0x38d3030
38d3022  4c89ff                         mov rdi, r15
38d3025  4c89f6                         mov rsi, r14
38d3028  31d2                           xor edx, edx
38d302a  ff1570c4c002                   call qword ptr [rip + 0x2c0c470]
38d3030  4889d8                         mov rax, rbx
38d3033  4881c4e8010000                 add rsp, 0x1e8
38d303a  5b                             pop rbx
38d303b  415c                           pop r12
38d303d  415e                           pop r14
38d303f  415f                           pop r15
38d3041  c3                             ret
38d3042  488b9c2410010000               mov rbx, qword ptr [rsp + 0x110]
38d304a  4c8bbc2418010000               mov r15, qword ptr [rsp + 0x118]
38d3052  488b742420                     mov rsi, qword ptr [rsp + 0x20]
38d3057  4885f6                         test rsi, rsi
38d305a  740d                           je 0x38d3069
38d305c  488b7c2428                     mov rdi, qword ptr [rsp + 0x28]
38d3061  31d2                           xor edx, edx
38d3063  ff1537c4c002                   call qword ptr [rip + 0x2c0c437]
38d3069  4c89b42408010000               mov qword ptr [rsp + 0x108], r14
38d3071  48899c2410010000               mov qword ptr [rsp + 0x110], rbx
38d3079  4c89bc2418010000               mov qword ptr [rsp + 0x118], r15
38d3081  488d3d90e5ecfc                 lea rdi, [rip - 0x3131a70]
38d3088  488d0da9bab902                 lea rcx, [rip + 0x2b9baa9]
38d308f  4c8d052ab9b902                 lea r8, [rip + 0x2b9b92a]
38d3096  488d942408010000               lea rdx, [rsp + 0x108]
38d309e  be2b000000                     mov esi, 0x2b
38d30a3  ff15f7c5c002                   call qword ptr [rip + 0x2c0c5f7]
38d30a9  0f0b                           ud2
38d30ab  4889c3                         mov rbx, rax
38d30ae  488dbc2408010000               lea rdi, [rsp + 0x108]
38d30b6  e875430200                     call 0x38f7430
38d30bb  eb30                           jmp 0x38d30ed
38d30bd  ff15fdc3c002                   call qword ptr [rip + 0x2c0c3fd]
38d30c3  4889c3                         mov rbx, rax
38d30c6  488b742420                     mov rsi, qword ptr [rsp + 0x20]
38d30cb  4885f6                         test rsi, rsi
38d30ce  741d                           je 0x38d30ed
38d30d0  488b7c2428                     mov rdi, qword ptr [rsp + 0x28]
38d30d5  eb0e                           jmp 0x38d30e5
38d30d7  4889c3                         mov rbx, rax
38d30da  4d85f6                         test r14, r14
38d30dd  740e                           je 0x38d30ed
38d30df  4c89ff                         mov rdi, r15
38d30e2  4c89f6                         mov rsi, r14
38d30e5  31d2                           xor edx, edx
38d30e7  ff15b3c3c002                   call qword ptr [rip + 0x2c0c3b3]
38d30ed  4889df                         mov rdi, rbx
38d30f0  e85bd9b102                     call 0x63f0a50
41d4c70  55                             push rbp
41d4c71  4157                           push r15
41d4c73  4156                           push r14
41d4c75  4155                           push r13
41d4c77  4154                           push r12
41d4c79  53                             push rbx
41d4c7a  4883ec78                       sub rsp, 0x78
41d4c7e  4989d7                         mov r15, rdx
41d4c81  4889fb                         mov rbx, rdi
41d4c84  49be0000000000000080           movabs r14, 0x8000000000000000
41d4c8e  4889742468                     mov qword ptr [rsp + 0x68], rsi
41d4c93  c744247000040001               mov dword ptr [rsp + 0x70], 0x1000400
41d4c9b  c644247400                     mov byte ptr [rsp + 0x74], 0
41d4ca0  488d7c2410                     lea rdi, [rsp + 0x10]
41d4ca5  4c8d642468                     lea r12, [rsp + 0x68]
41d4caa  4c89e6                         mov rsi, r12
41d4cad  ba02000000                     mov edx, 2
41d4cb2  e8b9b5b7ff                     call 0x3d50270
41d4cb7  488b442410                     mov rax, qword ptr [rsp + 0x10]
41d4cbc  4883f802                       cmp rax, 2
41d4cc0  0f8511010000                   jne 0x41d4dd7
41d4cc6  4c89742428                     mov qword ptr [rsp + 0x28], r14
41d4ccb  48c744243001000000             mov qword ptr [rsp + 0x30], 1
41d4cd4  48c744243800000000             mov qword ptr [rsp + 0x38], 0
41d4cdd  4c89642440                     mov qword ptr [rsp + 0x40], r12
41d4ce2  c744244802000000               mov dword ptr [rsp + 0x48], 2
41d4cea  488d7c2410                     lea rdi, [rsp + 0x10]
41d4cef  488d742428                     lea rsi, [rsp + 0x28]
41d4cf4  4c89fa                         mov rdx, r15
41d4cf7  e854edffff                     call 0x41d3a50
41d4cfc  498d6e04                       lea rbp, [r14 + 4]
41d4d00  48396c2410                     cmp qword ptr [rsp + 0x10], rbp
41d4d05  0f85de000000                   jne 0x41d4de9
41d4d0b  4c8b642428                     mov r12, qword ptr [rsp + 0x28]
41d4d10  4c8b6c2440                     mov r13, qword ptr [rsp + 0x40]
41d4d15  4d39f4                         cmp r12, r14
41d4d18  0f848f000000                   je 0x41d4dad
41d4d1e  8b542448                       mov edx, dword ptr [rsp + 0x48]
41d4d22  488d7c2458                     lea rdi, [rsp + 0x58]
41d4d27  4c89ee                         mov rsi, r13
41d4d2a  e841b5b7ff                     call 0x3d50270
41d4d2f  488b442458                     mov rax, qword ptr [rsp + 0x58]
41d4d34  4883f802                       cmp rax, 2
41d4d38  0f85e0000000                   jne 0x41d4e1e
41d4d3e  4c89642408                     mov qword ptr [rsp + 8], r12
41d4d43  488b442430                     mov rax, qword ptr [rsp + 0x30]
41d4d48  4889442450                     mov qword ptr [rsp + 0x50], rax
41d4d4d  4c8b642438                     mov r12, qword ptr [rsp + 0x38]
41d4d52  4d85e4                         test r12, r12
41d4d55  7436                           je 0x41d4d8d
41d4d57  31ed                           xor ebp, ebp
41d4d59  0f1f8000000000                 nop dword ptr [rax]
41d4d60  488b442450                     mov rax, qword ptr [rsp + 0x50]
41d4d65  0fb61428                       movzx edx, byte ptr [rax + rbp]
41d4d69  488d7c2458                     lea rdi, [rsp + 0x58]
41d4d6e  4c89ee                         mov rsi, r13
41d4d71  e86acab7ff                     call 0x3d517e0
41d4d76  488b442458                     mov rax, qword ptr [rsp + 0x58]
41d4d7b  4883f802                       cmp rax, 2
41d4d7f  0f85a0000000                   jne 0x41d4e25
41d4d85  48ffc5                         inc rbp
41d4d88  4939ec                         cmp r12, rbp
41d4d8b  75d3                           jne 0x41d4d60
41d4d8d  488b742408                     mov rsi, qword ptr [rsp + 8]
41d4d92  4885f6                         test rsi, rsi
41d4d95  740d                           je 0x41d4da4
41d4d97  488b7c2450                     mov rdi, qword ptr [rsp + 0x50]
41d4d9c  31d2                           xor edx, edx
41d4d9e  ff15fca63002                   call qword ptr [rip + 0x230a6fc]
41d4da4  4c89742428                     mov qword ptr [rsp + 0x28], r14
41d4da9  498d6e04                       lea rbp, [r14 + 4]
41d4dad  4983c718                       add r15, 0x18
41d4db1  488d7c2410                     lea rdi, [rsp + 0x10]
41d4db6  4c89fe                         mov rsi, r15
41d4db9  4c89ea                         mov rdx, r13
41d4dbc  e88f464f00                     call 0x46c9450
41d4dc1  48396c2410                     cmp qword ptr [rsp + 0x10], rbp
41d4dc6  7579                           jne 0x41d4e41
41d4dc8  488d742428                     lea rsi, [rsp + 0x28]
41d4dcd  4889df                         mov rdi, rbx
41d4dd0  e88bf1ffff                     call 0x41d3f60
41d4dd5  eb35                           jmp 0x41d4e0c
41d4dd7  488b4c2418                     mov rcx, qword ptr [rsp + 0x18]
41d4ddc  4c8933                         mov qword ptr [rbx], r14
41d4ddf  48894308                       mov qword ptr [rbx + 8], rax
41d4de3  48894b10                       mov qword ptr [rbx + 0x10], rcx
41d4de7  eb23                           jmp 0x41d4e0c
41d4de9  488b442420                     mov rax, qword ptr [rsp + 0x20]
41d4dee  48894310                       mov qword ptr [rbx + 0x10], rax
41d4df2  0f10442410                     movups xmm0, xmmword ptr [rsp + 0x10]
41d4df7  0f1103                         movups xmmword ptr [rbx], xmm0
41d4dfa  4c8b742428                     mov r14, qword ptr [rsp + 0x28]
41d4dff  4a8d047500000000               lea rax, [r14*2]
41d4e07  4885c0                         test rax, rax
41d4e0a  755c                           jne 0x41d4e68
41d4e0c  4889d8                         mov rax, rbx
41d4e0f  4883c478                       add rsp, 0x78
41d4e13  5b                             pop rbx
41d4e14  415c                           pop r12
41d4e16  415d                           pop r13
41d4e18  415e                           pop r14
41d4e1a  415f                           pop r15
41d4e1c  5d                             pop rbp
41d4e1d  c3                             ret
41d4e1e  488b4c2460                     mov rcx, qword ptr [rsp + 0x60]
41d4e23  eb0a                           jmp 0x41d4e2f
41d4e25  488b4c2460                     mov rcx, qword ptr [rsp + 0x60]
41d4e2a  4c8b642408                     mov r12, qword ptr [rsp + 8]
41d4e2f  4c89742410                     mov qword ptr [rsp + 0x10], r14
41d4e34  4889442418                     mov qword ptr [rsp + 0x18], rax
41d4e39  48894c2420                     mov qword ptr [rsp + 0x20], rcx
41d4e3e  4d89e6                         mov r14, r12
41d4e41  488b442420                     mov rax, qword ptr [rsp + 0x20]
41d4e46  48894310                       mov qword ptr [rbx + 0x10], rax
41d4e4a  488b442410                     mov rax, qword ptr [rsp + 0x10]
41d4e4f  488903                         mov qword ptr [rbx], rax
41d4e52  488b442418                     mov rax, qword ptr [rsp + 0x18]
41d4e57  48894308                       mov qword ptr [rbx + 8], rax
41d4e5b  4a8d047500000000               lea rax, [r14*2]
41d4e63  4885c0                         test rax, rax
41d4e66  74a4                           je 0x41d4e0c
41d4e68  488b7c2430                     mov rdi, qword ptr [rsp + 0x30]
41d4e6d  4c89f6                         mov rsi, r14
41d4e70  31d2                           xor edx, edx
41d4e72  ff1528a63002                   call qword ptr [rip + 0x230a628]
41d4e78  eb92                           jmp 0x41d4e0c
41d4e7a  4889c3                         mov rbx, rax
41d4e7d  eb0d                           jmp 0x41d4e8c
41d4e7f  4889c3                         mov rbx, rax
41d4e82  488b442428                     mov rax, qword ptr [rsp + 0x28]
41d4e87  4889442408                     mov qword ptr [rsp + 8], rax
41d4e8c  48837c240800                   cmp qword ptr [rsp + 8], 0
41d4e92  7e12                           jle 0x41d4ea6
41d4e94  488b7c2430                     mov rdi, qword ptr [rsp + 0x30]
41d4e99  488b742408                     mov rsi, qword ptr [rsp + 8]
41d4e9e  31d2                           xor edx, edx
41d4ea0  ff15faa53002                   call qword ptr [rip + 0x230a5fa]
41d4ea6  4889df                         mov rdi, rbx
41d4ea9  e8a2bb2102                     call 0x63f0a50
