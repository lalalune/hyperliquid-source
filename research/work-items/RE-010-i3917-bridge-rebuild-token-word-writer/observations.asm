0169df80  55                               push rbp
0169df81  4157                             push r15
0169df83  4156                             push r14
0169df85  4155                             push r13
0169df87  4154                             push r12
0169df89  53                               push rbx
0169df8a  4883ec68                         sub rsp, 0x68
0169df8e  4889742408                       mov qword ptr [rsp + 8], rsi
0169df93  0fb606                           movzx eax, byte ptr [rsi]
0169df96  4883f806                         cmp rax, 6
0169df9a  0f87f5010000                     ja 0x169e195
0169dfa0  4889fb                           mov rbx, rdi
0169dfa3  488d0daad7ddfe                   lea rcx, [rip - 0x1222856]
0169dfaa  48630481                         movsxd rax, dword ptr [rcx + rax*4]
0169dfae  4801c8                           add rax, rcx
0169dfb1  ffe0                             jmp rax
0169dfb3  488b4610                         mov rax, qword ptr [rsi + 0x10]
0169dfb7  488b5618                         mov rdx, qword ptr [rsi + 0x18]
0169dfbb  4889df                           mov rdi, rbx
0169dfbe  4889c6                           mov rsi, rax
0169dfc1  4883c468                         add rsp, 0x68
0169dfc5  5b                               pop rbx
0169dfc6  415c                             pop r12
0169dfc8  415d                             pop r13
0169dfca  415e                             pop r14
0169dfcc  415f                             pop r15
0169dfce  5d                               pop rbp
0169dfcf  e98cfeffff                       jmp 0x169de60
0169dfd4  4c8b7608                         mov r14, qword ptr [rsi + 8]
0169dfd8  4c8b7e10                         mov r15, qword ptr [rsi + 0x10]
0169dfdc  4c8b6618                         mov r12, qword ptr [rsi + 0x18]
0169dfe0  4c8b6e20                         mov r13, qword ptr [rsi + 0x20]
0169dfe4  490fcd                           bswap r13
0169dfe7  490fcc                           bswap r12
0169dfea  490fcf                           bswap r15
0169dfed  490fce                           bswap r14
0169dff0  488b6b10                         mov rbp, qword ptr [rbx + 0x10]
0169dff4  483b2b                           cmp rbp, qword ptr [rbx]
0169dff7  7509                             jne 0x169e002
0169dff9  4889df                           mov rdi, rbx
0169dffc  ff155e41e404                     call qword ptr [rip + 0x4e4415e]
0169e002  488b4308                         mov rax, qword ptr [rbx + 8]
0169e006  4889e9                           mov rcx, rbp
0169e009  48c1e105                         shl rcx, 5
0169e00d  4c892c08                         mov qword ptr [rax + rcx], r13
0169e011  4c89640808                       mov qword ptr [rax + rcx + 8], r12
0169e016  4c897c0810                       mov qword ptr [rax + rcx + 0x10], r15
0169e01b  4c89740818                       mov qword ptr [rax + rcx + 0x18], r14
0169e020  48ffc5                           inc rbp
0169e023  48896b10                         mov qword ptr [rbx + 0x10], rbp
0169e027  e946010000                       jmp 0x169e172
0169e02c  c744241800000000                 mov dword ptr [rsp + 0x18], 0
0169e034  48c744241000000000               mov qword ptr [rsp + 0x10], 0
0169e03d  8b4611                           mov eax, dword ptr [rsi + 0x11]
0169e040  8944242c                         mov dword ptr [rsp + 0x2c], eax
0169e044  0f104601                         movups xmm0, xmmword ptr [rsi + 1]
0169e048  0f1144241c                       movups xmmword ptr [rsp + 0x1c], xmm0
0169e04d  4c8b7310                         mov r14, qword ptr [rbx + 0x10]
0169e051  4c3b33                           cmp r14, qword ptr [rbx]
0169e054  7509                             jne 0x169e05f
0169e056  4889df                           mov rdi, rbx
0169e059  ff150141e404                     call qword ptr [rip + 0x4e44101]
0169e05f  488b4308                         mov rax, qword ptr [rbx + 8]
0169e063  4c89f1                           mov rcx, r14
0169e066  48c1e105                         shl rcx, 5
0169e06a  0f10442410                       movups xmm0, xmmword ptr [rsp + 0x10]
0169e06f  0f104c2420                       movups xmm1, xmmword ptr [rsp + 0x20]
0169e074  0f114c0810                       movups xmmword ptr [rax + rcx + 0x10], xmm1
0169e079  0f110408                         movups xmmword ptr [rax + rcx], xmm0
0169e07d  e9e9000000                       jmp 0x169e16b
0169e082  488b4618                         mov rax, qword ptr [rsi + 0x18]
0169e086  48890424                         mov qword ptr [rsp], rax
0169e08a  4c8d681f                         lea r13, [rax + 0x1f]
0169e08e  49c1ed05                         shr r13, 5
0169e092  0f84da000000                     je 0x169e172
0169e098  488b6e10                         mov rbp, qword ptr [rsi + 0x10]
0169e09c  4c8b3424                         mov r14, qword ptr [rsp]
0169e0a0  4183e61f                         and r14d, 0x1f
0169e0a4  b820000000                       mov eax, 0x20
0169e0a9  4c0f44f0                         cmove r14, rax
0169e0ad  4531ff                           xor r15d, r15d
0169e0b0  eb40                             jmp 0x169e0f2
0169e0b2  66666666662e0f1f840000000000     nop word ptr cs:[rax + rax]
0169e0c0  488b4308                         mov rax, qword ptr [rbx + 8]
0169e0c4  4c89e1                           mov rcx, r12
0169e0c7  48c1e105                         shl rcx, 5
0169e0cb  0f28442440                       movaps xmm0, xmmword ptr [rsp + 0x40]
0169e0d0  0f284c2450                       movaps xmm1, xmmword ptr [rsp + 0x50]
0169e0d5  0f114c0810                       movups xmmword ptr [rax + rcx + 0x10], xmm1
0169e0da  0f110408                         movups xmmword ptr [rax + rcx], xmm0
0169e0de  49ffc4                           inc r12
0169e0e1  4c896310                         mov qword ptr [rbx + 0x10], r12
0169e0e5  4983c720                         add r15, 0x20
0169e0e9  49ffcd                           dec r13
0169e0ec  0f8480000000                     je 0x169e172
0169e0f2  0f57c0                           xorps xmm0, xmm0
0169e0f5  0f29442450                       movaps xmmword ptr [rsp + 0x50], xmm0
0169e0fa  0f29442440                       movaps xmmword ptr [rsp + 0x40], xmm0
0169e0ff  4983fd01                         cmp r13, 1
0169e103  ba20000000                       mov edx, 0x20
0169e108  490f44d6                         cmove rdx, r14
0169e10c  4a8d343a                         lea rsi, [rdx + r15]
0169e110  483b3424                         cmp rsi, qword ptr [rsp]
0169e114  776b                             ja 0x169e181
0169e116  498d342f                         lea rsi, [r15 + rbp]
0169e11a  488d7c2440                       lea rdi, [rsp + 0x40]
0169e11f  ff15e313e404                     call qword ptr [rip + 0x4e413e3]
0169e125  4c8b6310                         mov r12, qword ptr [rbx + 0x10]
0169e129  4c3b23                           cmp r12, qword ptr [rbx]
0169e12c  7592                             jne 0x169e0c0
0169e12e  4889df                           mov rdi, rbx
0169e131  ff152940e404                     call qword ptr [rip + 0x4e44029]
0169e137  eb87                             jmp 0x169e0c0
0169e139  0fb66e01                         movzx ebp, byte ptr [rsi + 1]
0169e13d  4c8b7310                         mov r14, qword ptr [rbx + 0x10]
0169e141  4c3b33                           cmp r14, qword ptr [rbx]
0169e144  7509                             jne 0x169e14f
0169e146  4889df                           mov rdi, rbx
0169e149  ff151140e404                     call qword ptr [rip + 0x4e44011]
0169e14f  488b4308                         mov rax, qword ptr [rbx + 8]
0169e153  4c89f1                           mov rcx, r14
0169e156  48c1e105                         shl rcx, 5
0169e15a  0f57c0                           xorps xmm0, xmm0
0169e15d  0f1144080f                       movups xmmword ptr [rax + rcx + 0xf], xmm0
0169e162  0f110408                         movups xmmword ptr [rax + rcx], xmm0
0169e166  40886c081f                       mov byte ptr [rax + rcx + 0x1f], bpl
0169e16b  49ffc6                           inc r14
0169e16e  4c897310                         mov qword ptr [rbx + 0x10], r14
0169e172  4883c468                         add rsp, 0x68
0169e176  5b                               pop rbx
0169e177  415c                             pop r12
0169e179  415d                             pop r13
0169e17b  415e                             pop r14
0169e17d  415f                             pop r15
0169e17f  5d                               pop rbp
0169e180  c3                               ret
0169e181  488d0d78acd604                   lea rcx, [rip + 0x4d6ac78]
0169e188  4c89ff                           mov rdi, r15
0169e18b  488b1424                         mov rdx, qword ptr [rsp]
0169e18f  ff15db13e404                     call qword ptr [rip + 0x4e413db]
0169e195  488d442408                       lea rax, [rsp + 8]
0169e19a  4889442430                       mov qword ptr [rsp + 0x30], rax
0169e19f  488d052af3ffff                   lea rax, [rip - 0xcd6]
0169e1a6  4889442438                       mov qword ptr [rsp + 0x38], rax
0169e1ab  488d3d0f79dafe                   lea rdi, [rip - 0x12586f1]
0169e1b2  488d155facd604                   lea rdx, [rip + 0x4d6ac5f]
0169e1b9  488d742430                       lea rsi, [rsp + 0x30]
0169e1be  ff15f414e404                     call qword ptr [rip + 0x4e414f4]
