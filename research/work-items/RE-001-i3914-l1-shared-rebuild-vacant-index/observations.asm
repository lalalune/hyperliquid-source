03f19f10  4157                           push r15
03f19f12  4156                           push r14
03f19f14  53                             push rbx
03f19f15  4883ec50                       sub rsp, 0x50
03f19f19  4889fb                         mov rbx, rdi
03f19f1c  48833e00                       cmp qword ptr [rsi], 0
03f19f20  7438                           je 0x3f19f5a
03f19f22  0f1006                         movups xmm0, xmmword ptr [rsi]
03f19f25  0f104e10                       movups xmm1, xmmword ptr [rsi + 0x10]
03f19f29  0f105620                       movups xmm2, xmmword ptr [rsi + 0x20]
03f19f2d  0f29542440                     movaps xmmword ptr [rsp + 0x40], xmm2
03f19f32  0f294c2430                     movaps xmmword ptr [rsp + 0x30], xmm1
03f19f37  0f29442420                     movaps xmmword ptr [rsp + 0x20], xmm0
03f19f3c  4889e7                         mov rdi, rsp
03f19f3f  488d742420                     lea rsi, [rsp + 0x20]
03f19f44  e8b7c97eff                     call 0x3706900
03f19f49  488b0424                       mov rax, qword ptr [rsp]
03f19f4d  4c8b742408                     mov r14, qword ptr [rsp + 8]
03f19f52  f30f6f442410                   movdqu xmm0, xmmword ptr [rsp + 0x10]
03f19f58  eb2a                           jmp 0x3f19f84
03f19f5a  4c8b7608                       mov r14, qword ptr [rsi + 8]
03f19f5e  4c8b7e10                       mov r15, qword ptr [rsi + 0x10]
03f19f62  0f104618                       movups xmm0, xmmword ptr [rsi + 0x18]
03f19f66  0f290424                       movaps xmmword ptr [rsp], xmm0
03f19f6a  4889542410                     mov qword ptr [rsp + 0x10], rdx
03f19f6f  4889e2                         mov rdx, rsp
03f19f72  4c89f7                         mov rdi, r14
03f19f75  4c89fe                         mov rsi, r15
03f19f78  e8232b6300                     call 0x454caa0
03f19f7d  66490f6ec7                     movq xmm0, r15
03f19f82  31c0                           xor eax, eax
03f19f84  488903                         mov qword ptr [rbx], rax
03f19f87  4c897308                       mov qword ptr [rbx + 8], r14
03f19f8b  f30f7f4310                     movdqu xmmword ptr [rbx + 0x10], xmm0
03f19f90  4889d8                         mov rax, rbx
03f19f93  4883c450                       add rsp, 0x50
03f19f97  5b                             pop rbx
03f19f98  415e                           pop r14
03f19f9a  415f                           pop r15
03f19f9c  c3                             ret
03f1a750  488b07                         mov rax, qword ptr [rdi]
03f1a753  4885c0                         test rax, rax
03f1a756  740f                           je 0x3f1a767
03f1a758  488b4f10                       mov rcx, qword ptr [rdi + 0x10]
03f1a75c  488d04c8                       lea rax, [rax + rcx*8]
03f1a760  4805b8000000                   add rax, 0xb8
03f1a766  c3                             ret
03f1a767  488b4f08                       mov rcx, qword ptr [rdi + 8]
03f1a76b  488b4710                       mov rax, qword ptr [rdi + 0x10]
03f1a76f  483b4118                       cmp rax, qword ptr [rcx + 0x18]
03f1a773  7324                           jae 0x3f1a799
03f1a775  48034110                       add rax, qword ptr [rcx + 0x10]
03f1a779  488b11                         mov rdx, qword ptr [rcx]
03f1a77c  31f6                           xor esi, esi
03f1a77e  4839d0                         cmp rax, rdx
03f1a781  480f43f2                       cmovae rsi, rdx
03f1a785  488b4908                       mov rcx, qword ptr [rcx + 8]
03f1a789  4829f0                         sub rax, rsi
03f1a78c  488d0440                       lea rax, [rax + rax*2]
03f1a790  488d04c1                       lea rax, [rcx + rax*8]
03f1a794  4883c010                       add rax, 0x10
03f1a798  c3                             ret
03f1a799  50                             push rax
03f1a79a  488d3dacba8afc                 lea rdi, [rip - 0x3754554]
03f1a7a1  488d15e0345602                 lea rdx, [rip + 0x25634e0]
03f1a7a8  be14000000                     mov esi, 0x14
03f1a7ad  ff15bd4f5c02                   call qword ptr [rip + 0x25c4fbd]
03706900  4157                           push r15
03706902  4156                           push r14
03706904  4154                           push r12
03706906  53                             push rbx
03706907  4883ec58                       sub rsp, 0x58
0370690b  4989d7                         mov r15, rdx
0370690e  4989f6                         mov r14, rsi
03706911  4889fb                         mov rbx, rdi
03706914  48837e1800                     cmp qword ptr [rsi + 0x18], 0
03706919  7451                           je 0x370696c
0370691b  498d4618                       lea rax, [r14 + 0x18]
0370691f  488b4810                       mov rcx, qword ptr [rax + 0x10]
03706923  48894c2430                     mov qword ptr [rsp + 0x30], rcx
03706928  0f1000                         movups xmm0, xmmword ptr [rax]
0370692b  0f29442420                     movaps xmmword ptr [rsp + 0x20], xmm0
03706930  410f104608                     movups xmm0, xmmword ptr [r14 + 8]
03706935  0f29442440                     movaps xmmword ptr [rsp + 0x40], xmm0
0370693a  4d8d4e30                       lea r9, [r14 + 0x30]
0370693e  488d7c2408                     lea rdi, [rsp + 8]
03706943  488d742420                     lea rsi, [rsp + 0x20]
03706948  488d542440                     lea rdx, [rsp + 0x40]
0370694d  4c89f9                         mov rcx, r15
03706950  4d89f0                         mov r8, r14
03706953  e80834dfff                     call 0x34f9d60
03706958  4d8b26                         mov r12, qword ptr [r14]
0370695b  488b442408                     mov rax, qword ptr [rsp + 8]
03706960  488b542410                     mov rdx, qword ptr [rsp + 0x10]
03706965  488b4c2418                     mov rcx, qword ptr [rsp + 0x18]
0370696a  eb63                           jmp 0x37069cf
0370696c  4d8b26                         mov r12, qword ptr [r14]
0370696f  bf18010000                     mov edi, 0x118
03706974  ff15068bdd02                   call qword ptr [rip + 0x2dd8b06]
0370697a  4885c0                         test rax, rax
0370697d  7476                           je 0x37069f5
0370697f  48c780b000000000000000         mov qword ptr [rax + 0xb0], 0
0370698a  66c780120100000000             mov word ptr [rax + 0x112], 0
03706993  49890424                       mov qword ptr [r12], rax
03706997  49c744240800000000             mov qword ptr [r12 + 8], 0
037069a0  0fb78812010000                 movzx ecx, word ptr [rax + 0x112]
037069a7  4883f90b                       cmp rcx, 0xb
037069ab  7358                           jae 0x3706a05
037069ad  8d5101                         lea edx, [rcx + 1]
037069b0  66899012010000                 mov word ptr [rax + 0x112], dx
037069b7  89ca                           mov edx, ecx
037069b9  c1e204                         shl edx, 4
037069bc  410f104608                     movups xmm0, xmmword ptr [r14 + 8]
037069c1  0f110410                       movups xmmword ptr [rax + rdx], xmm0
037069c5  4c89bcc8b8000000               mov qword ptr [rax + rcx*8 + 0xb8], r15
037069cd  31d2                           xor edx, edx
037069cf  49ff442410                     inc qword ptr [r12 + 0x10]
037069d4  498b36                         mov rsi, qword ptr [r14]
037069d7  488903                         mov qword ptr [rbx], rax
037069da  48895308                       mov qword ptr [rbx + 8], rdx
037069de  48894b10                       mov qword ptr [rbx + 0x10], rcx
037069e2  48897318                       mov qword ptr [rbx + 0x18], rsi
037069e6  4889d8                         mov rax, rbx
037069e9  4883c458                       add rsp, 0x58
037069ed  5b                             pop rbx
037069ee  415c                           pop r12
037069f0  415e                           pop r14
037069f2  415f                           pop r15
037069f4  c3                             ret
037069f5  bf08000000                     mov edi, 8
037069fa  be18010000                     mov esi, 0x118
037069ff  ff158b8add02                   call qword ptr [rip + 0x2dd8a8b]
03706a05  488d3db41bd5fc                 lea rdi, [rip - 0x32ae44c]
03706a0c  488d156de6d502                 lea rdx, [rip + 0x2d5e66d]
03706a13  be20000000                     mov esi, 0x20
03706a18  ff15128ddd02                   call qword ptr [rip + 0x2dd8d12]
0454caa0  4157                           push r15
0454caa2  4156                           push r14
0454caa4  4154                           push r12
0454caa6  53                             push rbx
0454caa7  50                             push rax
0454caa8  4c8b4718                       mov r8, qword ptr [rdi + 0x18]
0454caac  4c39c6                         cmp rsi, r8
0454caaf  0f87cf000000                   ja 0x454cb84
0454cab5  4889d3                         mov rbx, rdx
0454cab8  4989f7                         mov r15, rsi
0454cabb  4989fe                         mov r14, rdi
0454cabe  488b3f                         mov rdi, qword ptr [rdi]
0454cac1  4939f8                         cmp r8, rdi
0454cac4  7510                           jne 0x454cad6
0454cac6  4c89f7                         mov rdi, r14
0454cac9  ff1531e3f901                   call qword ptr [rip + 0x1f9e331]
0454cacf  498b3e                         mov rdi, qword ptr [r14]
0454cad2  4d8b4618                       mov r8, qword ptr [r14 + 0x18]
0454cad6  4d29f8                         sub r8, r15
0454cad9  498b5610                       mov rdx, qword ptr [r14 + 0x10]
0454cadd  4d39f8                         cmp r8, r15
0454cae0  7347                           jae 0x454cb29
0454cae2  4a8d043a                       lea rax, [rdx + r15]
0454cae6  4531e4                         xor r12d, r12d
0454cae9  4839f8                         cmp rax, rdi
0454caec  4889f9                         mov rcx, rdi
0454caef  490f42cc                       cmovb rcx, r12
0454caf3  4829c8                         sub rax, rcx
0454caf6  4a8d0c3a                       lea rcx, [rdx + r15]
0454cafa  48ffc1                         inc rcx
0454cafd  4839f9                         cmp rcx, rdi
0454cb00  4889fa                         mov rdx, rdi
0454cb03  490f42d4                       cmovb rdx, r12
0454cb07  4829d1                         sub rcx, rdx
0454cb0a  498b7608                       mov rsi, qword ptr [r14 + 8]
0454cb0e  4889c2                         mov rdx, rax
0454cb11  e88a6f0200                     call 0x4573aa0
0454cb16  4d037e10                       add r15, qword ptr [r14 + 0x10]
0454cb1a  498b06                         mov rax, qword ptr [r14]
0454cb1d  4939c7                         cmp r15, rax
0454cb20  490f42c4                       cmovb rax, r12
0454cb24  4929c7                         sub r15, rax
0454cb27  eb31                           jmp 0x454cb5a
0454cb29  488d42ff                       lea rax, [rdx - 1]
0454cb2d  4889c1                         mov rcx, rax
0454cb30  4801f9                         add rcx, rdi
0454cb33  480f43c8                       cmovae rcx, rax
0454cb37  49894e10                       mov qword ptr [r14 + 0x10], rcx
0454cb3b  498b7608                       mov rsi, qword ptr [r14 + 8]
0454cb3f  4d89f8                         mov r8, r15
0454cb42  e8596f0200                     call 0x4573aa0
0454cb47  4d037e10                       add r15, qword ptr [r14 + 0x10]
0454cb4b  498b06                         mov rax, qword ptr [r14]
0454cb4e  31c9                           xor ecx, ecx
0454cb50  4939c7                         cmp r15, rax
0454cb53  480f43c8                       cmovae rcx, rax
0454cb57  4929cf                         sub r15, rcx
0454cb5a  4b8d047f                       lea rax, [r15 + r15*2]
0454cb5e  48c1e003                       shl rax, 3
0454cb62  49034608                       add rax, qword ptr [r14 + 8]
0454cb66  49ff4618                       inc qword ptr [r14 + 0x18]
0454cb6a  488b4b10                       mov rcx, qword ptr [rbx + 0x10]
0454cb6e  48894810                       mov qword ptr [rax + 0x10], rcx
0454cb72  0f1003                         movups xmm0, xmmword ptr [rbx]
0454cb75  0f1100                         movups xmmword ptr [rax], xmm0
0454cb78  4883c408                       add rsp, 8
0454cb7c  5b                             pop rbx
0454cb7d  415c                           pop r12
0454cb7f  415e                           pop r14
0454cb81  415f                           pop r15
0454cb83  c3                             ret
0454cb84  488d3d227228fc                 lea rdi, [rip - 0x3d78dde]
0454cb8b  488d15d627f401                 lea rdx, [rip + 0x1f427d6]
0454cb92  be27000000                     mov esi, 0x27
0454cb97  ff151b2bf901                   call qword ptr [rip + 0x1f92b1b]
03c48fdf  488db424a8000000               lea rsi, [rsp + 0xa8]
03c48fe7  488d7c2460                     lea rdi, [rsp + 0x60]
03c48fec  488b542408                     mov rdx, qword ptr [rsp + 8]
03c48ff1  e81a0f2d00                     call 0x3f19f10
03c48ff6  488d7c2460                     lea rdi, [rsp + 0x60]
03c48ffb  e850172d00                     call 0x3f1a750
