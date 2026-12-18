02692260  55                           push rbp
02692261  4157                         push r15
02692263  4156                         push r14
02692265  4155                         push r13
02692267  4154                         push r12
02692269  53                           push rbx
0269226a  4883ec38                     sub rsp, 0x38
0269226e  4889f5                       mov rbp, rsi
02692271  48897c2410                   mov qword ptr [rsp + 0x10], rdi
02692276  4889542408                   mov qword ptr [rsp + 8], rdx
0269227b  4889d7                       mov rdi, rdx
0269227e  48890c24                     mov qword ptr [rsp], rcx
02692282  ff5130                       call qword ptr [rcx + 0x30]
02692285  4889442430                   mov qword ptr [rsp + 0x30], rax
0269228a  488b4d18                     mov rcx, qword ptr [rbp + 0x18]
0269228e  4885c9                       test rcx, rcx
02692291  0f84e9000000                 je 0x2692380
02692297  4989d4                       mov r12, rdx
0269229a  488b4520                     mov rax, qword ptr [rbp + 0x20]
0269229e  4889442418                   mov qword ptr [rsp + 0x18], rax
026922a3  0fb79922030000               movzx ebx, word ptr [rcx + 0x322]
026922aa  488da980000000               lea rbp, [rcx + 0x80]
026922b1  48895c2420                   mov qword ptr [rsp + 0x20], rbx
026922b6  c1e304                       shl ebx, 4
026922b9  49c7c7ffffffff               mov r15, 0xffffffffffffffff
026922c0  48894c2428                   mov qword ptr [rsp + 0x28], rcx
026922c5  66662e0f1f840000000000       nop word ptr cs:[rax + rax]
026922d0  4885db                       test rbx, rbx
026922d3  745b                         je 0x2692330
026922d5  4c8d7110                     lea r14, [rcx + 0x10]
026922d9  488b31                       mov rsi, qword ptr [rcx]
026922dc  488b5108                     mov rdx, qword ptr [rcx + 8]
026922e0  4d89e5                       mov r13, r12
026922e3  4929d5                       sub r13, rdx
026922e6  490f42d4                     cmovb rdx, r12
026922ea  488b7c2430                   mov rdi, qword ptr [rsp + 0x30]
026922ef  ff155bd8e403                 call qword ptr [rip + 0x3e4d85b]
026922f5  4898                         cdqe
026922f7  85c0                         test eax, eax
026922f9  4c0f45e8                     cmovne r13, rax
026922fd  4d85ed                       test r13, r13
02692300  0f98c1                       sets cl
02692303  0f9fc0                       setg al
02692306  28c8                         sub al, cl
02692308  4883c538                     add rbp, 0x38
0269230c  49ffc7                       inc r15
0269230f  4883c3f0                     add rbx, -0x10
02692313  4c89f1                       mov rcx, r14
02692316  3c01                         cmp al, 1
02692318  74b6                         je 0x26922d0
0269231a  0fb6c0                       movzx eax, al
0269231d  85c0                         test eax, eax
0269231f  7436                         je 0x2692357
02692321  eb12                         jmp 0x2692335
02692323  666666662e0f1f840000000000   nop word ptr cs:[rax + rax]
02692330  4c8b7c2420                   mov r15, qword ptr [rsp + 0x20]
02692335  488b442418                   mov rax, qword ptr [rsp + 0x18]
0269233a  4883e801                     sub rax, 1
0269233e  488b4c2428                   mov rcx, qword ptr [rsp + 0x28]
02692343  723b                         jb 0x2692380
02692345  4889442418                   mov qword ptr [rsp + 0x18], rax
0269234a  4a8b8cf928030000             mov rcx, qword ptr [rcx + r15*8 + 0x328]
02692352  e94cffffff                   jmp 0x26922a3
02692357  488b4530                     mov rax, qword ptr [rbp + 0x30]
0269235b  4c8b7c2410                   mov r15, qword ptr [rsp + 0x10]
02692360  49894730                     mov qword ptr [r15 + 0x30], rax
02692364  0f104500                     movups xmm0, xmmword ptr [rbp]
02692368  0f104d10                     movups xmm1, xmmword ptr [rbp + 0x10]
0269236c  0f105520                     movups xmm2, xmmword ptr [rbp + 0x20]
02692370  410f115720                   movups xmmword ptr [r15 + 0x20], xmm2
02692375  410f114f10                   movups xmmword ptr [r15 + 0x10], xmm1
0269237a  410f1107                     movups xmmword ptr [r15], xmm0
0269237e  eb0c                         jmp 0x269238c
02692380  4c8b7c2410                   mov r15, qword ptr [rsp + 0x10]
02692385  49c70706000000               mov qword ptr [r15], 6
0269238c  4c8b3424                     mov r14, qword ptr [rsp]
02692390  498b06                       mov rax, qword ptr [r14]
02692393  4885c0                       test rax, rax
02692396  488b5c2408                   mov rbx, qword ptr [rsp + 8]
0269239b  7405                         je 0x26923a2
0269239d  4889df                       mov rdi, rbx
026923a0  ffd0                         call rax
026923a2  498b7608                     mov rsi, qword ptr [r14 + 8]
026923a6  4885f6                       test rsi, rsi
026923a9  7421                         je 0x26923cc
026923ab  498b4610                     mov rax, qword ptr [r14 + 0x10]
026923af  f3480fbcc8                   tzcnt rcx, rax
026923b4  31d2                         xor edx, edx
026923b6  4839f0                       cmp rax, rsi
026923b9  0f47d1                       cmova edx, ecx
026923bc  4883f811                     cmp rax, 0x11
026923c0  0f43d1                       cmovae edx, ecx
026923c3  4889df                       mov rdi, rbx
026923c6  ff15d4d0e403                 call qword ptr [rip + 0x3e4d0d4]
026923cc  4c89f8                       mov rax, r15
026923cf  4883c438                     add rsp, 0x38
026923d3  5b                           pop rbx
026923d4  415c                         pop r12
026923d6  415d                         pop r13
026923d8  415e                         pop r14
026923da  415f                         pop r15
026923dc  5d                           pop rbp
026923dd  c3                           ret
026923de  4989c7                       mov r15, rax
026923e1  498b7608                     mov rsi, qword ptr [r14 + 8]
026923e5  4885f6                       test rsi, rsi
026923e8  7440                         je 0x269242a
026923ea  488b0424                     mov rax, qword ptr [rsp]
026923ee  488b4010                     mov rax, qword ptr [rax + 0x10]
026923f2  f3480fbcc8                   tzcnt rcx, rax
026923f7  31d2                         xor edx, edx
026923f9  4839f0                       cmp rax, rsi
026923fc  0f47d1                       cmova edx, ecx
026923ff  4883f811                     cmp rax, 0x11
02692403  0f43d1                       cmovae edx, ecx
02692406  488b7c2408                   mov rdi, qword ptr [rsp + 8]
0269240b  ff158fd0e403                 call qword ptr [rip + 0x3e4d08f]
02692411  4c89ff                       mov rdi, r15
02692414  e837e6d503                   call 0x63f0a50
02692419  4989c7                       mov r15, rax
0269241c  488b7c2408                   mov rdi, qword ptr [rsp + 8]
02692421  488b3424                     mov rsi, qword ptr [rsp]
02692425  e8d6400200                   call 0x26b6500
0269242a  4c89ff                       mov rdi, r15
0269242d  e81ee6d503                   call 0x63f0a50
02692432  ff1588d0e403                 call qword ptr [rip + 0x3e4d088]
