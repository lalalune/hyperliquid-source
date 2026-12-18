00000000 55                             push rbp
00000001 4157                           push r15
00000003 4156                           push r14
00000005 4155                           push r13
00000007 4154                           push r12
00000009 53                             push rbx
0000000a 4883ec58                       sub rsp, 0x58
0000000e 4889d1                         mov rcx, rdx
00000011 4989d4                         mov r12, rdx
00000014 4929f4                         sub r12, rsi
00000017 48bacdcccccccccccccc           movabs rdx, 0xcccccccccccccccd
00000021 4c89e0                         mov rax, r12
00000024 48f7e2                         mul rdx
00000027 48b8f8ffffffffffff7f           movabs rax, 0x7ffffffffffffff8
00000031 4939c4                         cmp r12, rax
00000034 760f                           jbe 0x45
00000036 4531ed                         xor r13d, r13d
00000039 4c89ef                         mov rdi, r13
0000003c 4c89e6                         mov rsi, r12
0000003f ff1500000000                   call qword ptr [rip]
00000045 4989f6                         mov r14, rsi
00000048 4839f1                         cmp rcx, rsi
0000004b 0f84ba000000                   je 0x10b
00000051 4889d3                         mov rbx, rdx
00000054 48897c2420                     mov qword ptr [rsp + 0x20], rdi
00000059 ff1500000000                   call qword ptr [rip]
0000005f 41bd08000000                   mov r13d, 8
00000065 be08000000                     mov esi, 8
0000006a 4c89e7                         mov rdi, r12
0000006d ff1500000000                   call qword ptr [rip]
00000073 4885c0                         test rax, rax
00000076 74c1                           je 0x39
00000078 4989c7                         mov r15, rax
0000007b 48c1eb05                       shr rbx, 5
0000007f 48895c2408                     mov qword ptr [rsp + 8], rbx
00000084 4889442410                     mov qword ptr [rsp + 0x10], rax
00000089 4531ed                         xor r13d, r13d
0000008c 48895c2428                     mov qword ptr [rsp + 0x28], rbx
00000091 6666666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
000000a0 450fb66621                     movzx r12d, byte ptr [r14 + 0x21]
000000a5 410fb66e20                     movzx ebp, byte ptr [r14 + 0x20]
000000aa 498b5e18                       mov rbx, qword ptr [r14 + 0x18]
000000ae 488d7c2430                     lea rdi, [rsp + 0x30]
000000b3 4c89f6                         mov rsi, r14
000000b6 ff1500000000                   call qword ptr [rip]
000000bc 48895c2448                     mov qword ptr [rsp + 0x48], rbx
000000c1 40886c2450                     mov byte ptr [rsp + 0x50], bpl
000000c6 4488642451                     mov byte ptr [rsp + 0x51], r12b
000000cb 0f10442430                     movups xmm0, xmmword ptr [rsp + 0x30]
000000d0 410f1107                       movups xmmword ptr [r15], xmm0
000000d4 488b442450                     mov rax, qword ptr [rsp + 0x50]
000000d9 49894720                       mov qword ptr [r15 + 0x20], rax
000000dd 488b442440                     mov rax, qword ptr [rsp + 0x40]
000000e2 49894710                       mov qword ptr [r15 + 0x10], rax
000000e6 488b442448                     mov rax, qword ptr [rsp + 0x48]
000000eb 49894718                       mov qword ptr [r15 + 0x18], rax
000000ef 49ffc5                         inc r13
000000f2 4983c728                       add r15, 0x28
000000f6 4983c628                       add r14, 0x28
000000fa 488b5c2428                     mov rbx, qword ptr [rsp + 0x28]
000000ff 4c39eb                         cmp rbx, r13
00000102 759c                           jne 0xa0
00000104 488b7c2420                     mov rdi, qword ptr [rsp + 0x20]
00000109 eb14                           jmp 0x11f
0000010b 48c744240800000000             mov qword ptr [rsp + 8], 0
00000114 48c744241008000000             mov qword ptr [rsp + 0x10], 8
0000011d 31db                           xor ebx, ebx
0000011f 48895c2418                     mov qword ptr [rsp + 0x18], rbx
00000124 48895f10                       mov qword ptr [rdi + 0x10], rbx
00000128 488b442408                     mov rax, qword ptr [rsp + 8]
0000012d 488907                         mov qword ptr [rdi], rax
00000130 488b442410                     mov rax, qword ptr [rsp + 0x10]
00000135 48894708                       mov qword ptr [rdi + 8], rax
00000139 4889f8                         mov rax, rdi
0000013c 4883c458                       add rsp, 0x58
00000140 5b                             pop rbx
00000141 415c                           pop r12
00000143 415d                           pop r13
00000145 415e                           pop r14
00000147 415f                           pop r15
00000149 5d                             pop rbp
0000014a c3                             ret
0000014b 4889c3                         mov rbx, rax
0000014e 4c896c2418                     mov qword ptr [rsp + 0x18], r13
00000153 488d7c2408                     lea rdi, [rsp + 8]
00000158 e800000000                     call 0x15d
0000015d 4889df                         mov rdi, rbx
00000160 e800000000                     call 0x165
