00000000  55                           push rbp
00000001  4157                         push r15
00000003  4156                         push r14
00000005  4155                         push r13
00000007  4154                         push r12
00000009  53                           push rbx
0000000a  4883ec38                     sub rsp, 0x38
0000000e  4889f5                       mov rbp, rsi
00000011  48893c24                     mov qword ptr [rsp], rdi
00000015  4889542410                   mov qword ptr [rsp + 0x10], rdx
0000001a  4889d7                       mov rdi, rdx
0000001d  48894c2408                   mov qword ptr [rsp + 8], rcx
00000022  ff5130                       call qword ptr [rcx + 0x30]
00000025  4889442430                   mov qword ptr [rsp + 0x30], rax
0000002a  488b4d18                     mov rcx, qword ptr [rbp + 0x18]
0000002e  4885c9                       test rcx, rcx
00000031  0f84e8000000                 je 0x11f
00000037  4989d4                       mov r12, rdx
0000003a  488b4520                     mov rax, qword ptr [rbp + 0x20]
0000003e  4889442418                   mov qword ptr [rsp + 0x18], rax
00000043  0fb79922030000               movzx ebx, word ptr [rcx + 0x322]
0000004a  488da980000000               lea rbp, [rcx + 0x80]
00000051  48895c2420                   mov qword ptr [rsp + 0x20], rbx
00000056  c1e304                       shl ebx, 4
00000059  49c7c6ffffffff               mov r14, 0xffffffffffffffff
00000060  48894c2428                   mov qword ptr [rsp + 0x28], rcx
00000065  66662e0f1f840000000000       nop word ptr cs:[rax + rax]
00000070  4885db                       test rbx, rbx
00000073  745b                         je 0xd0
00000075  4c8d7910                     lea r15, [rcx + 0x10]
00000079  488b31                       mov rsi, qword ptr [rcx]
0000007c  488b5108                     mov rdx, qword ptr [rcx + 8]
00000080  4d89e5                       mov r13, r12
00000083  4929d5                       sub r13, rdx
00000086  490f42d4                     cmovb rdx, r12
0000008a  488b7c2430                   mov rdi, qword ptr [rsp + 0x30]
0000008f  ff1500000000                 call qword ptr [rip]
00000095  4898                         cdqe
00000097  85c0                         test eax, eax
00000099  4c0f45e8                     cmovne r13, rax
0000009d  4d85ed                       test r13, r13
000000a0  0f98c1                       sets cl
000000a3  0f9fc0                       setg al
000000a6  28c8                         sub al, cl
000000a8  4883c538                     add rbp, 0x38
000000ac  49ffc6                       inc r14
000000af  4883c3f0                     add rbx, -0x10
000000b3  4c89f9                       mov rcx, r15
000000b6  3c01                         cmp al, 1
000000b8  74b6                         je 0x70
000000ba  0fb6c0                       movzx eax, al
000000bd  85c0                         test eax, eax
000000bf  7436                         je 0xf7
000000c1  eb12                         jmp 0xd5
000000c3  666666662e0f1f840000000000   nop word ptr cs:[rax + rax]
000000d0  4c8b742420                   mov r14, qword ptr [rsp + 0x20]
000000d5  488b442418                   mov rax, qword ptr [rsp + 0x18]
000000da  4883e801                     sub rax, 1
000000de  488b4c2428                   mov rcx, qword ptr [rsp + 0x28]
000000e3  723a                         jb 0x11f
000000e5  4889442418                   mov qword ptr [rsp + 0x18], rax
000000ea  4a8b8cf128030000             mov rcx, qword ptr [rcx + r14*8 + 0x328]
000000f2  e94cffffff                   jmp 0x43
000000f7  488b4530                     mov rax, qword ptr [rbp + 0x30]
000000fb  4c8b3424                     mov r14, qword ptr [rsp]
000000ff  49894630                     mov qword ptr [r14 + 0x30], rax
00000103  0f104500                     movups xmm0, xmmword ptr [rbp]
00000107  0f104d10                     movups xmm1, xmmword ptr [rbp + 0x10]
0000010b  0f105520                     movups xmm2, xmmword ptr [rbp + 0x20]
0000010f  410f115620                   movups xmmword ptr [r14 + 0x20], xmm2
00000114  410f114e10                   movups xmmword ptr [r14 + 0x10], xmm1
00000119  410f1106                     movups xmmword ptr [r14], xmm0
0000011d  eb0b                         jmp 0x12a
0000011f  4c8b3424                     mov r14, qword ptr [rsp]
00000123  49c70606000000               mov qword ptr [r14], 6
0000012a  4c8b7c2408                   mov r15, qword ptr [rsp + 8]
0000012f  498b07                       mov rax, qword ptr [r15]
00000132  4885c0                       test rax, rax
00000135  488b5c2410                   mov rbx, qword ptr [rsp + 0x10]
0000013a  7405                         je 0x141
0000013c  4889df                       mov rdi, rbx
0000013f  ffd0                         call rax
00000141  498b7708                     mov rsi, qword ptr [r15 + 8]
00000145  4885f6                       test rsi, rsi
00000148  7421                         je 0x16b
0000014a  498b4710                     mov rax, qword ptr [r15 + 0x10]
0000014e  f3480fbcc8                   tzcnt rcx, rax
00000153  31d2                         xor edx, edx
00000155  4839f0                       cmp rax, rsi
00000158  0f47d1                       cmova edx, ecx
0000015b  4883f811                     cmp rax, 0x11
0000015f  0f43d1                       cmovae edx, ecx
00000162  4889df                       mov rdi, rbx
00000165  ff1500000000                 call qword ptr [rip]
0000016b  4c89f0                       mov rax, r14
0000016e  4883c438                     add rsp, 0x38
00000172  5b                           pop rbx
00000173  415c                         pop r12
00000175  415d                         pop r13
00000177  415e                         pop r14
00000179  415f                         pop r15
0000017b  5d                           pop rbp
0000017c  c3                           ret
0000017d  4989c6                       mov r14, rax
00000180  4889df                       mov rdi, rbx
00000183  4c89fe                       mov rsi, r15
00000186  e800000000                   call 0x18b
0000018b  4c89f7                       mov rdi, r14
0000018e  e800000000                   call 0x193
00000193  4989c6                       mov r14, rax
00000196  488b7c2410                   mov rdi, qword ptr [rsp + 0x10]
0000019b  488b742408                   mov rsi, qword ptr [rsp + 8]
000001a0  e800000000                   call 0x1a5
000001a5  4c89f7                       mov rdi, r14
000001a8  e800000000                   call 0x1ad
000001ad  ff1500000000                 call qword ptr [rip]
