5826990 55                       push rbp
5826991 4157                     push r15
5826993 4156                     push r14
5826995 4155                     push r13
5826997 4154                     push r12
5826999 53                       push rbx
582699a 4883ec28                 sub rsp, 0x28
582699e 4989d6                   mov r14, rdx
58269a1 4989f4                   mov r12, rsi
58269a4 4889fb                   mov rbx, rdi
58269a7 4c8b7e18                 mov r15, qword ptr [rsi + 0x18]
58269ab 488d7210                 lea rsi, [rdx + 0x10]
58269af 488d7c2408               lea rdi, [rsp + 8]
58269b4 4c89fa                   mov rdx, r15
58269b7 e854bfffff               call 0x5822910
58269bc 837c240808               cmp dword ptr [rsp + 8], 8
58269c1 7537                     jne 0x58269fa
58269c3 4d85ff                   test r15, r15
58269c6 48891c24                 mov qword ptr [rsp], rbx
58269ca 7444                     je 0x5826a10
58269cc 498b2c24                 mov rbp, qword ptr [r12]
58269d0 498b442410               mov rax, qword ptr [r12 + 0x10]
58269d5 31c9                     xor ecx, ecx
58269d7 4839e8                   cmp rax, rbp
58269da 480f43cd                 cmovae rcx, rbp
58269de 4829c8                   sub rax, rcx
58269e1 4889e9                   mov rcx, rbp
58269e4 4829c1                   sub rcx, rax
58269e7 4d89fd                   mov r13, r15
58269ea 4929cd                   sub r13, rcx
58269ed 7728                     ja 0x5826a17
58269ef 4901c7                   add r15, rax
58269f2 4531ed                   xor r13d, r13d
58269f5 4c89fd                   mov rbp, r15
58269f8 eb1d                     jmp 0x5826a17
58269fa 0f10442408               movups xmm0, xmmword ptr [rsp + 8]
58269ff 0f104c2418               movups xmm1, xmmword ptr [rsp + 0x18]
5826a04 0f114b10                 movups xmmword ptr [rbx + 0x10], xmm1
5826a08 0f1103                   movups xmmword ptr [rbx], xmm0
5826a0b e9ef000000               jmp 0x5826aff
5826a10 31c0                     xor eax, eax
5826a12 31ed                     xor ebp, ebp
5826a14 4531ed                   xor r13d, r13d
5826a17 498b5c2408               mov rbx, qword ptr [r12 + 8]
5826a1c 48c1e005                 shl rax, 5
5826a20 4801d8                   add rax, rbx
5826a23 48c1e505                 shl rbp, 5
5826a27 4801dd                   add rbp, rbx
5826a2a 49c1e505                 shl r13, 5
5826a2e 4901dd                   add r13, rbx
5826a31 4c8d642408               lea r12, [rsp + 8]
5826a36 4839e8                   cmp rax, rbp
5826a39 7415                     je 0x5826a50
5826a3b 0f1f440000               nop dword ptr [rax + rax]
5826a40 4989c7                   mov r15, rax
5826a43 eb20                     jmp 0x5826a65
5826a45 66662e0f1f840000000000   nop word ptr cs:[rax + rax]
5826a50 4c39eb                   cmp rbx, r13
5826a53 4989df                   mov r15, rbx
5826a56 4c89ed                   mov rbp, r13
5826a59 4889c3                   mov rbx, rax
5826a5c 4989c5                   mov r13, rax
5826a5f 0f848f000000             je 0x5826af4
5826a65 498b4610                 mov rax, qword ptr [r14 + 0x10]
5826a69 498b7620                 mov rsi, qword ptr [r14 + 0x20]
5826a6d 4829f0                   sub rax, rsi
5826a70 4883f813                 cmp rax, 0x13
5826a74 7644                     jbe 0x5826aba
5826a76 498b4618                 mov rax, qword ptr [r14 + 0x18]
5826a7a 418b4f10                 mov ecx, dword ptr [r15 + 0x10]
5826a7e 894c3010                 mov dword ptr [rax + rsi + 0x10], ecx
5826a82 410f1007                 movups xmm0, xmmword ptr [r15]
5826a86 0f110430                 movups xmmword ptr [rax + rsi], xmm0
5826a8a 4883c614                 add rsi, 0x14
5826a8e 49897620                 mov qword ptr [r14 + 0x20], rsi
5826a92 498d7714                 lea rsi, [r15 + 0x14]
5826a96 4c89e7                   mov rdi, r12
5826a99 4c89f2                   mov rdx, r14
5826a9c e88f3d6aff               call 0x4eca830
5826aa1 488b442408               mov rax, qword ptr [rsp + 8]
5826aa6 4883f808                 cmp rax, 8
5826aaa 752d                     jne 0x5826ad9
5826aac 4983c720                 add r15, 0x20
5826ab0 4c89f8                   mov rax, r15
5826ab3 4839e8                   cmp rax, rbp
5826ab6 7588                     jne 0x5826a40
5826ab8 eb96                     jmp 0x5826a50
5826aba ba14000000               mov edx, 0x14
5826abf b901000000               mov ecx, 1
5826ac4 41b801000000             mov r8d, 1
5826aca 498d7e10                 lea rdi, [r14 + 0x10]
5826ace e83dcf1300               call 0x5963a10
5826ad3 498b7620                 mov rsi, qword ptr [r14 + 0x20]
5826ad7 eb9d                     jmp 0x5826a76
5826ad9 488b4c2420               mov rcx, qword ptr [rsp + 0x20]
5826ade 488b1c24                 mov rbx, qword ptr [rsp]
5826ae2 48894b18                 mov qword ptr [rbx + 0x18], rcx
5826ae6 0f10442410               movups xmm0, xmmword ptr [rsp + 0x10]
5826aeb 0f114308                 movups xmmword ptr [rbx + 8], xmm0
5826aef 488903                   mov qword ptr [rbx], rax
5826af2 eb0b                     jmp 0x5826aff
5826af4 488b1c24                 mov rbx, qword ptr [rsp]
5826af8 48c70308000000           mov qword ptr [rbx], 8
5826aff 4889d8                   mov rax, rbx
5826b02 4883c428                 add rsp, 0x28
5826b06 5b                       pop rbx
5826b07 415c                     pop r12
5826b09 415d                     pop r13
5826b0b 415e                     pop r14
5826b0d 415f                     pop r15
5826b0f 5d                       pop rbp
5826b10 c3                       ret
