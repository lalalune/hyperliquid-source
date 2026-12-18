169bf30 55                       push rbp
169bf31 4157                     push r15
169bf33 4156                     push r14
169bf35 4155                     push r13
169bf37 4154                     push r12
169bf39 53                       push rbx
169bf3a 4883ec48                 sub rsp, 0x48
169bf3e 4989f4                   mov r12, rsi
169bf41 0fb62e                   movzx ebp, byte ptr [rsi]
169bf44 488b4e10                 mov rcx, qword ptr [rsi + 0x10]
169bf48 482b4e08                 sub rcx, qword ptr [rsi + 8]
169bf4c 31d2                     xor edx, edx
169bf4e 4084ed                   test bpl, bpl
169bf51 480f44ca                 cmove rcx, rdx
169bf55 440fb64638               movzx r8d, byte ptr [rsi + 0x38]
169bf5a 488b4648                 mov rax, qword ptr [rsi + 0x48]
169bf5e 482b4640                 sub rax, qword ptr [rsi + 0x40]
169bf62 4584c0                   test r8b, r8b
169bf65 480f44c2                 cmove rax, rdx
169bf69 4c8b6e70                 mov r13, qword ptr [rsi + 0x70]
169bf6d 4c8b7e78                 mov r15, qword ptr [rsi + 0x78]
169bf71 4c8bb688000000           mov r14, qword ptr [rsi + 0x88]
169bf78 4c89f3                   mov rbx, r14
169bf7b 4c29fb                   sub rbx, r15
169bf7e 4d85ed                   test r13, r13
169bf81 490f44dd                 cmove rbx, r13
169bf85 4801c8                   add rax, rcx
169bf88 4839c8                   cmp rax, rcx
169bf8b 0f82a0010000             jb 0x169c131
169bf91 4801c3                   add rbx, rax
169bf94 4839c3                   cmp rbx, rax
169bf97 0f8294010000             jb 0x169c131
169bf9d 498d442408               lea rax, [r12 + 8]
169bfa2 498d4c2440               lea rcx, [r12 + 0x40]
169bfa7 4885db                   test rbx, rbx
169bfaa 7910                     jns 0x169bfbc
169bfac 31ff                     xor edi, edi
169bfae 4889de                   mov rsi, rbx
169bfb1 ff15e134e404             call qword ptr [rip + 0x4e434e1]
169bfb7 e98e010000               jmp 0x169c14a
169bfbc 4c896c2408               mov qword ptr [rsp + 8], r13
169bfc1 48897c2440               mov qword ptr [rsp + 0x40], rdi
169bfc6 7431                     je 0x169bff9
169bfc8 4488442407               mov byte ptr [rsp + 7], r8b
169bfcd 4889df                   mov rdi, rbx
169bfd0 ff15aa34e404             call qword ptr [rip + 0x4e434aa]
169bfd6 4885c0                   test rax, rax
169bfd9 0f846d010000             je 0x169c14c
169bfdf 4989c5                   mov r13, rax
169bfe2 440fb6442407             movzx r8d, byte ptr [rsp + 7]
169bfe8 498d4c2440               lea rcx, [r12 + 0x40]
169bfed 498d442408               lea rax, [r12 + 8]
169bff2 4084ed                   test bpl, bpl
169bff5 750d                     jne 0x169c004
169bff7 eb34                     jmp 0x169c02d
169bff9 41bd01000000             mov r13d, 1
169bfff 4084ed                   test bpl, bpl
169c002 7429                     je 0x169c02d
169c004 0f1000                   movups xmm0, xmmword ptr [rax]
169c007 0f104810                 movups xmm1, xmmword ptr [rax + 0x10]
169c00b 0f105020                 movups xmm2, xmmword ptr [rax + 0x20]
169c00f 0f29442410               movaps xmmword ptr [rsp + 0x10], xmm0
169c014 0f29542430               movaps xmmword ptr [rsp + 0x30], xmm2
169c019 0f294c2420               movaps xmmword ptr [rsp + 0x20], xmm1
169c01e 488b442410               mov rax, qword ptr [rsp + 0x10]
169c023 488b6c2418               mov rbp, qword ptr [rsp + 0x18]
169c028 4829c5                   sub rbp, rax
169c02b 750f                     jne 0x169c03c
169c02d 31ed                     xor ebp, ebp
169c02f 48837c240800             cmp qword ptr [rsp + 8], 0
169c035 7531                     jne 0x169c068
169c037 e988000000               jmp 0x169c0c4
169c03c 488d3404                 lea rsi, [rsp + rax]
169c040 4883c620                 add rsi, 0x20
169c044 4c89ef                   mov rdi, r13
169c047 4889ea                   mov rdx, rbp
169c04a 4488442407               mov byte ptr [rsp + 7], r8b
169c04f ff15b334e404             call qword ptr [rip + 0x4e434b3]
169c055 498d4c2440               lea rcx, [r12 + 0x40]
169c05a 440fb6442407             movzx r8d, byte ptr [rsp + 7]
169c060 48837c240800             cmp qword ptr [rsp + 8], 0
169c066 745c                     je 0x169c0c4
169c068 498bb42480000000         mov rsi, qword ptr [r12 + 0x80]
169c070 4d39f7                   cmp r15, r14
169c073 742d                     je 0x169c0a2
169c075 66662e0f1f840000000000   nop word ptr cs:[rax + rax]
169c080 410f1007                 movups xmm0, xmmword ptr [r15]
169c084 410f104f10               movups xmm1, xmmword ptr [r15 + 0x10]
169c089 4983c720                 add r15, 0x20
169c08d 410f114c2d10             movups xmmword ptr [r13 + rbp + 0x10], xmm1
169c093 410f11442d00             movups xmmword ptr [r13 + rbp], xmm0
169c099 4883c520                 add rbp, 0x20
169c09d 4d39f7                   cmp r15, r14
169c0a0 75de                     jne 0x169c080
169c0a2 4885f6                   test rsi, rsi
169c0a5 741d                     je 0x169c0c4
169c0a7 48c1e605                 shl rsi, 5
169c0ab 488b7c2408               mov rdi, qword ptr [rsp + 8]
169c0b0 31d2                     xor edx, edx
169c0b2 4589c6                   mov r14d, r8d
169c0b5 4989cf                   mov r15, rcx
169c0b8 ff15e233e404             call qword ptr [rip + 0x4e433e2]
169c0be 4c89f9                   mov rcx, r15
169c0c1 4589f0                   mov r8d, r14d
169c0c4 4584c0                   test r8b, r8b
169c0c7 7449                     je 0x169c112
169c0c9 0f1001                   movups xmm0, xmmword ptr [rcx]
169c0cc 0f104910                 movups xmm1, xmmword ptr [rcx + 0x10]
169c0d0 0f105120                 movups xmm2, xmmword ptr [rcx + 0x20]
169c0d4 0f29442410               movaps xmmword ptr [rsp + 0x10], xmm0
169c0d9 0f29542430               movaps xmmword ptr [rsp + 0x30], xmm2
169c0de 0f294c2420               movaps xmmword ptr [rsp + 0x20], xmm1
169c0e3 4c8b742410               mov r14, qword ptr [rsp + 0x10]
169c0e8 4c8b7c2418               mov r15, qword ptr [rsp + 0x18]
169c0ed 4c89fa                   mov rdx, r15
169c0f0 4c29f2                   sub rdx, r14
169c0f3 741d                     je 0x169c112
169c0f5 4c89ef                   mov rdi, r13
169c0f8 4801ef                   add rdi, rbp
169c0fb 4a8d3434                 lea rsi, [rsp + r14]
169c0ff 4883c620                 add rsi, 0x20
169c103 ff15ff33e404             call qword ptr [rip + 0x4e433ff]
169c109 4901ef                   add r15, rbp
169c10c 4d29f7                   sub r15, r14
169c10f 4c89fd                   mov rbp, r15
169c112 488b442440               mov rax, qword ptr [rsp + 0x40]
169c117 488918                   mov qword ptr [rax], rbx
169c11a 4c896808                 mov qword ptr [rax + 8], r13
169c11e 48896810                 mov qword ptr [rax + 0x10], rbp
169c122 4883c448                 add rsp, 0x48
169c126 5b                       pop rbx
169c127 415c                     pop r12
169c129 415d                     pop r13
169c12b 415e                     pop r14
169c12d 415f                     pop r15
169c12f 5d                       pop rbp
169c130 c3                       ret
169c131 488d3dc8f4ddfe           lea rdi, [rip - 0x1220b38]
169c138 488d1591cbd604           lea rdx, [rip + 0x4d6cb91]
169c13f be23000000               mov esi, 0x23
169c144 ff156e35e404             call qword ptr [rip + 0x4e4356e]
169c14a 0f0b                     ud2
169c14c bf01000000               mov edi, 1
169c151 4c8b6c2408               mov r13, qword ptr [rsp + 8]
169c156 e953feffff               jmp 0x169bfae
169c15b 4d85ed                   test r13, r13
169c15e 7422                     je 0x169c182
169c160 498bb42480000000         mov rsi, qword ptr [r12 + 0x80]
169c168 4885f6                   test rsi, rsi
169c16b 7415                     je 0x169c182
169c16d 48c1e605                 shl rsi, 5
169c171 4c89ef                   mov rdi, r13
169c174 31d2                     xor edx, edx
169c176 4889c3                   mov rbx, rax
169c179 ff152133e404             call qword ptr [rip + 0x4e43321]
169c17f 4889d8                   mov rax, rbx
169c182 4889c7                   mov rdi, rax
169c185 e8c648d504               call 0x63f0a50
