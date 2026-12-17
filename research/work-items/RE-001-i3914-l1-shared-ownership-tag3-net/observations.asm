0x36932bd 488b4c2410               mov rcx, qword ptr [rsp + 0x10]
0x36932c2 4c8b31                   mov r14, qword ptr [rcx]
0x36932c5 4c8b7908                 mov r15, qword ptr [rcx + 8]
0x36932c9 488b5118                 mov rdx, qword ptr [rcx + 0x18]
0x36932cd 4889542460               mov qword ptr [rsp + 0x60], rdx
0x36932d2 488b5910                 mov rbx, qword ptr [rcx + 0x10]
0x36932d6 4531ed                   xor r13d, r13d
0x36932d9 4c8d642478               lea r12, [rsp + 0x78]
0x3693447 48898424a0000000         mov qword ptr [rsp + 0xa0], rax
0x369344f 4889ac24a8000000         mov qword ptr [rsp + 0xa8], rbp
0x3693457 488b442468               mov rax, qword ptr [rsp + 0x68]
0x369345c 48898424b0000000         mov qword ptr [rsp + 0xb0], rax
0x3693464 4c89a424b8000000         mov qword ptr [rsp + 0xb8], r12
0x369346c 488b442470               mov rax, qword ptr [rsp + 0x70]
0x3693471 48898424c0000000         mov qword ptr [rsp + 0xc0], rax
0x3693479 488dbc2480000000         lea rdi, [rsp + 0x80]
0x3693481 488db424a0000000         lea rsi, [rsp + 0xa0]
0x3693489 e8d21eb800               call 0x4215360
0x369348e 80bc249000000000         cmp byte ptr [rsp + 0x90], 0
0x3693496 7548                     jne 0x36934e0
0x3693498 80bc248000000000         cmp byte ptr [rsp + 0x80], 0
0x36934a0 753e                     jne 0x36934e0
0x36934a2 488b842498000000         mov rax, qword ptr [rsp + 0x98]
0x36934aa 4885c0                   test rax, rax
0x36934ad 0f888e000000             js 0x3693541
0x36934b3 488b8c2488000000         mov rcx, qword ptr [rsp + 0x88]
0x36934bb 4885c9                   test rcx, rcx
0x36934be 0f887d000000             js 0x3693541
0x36934c4 4829c8                   sub rax, rcx
0x36934c7 4c89e9                   mov rcx, r13
0x36934ca 4801c1                   add rcx, rax
0x36934cd 702c                     jo 0x36934fb
0x36934cf 488b442418               mov rax, qword ptr [rsp + 0x18]
0x36934d4 4989cd                   mov r13, rcx
0x36934d7 e909feffff               jmp 0x36932e5
0x36934dc 0f1f4000                 nop dword ptr [rax]
0x36934e0 488b442418               mov rax, qword ptr [rsp + 0x18]
0x36934e5 e9fbfdffff               jmp 0x36932e5
0x36934ea 31c0                     xor eax, eax
0x36934ec 488d6808                 lea rbp, [rax + 8]
0x36934f0 4885c0                   test rax, rax
0x36934f3 0f855dfeffff             jne 0x3693356
0x36934f9 eb31                     jmp 0x369352c
0x36934fb 48c1f93f                 sar rcx, 0x3f
0x36934ff 48ba0000000000000080     movabs rdx, 0x8000000000000000
0x3693509 4831d1                   xor rcx, rdx
0x369350c 4901c5                   add r13, rax
0x369350f 4c0f40e9                 cmovo r13, rcx
0x3693513 31ff                     xor edi, edi
0x3693515 488d352457dd02           lea rsi, [rip + 0x2dd5724]
0x369351c ff158619e502             call qword ptr [rip + 0x2e51986]
0x3693522 488b442418               mov rax, qword ptr [rsp + 0x18]
0x3693527 e9b9fdffff               jmp 0x36932e5
0x369352c 4c89e8                   mov rax, r13
0x369352f 4881c4c8000000           add rsp, 0xc8
0x3693536 5b                       pop rbx
0x3693537 415c                     pop r12
0x3693539 415d                     pop r13
0x369353b 415e                     pop r14
0x369353d 415f                     pop r15
0x369353f 5d                       pop rbp
0x3693540 c3                       ret
0x3693541 488d3d9ca610fd           lea rdi, [rip - 0x2ef5964]
0x3693548 488d0df157dd02           lea rcx, [rip + 0x2dd57f1]
0x369354f 4c8d05fa55dd02           lea r8, [rip + 0x2dd55fa]
0x3693556 488d54240f               lea rdx, [rsp + 0xf]
0x369355b be2b000000               mov esi, 0x2b
0x3693560 ff153ac1e402             call qword ptr [rip + 0x2e4c13a]
0x2c32d7b 498dbf70060000           lea rdi, [r15 + 0x670]
0x2c32d82 8b4310                   mov eax, dword ptr [rbx + 0x10]
0x2c32d85 89442430                 mov dword ptr [rsp + 0x30], eax
0x2c32d89 660f1003                 movupd xmm0, xmmword ptr [rbx]
0x2c32d8d 660f29442420             movapd xmmword ptr [rsp + 0x20], xmm0
0x2c32d93 488d742420               lea rsi, [rsp + 0x20]
0x2c32d98 ff15fa368b03             call qword ptr [rip + 0x38b36fa]
0x2c32d9e 498db7c8060000           lea rsi, [r15 + 0x6c8]
0x2c32da5 498d9780000000           lea rdx, [r15 + 0x80]
0x2c32dac 4981c7d83a0000           add r15, 0x3ad8
0x2c32db3 4889c7                   mov rdi, rax
0x2c32db6 4c89f9                   mov rcx, r15
0x2c32db9 ff15994d8b03             call qword ptr [rip + 0x38b4d99]
0x2c32dbf 4989c6                   mov r14, rax
0x2c32dc2 e915030000               jmp 0x2c330dc
0x2c330dc 4c89f0                   mov rax, r14
0x2c330df 4881c4e8000000           add rsp, 0xe8
0x2c330e6 5b                       pop rbx
0x2c330e7 415c                     pop r12
0x2c330e9 415d                     pop r13
0x2c330eb 415e                     pop r14
0x2c330ed 415f                     pop r15
0x2c330ef 5d                       pop rbp
0x2c330f0 c3                       ret
0x24e6066 4c89ef                   mov rdi, r13
0x24e6069 be03000000               mov esi, 3
0x24e606e 4889e2                   mov rdx, rsp
0x24e6071 e8eac87400               call 0x2c32960
0x24e6076 4885c0                   test rax, rax
0x24e6079 7545                     jne 0x24e60c0
