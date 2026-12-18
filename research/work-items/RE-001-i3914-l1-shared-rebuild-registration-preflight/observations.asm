3c48b8a: 4d85ed                   test r13, r13
3c48b8d: 0f95c0                   setne al
3c48b90: 498d4fcd                 lea rcx, [r15 - 0x33]
3c48b94: 4883f9ce                 cmp rcx, -0x32
3c48b98: 0f92c1                   setb cl
3c48b9b: 84c8                     test al, cl
3c48b9d: 741d                     je 0x3c48bbc
3c48b9f: 66c703ee00               mov word ptr [rbx], 0xee
3c48ba4: 488d05e334b7fc           lea rax, [rip - 0x348cb1d]
3c48bab: 48894308                 mov qword ptr [rbx + 8], rax
3c48baf: 48c7431038000000         mov qword ptr [rbx + 0x10], 0x38
3c48bb7: e988030000               jmp 0x3c48f44
3c48bbc: 4989d4                   mov r12, rdx
3c48bbf: 488b4248                 mov rax, qword ptr [rdx + 0x48]
3c48bc3: 483da0860100             cmp rax, 0x186a0
3c48bc9: 761d                     jbe 0x3c48be8
3c48bcb: 66c703ee00               mov word ptr [rbx], 0xee
3c48bd0: 488d05fe35b7fc           lea rax, [rip - 0x348ca02]
3c48bd7: 48894308                 mov qword ptr [rbx + 8], rax
3c48bdb: 48c7431033000000         mov qword ptr [rbx + 0x10], 0x33
3c48be3: e95c030000               jmp 0x3c48f44
3c48be8: 4989f6                   mov r14, rsi
3c48beb: 4889442458               mov qword ptr [rsp + 0x58], rax
3c48bf0: 660f7f942480000000       movdqa xmmword ptr [rsp + 0x80], xmm2
3c48bf9: 498b4c2420               mov rcx, qword ptr [r12 + 0x20]
3c48bfe: 488b742418               mov rsi, qword ptr [rsp + 0x18]
3c48c03: 488b542420               mov rdx, qword ptr [rsp + 0x20]
3c48c08: 488dbc24a0000000         lea rdi, [rsp + 0xa0]
3c48c10: ff15a2dd8902             call qword ptr [rip + 0x289dda2]
3c48c16: 6681bc24a0000000a201     cmp word ptr [rsp + 0xa0], 0x1a2
3c48c20: 751d                     jne 0x3c48c3f
3c48c22: 66c703ee00               mov word ptr [rbx], 0xee
3c48c27: 488d058135b7fc           lea rax, [rip - 0x348ca7f]
3c48c2e: 48894308                 mov qword ptr [rbx + 8], rax
3c48c32: 48c7431026000000         mov qword ptr [rbx + 0x10], 0x26
3c48c3a: e905030000               jmp 0x3c48f44
3c48c3f: 488dbc24a0000000         lea rdi, [rsp + 0xa0]
3c48c47: e884945e00               call 0x42320d0
