36caf07 48817b18e9030000 cmp qword ptr [rbx + 0x18], 0x3e9
36caf0f 0f8227020000 jb 0x36cb13c
36caf15 4c8d7c2428 lea r15, [rsp + 0x28]
36caf1a eb1c jmp 0x36caf38
36caf1c 0f1f4000 nop dword ptr [rax]
36caf20 488d7c2438 lea rdi, [rsp + 0x38]
36caf25 e8569d2600 call 0x3934c80
36caf2a 48817b18e8030000 cmp qword ptr [rbx + 0x18], 0x3e8
36caf32 0f8604020000 jbe 0x36cb13c
36caf38 488b03 mov rax, qword ptr [rbx]
36caf3b 48b90000000000000080 movabs rcx, 0x8000000000000000
36caf45 4839c8 cmp rax, rcx
36caf48 7556 jne 0x36cafa0
36cafa0 488b4b10 mov rcx, qword ptr [rbx + 0x10]
36cafa4 4839c1 cmp rcx, rax
36cafa7 ba00000000 mov edx, 0
36cafac 480f43d0 cmovae rdx, rax
36cafb0 4829d1 sub rcx, rdx
36cafb3 486bc138 imul rax, rcx, 0x38
36cafb7 48034308 add rax, qword ptr [rbx + 8]
36cafbb 49bc0100000000000080 movabs r12, 0x8000000000000001
36cafc5 488b00 mov rax, qword ptr [rax]
36cafc8 483b4358 cmp rax, qword ptr [rbx + 0x58]
36cafcc 0f827d000000 jb 0x36cb04f
36cafd2 e965010000 jmp 0x36cb13c
36cb04f 4c89ff mov rdi, r15
36cb052 4889de mov rsi, rbx
36cb055 e896026200 call 0x3ceb2f0
36cb05a 4c8b742430 mov r14, qword ptr [rsp + 0x30]
36cb05f 4c89f0 mov rax, r14
36cb062 48f7d8 neg rax
36cb065 0f80b5feffff jo 0x36caf20
36cb06b 4d39e6 cmp r14, r12
36cb06e 0f84b6feffff je 0x36caf2a
3ceb2f0 55 push rbp
3ceb2f1 4157 push r15
3ceb2f3 4156 push r14
3ceb2f5 4155 push r13
3ceb2f7 4154 push r12
3ceb2f9 53 push rbx
3ceb2fa 4881ec98000000 sub rsp, 0x98
3ceb301 4989f6 mov r14, rsi
3ceb304 4889fb mov rbx, rdi
3ceb307 49bc0000000000000080 movabs r12, 0x8000000000000000
3ceb311 488b0e mov rcx, qword ptr [rsi]
3ceb314 4889c8 mov rax, rcx
3ceb317 48f7d8 neg rax
3ceb31a 0f81c3000000 jno 0x3ceb3e3
3ceb3e3 498b4618 mov rax, qword ptr [r14 + 0x18]
3ceb3e7 4885c0 test rax, rax
3ceb3ea 0f84c4000000 je 0x3ceb4b4
3ceb3f0 498b5608 mov rdx, qword ptr [r14 + 8]
3ceb3f4 498b7610 mov rsi, qword ptr [r14 + 0x10]
3ceb3f8 488d7e01 lea rdi, [rsi + 1]
3ceb3fc 4531c0 xor r8d, r8d
3ceb3ff 4839cf cmp rdi, rcx
3ceb402 4c0f43c1 cmovae r8, rcx
3ceb406 49f7d8 neg r8
3ceb409 4a8d0c06 lea rcx, [rsi + r8]
3ceb40d 48ffc1 inc rcx
3ceb410 49894e10 mov qword ptr [r14 + 0x10], rcx
3ceb414 48ffc8 dec rax
3ceb417 49894618 mov qword ptr [r14 + 0x18], rax
3ceb41b 486bc638 imul rax, rsi, 0x38
3ceb41f 0f100402 movups xmm0, xmmword ptr [rdx + rax]
3ceb423 0f104c0210 movups xmm1, xmmword ptr [rdx + rax + 0x10]
3ceb428 0f10540220 movups xmm2, xmmword ptr [rdx + rax + 0x20]
3ceb42d 0f290424 movaps xmmword ptr [rsp], xmm0
3ceb431 0f294c2410 movaps xmmword ptr [rsp + 0x10], xmm1
3ceb436 0f29542420 movaps xmmword ptr [rsp + 0x20], xmm2
3ceb43b 488b440230 mov rax, qword ptr [rdx + rax + 0x30]
3ceb440 4889442430 mov qword ptr [rsp + 0x30], rax
3ceb445 e9cc000000 jmp 0x3ceb516
3ceb4b4 49ffc4 inc r12
3ceb4b7 4c89642408 mov qword ptr [rsp + 8], r12
3ceb4bc eb58 jmp 0x3ceb516
3ceb516 488b442430 mov rax, qword ptr [rsp + 0x30]
3ceb51b 48894330 mov qword ptr [rbx + 0x30], rax
3ceb51f 488b0424 mov rax, qword ptr [rsp]
3ceb523 488b4c2408 mov rcx, qword ptr [rsp + 8]
3ceb528 0f28442410 movaps xmm0, xmmword ptr [rsp + 0x10]
3ceb52d 0f284c2420 movaps xmm1, xmmword ptr [rsp + 0x20]
3ceb532 0f114b20 movups xmmword ptr [rbx + 0x20], xmm1
3ceb536 0f114310 movups xmmword ptr [rbx + 0x10], xmm0
3ceb53a 488903 mov qword ptr [rbx], rax
3ceb53d 48894b08 mov qword ptr [rbx + 8], rcx
3ceb541 4889d8 mov rax, rbx
3ceb544 4881c498000000 add rsp, 0x98
3ceb54b 5b pop rbx
3ceb54c 415c pop r12
3ceb54e 415d pop r13
3ceb550 415e pop r14
3ceb552 415f pop r15
3ceb554 5d pop rbp
3ceb555 c3 ret
