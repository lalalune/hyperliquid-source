61454ab: 488b9370010000 mov rdx, qword ptr [rbx + 0x170]
61454b2: 31c9 xor ecx, ecx
61454b4: 4c89ff mov rdi, r15
61454e7: 4889542460 mov qword ptr [rsp + 0x60], rdx
61454ec: 0fb6935a010000 movzx edx, byte ptr [rbx + 0x15a]
61454f3: 4889442418 mov qword ptr [rsp + 0x18], rax
61454f8: 488b8378010000 mov rax, qword ptr [rbx + 0x178]
61454ff: 4c896c2470 mov qword ptr [rsp + 0x70], r13
6145504: 4889442468 mov qword ptr [rsp + 0x68], rax
614553f: e87c2b0200 call 0x61680c0
6145544: 80bb5801000000 cmp byte ptr [rbx + 0x158], 0
614554b: 742f je 0x614557c
614554d: 4883bb6001000000 cmp qword ptr [rbx + 0x160], 0
6145555: 0f84a5010000 je 0x6145700
614555b: 4c8da42490000000 lea r12, [rsp + 0x90]
6145563: 0fb6935a010000 movzx edx, byte ptr [rbx + 0x15a]
614556a: 488d8b60010000 lea rcx, [rbx + 0x160]
6145571: 4c89ff mov rdi, r15
6145574: 4c89e6 mov rsi, r12
6145577: e8442b0200 call 0x61680c0
614557c: f30f6f4d00 movdqu xmm1, xmmword ptr [rbp]
61455b7: 0f118b60010000 movups xmmword ptr [rbx + 0x160], xmm1
61455be: 4889442428 mov qword ptr [rsp + 0x28], rax
61455c3: 488b442470 mov rax, qword ptr [rsp + 0x70]
61455c8: 4889442440 mov qword ptr [rsp + 0x40], rax
61455cd: 488b442478 mov rax, qword ptr [rsp + 0x78]
61455d2: 4889442448 mov qword ptr [rsp + 0x48], rax
61455d7: e8d44bfeff call 0x612a1b0
6145615: 488b442418 mov rax, qword ptr [rsp + 0x18]
614561a: 4883e808 sub rax, 8
614561e: 4889442438 mov qword ptr [rsp + 0x38], rax
6145623: e8884bfeff call 0x612a1b0
6145628: 488b8370010000 mov rax, qword ptr [rbx + 0x170]
614562f: 48c7837801000000000000 mov qword ptr [rbx + 0x178], 0
614563a: c60000 mov byte ptr [rax], 0
6145700: 4883bb6801000000 cmp qword ptr [rbx + 0x168], 0
6145708: 0f846efeffff je 0x614557c
614570e: e948feffff jmp 0x614555b
612a29a: 4d85f6 test r14, r14
612a29d: 740b je 0x612a2aa
612a29f: 41807d0500 cmp byte ptr [r13 + 5], 0
612a2a4: 0f85fe010000 jne 0x612a4a8
612a2aa: 488b5508 mov rdx, qword ptr [rbp + 8]
612a2ae: 488b7500 mov rsi, qword ptr [rbp]
612a370: 4c39e0 cmp rax, r12
612a373: 490f47c4 cmova rax, r12
612a377: 4885c0 test rax, rax
612a37a: 0f8463010000 je 0x612a4e3
612a380: 488b36 mov rsi, qword ptr [rsi]
612a383: 4531f6 xor r14d, r14d
612a386: eb11 jmp 0x612a399
612a388: 0f1f840000000000 nop dword ptr [rax + rax]
612a390: 4983c601 add r14, 1
612a394: 4c39f0 cmp rax, r14
612a397: 740b je 0x612a3a4
612a399: 420fb60c32 movzx ecx, byte ptr [rdx + r14]
612a39e: 42380c36 cmp byte ptr [rsi + r14], cl
612a3a2: 74ec je 0x612a390
612a3a4: 4d29f4 sub r12, r14
612a3a7: 41807d0500 cmp byte ptr [r13 + 5], 0
612a3ac: 4489f6 mov esi, r14d
612a3af: 0f8563feffff jne 0x612a218
612a456: 31f6 xor esi, esi
612a458: 4c8b6308 mov r12, qword ptr [rbx + 8]
612a45c: 4531f6 xor r14d, r14d
612a45f: 41c7454800000000 mov dword ptr [r13 + 0x48], 0
612a467: e9a1fdffff jmp 0x612a20d
612a4a8: 488b442418 mov rax, qword ptr [rsp + 0x18]
612a4ad: 4d2b7d10 sub r15, qword ptr [r13 + 0x10]
612a4b1: 488b5008 mov rdx, qword ptr [rax + 8]
612a4b5: 488b30 mov rsi, qword ptr [rax]
612a4b8: 4939d7 cmp r15, rdx
612a4bb: 0f8308feffff jae 0x612a2c9
612a4c1: e94affffff jmp 0x612a410
