0x1d07d00 55 push rbp
0x1d07d01 4157 push r15
0x1d07d03 4156 push r14
0x1d07d05 4155 push r13
0x1d07d07 4154 push r12
0x1d07d09 53 push rbx
0x1d07d0a 4881ec38020000 sub rsp, 0x238
0x1d07d11 4889942470010000 mov qword ptr [rsp + 0x170], rdx
0x1d07d19 48893c24 mov qword ptr [rsp], rdi
0x1d07d1d 488b2f mov rbp, qword ptr [rdi]
0x1d07d20 488b4f08 mov rcx, qword ptr [rdi + 8]
0x1d07d24 4885c9 test rcx, rcx
0x1d07d27 0f84c1000000 je 0x1d07dee
0x1d07d2d 4889c8 mov rax, rcx
0x1d07d30 4883e007 and rax, 7
0x1d07d34 0f84460b0000 je 0x1d08880
0x1d07d3a 31d2 xor edx, edx
0x1d07d3c 0f1f4000 nop dword ptr [rax]
0x1d07d40 0fb7bdae040000 movzx edi, word ptr [rbp + 0x4ae]
0x1d07d47 488bacfdb0040000 mov rbp, qword ptr [rbp + rdi*8 + 0x4b0]
0x1d07d4f 48ffc2 inc rdx
0x1d07d52 4839d0 cmp rax, rdx
0x1d07d55 75e9 jne 0x1d07d40
0x1d07d57 4889c8 mov rax, rcx
0x1d07d5a 4829d0 sub rax, rdx
0x1d07d5d 4883f908 cmp rcx, 8
0x1d07d61 0f8287000000 jb 0x1d07dee
0x1d07d67 660f1f840000000000 nop word ptr [rax + rax]
0x1d07d70 0fb78dae040000 movzx ecx, word ptr [rbp + 0x4ae]
0x1d07d77 488b8ccdb0040000 mov rcx, qword ptr [rbp + rcx*8 + 0x4b0]
0x1d07d7f 0fb791ae040000 movzx edx, word ptr [rcx + 0x4ae]
0x1d07d86 488b8cd1b0040000 mov rcx, qword ptr [rcx + rdx*8 + 0x4b0]
0x1d07d8e 0fb791ae040000 movzx edx, word ptr [rcx + 0x4ae]
0x1d07d95 488b8cd1b0040000 mov rcx, qword ptr [rcx + rdx*8 + 0x4b0]
0x1d07d9d 0fb791ae040000 movzx edx, word ptr [rcx + 0x4ae]
0x1d07da4 488b8cd1b0040000 mov rcx, qword ptr [rcx + rdx*8 + 0x4b0]
0x1d07dac 0fb791ae040000 movzx edx, word ptr [rcx + 0x4ae]
0x1d07db3 488b8cd1b0040000 mov rcx, qword ptr [rcx + rdx*8 + 0x4b0]
0x1d07dbb 0fb791ae040000 movzx edx, word ptr [rcx + 0x4ae]
0x1d07dc2 488b8cd1b0040000 mov rcx, qword ptr [rcx + rdx*8 + 0x4b0]
0x1d07dca 0fb791ae040000 movzx edx, word ptr [rcx + 0x4ae]
0x1d07dd1 488b8cd1b0040000 mov rcx, qword ptr [rcx + rdx*8 + 0x4b0]
0x1d07dd9 0fb791ae040000 movzx edx, word ptr [rcx + 0x4ae]
0x1d07de0 488bacd1b0040000 mov rbp, qword ptr [rcx + rdx*8 + 0x4b0]
0x1d07de8 4883c0f8 add rax, -8
0x1d07dec 7582 jne 0x1d07d70
0x1d07dee 48bb0000000000000080 movabs rbx, 0x8000000000000000
0x1d07df8 488dbc24a0010000 lea rdi, [rsp + 0x1a0]
0x1d07e00 ba90000000 mov edx, 0x90
0x1d07e05 ff15fd767d04 call qword ptr [rip + 0x47d76fd]
0x1d07e0b 4c8dac24c0010000 lea r13, [rsp + 0x1c0]
0x1d07e13 4c8ba424b8010000 mov r12, qword ptr [rsp + 0x1b8]
0x1d07e1b 4c8bb42418020000 mov r14, qword ptr [rsp + 0x218]
0x1d07e23 4c8bbc2428020000 mov r15, qword ptr [rsp + 0x228]
0x1d07e2b 4c897c2408 mov qword ptr [rsp + 8], r15
0x1d07e30 4889ac2478010000 mov qword ptr [rsp + 0x178], rbp
0x1d07e38 eb1b jmp 0x1d07e55
0x1d07e3a 660f1f440000 nop word ptr [rax + rax]
0x1d07e40 4c8b7c2408 mov r15, qword ptr [rsp + 8]
0x1d07e45 4c8bb42490010000 mov r14, qword ptr [rsp + 0x190]
0x1d07e4d 4c8ba42498010000 mov r12, qword ptr [rsp + 0x198]
0x1d07e55 488d4301 lea rax, [rbx + 1]
0x1d07e59 48898424b8010000 mov qword ptr [rsp + 0x1b8], rax
0x1d07e61 4939c4 cmp r12, rax
0x1d07e64 754a jne 0x1d07eb0
0x1d07e66 4d39fe cmp r14, r15
0x1d07e69 0f8421090000 je 0x1d08790
0x1d07e6f 498d4e70 lea rcx, [r14 + 0x70]
0x1d07e73 48898c2418020000 mov qword ptr [rsp + 0x218], rcx
0x1d07e7b 498b4610 mov rax, qword ptr [r14 + 0x10]
0x1d07e7f 4889442420 mov qword ptr [rsp + 0x20], rax
0x1d07e84 410f1006 movups xmm0, xmmword ptr [r14]
0x1d07e88 0f29442410 movaps xmmword ptr [rsp + 0x10], xmm0
0x1d07e8d 4d8b6618 mov r12, qword ptr [r14 + 0x18]
0x1d07e91 4983c620 add r14, 0x20
0x1d07e95 4c89f0 mov rax, r14
0x1d07e98 4989ce mov r14, rcx
0x1d07e9b 4939dc cmp r12, rbx
0x1d07e9e 7536 jne 0x1d07ed6
0x1d07ea0 e9eb080000 jmp 0x1d08790
0x1d07ea5 66662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x1d07eb0 488b8424b0010000 mov rax, qword ptr [rsp + 0x1b0]
0x1d07eb8 4889442420 mov qword ptr [rsp + 0x20], rax
0x1d07ebd 0f108424a0010000 movups xmm0, xmmword ptr [rsp + 0x1a0]
0x1d07ec5 0f29442410 movaps xmmword ptr [rsp + 0x10], xmm0
0x1d07eca 4c89e8 mov rax, r13
0x1d07ecd 4939dc cmp r12, rbx
0x1d07ed0 0f84ba080000 je 0x1d08790
0x1d07ed6 488b4c2420 mov rcx, qword ptr [rsp + 0x20]
0x1d07edb 48898c24a0000000 mov qword ptr [rsp + 0xa0], rcx
0x1d07ee3 0f28442410 movaps xmm0, xmmword ptr [rsp + 0x10]
0x1d07ee8 0f29842490000000 movaps xmmword ptr [rsp + 0x90], xmm0
0x1d07ef0 0f1000 movups xmm0, xmmword ptr [rax]
0x1d07ef3 0f104810 movups xmm1, xmmword ptr [rax + 0x10]
0x1d07ef7 0f105020 movups xmm2, xmmword ptr [rax + 0x20]
0x1d07efb 0f105830 movups xmm3, xmmword ptr [rax + 0x30]
0x1d07eff 0f106040 movups xmm4, xmmword ptr [rax + 0x40]
0x1d07f03 488d8424b0000000 lea rax, [rsp + 0xb0]
0x1d07f0b 0f116040 movups xmmword ptr [rax + 0x40], xmm4
0x1d07f0f 0f115830 movups xmmword ptr [rax + 0x30], xmm3
0x1d07f13 0f115020 movups xmmword ptr [rax + 0x20], xmm2
0x1d07f17 0f114810 movups xmmword ptr [rax + 0x10], xmm1
0x1d07f1b 0f1100 movups xmmword ptr [rax], xmm0
0x1d07f1e 4c89a424a8000000 mov qword ptr [rsp + 0xa8], r12
0x1d07f26 4d39fe cmp r14, r15
0x1d07f29 7465 je 0x1d07f90
0x1d07f2b 498d4670 lea rax, [r14 + 0x70]
0x1d07f2f 4889842418020000 mov qword ptr [rsp + 0x218], rax
0x1d07f37 410f1006 movups xmm0, xmmword ptr [r14]
0x1d07f3b 0f29442470 movaps xmmword ptr [rsp + 0x70], xmm0
0x1d07f40 498b4e10 mov rcx, qword ptr [r14 + 0x10]
0x1d07f44 48898c2480000000 mov qword ptr [rsp + 0x80], rcx
0x1d07f4c 498b4e18 mov rcx, qword ptr [r14 + 0x18]
0x1d07f50 410f104630 movups xmm0, xmmword ptr [r14 + 0x30]
0x1d07f55 0f29442420 movaps xmmword ptr [rsp + 0x20], xmm0
0x1d07f5a 410f104640 movups xmm0, xmmword ptr [r14 + 0x40]
0x1d07f5f 0f29442430 movaps xmmword ptr [rsp + 0x30], xmm0
0x1d07f64 410f104650 movups xmm0, xmmword ptr [r14 + 0x50]
0x1d07f69 0f29442440 movaps xmmword ptr [rsp + 0x40], xmm0
0x1d07f6e 410f104660 movups xmm0, xmmword ptr [r14 + 0x60]
0x1d07f73 0f29442450 movaps xmmword ptr [rsp + 0x50], xmm0
0x1d07f78 410f104620 movups xmm0, xmmword ptr [r14 + 0x20]
0x1d07f7d 0f29442410 movaps xmmword ptr [rsp + 0x10], xmm0
0x1d07f82 4989c6 mov r14, rax
0x1d07f85 eb0c jmp 0x1d07f93
0x1d07f87 660f1f840000000000 nop word ptr [rax + rax]
0x1d07f90 4889d9 mov rcx, rbx
0x1d07f93 488b842480000000 mov rax, qword ptr [rsp + 0x80]
0x1d07f9b 48898424b0010000 mov qword ptr [rsp + 0x1b0], rax
0x1d07fa3 0f28442470 movaps xmm0, xmmword ptr [rsp + 0x70]
0x1d07fa8 0f298424a0010000 movaps xmmword ptr [rsp + 0x1a0], xmm0
0x1d07fb0 48898c24b8010000 mov qword ptr [rsp + 0x1b8], rcx
0x1d07fb8 0f28442450 movaps xmm0, xmmword ptr [rsp + 0x50]
0x1d07fbd 410f114540 movups xmmword ptr [r13 + 0x40], xmm0
0x1d07fc2 660f6f442410 movdqa xmm0, xmmword ptr [rsp + 0x10]
0x1d07fc8 660f6f4c2420 movdqa xmm1, xmmword ptr [rsp + 0x20]
0x1d07fce 660f6f542430 movdqa xmm2, xmmword ptr [rsp + 0x30]
0x1d07fd4 0f285c2440 movaps xmm3, xmmword ptr [rsp + 0x40]
0x1d07fd9 410f115d30 movups xmmword ptr [r13 + 0x30], xmm3
0x1d07fde f3410f7f5520 movdqu xmmword ptr [r13 + 0x20], xmm2
0x1d07fe4 f3410f7f4d10 movdqu xmmword ptr [r13 + 0x10], xmm1
0x1d07fea f3410f7f4500 movdqu xmmword ptr [r13], xmm0
0x1d07ff0 48898c2498010000 mov qword ptr [rsp + 0x198], rcx
0x1d07ff8 4839d9 cmp rcx, rbx
0x1d07ffb 0f841f030000 je 0x1d08320
0x1d08001 660f6f842490000000 movdqa xmm0, xmmword ptr [rsp + 0x90]
0x1d0800a 660f6e8c24a0000000 movd xmm1, dword ptr [rsp + 0xa0]
0x1d08013 660f6e9424b0010000 movd xmm2, dword ptr [rsp + 0x1b0]
0x1d0801c 660f748424a0010000 pcmpeqb xmm0, xmmword ptr [rsp + 0x1a0]
0x1d08025 660f74d1 pcmpeqb xmm2, xmm1
0x1d08029 660fdbc2 pand xmm0, xmm2
0x1d0802d 660fd7c0 pmovmskb eax, xmm0
0x1d08031 3dffff0000 cmp eax, 0xffff
0x1d08036 0f85e4020000 jne 0x1d08320
0x1d0803c 488dbc24e8000000 lea rdi, [rsp + 0xe8]
0x1d08044 e877a27600 call 0x24722c0
0x1d08049 488bb424a8000000 mov rsi, qword ptr [rsp + 0xa8]
0x1d08051 4885f6 test rsi, rsi
0x1d08054 4c8d642470 lea r12, [rsp + 0x70]
0x1d08059 7414 je 0x1d0806f
0x1d0805b 488bbc24b0000000 mov rdi, qword ptr [rsp + 0xb0]
0x1d08063 48c1e603 shl rsi, 3
0x1d08067 31d2 xor edx, edx
0x1d08069 ff1531747d04 call qword ptr [rip + 0x47d7431]
0x1d0806f 488b8424c8000000 mov rax, qword ptr [rsp + 0xc8]
0x1d08077 4839d8 cmp rax, rbx
0x1d0807a 4c89b42490010000 mov qword ptr [rsp + 0x190], r14
0x1d08082 755c jne 0x1d080e0
0x1d08084 488b8c24d0000000 mov rcx, qword ptr [rsp + 0xd0]
0x1d0808c 4885c9 test rcx, rcx
0x1d0808f 0f8465010000 je 0x1d081fa
0x1d08095 488b9424d8000000 mov rdx, qword ptr [rsp + 0xd8]
0x1d0809d 488b8424e0000000 mov rax, qword ptr [rsp + 0xe0]
0x1d080a5 48c744241800000000 mov qword ptr [rsp + 0x18], 0
0x1d080ae 48894c2420 mov qword ptr [rsp + 0x20], rcx
0x1d080b3 4889542428 mov qword ptr [rsp + 0x28], rdx
0x1d080b8 48c744243800000000 mov qword ptr [rsp + 0x38], 0
0x1d080c1 48894c2440 mov qword ptr [rsp + 0x40], rcx
0x1d080c6 4889542448 mov qword ptr [rsp + 0x48], rdx
0x1d080cb b901000000 mov ecx, 1
0x1d080d0 e929010000 jmp 0x1d081fe
0x1d080d5 66662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x1d080e0 4c8bac24e0000000 mov r13, qword ptr [rsp + 0xe0]
0x1d080e8 4d85ed test r13, r13
0x1d080eb 746f je 0x1d0815c
0x1d080ed 4c8ba424d0000000 mov r12, qword ptr [rsp + 0xd0]
0x1d080f5 488b8c24d8000000 mov rcx, qword ptr [rsp + 0xd8]
0x1d080fd 4839c1 cmp rcx, rax
0x1d08100 4889c2 mov rdx, rax
0x1d08103 be00000000 mov esi, 0
0x1d08108 480f42d6 cmovb rdx, rsi
0x1d0810c 4829d1 sub rcx, rdx
0x1d0810f 4889c2 mov rdx, rax
0x1d08112 4829ca sub rdx, rcx
0x1d08115 4a8d2c29 lea rbp, [rcx + r13]
0x1d08119 4c89ac2488010000 mov qword ptr [rsp + 0x188], r13
0x1d08121 4889942480010000 mov qword ptr [rsp + 0x180], rdx
0x1d08129 4929d5 sub r13, rdx
0x1d0812c 4c0f42ee cmovb r13, rsi
0x1d08130 480f47e8 cmova rbp, rax
0x1d08134 4829cd sub rbp, rcx
0x1d08137 0f8569010000 jne 0x1d082a6
0x1d0813d 488b842480010000 mov rax, qword ptr [rsp + 0x180]
0x1d08145 483b842488010000 cmp rax, qword ptr [rsp + 0x188]
0x1d0814d 488bac2478010000 mov rbp, qword ptr [rsp + 0x178]
0x1d08155 4c8b7c2408 mov r15, qword ptr [rsp + 8]
0x1d0815a 7250 jb 0x1d081ac
0x1d0815c 488b8424c8000000 mov rax, qword ptr [rsp + 0xc8]
0x1d08164 4885c0 test rax, rax
0x1d08167 4c8dac24c0010000 lea r13, [rsp + 0x1c0]
0x1d0816f 0f84d0fcffff je 0x1d07e45
0x1d08175 488bbc24d0000000 mov rdi, qword ptr [rsp + 0xd0]
0x1d0817d 4869f0e0000000 imul rsi, rax, 0xe0
0x1d08184 31d2 xor edx, edx
0x1d08186 ff1514737d04 call qword ptr [rip + 0x47d7314]
0x1d0818c e9b4fcffff jmp 0x1d07e45
0x1d08191 6666666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x1d081a0 4981c4e0000000 add r12, 0xe0
0x1d081a7 49ffcd dec r13
0x1d081aa 74b0 je 0x1d0815c
0x1d081ac 4531f6 xor r14d, r14d
0x1d081af 41837c240802 cmp dword ptr [r12 + 8], 2
0x1d081b5 410f94c6 sete r14b
0x1d081b9 41c1e603 shl r14d, 3
0x1d081bd 4b8b742638 mov rsi, qword ptr [r14 + r12 + 0x38]
0x1d081c2 4885f6 test rsi, rsi
0x1d081c5 7411 je 0x1d081d8
0x1d081c7 4b8b7c2640 mov rdi, qword ptr [r14 + r12 + 0x40]
0x1d081cc 48c1e603 shl rsi, 3
0x1d081d0 31d2 xor edx, edx
0x1d081d2 ff15c8727d04 call qword ptr [rip + 0x47d72c8]
0x1d081d8 4b8b742660 mov rsi, qword ptr [r14 + r12 + 0x60]
0x1d081dd 4839de cmp rsi, rbx
0x1d081e0 74be je 0x1d081a0
0x1d081e2 4885f6 test rsi, rsi
0x1d081e5 74b9 je 0x1d081a0
0x1d081e7 4b8b7c2668 mov rdi, qword ptr [r14 + r12 + 0x68]
0x1d081ec 48c1e605 shl rsi, 5
0x1d081f0 31d2 xor edx, edx
0x1d081f2 ff15a8727d04 call qword ptr [rip + 0x47d72a8]
0x1d081f8 eba6 jmp 0x1d081a0
0x1d081fa 31c9 xor ecx, ecx
0x1d081fc 31c0 xor eax, eax
0x1d081fe 48894c2410 mov qword ptr [rsp + 0x10], rcx
0x1d08203 48894c2430 mov qword ptr [rsp + 0x30], rcx
0x1d08208 4889442450 mov qword ptr [rsp + 0x50], rax
0x1d0820d 4c89e7 mov rdi, r12
0x1d08210 488d742410 lea rsi, [rsp + 0x10]
0x1d08215 e8c6347400 call 0x244b6e0
0x1d0821a eb11 jmp 0x1d0822d
0x1d0821c 0f1f4000 nop dword ptr [rax]
0x1d08220 4c89e7 mov rdi, r12
0x1d08223 488d742410 lea rsi, [rsp + 0x10]
0x1d08228 e8b3347400 call 0x244b6e0
0x1d0822d 488b442470 mov rax, qword ptr [rsp + 0x70]
0x1d08232 4885c0 test rax, rax
0x1d08235 0f8405fcffff je 0x1d07e40
0x1d0823b 48698c2480000000d8000000 imul rcx, qword ptr [rsp + 0x80], 0xd8
0x1d08247 488d1408 lea rdx, [rax + rcx]
0x1d0824b 4c8d3c08 lea r15, [rax + rcx]
0x1d0824f 4983c760 add r15, 0x60
0x1d08253 4531f6 xor r14d, r14d
0x1d08256 837c086002 cmp dword ptr [rax + rcx + 0x60], 2
0x1d0825b 410f94c6 sete r14b
0x1d0825f 41c1e603 shl r14d, 3
0x1d08263 498bb41690000000 mov rsi, qword ptr [r14 + rdx + 0x90]
0x1d0826b 4885f6 test rsi, rsi
0x1d0826e 7411 je 0x1d08281
0x1d08270 4b8b7c3738 mov rdi, qword ptr [r15 + r14 + 0x38]
0x1d08275 48c1e603 shl rsi, 3
0x1d08279 31d2 xor edx, edx
0x1d0827b ff151f727d04 call qword ptr [rip + 0x47d721f]
0x1d08281 4b8b743758 mov rsi, qword ptr [r15 + r14 + 0x58]
0x1d08286 4839de cmp rsi, rbx
0x1d08289 7495 je 0x1d08220
0x1d0828b 4885f6 test rsi, rsi
0x1d0828e 7490 je 0x1d08220
0x1d08290 4b8b7c3760 mov rdi, qword ptr [r15 + r14 + 0x60]
0x1d08295 48c1e605 shl rsi, 5
0x1d08299 31d2 xor edx, edx
0x1d0829b ff15ff717d04 call qword ptr [rip + 0x47d71ff]
0x1d082a1 e97affffff jmp 0x1d08220
0x1d082a6 4c69f9e0000000 imul r15, rcx, 0xe0
0x1d082ad 4d01e7 add r15, r12
0x1d082b0 eb1e jmp 0x1d082d0
0x1d082b2 66666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x1d082c0 4981c7e0000000 add r15, 0xe0
0x1d082c7 48ffcd dec rbp
0x1d082ca 0f846dfeffff je 0x1d0813d
0x1d082d0 4531f6 xor r14d, r14d
0x1d082d3 41837f0802 cmp dword ptr [r15 + 8], 2
0x1d082d8 410f94c6 sete r14b
0x1d082dc 41c1e603 shl r14d, 3
0x1d082e0 4b8b743e38 mov rsi, qword ptr [r14 + r15 + 0x38]
0x1d082e5 4885f6 test rsi, rsi
0x1d082e8 7411 je 0x1d082fb
0x1d082ea 4b8b7c3e40 mov rdi, qword ptr [r14 + r15 + 0x40]
0x1d082ef 48c1e603 shl rsi, 3
0x1d082f3 31d2 xor edx, edx
0x1d082f5 ff15a5717d04 call qword ptr [rip + 0x47d71a5]
0x1d082fb 4b8b743e60 mov rsi, qword ptr [r14 + r15 + 0x60]
0x1d08300 4839de cmp rsi, rbx
0x1d08303 74bb je 0x1d082c0
0x1d08305 4885f6 test rsi, rsi
0x1d08308 74b6 je 0x1d082c0
0x1d0830a 4b8b7c3e68 mov rdi, qword ptr [r14 + r15 + 0x68]
0x1d0830f 48c1e605 shl rsi, 5
0x1d08313 31d2 xor edx, edx
0x1d08315 ff1585717d04 call qword ptr [rip + 0x47d7185]
0x1d0831b eba3 jmp 0x1d082c0
0x1d0831d 0f1f00 nop dword ptr [rax]
0x1d08320 488b8424a0000000 mov rax, qword ptr [rsp + 0xa0]
0x1d08328 4889842460010000 mov qword ptr [rsp + 0x160], rax
0x1d08330 0f28842490000000 movaps xmm0, xmmword ptr [rsp + 0x90]
0x1d08338 0f29842450010000 movaps xmmword ptr [rsp + 0x150], xmm0
0x1d08340 488d8424b0000000 lea rax, [rsp + 0xb0]
0x1d08348 f30f6f00 movdqu xmm0, xmmword ptr [rax]
0x1d0834c f30f6f4810 movdqu xmm1, xmmword ptr [rax + 0x10]
0x1d08351 f30f6f5020 movdqu xmm2, xmmword ptr [rax + 0x20]
0x1d08356 0f105830 movups xmm3, xmmword ptr [rax + 0x30]
0x1d0835a 660f7f842400010000 movdqa xmmword ptr [rsp + 0x100], xmm0
0x1d08363 660f7f8c2410010000 movdqa xmmword ptr [rsp + 0x110], xmm1
0x1d0836c 660f7f942420010000 movdqa xmmword ptr [rsp + 0x120], xmm2
0x1d08375 0f299c2430010000 movaps xmmword ptr [rsp + 0x130], xmm3
0x1d0837d 0f106040 movups xmm4, xmmword ptr [rax + 0x40]
0x1d08381 0f29a42440010000 movaps xmmword ptr [rsp + 0x140], xmm4
0x1d08389 4c89642410 mov qword ptr [rsp + 0x10], r12
0x1d0838e 488d442418 lea rax, [rsp + 0x18]
0x1d08393 0f116040 movups xmmword ptr [rax + 0x40], xmm4
0x1d08397 0f115830 movups xmmword ptr [rax + 0x30], xmm3
0x1d0839b f30f7f5020 movdqu xmmword ptr [rax + 0x20], xmm2
0x1d083a0 f30f7f4810 movdqu xmmword ptr [rax + 0x10], xmm1
0x1d083a5 f30f7f00 movdqu xmmword ptr [rax], xmm0
0x1d083a9 0fb785ae040000 movzx eax, word ptr [rbp + 0x4ae]
0x1d083b0 4883f80b cmp rax, 0xb
0x1d083b4 0f83d6000000 jae 0x1d08490
0x1d083ba 0f28842440010000 movaps xmm0, xmmword ptr [rsp + 0x140]
0x1d083c2 0f298424d0000000 movaps xmmword ptr [rsp + 0xd0], xmm0
0x1d083ca 0f28842400010000 movaps xmm0, xmmword ptr [rsp + 0x100]
0x1d083d2 0f288c2410010000 movaps xmm1, xmmword ptr [rsp + 0x110]
0x1d083da 0f28942420010000 movaps xmm2, xmmword ptr [rsp + 0x120]
0x1d083e2 0f289c2430010000 movaps xmm3, xmmword ptr [rsp + 0x130]
0x1d083ea 0f299c24c0000000 movaps xmmword ptr [rsp + 0xc0], xmm3
0x1d083f2 0f299424b0000000 movaps xmmword ptr [rsp + 0xb0], xmm2
0x1d083fa 0f298c24a0000000 movaps xmmword ptr [rsp + 0xa0], xmm1
0x1d08402 0f29842490000000 movaps xmmword ptr [rsp + 0x90], xmm0
0x1d0840a 8d4801 lea ecx, [rax + 1]
0x1d0840d 66898dae040000 mov word ptr [rbp + 0x4ae], cx
0x1d08414 488d0c80 lea rcx, [rax + rax*4]
0x1d08418 8b942460010000 mov edx, dword ptr [rsp + 0x160]
0x1d0841f 89948de0030000 mov dword ptr [rbp + rcx*4 + 0x3e0], edx
0x1d08426 0f28842450010000 movaps xmm0, xmmword ptr [rsp + 0x150]
0x1d0842e 0f11848dd0030000 movups xmmword ptr [rbp + rcx*4 + 0x3d0], xmm0
0x1d08436 486bc058 imul rax, rax, 0x58
0x1d0843a 4c89640508 mov qword ptr [rbp + rax + 8], r12
0x1d0843f 0f28842490000000 movaps xmm0, xmmword ptr [rsp + 0x90]
0x1d08447 660f6f8c24a0000000 movdqa xmm1, xmmword ptr [rsp + 0xa0]
0x1d08450 660f6f9424b0000000 movdqa xmm2, xmmword ptr [rsp + 0xb0]
0x1d08459 0f289c24c0000000 movaps xmm3, xmmword ptr [rsp + 0xc0]
0x1d08461 0f11440510 movups xmmword ptr [rbp + rax + 0x10], xmm0
0x1d08466 f30f7f4c0520 movdqu xmmword ptr [rbp + rax + 0x20], xmm1
0x1d0846c f30f7f540530 movdqu xmmword ptr [rbp + rax + 0x30], xmm2
0x1d08472 0f115c0540 movups xmmword ptr [rbp + rax + 0x40], xmm3
0x1d08477 660f6f8424d0000000 movdqa xmm0, xmmword ptr [rsp + 0xd0]
0x1d08480 f30f7f440550 movdqu xmmword ptr [rbp + rax + 0x50], xmm0
0x1d08486 e9f5020000 jmp 0x1d08780
0x1d0848b 0f1f440000 nop dword ptr [rax + rax]
0x1d08490 4531ed xor r13d, r13d
0x1d08493 666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x1d084a0 488b6d00 mov rbp, qword ptr [rbp]
0x1d084a4 4885ed test rbp, rbp
0x1d084a7 740f je 0x1d084b8
0x1d084a9 49ffc5 inc r13
0x1d084ac 6683bdae0400000b cmp word ptr [rbp + 0x4ae], 0xb
0x1d084b4 73ea jae 0x1d084a0
0x1d084b6 eb5a jmp 0x1d08512
0x1d084b8 488b0424 mov rax, qword ptr [rsp]
0x1d084bc 4c8b30 mov r14, qword ptr [rax]
0x1d084bf 4c8b6808 mov r13, qword ptr [rax + 8]
0x1d084c3 bf10050000 mov edi, 0x510
0x1d084c8 ff15b26f7d04 call qword ptr [rip + 0x47d6fb2]
0x1d084ce 4885c0 test rax, rax
0x1d084d1 0f8413040000 je 0x1d088ea
0x1d084d7 4889c5 mov rbp, rax
0x1d084da 48c70000000000 mov qword ptr [rax], 0
0x1d084e1 66c780ae0400000000 mov word ptr [rax + 0x4ae], 0
0x1d084ea 4c89b0b0040000 mov qword ptr [rax + 0x4b0], r14
0x1d084f1 49ffc5 inc r13
0x1d084f4 0f8402040000 je 0x1d088fc
0x1d084fa 49892e mov qword ptr [r14], rbp
0x1d084fd 6641c786ac0400000000 mov word ptr [r14 + 0x4ac], 0
0x1d08507 488b0424 mov rax, qword ptr [rsp]
0x1d0850b 488928 mov qword ptr [rax], rbp
0x1d0850e 4c896808 mov qword ptr [rax + 8], r13
0x1d08512 bfb0040000 mov edi, 0x4b0
0x1d08517 ff15636f7d04 call qword ptr [rip + 0x47d6f63]
0x1d0851d 4885c0 test rax, rax
0x1d08520 0f8497030000 je 0x1d088bd
0x1d08526 4989c6 mov r14, rax
0x1d08529 4d89ef mov r15, r13
0x1d0852c 48c70000000000 mov qword ptr [rax], 0
0x1d08533 66c780ae0400000000 mov word ptr [rax + 0x4ae], 0
0x1d0853c 49ffcf dec r15
0x1d0853f 744f je 0x1d08590
0x1d08541 6666666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x1d08550 bf10050000 mov edi, 0x510
0x1d08555 ff15256f7d04 call qword ptr [rip + 0x47d6f25]
0x1d0855b 4885c0 test rax, rax
0x1d0855e 0f8447030000 je 0x1d088ab
0x1d08564 48c70000000000 mov qword ptr [rax], 0
0x1d0856b 66c780ae0400000000 mov word ptr [rax + 0x4ae], 0
0x1d08574 4c89b0b0040000 mov qword ptr [rax + 0x4b0], r14
0x1d0857b 498906 mov qword ptr [r14], rax
0x1d0857e 6641c786ac0400000000 mov word ptr [r14 + 0x4ac], 0
0x1d08588 4989c6 mov r14, rax
0x1d0858b 49ffcf dec r15
0x1d0858e 75c0 jne 0x1d08550
0x1d08590 4c89a42490000000 mov qword ptr [rsp + 0x90], r12
0x1d08598 0f28842440010000 movaps xmm0, xmmword ptr [rsp + 0x140]
0x1d085a0 488d8424b0000000 lea rax, [rsp + 0xb0]
0x1d085a8 0f114028 movups xmmword ptr [rax + 0x28], xmm0
0x1d085ac 660f6f842400010000 movdqa xmm0, xmmword ptr [rsp + 0x100]
0x1d085b5 660f6f8c2410010000 movdqa xmm1, xmmword ptr [rsp + 0x110]
0x1d085be 660f6f942420010000 movdqa xmm2, xmmword ptr [rsp + 0x120]
0x1d085c7 0f289c2430010000 movaps xmm3, xmmword ptr [rsp + 0x130]
0x1d085cf 0f115818 movups xmmword ptr [rax + 0x18], xmm3
0x1d085d3 f30f7f5008 movdqu xmmword ptr [rax + 8], xmm2
0x1d085d8 f30f7f48f8 movdqu xmmword ptr [rax - 8], xmm1
0x1d085dd f30f7f40e8 movdqu xmmword ptr [rax - 0x18], xmm0
0x1d085e2 0fb785ae040000 movzx eax, word ptr [rbp + 0x4ae]
0x1d085e9 4883f80b cmp rax, 0xb
0x1d085ed 0f83dc020000 jae 0x1d088cf
0x1d085f3 8d4801 lea ecx, [rax + 1]
0x1d085f6 66898dae040000 mov word ptr [rbp + 0x4ae], cx
0x1d085fd 488d0c80 lea rcx, [rax + rax*4]
0x1d08601 8b942460010000 mov edx, dword ptr [rsp + 0x160]
0x1d08608 89948de0030000 mov dword ptr [rbp + rcx*4 + 0x3e0], edx
0x1d0860f 0f28842450010000 movaps xmm0, xmmword ptr [rsp + 0x150]
0x1d08617 0f11848dd0030000 movups xmmword ptr [rbp + rcx*4 + 0x3d0], xmm0
0x1d0861f 486bc858 imul rcx, rax, 0x58
0x1d08623 4c89640d08 mov qword ptr [rbp + rcx + 8], r12
0x1d08628 0f28842400010000 movaps xmm0, xmmword ptr [rsp + 0x100]
0x1d08630 660f6f8c2410010000 movdqa xmm1, xmmword ptr [rsp + 0x110]
0x1d08639 660f6f942420010000 movdqa xmm2, xmmword ptr [rsp + 0x120]
0x1d08642 0f289c2430010000 movaps xmm3, xmmword ptr [rsp + 0x130]
0x1d0864a 0f11440d10 movups xmmword ptr [rbp + rcx + 0x10], xmm0
0x1d0864f f30f7f4c0d20 movdqu xmmword ptr [rbp + rcx + 0x20], xmm1
0x1d08655 f30f7f540d30 movdqu xmmword ptr [rbp + rcx + 0x30], xmm2
0x1d0865b 0f115c0d40 movups xmmword ptr [rbp + rcx + 0x40], xmm3
0x1d08660 660f6f842440010000 movdqa xmm0, xmmword ptr [rsp + 0x140]
0x1d08669 f30f7f440d50 movdqu xmmword ptr [rbp + rcx + 0x50], xmm0
0x1d0866f 4c89b4c5b8040000 mov qword ptr [rbp + rax*8 + 0x4b8], r14
0x1d08677 48ffc0 inc rax
0x1d0867a 49892e mov qword ptr [r14], rbp
0x1d0867d 66418986ac040000 mov word ptr [r14 + 0x4ac], ax
0x1d08685 4d85ed test r13, r13
0x1d08688 7446 je 0x1d086d0
0x1d0868a 4c89e8 mov rax, r13
0x1d0868d 4883e007 and rax, 7
0x1d08691 744a je 0x1d086dd
0x1d08693 31c9 xor ecx, ecx
0x1d08695 66662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x1d086a0 0fb795ae040000 movzx edx, word ptr [rbp + 0x4ae]
0x1d086a7 488bacd5b0040000 mov rbp, qword ptr [rbp + rdx*8 + 0x4b0]
0x1d086af 48ffc1 inc rcx
0x1d086b2 4839c8 cmp rax, rcx
0x1d086b5 75e9 jne 0x1d086a0
0x1d086b7 4c89e8 mov rax, r13
0x1d086ba 4829c8 sub rax, rcx
0x1d086bd 4983fd08 cmp r13, 8
0x1d086c1 4c8dac24c0010000 lea r13, [rsp + 0x1c0]
0x1d086c9 7335 jae 0x1d08700
0x1d086cb e9b0000000 jmp 0x1d08780
0x1d086d0 4c8dac24c0010000 lea r13, [rsp + 0x1c0]
0x1d086d8 e9a3000000 jmp 0x1d08780
0x1d086dd 4c89e8 mov rax, r13
0x1d086e0 4983fd08 cmp r13, 8
0x1d086e4 4c8dac24c0010000 lea r13, [rsp + 0x1c0]
0x1d086ec 0f828e000000 jb 0x1d08780
0x1d086f2 66666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x1d08700 0fb78dae040000 movzx ecx, word ptr [rbp + 0x4ae]
0x1d08707 488b8ccdb0040000 mov rcx, qword ptr [rbp + rcx*8 + 0x4b0]
0x1d0870f 0fb791ae040000 movzx edx, word ptr [rcx + 0x4ae]
0x1d08716 488b8cd1b0040000 mov rcx, qword ptr [rcx + rdx*8 + 0x4b0]
0x1d0871e 0fb791ae040000 movzx edx, word ptr [rcx + 0x4ae]
0x1d08725 488b8cd1b0040000 mov rcx, qword ptr [rcx + rdx*8 + 0x4b0]
0x1d0872d 0fb791ae040000 movzx edx, word ptr [rcx + 0x4ae]
0x1d08734 488b8cd1b0040000 mov rcx, qword ptr [rcx + rdx*8 + 0x4b0]
0x1d0873c 0fb791ae040000 movzx edx, word ptr [rcx + 0x4ae]
0x1d08743 488b8cd1b0040000 mov rcx, qword ptr [rcx + rdx*8 + 0x4b0]
0x1d0874b 0fb791ae040000 movzx edx, word ptr [rcx + 0x4ae]
0x1d08752 488b8cd1b0040000 mov rcx, qword ptr [rcx + rdx*8 + 0x4b0]
0x1d0875a 0fb791ae040000 movzx edx, word ptr [rcx + 0x4ae]
0x1d08761 488b8cd1b0040000 mov rcx, qword ptr [rcx + rdx*8 + 0x4b0]
0x1d08769 0fb791ae040000 movzx edx, word ptr [rcx + 0x4ae]
0x1d08770 488bacd1b0040000 mov rbp, qword ptr [rcx + rdx*8 + 0x4b0]
0x1d08778 4883c0f8 add rax, -8
0x1d0877c 7582 jne 0x1d08700
0x1d0877e 6690 nop
0x1d08780 488b842470010000 mov rax, qword ptr [rsp + 0x170]
0x1d08788 48ff00 inc qword ptr [rax]
0x1d0878b e983f6ffff jmp 0x1d07e13
0x1d08790 488dbc2410020000 lea rdi, [rsp + 0x210]
0x1d08798 e80317b200 call 0x2829ea0
0x1d0879d 4883c302 add rbx, 2
0x1d087a1 48399c24b8010000 cmp qword ptr [rsp + 0x1b8], rbx
0x1d087a9 7c0d jl 0x1d087b8
0x1d087ab 488dbc24b8010000 lea rdi, [rsp + 0x1b8]
0x1d087b3 e83873f5ff call 0x1c5faf0
0x1d087b8 488b0424 mov rax, qword ptr [rsp]
0x1d087bc 4c8b7008 mov r14, qword ptr [rax + 8]
0x1d087c0 4d85f6 test r14, r14
0x1d087c3 0f84a5000000 je 0x1d0886e
0x1d087c9 488b00 mov rax, qword ptr [rax]
0x1d087cc 488d9c24a0010000 lea rbx, [rsp + 0x1a0]
0x1d087d4 eb16 jmp 0x1d087ec
0x1d087d6 662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x1d087e0 4c89f8 mov rax, r15
0x1d087e3 4d85f6 test r14, r14
0x1d087e6 0f8482000000 je 0x1d0886e
0x1d087ec 0fb788ae040000 movzx ecx, word ptr [rax + 0x4ae]
0x1d087f3 4885c9 test rcx, rcx
0x1d087f6 0f8496000000 je 0x1d08892
0x1d087fc 488d51ff lea rdx, [rcx - 1]
0x1d08800 488bb4c8a8040000 mov rsi, qword ptr [rax + rcx*8 + 0x4a8]
0x1d08808 4c8bbcc8b0040000 mov r15, qword ptr [rax + rcx*8 + 0x4b0]
0x1d08810 48898424a0010000 mov qword ptr [rsp + 0x1a0], rax
0x1d08818 4c89b424a8010000 mov qword ptr [rsp + 0x1a8], r14
0x1d08820 49ffce dec r14
0x1d08823 48899424b0010000 mov qword ptr [rsp + 0x1b0], rdx
0x1d0882b 4889b424b8010000 mov qword ptr [rsp + 0x1b8], rsi
0x1d08833 4c89b424c0010000 mov qword ptr [rsp + 0x1c0], r14
0x1d0883b 4c89bc24c8010000 mov qword ptr [rsp + 0x1c8], r15
0x1d08843 4c89b424d0010000 mov qword ptr [rsp + 0x1d0], r14
0x1d0884b 410fb787ae040000 movzx eax, word ptr [r15 + 0x4ae]
0x1d08853 4883f805 cmp rax, 5
0x1d08857 7387 jae 0x1d087e0
0x1d08859 be05000000 mov esi, 5
0x1d0885e 4829c6 sub rsi, rax
0x1d08861 4889df mov rdi, rbx
0x1d08864 e8c743fbff call 0x1cbcc30
0x1d08869 e972ffffff jmp 0x1d087e0
0x1d0886e 4881c438020000 add rsp, 0x238
0x1d08875 5b pop rbx
0x1d08876 415c pop r12
0x1d08878 415d pop r13
0x1d0887a 415e pop r14
0x1d0887c 415f pop r15
0x1d0887e 5d pop rbp
0x1d0887f c3 ret
0x1d08880 4889c8 mov rax, rcx
0x1d08883 4883f908 cmp rcx, 8
0x1d08887 0f83e3f4ffff jae 0x1d07d70
0x1d0888d e95cf5ffff jmp 0x1d07dee
0x1d08892 488d3d0f4e8cfe lea rdi, [rip - 0x173b1f1]
0x1d08899 488d15d0717104 lea rdx, [rip + 0x47171d0]
0x1d088a0 be19000000 mov esi, 0x19
0x1d088a5 ff15856e7d04 call qword ptr [rip + 0x47d6e85]
0x1d088ab bf08000000 mov edi, 8
0x1d088b0 be10050000 mov esi, 0x510
0x1d088b5 ff15d56b7d04 call qword ptr [rip + 0x47d6bd5]
0x1d088bb eb4c jmp 0x1d08909
0x1d088bd bf08000000 mov edi, 8
0x1d088c2 beb0040000 mov esi, 0x4b0
0x1d088c7 ff15c36b7d04 call qword ptr [rip + 0x47d6bc3]
0x1d088cd eb3a jmp 0x1d08909
0x1d088cf 488d3deafc74fe lea rdi, [rip - 0x18b0316]
0x1d088d6 488d150b727104 lea rdx, [rip + 0x471720b]
0x1d088dd be20000000 mov esi, 0x20
0x1d088e2 ff15486e7d04 call qword ptr [rip + 0x47d6e48]
0x1d088e8 eb1f jmp 0x1d08909
0x1d088ea bf08000000 mov edi, 8
0x1d088ef be10050000 mov esi, 0x510
0x1d088f4 ff15966b7d04 call qword ptr [rip + 0x47d6b96]
0x1d088fa eb0d jmp 0x1d08909
0x1d088fc 488d3dfd717104 lea rdi, [rip + 0x47171fd]
0x1d08903 ff15276f7d04 call qword ptr [rip + 0x47d6f27]
0x1d08909 0f0b ud2
0x1d0890b 4989c6 mov r14, rax
0x1d0890e 4883c302 add rbx, 2
0x1d08912 48399c24b8010000 cmp qword ptr [rsp + 0x1b8], rbx
0x1d0891a 0f8c9e000000 jl 0x1d089be
0x1d08920 488dbc24b8010000 lea rdi, [rsp + 0x1b8]
0x1d08928 e8c371f5ff call 0x1c5faf0
0x1d0892d e98c000000 jmp 0x1d089be
0x1d08932 ff15886b7d04 call qword ptr [rip + 0x47d6b88]
0x1d08938 eb4d jmp 0x1d08987
0x1d0893a 4989c6 mov r14, rax
0x1d0893d 488bb424a8000000 mov rsi, qword ptr [rsp + 0xa8]
0x1d08945 4885f6 test rsi, rsi
0x1d08948 7414 je 0x1d0895e
0x1d0894a 488bbc24b0000000 mov rdi, qword ptr [rsp + 0xb0]
0x1d08952 48c1e603 shl rsi, 3
0x1d08956 31d2 xor edx, edx
0x1d08958 ff15426b7d04 call qword ptr [rip + 0x47d6b42]
0x1d0895e 488dbc24c8000000 lea rdi, [rsp + 0xc8]
0x1d08966 e8852c9a00 call 0x26ab5f0
0x1d0896b eb44 jmp 0x1d089b1
0x1d0896d ff154d6b7d04 call qword ptr [rip + 0x47d6b4d]
0x1d08973 be10050000 mov esi, 0x510
0x1d08978 4889ef mov rdi, rbp
0x1d0897b 31d2 xor edx, edx
0x1d0897d ff151d6b7d04 call qword ptr [rip + 0x47d6b1d]
0x1d08983 0f0b ud2
0x1d08985 0f0b ud2
0x1d08987 4989c6 mov r14, rax
0x1d0898a eb25 jmp 0x1d089b1
0x1d0898c 4989c6 mov r14, rax
0x1d0898f 488dbc2490000000 lea rdi, [rsp + 0x90]
0x1d08997 e85471f5ff call 0x1c5faf0
0x1d0899c eb13 jmp 0x1d089b1
0x1d0899e ff151c6b7d04 call qword ptr [rip + 0x47d6b1c]
0x1d089a4 4989c6 mov r14, rax
0x1d089a7 488d7c2410 lea rdi, [rsp + 0x10]
0x1d089ac e83f71f5ff call 0x1c5faf0
0x1d089b1 488dbc24a0010000 lea rdi, [rsp + 0x1a0]
0x1d089b9 e83212f5ff call 0x1c59bf0
0x1d089be 4c89f7 mov rdi, r14
0x1d089c1 e88a806e04 call 0x63f0a50
0x1d089c6 ff15f46a7d04 call qword ptr [rip + 0x47d6af4]
0x1d089cc 0f0b ud2
