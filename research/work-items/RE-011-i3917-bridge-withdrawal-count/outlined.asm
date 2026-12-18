0x0000 55 push rbp
0x0001 4157 push r15
0x0003 4156 push r14
0x0005 4155 push r13
0x0007 4154 push r12
0x0009 53 push rbx
0x000a 4881ecc8000000 sub rsp, 0xc8
0x0011 48bd0000000000000080 movabs rbp, 0x8000000000000000
0x001b 0f104740 movups xmm0, xmmword ptr [rdi + 0x40]
0x001f 0f29842490000000 movaps xmmword ptr [rsp + 0x90], xmm0
0x0027 f30f6f07 movdqu xmm0, xmmword ptr [rdi]
0x002b f30f6f4f10 movdqu xmm1, xmmword ptr [rdi + 0x10]
0x0030 f30f6f5720 movdqu xmm2, xmmword ptr [rdi + 0x20]
0x0035 0f105f30 movups xmm3, xmmword ptr [rdi + 0x30]
0x0039 0f299c2480000000 movaps xmmword ptr [rsp + 0x80], xmm3
0x0041 660f7f542470 movdqa xmmword ptr [rsp + 0x70], xmm2
0x0047 660f7f4c2460 movdqa xmmword ptr [rsp + 0x60], xmm1
0x004d 660f7f442450 movdqa xmmword ptr [rsp + 0x50], xmm0
0x0053 31c0 xor eax, eax
0x0055 4989e6 mov r14, rsp
0x0058 0f1f840000000000 nop dword ptr [rax + rax]
0x0060 4989c7 mov r15, rax
0x0063 48837c245002 cmp qword ptr [rsp + 0x50], 2
0x0069 7555 jne 0x71150
0x006b 488b442458 mov rax, qword ptr [rsp + 0x58]
0x0070 488b4c2460 mov rcx, qword ptr [rsp + 0x60]
0x0075 4839c8 cmp rax, rcx
0x0078 7528 jne 0x71132
0x007a 488d542458 lea rdx, [rsp + 0x58]
0x007f f30f6f4210 movdqu xmm0, xmmword ptr [rdx + 0x10]
0x0084 f30f7f02 movdqu xmmword ptr [rdx], xmm0
0x0088 4889442468 mov qword ptr [rsp + 0x68], rax
0x008d 48894c2470 mov qword ptr [rsp + 0x70], rcx
0x0092 488b442458 mov rax, qword ptr [rsp + 0x58]
0x0097 483b442460 cmp rax, qword ptr [rsp + 0x60]
0x009c 0f846a030000 je 0x7149c
0x00a2 488d4868 lea rcx, [rax + 0x68]
0x00a6 48894c2458 mov qword ptr [rsp + 0x58], rcx
0x00ab 488d5020 lea rdx, [rax + 0x20]
0x00af 4885c0 test rax, rax
0x00b2 751f jne 0x71163
0x00b4 e962030000 jmp 0x714ab
0x00b9 0f1f8000000000 nop dword ptr [rax]
0x00c0 488d7c2450 lea rdi, [rsp + 0x50]
0x00c5 e84675ffff call 0x686a0
0x00ca 4885c0 test rax, rax
0x00cd 0f8448030000 je 0x714ab
0x00d3 488d4208 lea rax, [rdx + 8]
0x00d7 803a00 cmp byte ptr [rdx], 0
0x00da bb00000000 mov ebx, 0
0x00df 480f44d8 cmove rbx, rax
0x00e3 488b4228 mov rax, qword ptr [rdx + 0x28]
0x00e7 4839e8 cmp rax, rbp
0x00ea 4c897c2448 mov qword ptr [rsp + 0x48], r15
0x00ef 752f jne 0x711b0
0x00f1 488b4a30 mov rcx, qword ptr [rdx + 0x30]
0x00f5 31c0 xor eax, eax
0x00f7 4989cc mov r12, rcx
0x00fa 4885c9 test rcx, rcx
0x00fd 400f95c6 setne sil
0x0101 7404 je 0x71197
0x0103 4c8b6240 mov r12, qword ptr [rdx + 0x40]
0x0107 488b5238 mov rdx, qword ptr [rdx + 0x38]
0x010b 4088f0 mov al, sil
0x010e 31f6 xor esi, esi
0x0110 4889c7 mov rdi, rax
0x0113 e985000000 jmp 0x7122d
0x0118 0f1f840000000000 nop dword ptr [rax + rax]
0x0120 488b7240 mov rsi, qword ptr [rdx + 0x40]
0x0124 4885f6 test rsi, rsi
0x0127 7429 je 0x711e2
0x0129 488b4a38 mov rcx, qword ptr [rdx + 0x38]
0x012d 4839c1 cmp rcx, rax
0x0130 bf00000000 mov edi, 0
0x0135 480f43f8 cmovae rdi, rax
0x0139 4829f9 sub rcx, rdi
0x013c 4889c7 mov rdi, rax
0x013f 4829cf sub rdi, rcx
0x0142 4989f0 mov r8, rsi
0x0145 4929f8 sub r8, rdi
0x0148 770f ja 0x711e9
0x014a 4801ce add rsi, rcx
0x014d 4889f0 mov rax, rsi
0x0150 eb04 jmp 0x711e6
0x0152 31c9 xor ecx, ecx
0x0154 31c0 xor eax, eax
0x0156 4531c0 xor r8d, r8d
0x0159 488b5230 mov rdx, qword ptr [rdx + 0x30]
0x015d 48c1e105 shl rcx, 5
0x0161 4c8d0c49 lea r9, [rcx + rcx*2]
0x0165 4a8d340a lea rsi, [rdx + r9]
0x0169 48c1e005 shl rax, 5
0x016d 4c8d2440 lea r12, [rax + rax*2]
0x0171 4a8d0c22 lea rcx, [rdx + r12]
0x0175 4b8d3c40 lea rdi, [r8 + r8*2]
0x0179 48c1e705 shl rdi, 5
0x017d 4801d7 add rdi, rdx
0x0180 4d29cc sub r12, r9
0x0183 49c1ec05 shr r12, 5
0x0187 48b8abaaaaaaaaaaaaaa movabs rax, 0xaaaaaaaaaaaaaaab
0x0191 4c0fafe0 imul r12, rax
0x0195 4d01c4 add r12, r8
0x0198 b802000000 mov eax, 2
0x019d 4c8bac2498000000 mov r13, qword ptr [rsp + 0x98]
0x01a5 48890424 mov qword ptr [rsp], rax
0x01a9 4889742408 mov qword ptr [rsp + 8], rsi
0x01ae 48894c2410 mov qword ptr [rsp + 0x10], rcx
0x01b3 4889542418 mov qword ptr [rsp + 0x18], rdx
0x01b8 48897c2420 mov qword ptr [rsp + 0x20], rdi
0x01bd 48c744242800000000 mov qword ptr [rsp + 0x28], 0
0x01c6 48894c2430 mov qword ptr [rsp + 0x30], rcx
0x01cb 4889542438 mov qword ptr [rsp + 0x38], rdx
0x01d0 4c89642440 mov qword ptr [rsp + 0x40], r12
0x01d5 4531ff xor r15d, r15d
0x01d8 4885db test rbx, rbx
0x01db 7534 jne 0x712a1
0x01dd e94b010000 jmp 0x713bd
0x01e2 66666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x01f0 4889d7 mov rdi, rdx
0x01f3 4c89ee mov rsi, r13
0x01f6 e87518fdff call 0x42b00
0x01fb 4885c0 test rax, rax
0x01fe 0f94c0 sete al
0x0201 0fb6c0 movzx eax, al
0x0204 4901c7 add r15, rax
0x0207 0f8223020000 jb 0x714c0
0x020d 488b0424 mov rax, qword ptr [rsp]
0x0211 4883f802 cmp rax, 2
0x0215 7559 jne 0x71300
0x0217 488b442408 mov rax, qword ptr [rsp + 8]
0x021c 488b4c2410 mov rcx, qword ptr [rsp + 0x10]
0x0221 4839c8 cmp rax, rcx
0x0224 7528 jne 0x712de
0x0226 488d542408 lea rdx, [rsp + 8]
0x022b f30f6f4210 movdqu xmm0, xmmword ptr [rdx + 0x10]
0x0230 f30f7f02 movdqu xmmword ptr [rdx], xmm0
0x0234 4889442418 mov qword ptr [rsp + 0x18], rax
0x0239 48894c2420 mov qword ptr [rsp + 0x20], rcx
0x023e 488b442408 mov rax, qword ptr [rsp + 8]
0x0243 483b442410 cmp rax, qword ptr [rsp + 0x10]
0x0248 0f84a6000000 je 0x71384
0x024e 488d4860 lea rcx, [rax + 0x60]
0x0252 48894c2408 mov qword ptr [rsp + 8], rcx
0x0257 488d5020 lea rdx, [rax + 0x20]
0x025b 4885c0 test rax, rax
0x025e 7521 jne 0x71311
0x0260 e97b010000 jmp 0x71470
0x0265 66662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x0270 4c89f7 mov rdi, r14
0x0273 e81874ffff call 0x68720
0x0278 4885c0 test rax, rax
0x027b 0f845f010000 je 0x71470
0x0281 488b08 mov rcx, qword ptr [rax]
0x0284 483b0b cmp rcx, qword ptr [rbx]
0x0287 752f jne 0x71348
0x0289 f30f6f4008 movdqu xmm0, xmmword ptr [rax + 8]
0x028e f30f6f4b08 movdqu xmm1, xmmword ptr [rbx + 8]
0x0293 660f74c8 pcmpeqb xmm1, xmm0
0x0297 660f6e4018 movd xmm0, dword ptr [rax + 0x18]
0x029c 660f6e5318 movd xmm2, dword ptr [rbx + 0x18]
0x02a1 660f74d0 pcmpeqb xmm2, xmm0
0x02a5 660fdbd1 pand xmm2, xmm1
0x02a9 660fd7c2 pmovmskb eax, xmm2
0x02ad 3dffff0000 cmp eax, 0xffff
0x02b2 0f8455ffffff je 0x7129d
0x02b8 48392a cmp qword ptr [rdx], rbp
0x02bb 0f852fffffff jne 0x71280
0x02c1 488b7208 mov rsi, qword ptr [rdx + 8]
0x02c5 4885f6 test rsi, rsi
0x02c8 7423 je 0x7137d
0x02ca 488b5210 mov rdx, qword ptr [rdx + 0x10]
0x02ce 488dbc24a8000000 lea rdi, [rsp + 0xa8]
0x02d6 4c89e9 mov rcx, r13
0x02d9 e8b2e3fcff call 0x3f720
0x02de 0fb68424a8000000 movzx eax, byte ptr [rsp + 0xa8]
0x02e6 3401 xor al, 1
0x02e8 e914ffffff jmp 0x71291
0x02ed 31c0 xor eax, eax
0x02ef e90dffffff jmp 0x71291
0x02f4 31c0 xor eax, eax
0x02f6 488d5020 lea rdx, [rax + 0x20]
0x02fa 4885c0 test rax, rax
0x02fd 7582 jne 0x71311
0x02ff e9dc000000 jmp 0x71470
0x0304 6666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x0310 4889d7 mov rdi, rdx
0x0313 4c89ee mov rsi, r13
0x0316 e85517fdff call 0x42b00
0x031b 4885c0 test rax, rax
0x031e 0f94c0 sete al
0x0321 0fb6c0 movzx eax, al
0x0324 4901c7 add r15, rax
0x0327 0f8203010000 jb 0x714c0
0x032d 833c2402 cmp dword ptr [rsp], 2
0x0331 754d jne 0x71410
0x0333 488b442408 mov rax, qword ptr [rsp + 8]
0x0338 488b4c2410 mov rcx, qword ptr [rsp + 0x10]
0x033d 4839c8 cmp rax, rcx
0x0340 7524 jne 0x713f6
0x0342 488d542408 lea rdx, [rsp + 8]
0x0347 f30f6f4210 movdqu xmm0, xmmword ptr [rdx + 0x10]
0x034c f30f7f02 movdqu xmmword ptr [rdx], xmm0
0x0350 4889442418 mov qword ptr [rsp + 0x18], rax
0x0355 48894c2420 mov qword ptr [rsp + 0x20], rcx
0x035a 488b442408 mov rax, qword ptr [rsp + 8]
0x035f 483b442410 cmp rax, qword ptr [rsp + 0x10]
0x0364 7463 je 0x71459
0x0366 488d4860 lea rcx, [rax + 0x60]
0x036a 48894c2408 mov qword ptr [rsp + 8], rcx
0x036f 488d5020 lea rdx, [rax + 0x20]
0x0373 4885c0 test rax, rax
0x0376 7515 jne 0x7141d
0x0378 eb66 jmp 0x71470
0x037a 660f1f440000 nop word ptr [rax + rax]
0x0380 4c89f7 mov rdi, r14
0x0383 e80873ffff call 0x68720
0x0388 4885c0 test rax, rax
0x038b 7453 je 0x71470
0x038d 48392a cmp qword ptr [rdx], rbp
0x0390 0f857affffff jne 0x713a0
0x0396 488b7208 mov rsi, qword ptr [rdx + 8]
0x039a 4885f6 test rsi, rsi
0x039d 7423 je 0x71452
0x039f 488b5210 mov rdx, qword ptr [rdx + 0x10]
0x03a3 488dbc24a8000000 lea rdi, [rsp + 0xa8]
0x03ab 4c89e9 mov rcx, r13
0x03ae e8dde2fcff call 0x3f720
0x03b3 0fb68424a8000000 movzx eax, byte ptr [rsp + 0xa8]
0x03bb 3401 xor al, 1
0x03bd e95fffffff jmp 0x713b1
0x03c2 31c0 xor eax, eax
0x03c4 e958ffffff jmp 0x713b1
0x03c9 31c0 xor eax, eax
0x03cb 488d5020 lea rdx, [rax + 0x20]
0x03cf 4885c0 test rax, rax
0x03d2 75b9 jne 0x7141d
0x03d4 6666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x03e0 4d39fc cmp r12, r15
0x03e3 7258 jb 0x714cd
0x03e5 4c89f8 mov rax, r15
0x03e8 488b4c2448 mov rcx, qword ptr [rsp + 0x48]
0x03ed 4801c8 add rax, rcx
0x03f0 0f836afcffff jae 0x710f0
0x03f6 4901cf add r15, rcx
0x03f9 48c7c0ffffffff mov rax, 0xffffffffffffffff
0x0400 4c0f42f8 cmovb r15, rax
0x0404 4c89f8 mov rax, r15
0x0407 e954fcffff jmp 0x710f0
0x040c 31c0 xor eax, eax
0x040e 488d5020 lea rdx, [rax + 0x20]
0x0412 4885c0 test rax, rax
0x0415 0f85b8fcffff jne 0x71163
0x041b 4c89f8 mov rax, r15
0x041e 4881c4c8000000 add rsp, 0xc8
0x0425 5b pop rbx
0x0426 415c pop r12
0x0428 415d pop r13
0x042a 415e pop r14
0x042c 415f pop r15
0x042e 5d pop rbp
0x042f c3 ret 
0x0430 488d3d41050300 lea rdi, [rip + 0x30541]
0x0437 ff154b150300 call qword ptr [rip + 0x3154b]
0x043d 488d3d4c050300 lea rdi, [rip + 0x3054c]
0x0444 ff1586160300 call qword ptr [rip + 0x31686]
