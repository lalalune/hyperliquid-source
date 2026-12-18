0x0000 55 push rbp
0x0001 4157 push r15
0x0003 4156 push r14
0x0005 4155 push r13
0x0007 4154 push r12
0x0009 53 push rbx
0x000a 4883ec78 sub rsp, 0x78
0x000e 488b17 mov rdx, qword ptr [rdi]
0x0011 488b7708 mov rsi, qword ptr [rdi + 8]
0x0015 4c8b5710 mov r10, qword ptr [rdi + 0x10]
0x0019 4c8b4718 mov r8, qword ptr [rdi + 0x18]
0x001d 4c8b4f20 mov r9, qword ptr [rdi + 0x20]
0x0021 488b4740 mov rax, qword ptr [rdi + 0x40]
0x0025 4889442418 mov qword ptr [rsp + 0x18], rax
0x002a 488b4748 mov rax, qword ptr [rdi + 0x48]
0x002e 4889442408 mov qword ptr [rsp + 8], rax
0x0033 31c0 xor eax, eax
0x0035 66662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x0040 4883fa02 cmp rdx, 2
0x0044 751a jne 0x716a0
0x0046 4c39d6 cmp rsi, r10
0x0049 7555 jne 0x716e0
0x004b 4d39c1 cmp r9, r8
0x004e 0f84b9000000 je 0x7174d
0x0054 4c89c9 mov rcx, r9
0x0057 4d89d1 mov r9, r10
0x005a 4c89c6 mov rsi, r8
0x005d eb47 jmp 0x716e6
0x005f 90 nop 
0x0060 48837c241800 cmp qword ptr [rsp + 0x18], 0
0x0066 0f8491090000 je 0x7203d
0x006c 4883fa01 cmp rdx, 1
0x0070 0f85b4090000 jne 0x7206a
0x0076 4885f6 test rsi, rsi
0x0079 7462 je 0x7171d
0x007b 0fb78e82040000 movzx ecx, word ptr [rsi + 0x482]
0x0082 4939c8 cmp r8, rcx
0x0085 0f8305010000 jae 0x717d0
0x008b 4889f7 mov rdi, rsi
0x008e e925010000 jmp 0x717f8
0x0093 666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x00a0 4c89d1 mov rcx, r10
0x00a3 4d89c2 mov r10, r8
0x00a6 4c89d2 mov rdx, r10
0x00a9 4d89ca mov r10, r9
0x00ac 4c8d4668 lea r8, [rsi + 0x68]
0x00b0 4989c9 mov r9, rcx
0x00b3 4889f1 mov rcx, rsi
0x00b6 4c89d6 mov rsi, r10
0x00b9 4c8d5120 lea r10, [rcx + 0x20]
0x00bd 41be02000000 mov r14d, 2
0x00c3 4c89cb mov rbx, r9
0x00c6 4d89c4 mov r12, r8
0x00c9 4989f1 mov r9, rsi
0x00cc 4989d3 mov r11, rdx
0x00cf 4885c9 test rcx, rcx
0x00d2 0f85a7010000 jne 0x718bf
0x00d8 e920090000 jmp 0x7203d
0x00dd 4d85c0 test r8, r8
0x00e0 7432 je 0x71754
0x00e2 4c89c2 mov rdx, r8
0x00e5 4c89d6 mov rsi, r10
0x00e8 4883e207 and rdx, 7
0x00ec 742b je 0x71759
0x00ee 31c9 xor ecx, ecx
0x00f0 488bb688040000 mov rsi, qword ptr [rsi + 0x488]
0x00f7 48ffc1 inc rcx
0x00fa 4839ca cmp rdx, rcx
0x00fd 75f1 jne 0x71730
0x00ff 4c89c2 mov rdx, r8
0x0102 4829ca sub rdx, rcx
0x0105 4983f808 cmp r8, 8
0x0109 7325 jae 0x71770
0x010b eb61 jmp 0x717ae
0x010d 4c89d2 mov rdx, r10
0x0110 31f6 xor esi, esi
0x0112 eb9f jmp 0x716f3
0x0114 4c89d6 mov rsi, r10
0x0117 eb55 jmp 0x717ae
0x0119 4c89c2 mov rdx, r8
0x011c 4983f808 cmp r8, 8
0x0120 724c jb 0x717ae
0x0122 66666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x0130 488b8e88040000 mov rcx, qword ptr [rsi + 0x488]
0x0137 488b8988040000 mov rcx, qword ptr [rcx + 0x488]
0x013e 488b8988040000 mov rcx, qword ptr [rcx + 0x488]
0x0145 488b8988040000 mov rcx, qword ptr [rcx + 0x488]
0x014c 488b8988040000 mov rcx, qword ptr [rcx + 0x488]
0x0153 488b8988040000 mov rcx, qword ptr [rcx + 0x488]
0x015a 488b8988040000 mov rcx, qword ptr [rcx + 0x488]
0x0161 488bb188040000 mov rsi, qword ptr [rcx + 0x488]
0x0168 4883c2f8 add rdx, -8
0x016c 75c2 jne 0x71770
0x016e 4531d2 xor r10d, r10d
0x0171 4531c0 xor r8d, r8d
0x0174 0fb78e82040000 movzx ecx, word ptr [rsi + 0x482]
0x017b 4939c8 cmp r8, rcx
0x017e 0f8207ffffff jb 0x716cb
0x0184 6666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x0190 488bbe60010000 mov rdi, qword ptr [rsi + 0x160]
0x0197 4885ff test rdi, rdi
0x019a 0f84a4080000 je 0x72084
0x01a0 49ffc2 inc r10
0x01a3 440fb78680040000 movzx r8d, word ptr [rsi + 0x480]
0x01ab 4889fe mov rsi, rdi
0x01ae 66443b8782040000 cmp r8w, word ptr [rdi + 0x482]
0x01b6 73d8 jae 0x717d0
0x01b8 4d85d2 test r10, r10
0x01bb 0f8485000000 je 0x71886
0x01c1 4a8d0cc7 lea rcx, [rdi + r8*8]
0x01c5 4881c190040000 add rcx, 0x490
0x01cc 4c89d2 mov rdx, r10
0x01cf 4883e207 and rdx, 7
0x01d3 0f8412080000 je 0x7202b
0x01d9 31f6 xor esi, esi
0x01db 0f1f440000 nop dword ptr [rax + rax]
0x01e0 4c8b21 mov r12, qword ptr [rcx]
0x01e3 498d8c2488040000 lea rcx, [r12 + 0x488]
0x01eb 48ffc6 inc rsi
0x01ee 4839f2 cmp rdx, rsi
0x01f1 75ed jne 0x71820
0x01f3 4c89d2 mov rdx, r10
0x01f6 4829f2 sub rdx, rsi
0x01f9 4983fa08 cmp r10, 8
0x01fd 7243 jb 0x71882
0x01ff 90 nop 
0x0200 488b09 mov rcx, qword ptr [rcx]
0x0203 488b8988040000 mov rcx, qword ptr [rcx + 0x488]
0x020a 488b8988040000 mov rcx, qword ptr [rcx + 0x488]
0x0211 488b8988040000 mov rcx, qword ptr [rcx + 0x488]
0x0218 488b8988040000 mov rcx, qword ptr [rcx + 0x488]
0x021f 488b8988040000 mov rcx, qword ptr [rcx + 0x488]
0x0226 488b8988040000 mov rcx, qword ptr [rcx + 0x488]
0x022d 4c8ba188040000 mov r12, qword ptr [rcx + 0x488]
0x0234 498d8c2488040000 lea rcx, [r12 + 0x488]
0x023c 4883c2f8 add rdx, -8
0x0240 75be jne 0x71840
0x0242 31d2 xor edx, edx
0x0244 eb07 jmp 0x7188d
0x0246 498d5001 lea rdx, [r8 + 1]
0x024a 4989fc mov r12, rdi
0x024d 48ff4c2418 dec qword ptr [rsp + 0x18]
0x0252 4b8d34c0 lea rsi, [r8 + r8*8]
0x0256 49c1e005 shl r8, 5
0x025a 4c89c1 mov rcx, r8
0x025d 4801f9 add rcx, rdi
0x0260 4c8d14f7 lea r10, [rdi + rsi*8]
0x0264 4981c268010000 add r10, 0x168
0x026b 41be01000000 mov r14d, 1
0x0271 31db xor ebx, ebx
0x0273 4989d3 mov r11, rdx
0x0276 4885c9 test rcx, rcx
0x0279 0f847e070000 je 0x7203d
0x027f 498d4a08 lea rcx, [r10 + 8]
0x0283 41803a00 cmp byte ptr [r10], 0
0x0287 41bf00000000 mov r15d, 0
0x028d 4c0f44f9 cmove r15, rcx
0x0291 498b4a28 mov rcx, qword ptr [r10 + 0x28]
0x0295 48ba0000000000000080 movabs rdx, 0x8000000000000000
0x029f 4839d1 cmp rcx, rdx
0x02a2 4c894c2450 mov qword ptr [rsp + 0x50], r9
0x02a7 4889442448 mov qword ptr [rsp + 0x48], rax
0x02ac 4c895c2440 mov qword ptr [rsp + 0x40], r11
0x02b1 48895c2438 mov qword ptr [rsp + 0x38], rbx
0x02b6 4c89742430 mov qword ptr [rsp + 0x30], r14
0x02bb 4c89642428 mov qword ptr [rsp + 0x28], r12
0x02c0 753e jne 0x71940
0x02c2 498b5a30 mov rbx, qword ptr [r10 + 0x30]
0x02c6 4531e4 xor r12d, r12d
0x02c9 4989d8 mov r8, rbx
0x02cc 4885db test rbx, rbx
0x02cf 0f95c1 setne cl
0x02d2 7404 je 0x71918
0x02d4 4d8b4240 mov r8, qword ptr [r10 + 0x40]
0x02d8 498b6a38 mov rbp, qword ptr [r10 + 0x38]
0x02dc 4188cc mov r12b, cl
0x02df 4531f6 xor r14d, r14d
0x02e2 4d89e5 mov r13, r12
0x02e5 4c89442420 mov qword ptr [rsp + 0x20], r8
0x02ea 4531db xor r11d, r11d
0x02ed 4d85ff test r15, r15
0x02f0 0f859a000000 jne 0x719d0
0x02f6 e905040000 jmp 0x71d40
0x02fb 0f1f440000 nop dword ptr [rax + rax]
0x0300 498b7a40 mov rdi, qword ptr [r10 + 0x40]
0x0304 4885ff test rdi, rdi
0x0307 7429 je 0x71972
0x0309 498b7238 mov rsi, qword ptr [r10 + 0x38]
0x030d 4839ce cmp rsi, rcx
0x0310 ba00000000 mov edx, 0
0x0315 480f43d1 cmovae rdx, rcx
0x0319 4829d6 sub rsi, rdx
0x031c 4989c8 mov r8, rcx
0x031f 4929f0 sub r8, rsi
0x0322 4889fa mov rdx, rdi
0x0325 4c29c2 sub rdx, r8
0x0328 770e ja 0x71978
0x032a 4801f7 add rdi, rsi
0x032d 4889f9 mov rcx, rdi
0x0330 eb04 jmp 0x71976
0x0332 31f6 xor esi, esi
0x0334 31c9 xor ecx, ecx
0x0336 31d2 xor edx, edx
0x0338 498b6a30 mov rbp, qword ptr [r10 + 0x30]
0x033c 48c1e605 shl rsi, 5
0x0340 488d0476 lea rax, [rsi + rsi*2]
0x0344 4c8d3428 lea r14, [rax + rbp]
0x0348 48c1e105 shl rcx, 5
0x034c 488d0c49 lea rcx, [rcx + rcx*2]
0x0350 488d1c29 lea rbx, [rcx + rbp]
0x0354 4c8d2c52 lea r13, [rdx + rdx*2]
0x0358 49c1e505 shl r13, 5
0x035c 4901ed add r13, rbp
0x035f 4829c1 sub rcx, rax
0x0362 48c1e905 shr rcx, 5
0x0366 48b8abaaaaaaaaaaaaaa movabs rax, 0xaaaaaaaaaaaaaaab
0x0370 480fafc8 imul rcx, rax
0x0374 4801d1 add rcx, rdx
0x0377 48894c2420 mov qword ptr [rsp + 0x20], rcx
0x037c 41bc02000000 mov r12d, 2
0x0382 4531db xor r11d, r11d
0x0385 4d85ff test r15, r15
0x0388 0f8472030000 je 0x71d40
0x038e 6690 nop 
0x0390 4983fc02 cmp r12, 2
0x0394 752a jne 0x71a00
0x0396 4939de cmp r14, rbx
0x0399 7565 jne 0x71a40
0x039b 4c89f0 mov rax, r14
0x039e 4c89f2 mov rdx, r14
0x03a1 4c39ed cmp rbp, r13
0x03a4 0f84f6050000 je 0x71fe0
0x03aa 4885ed test rbp, rbp
0x03ad 7566 jne 0x71a55
0x03af e9ec050000 jmp 0x71fe0
0x03b4 6666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x03c0 4d85c0 test r8, r8
0x03c3 0f84d7050000 je 0x71fe0
0x03c9 4983fc01 cmp r12, 1
0x03cd 0f8557060000 jne 0x7206a
0x03d3 4d85f6 test r14, r14
0x03d6 746b je 0x71a83
0x03d8 410fb7862a040000 movzx eax, word ptr [r14 + 0x42a]
0x03e0 4839c5 cmp rbp, rax
0x03e3 0f8307010000 jae 0x71b30
0x03e9 4c89f0 mov rax, r14
0x03ec e926010000 jmp 0x71b57
0x03f1 6666666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x0400 4889e8 mov rax, rbp
0x0403 4c89ea mov rdx, r13
0x0406 4989dd mov r13, rbx
0x0409 4c89f5 mov rbp, r14
0x040c 4885ed test rbp, rbp
0x040f 0f848b050000 je 0x71fe0
0x0415 4c8d7560 lea r14, [rbp + 0x60]
0x0419 4889ef mov rdi, rbp
0x041c 4883c720 add rdi, 0x20
0x0420 41bc02000000 mov r12d, 2
0x0426 4889e9 mov rcx, rbp
0x0429 4c89eb mov rbx, r13
0x042c 4989d5 mov r13, rdx
0x042f 4889c5 mov rbp, rax
0x0432 488b01 mov rax, qword ptr [rcx]
0x0435 493b07 cmp rax, qword ptr [r15]
0x0438 0f849f010000 je 0x71c1d
0x043e e9cb010000 jmp 0x71c4e
0x0443 4885ed test rbp, rbp
0x0446 7435 je 0x71abd
0x0448 4889e8 mov rax, rbp
0x044b 4989de mov r14, rbx
0x044e 4883e007 and rax, 7
0x0452 742e je 0x71ac2
0x0454 31c9 xor ecx, ecx
0x0456 662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x0460 4d8bb630040000 mov r14, qword ptr [r14 + 0x430]
0x0467 48ffc1 inc rcx
0x046a 4839c8 cmp rax, rcx
0x046d 75f1 jne 0x71aa0
0x046f 4889e8 mov rax, rbp
0x0472 4829c8 sub rax, rcx
0x0475 4883fd08 cmp rbp, 8
0x0479 7315 jae 0x71ad0
0x047b eb51 jmp 0x71b0e
0x047d 4989de mov r14, rbx
0x0480 eb4c jmp 0x71b0e
0x0482 4889e8 mov rax, rbp
0x0485 4883fd08 cmp rbp, 8
0x0489 7243 jb 0x71b0e
0x048b 0f1f440000 nop dword ptr [rax + rax]
0x0490 498b8e30040000 mov rcx, qword ptr [r14 + 0x430]
0x0497 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x049e 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x04a5 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x04ac 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x04b3 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x04ba 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x04c1 4c8bb130040000 mov r14, qword ptr [rcx + 0x430]
0x04c8 4883c0f8 add rax, -8
0x04cc 75c2 jne 0x71ad0
0x04ce 31ed xor ebp, ebp
0x04d0 31db xor ebx, ebx
0x04d2 410fb7862a040000 movzx eax, word ptr [r14 + 0x42a]
0x04da 4839c5 cmp rbp, rax
0x04dd 0f8206ffffff jb 0x71a29
0x04e3 666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x04f0 498b8620040000 mov rax, qword ptr [r14 + 0x420]
0x04f7 4885c0 test rax, rax
0x04fa 0f840c050000 je 0x7204c
0x0500 48ffc3 inc rbx
0x0503 410fb7ae28040000 movzx ebp, word ptr [r14 + 0x428]
0x050b 4989c6 mov r14, rax
0x050e 663ba82a040000 cmp bp, word ptr [rax + 0x42a]
0x0515 73d9 jae 0x71b30
0x0517 4885db test rbx, rbx
0x051a 0f8485000000 je 0x71be5
0x0520 488d0ce8 lea rcx, [rax + rbp*8]
0x0524 4881c138040000 add rcx, 0x438
0x052b 4889da mov rdx, rbx
0x052e 4883e207 and rdx, 7
0x0532 0f8435010000 je 0x71cad
0x0538 31f6 xor esi, esi
0x053a 660f1f440000 nop word ptr [rax + rax]
0x0540 4c8b31 mov r14, qword ptr [rcx]
0x0543 498d8e30040000 lea rcx, [r14 + 0x430]
0x054a 48ffc6 inc rsi
0x054d 4839f2 cmp rdx, rsi
0x0550 75ee jne 0x71b80
0x0552 4889da mov rdx, rbx
0x0555 4829f2 sub rdx, rsi
0x0558 4883fb08 cmp rbx, 8
0x055c 7243 jb 0x71be1
0x055e 6690 nop 
0x0560 488b09 mov rcx, qword ptr [rcx]
0x0563 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x056a 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x0571 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x0578 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x057f 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x0586 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x058d 4c8bb130040000 mov r14, qword ptr [rcx + 0x430]
0x0594 498d8e30040000 lea rcx, [r14 + 0x430]
0x059b 4883c2f8 add rdx, -8
0x059f 75bf jne 0x71ba0
0x05a1 31d2 xor edx, edx
0x05a3 eb07 jmp 0x71bec
0x05a5 488d5501 lea rdx, [rbp + 1]
0x05a9 4989c6 mov r14, rax
0x05ac 49ffc8 dec r8
0x05af 4889e9 mov rcx, rbp
0x05b2 48c1e105 shl rcx, 5
0x05b6 4801c1 add rcx, rax
0x05b9 4881c1c0020000 add rcx, 0x2c0
0x05c0 48c1e506 shl rbp, 6
0x05c4 4801c5 add rbp, rax
0x05c7 41bc01000000 mov r12d, 1
0x05cd 4889ef mov rdi, rbp
0x05d0 31db xor ebx, ebx
0x05d2 4889d5 mov rbp, rdx
0x05d5 488b01 mov rax, qword ptr [rcx]
0x05d8 493b07 cmp rax, qword ptr [r15]
0x05db 7531 jne 0x71c4e
0x05dd f30f6f4108 movdqu xmm0, xmmword ptr [rcx + 8]
0x05e2 f3410f6f4f08 movdqu xmm1, xmmword ptr [r15 + 8]
0x05e8 660f74c8 pcmpeqb xmm1, xmm0
0x05ec 660f6e4118 movd xmm0, dword ptr [rcx + 0x18]
0x05f1 66410f6e5718 movd xmm2, dword ptr [r15 + 0x18]
0x05f7 660f74d0 pcmpeqb xmm2, xmm0
0x05fb 660fdbd1 pand xmm2, xmm1
0x05ff 660fd7c2 pmovmskb eax, xmm2
0x0603 3dffff0000 cmp eax, 0xffff
0x0608 0f8482fdffff je 0x719d0
0x060e 48b80000000000000080 movabs rax, 0x8000000000000000
0x0618 483907 cmp qword ptr [rdi], rax
0x061b 7562 jne 0x71cbf
0x061d 488b7708 mov rsi, qword ptr [rdi + 8]
0x0621 4885f6 test rsi, rsi
0x0624 0f848e000000 je 0x71cf8
0x062a 488b5710 mov rdx, qword ptr [rdi + 0x10]
0x062e 488d7c2458 lea rdi, [rsp + 0x58]
0x0633 488b4c2408 mov rcx, qword ptr [rsp + 8]
0x0638 4c89442410 mov qword ptr [rsp + 0x10], r8
0x063d 4c892424 mov qword ptr [rsp], r12
0x0641 4d89dc mov r12, r11
0x0644 e897d9fcff call 0x3f620
0x0649 4d89e3 mov r11, r12
0x064c 4c8b2424 mov r12, qword ptr [rsp]
0x0650 4c8b442410 mov r8, qword ptr [rsp + 0x10]
0x0655 0fb6442458 movzx eax, byte ptr [rsp + 0x58]
0x065a 3401 xor al, 1
0x065c 0fb6c0 movzx eax, al
0x065f 4901c3 add r11, rax
0x0662 0f8328fdffff jae 0x719d0
0x0668 e9ca030000 jmp 0x72077
0x066d 4889da mov rdx, rbx
0x0670 4883fb08 cmp rbx, 8
0x0674 0f83e6feffff jae 0x71ba0
0x067a e922ffffff jmp 0x71be1
0x067f 488b742408 mov rsi, qword ptr [rsp + 8]
0x0684 4c89442410 mov qword ptr [rsp + 0x10], r8
0x0689 4c892424 mov qword ptr [rsp], r12
0x068d 4d89dc mov r12, r11
0x0690 e82b0dfdff call 0x42a00
0x0695 4d89e3 mov r11, r12
0x0698 4c8b2424 mov r12, qword ptr [rsp]
0x069c 4c8b442410 mov r8, qword ptr [rsp + 0x10]
0x06a1 4885c0 test rax, rax
0x06a4 0f94c0 sete al
0x06a7 0fb6c0 movzx eax, al
0x06aa 4901c3 add r11, rax
0x06ad 0f83ddfcffff jae 0x719d0
0x06b3 e97f030000 jmp 0x72077
0x06b8 31c0 xor eax, eax
0x06ba 0fb6c0 movzx eax, al
0x06bd 4901c3 add r11, rax
0x06c0 0f83cafcffff jae 0x719d0
0x06c6 e96c030000 jmp 0x72077
0x06cb 0f1f440000 nop dword ptr [rax + rax]
0x06d0 488b742408 mov rsi, qword ptr [rsp + 8]
0x06d5 4d89c7 mov r15, r8
0x06d8 4c892424 mov qword ptr [rsp], r12
0x06dc 4d89dc mov r12, r11
0x06df e8dc0cfdff call 0x42a00
0x06e4 4d89e3 mov r11, r12
0x06e7 4c8b2424 mov r12, qword ptr [rsp]
0x06eb 4d89f8 mov r8, r15
0x06ee 4885c0 test rax, rax
0x06f1 0f94c0 sete al
0x06f4 0fb6c0 movzx eax, al
0x06f7 4901c3 add r11, rax
0x06fa 0f8237030000 jb 0x72077
0x0700 4983fc02 cmp r12, 2
0x0704 752a jne 0x71d70
0x0706 4939de cmp r14, rbx
0x0709 7565 jne 0x71db0
0x070b 4c89f0 mov rax, r14
0x070e 4c89f1 mov rcx, r14
0x0711 4c39ed cmp rbp, r13
0x0714 0f8486020000 je 0x71fe0
0x071a 4885ed test rbp, rbp
0x071d 7566 jne 0x71dc5
0x071f e97c020000 jmp 0x71fe0
0x0724 6666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x0730 4d85c0 test r8, r8
0x0733 0f8467020000 je 0x71fe0
0x0739 4983fc01 cmp r12, 1
0x073d 0f85e7020000 jne 0x7206a
0x0743 4d85f6 test r14, r14
0x0746 746f je 0x71df7
0x0748 410fb7862a040000 movzx eax, word ptr [r14 + 0x42a]
0x0750 4839c5 cmp rbp, rax
0x0753 0f8307010000 jae 0x71ea0
0x0759 4c89f7 mov rdi, r14
0x075c e926010000 jmp 0x71ec7
0x0761 6666666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x0770 4889e8 mov rax, rbp
0x0773 4c89e9 mov rcx, r13
0x0776 4989dd mov r13, rbx
0x0779 4c89f5 mov rbp, r14
0x077c 4885ed test rbp, rbp
0x077f 0f841b020000 je 0x71fe0
0x0785 4c8d7560 lea r14, [rbp + 0x60]
0x0789 4883c520 add rbp, 0x20
0x078d 41bc02000000 mov r12d, 2
0x0793 4889ef mov rdi, rbp
0x0796 4c89eb mov rbx, r13
0x0799 4989cd mov r13, rcx
0x079c 4889c5 mov rbp, rax
0x079f 48b80000000000000080 movabs rax, 0x8000000000000000
0x07a9 483907 cmp qword ptr [rdi], rax
0x07ac 0f851effffff jne 0x71d10
0x07b2 e98d010000 jmp 0x71f84
0x07b7 4885ed test rbp, rbp
0x07ba 7431 je 0x71e2d
0x07bc 4889e8 mov rax, rbp
0x07bf 4989de mov r14, rbx
0x07c2 4883e007 and rax, 7
0x07c6 742a je 0x71e32
0x07c8 31c9 xor ecx, ecx
0x07ca 660f1f440000 nop word ptr [rax + rax]
0x07d0 4d8bb630040000 mov r14, qword ptr [r14 + 0x430]
0x07d7 48ffc1 inc rcx
0x07da 4839c8 cmp rax, rcx
0x07dd 75f1 jne 0x71e10
0x07df 4889e8 mov rax, rbp
0x07e2 4829c8 sub rax, rcx
0x07e5 4883fd08 cmp rbp, 8
0x07e9 7315 jae 0x71e40
0x07eb eb51 jmp 0x71e7e
0x07ed 4989de mov r14, rbx
0x07f0 eb4c jmp 0x71e7e
0x07f2 4889e8 mov rax, rbp
0x07f5 4883fd08 cmp rbp, 8
0x07f9 7243 jb 0x71e7e
0x07fb 0f1f440000 nop dword ptr [rax + rax]
0x0800 498b8e30040000 mov rcx, qword ptr [r14 + 0x430]
0x0807 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x080e 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x0815 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x081c 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x0823 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x082a 488b8930040000 mov rcx, qword ptr [rcx + 0x430]
0x0831 4c8bb130040000 mov r14, qword ptr [rcx + 0x430]
0x0838 4883c0f8 add rax, -8
0x083c 75c2 jne 0x71e40
0x083e 31ed xor ebp, ebp
0x0840 31db xor ebx, ebx
0x0842 410fb7862a040000 movzx eax, word ptr [r14 + 0x42a]
0x084a 4839c5 cmp rbp, rax
0x084d 0f8206ffffff jb 0x71d99
0x0853 666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
0x0860 498bbe20040000 mov rdi, qword ptr [r14 + 0x420]
0x0867 4885ff test rdi, rdi
0x086a 0f84ab010000 je 0x7205b
0x0870 48ffc3 inc rbx
0x0873 410fb7ae28040000 movzx ebp, word ptr [r14 + 0x428]
0x087b 4989fe mov r14, rdi
0x087e 663baf2a040000 cmp bp, word ptr [rdi + 0x42a]
0x0885 73d9 jae 0x71ea0
0x0887 4885db test rbx, rbx
0x088a 0f8485000000 je 0x71f55
0x0890 488d04ef lea rax, [rdi + rbp*8]
0x0894 480538040000 add rax, 0x438
0x089a 4889d9 mov rcx, rbx
0x089d 4883e107 and rcx, 7
0x08a1 0f84e0000000 je 0x71fc7
0x08a7 31d2 xor edx, edx
0x08a9 0f1f8000000000 nop dword ptr [rax]
0x08b0 4c8b30 mov r14, qword ptr [rax]
0x08b3 498d8630040000 lea rax, [r14 + 0x430]
0x08ba 48ffc2 inc rdx
0x08bd 4839d1 cmp rcx, rdx
0x08c0 75ee jne 0x71ef0
0x08c2 4889d9 mov rcx, rbx
0x08c5 4829d1 sub rcx, rdx
0x08c8 4883fb08 cmp rbx, 8
0x08cc 7243 jb 0x71f51
0x08ce 6690 nop 
0x08d0 488b00 mov rax, qword ptr [rax]
0x08d3 488b8030040000 mov rax, qword ptr [rax + 0x430]
0x08da 488b8030040000 mov rax, qword ptr [rax + 0x430]
0x08e1 488b8030040000 mov rax, qword ptr [rax + 0x430]
0x08e8 488b8030040000 mov rax, qword ptr [rax + 0x430]
0x08ef 488b8030040000 mov rax, qword ptr [rax + 0x430]
0x08f6 488b8030040000 mov rax, qword ptr [rax + 0x430]
0x08fd 4c8bb030040000 mov r14, qword ptr [rax + 0x430]
0x0904 498d8630040000 lea rax, [r14 + 0x430]
0x090b 4883c1f8 add rcx, -8
0x090f 75bf jne 0x71f10
0x0911 31c0 xor eax, eax
0x0913 eb07 jmp 0x71f5c
0x0915 488d4501 lea rax, [rbp + 1]
0x0919 4989fe mov r14, rdi
0x091c 49ffc8 dec r8
0x091f 48c1e506 shl rbp, 6
0x0923 4801ef add rdi, rbp
0x0926 41bc01000000 mov r12d, 1
0x092c 31db xor ebx, ebx
0x092e 4889c5 mov rbp, rax
0x0931 48b80000000000000080 movabs rax, 0x8000000000000000
0x093b 483907 cmp qword ptr [rdi], rax
0x093e 0f858cfdffff jne 0x71d10
0x0944 488b7708 mov rsi, qword ptr [rdi + 8]
0x0948 4885f6 test rsi, rsi
0x094b 7433 je 0x71fc0
0x094d 488b5710 mov rdx, qword ptr [rdi + 0x10]
0x0951 488d7c2458 lea rdi, [rsp + 0x58]
0x0956 488b4c2408 mov rcx, qword ptr [rsp + 8]
0x095b 4d89c7 mov r15, r8
0x095e 4c892424 mov qword ptr [rsp], r12
0x0962 4d89dc mov r12, r11
0x0965 e876d6fcff call 0x3f620
0x096a 4d89e3 mov r11, r12
0x096d 4c8b2424 mov r12, qword ptr [rsp]
0x0971 4d89f8 mov r8, r15
0x0974 0fb6442458 movzx eax, byte ptr [rsp + 0x58]
0x0979 3401 xor al, 1
0x097b e974fdffff jmp 0x71d34
0x0980 31c0 xor eax, eax
0x0982 e96dfdffff jmp 0x71d34
0x0987 4889d9 mov rcx, rbx
0x098a 4883fb08 cmp rbx, 8
0x098e 0f833cffffff jae 0x71f10
0x0994 e978ffffff jmp 0x71f51
0x0999 0f1f8000000000 nop dword ptr [rax]
0x09a0 4c395c2420 cmp qword ptr [rsp + 0x20], r11
0x09a5 4c8b4c2450 mov r9, qword ptr [rsp + 0x50]
0x09aa 488b4c2448 mov rcx, qword ptr [rsp + 0x48]
0x09af 4c8b442440 mov r8, qword ptr [rsp + 0x40]
0x09b4 4c8b542438 mov r10, qword ptr [rsp + 0x38]
0x09b9 488b542430 mov rdx, qword ptr [rsp + 0x30]
0x09be 488b742428 mov rsi, qword ptr [rsp + 0x28]
0x09c3 0f828a000000 jb 0x72093
0x09c9 4c89d8 mov rax, r11
0x09cc 4801c8 add rax, rcx
0x09cf 0f836bf6ffff jae 0x71680
0x09d5 4901cb add r11, rcx
0x09d8 48c7c0ffffffff mov rax, 0xffffffffffffffff
0x09df 4c0f42d8 cmovb r11, rax
0x09e3 4c89d8 mov rax, r11
0x09e6 e955f6ffff jmp 0x71680
0x09eb 4c89d2 mov rdx, r10
0x09ee 4983fa08 cmp r10, 8
0x09f2 0f8308f8ffff jae 0x71840
0x09f8 e945f8ffff jmp 0x71882
0x09fd 4883c478 add rsp, 0x78
0x0a01 5b pop rbx
0x0a02 415c pop r12
0x0a04 415d pop r13
0x0a06 415e pop r14
0x0a08 415f pop r15
0x0a0a 5d pop rbp
0x0a0b c3 ret 
0x0a0c 488d3ddd150300 lea rdi, [rip + 0x315dd]
0x0a13 ff15df270300 call qword ptr [rip + 0x327df]
0x0a19 eb36 jmp 0x72091
0x0a1b 488d3dce150300 lea rdi, [rip + 0x315ce]
0x0a22 ff15d0270300 call qword ptr [rip + 0x327d0]
0x0a28 eb27 jmp 0x72091
0x0a2a 488d3d8f150300 lea rdi, [rip + 0x3158f]
0x0a31 ff15c1270300 call qword ptr [rip + 0x327c1]
0x0a37 488d3dea160300 lea rdi, [rip + 0x316ea]
0x0a3e ff15f4260300 call qword ptr [rip + 0x326f4]
0x0a44 488d3da5150300 lea rdi, [rip + 0x315a5]
0x0a4b ff15a7270300 call qword ptr [rip + 0x327a7]
0x0a51 0f0b ud2 
0x0a53 488d3de6160300 lea rdi, [rip + 0x316e6]
0x0a5a ff1520280300 call qword ptr [rip + 0x32820]
0x0a60 0f0b ud2 
0x0a62 0f0b ud2 
0x0a64 0f0b ud2 
