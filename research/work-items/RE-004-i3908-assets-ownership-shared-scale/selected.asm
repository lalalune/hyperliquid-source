0x2ed610d 4889c8 mov rax, rcx
0x2ed6110 48f7e7 mul rdi
0x2ed6113 48c1ea0b shr rdx, 0xb
0x2ed6117 4869c210270000 imul rax, rdx, 0x2710
0x2ed611e 4829c1 sub rcx, rax
0x2ed6121 493b4f10 cmp rcx, qword ptr [r15 + 0x10]
0x2ed6125 0f83be000000 jae 0x2ed61e9
0x2ed612b 498b4708 mov rax, qword ptr [r15 + 8]
0x2ed612f 48c1e105 shl rcx, 5
0x2ed6133 0fb644081d movzx eax, byte ptr [rax + rcx + 0x1d]
0x2ed6138 4883f807 cmp rax, 7
0x2ed613c 0f835b010000 jae 0x2ed629d
0x2ed6142 b906000000 mov ecx, 6
0x2ed6147 f20f10542470 movsd xmm2, qword ptr [rsp + 0x70]
0x2ed614d 0f1415bcb057fd unpcklps xmm2, xmmword ptr [rip - 0x2a84f44]
0x2ed6154 660f5c1514a057fd subpd xmm2, xmmword ptr [rip - 0x2a85fec]
0x2ed615c 29c1 sub ecx, eax
0x2ed615e 660f28da movapd xmm3, xmm2
0x2ed6162 660f15da unpckhpd xmm3, xmm2
0x2ed6166 f20f58da addsd xmm3, xmm2
0x2ed616a c1e103 shl ecx, 3
0x2ed616d 488d05b4d376fd lea rax, [rip - 0x2892c4c]
0x2ed6174 f20f5e1c01 divsd xmm3, qword ptr [rcx + rax]
0x2ed61cf f20f115b48 movsd qword ptr [rbx + 0x48], xmm3
0x2ed628d 488d157cac5803 lea rdx, [rip + 0x358ac7c]
0x2ed6294 4c89e7 mov rdi, r12
0x2ed6297 ff1583936003 call qword ptr [rip + 0x3609383]
0x2ed629d 488d3db41f5a03 lea rdi, [rip + 0x35a1fb4]
0x2ed62a4 ff159e956003 call qword ptr [rip + 0x360959e]
0x2f0f5cc 4885f6 test rsi, rsi
0x2f0f5cf 0f84c7000000 je 0x2f0f69c
0x2f0f5d5 498b4c2428 mov rcx, qword ptr [r12 + 0x28]
0x2f0f5da 4839ce cmp rsi, rcx
0x2f0f5dd 0f8330030000 jae 0x2f0f913
0x2f0f5e3 498b442420 mov rax, qword ptr [r12 + 0x20]
0x2f0f5e8 4869d658010000 imul rdx, rsi, 0x158
0x2f0f5ef 4c8b441058 mov r8, qword ptr [rax + rdx + 0x58]
0x2f0f5f4 4c8b4c1060 mov r9, qword ptr [rax + rdx + 0x60]
0x2f0f5f9 498b542408 mov rdx, qword ptr [r12 + 8]
0x2f0f5fe 498b742410 mov rsi, qword ptr [r12 + 0x10]
0x2f0f603 49c1e103 shl r9, 3
0x2f0f607 4531d2 xor r10d, r10d
0x2f0f60a 660f1f440000 nop word ptr [rax + rax]
0x2f0f610 4d39d1 cmp r9, r10
0x2f0f613 0f849d000000 je 0x2f0f6b6
0x2f0f619 4b8b3c10 mov rdi, qword ptr [r8 + r10]
0x2f0f61d 4839f7 cmp rdi, rsi
0x2f0f620 0f83fa020000 jae 0x2f0f920
0x2f0f626 48c1e705 shl rdi, 5
0x2f0f62a 4983c208 add r10, 8
0x2f0f62e 48837c3a0800 cmp qword ptr [rdx + rdi + 8], 0
0x2f0f634 75da jne 0x2f0f610
0x2f0f636 4801fa add rdx, rdi
0x2f0f639 488b12 mov rdx, qword ptr [rdx]
0x2f0f63c 4839ca cmp rdx, rcx
0x2f0f63f 0f83ce020000 jae 0x2f0f913
0x2f0f645 0fb64849 movzx ecx, byte ptr [rax + 0x49]
0x2f0f649 4869d258010000 imul rdx, rdx, 0x158
0x2f0f650 2a4c1048 sub cl, byte ptr [rax + rdx + 0x48]
0x2f0f654 0f82d3020000 jb 0x2f0f92d
0x2f0f65a b801000000 mov eax, 1
0x2f0f65f 4889442408 mov qword ptr [rsp + 8], rax
0x2f0f664 f2410f104510 movsd xmm0, qword ptr [r13 + 0x10]
0x2f0f66a 0f14059f1b54fd unpcklps xmm0, xmmword ptr [rip - 0x2abe461]
0x2f0f671 660f5c05f70a54fd subpd xmm0, xmmword ptr [rip - 0x2abf509]
0x2f0f679 660f28c8 movapd xmm1, xmm0
0x2f0f67d 660f15c8 unpckhpd xmm1, xmm0
0x2f0f681 f20f58c8 addsd xmm1, xmm0
0x2f0f685 0fb6c1 movzx eax, cl
0x2f0f688 488d0d993e73fd lea rcx, [rip - 0x28cc167]
0x2f0f68f f20f5e0cc1 divsd xmm1, qword ptr [rcx + rax*8]
0x2f0f694 660f294c2450 movapd xmmword ptr [rsp + 0x50], xmm1
0x2f0f69a eb23 jmp 0x2f0f6bf
0x2f0f69c b801000000 mov eax, 1
0x2f0f6a1 4889442408 mov qword ptr [rsp + 8], rax
0x2f0f6a6 f20f1005029c54fd movsd xmm0, qword ptr [rip - 0x2ab63fe]
0x2f0f6ae 660f29442450 movapd xmmword ptr [rsp + 0x50], xmm0
0x2f0f6b4 eb09 jmp 0x2f0f6bf
0x2f0f6b6 48c744240800000000 mov qword ptr [rsp + 8], 0
0x2f0f913 488d3dbe6f5603 lea rdi, [rip + 0x3566fbe]
0x2f0f91a ff1510ff5c03 call qword ptr [rip + 0x35cff10]
0x2f0f920 488d15516d5603 lea rdx, [rip + 0x3566d51]
0x2f0f927 ff15f3fc5c03 call qword ptr [rip + 0x35cfcf3]
0x2f0f92d 488d3dfc705603 lea rdi, [rip + 0x35670fc]
0x2f0f934 ff150eff5c03 call qword ptr [rip + 0x35cff0e]
