0x2f0f3c1 4989cc mov r12, rcx
0x2f0f3ca 4989ff mov r15, rdi
0x2f0f414 4c893424 mov qword ptr [rsp], r14
0x2f0f44e 4c893424 mov qword ptr [rsp], r14
0x2f0f49c 48c744242800000000 mov qword ptr [rsp + 0x28], 0
0x2f0f4c2 4c39f3 cmp rbx, r14
0x2f0f4c5 775d ja 0x2f0f524
0x2f0f514 660f294c2470 movapd xmmword ptr [rsp + 0x70], xmm1
0x2f0f51a b801000000 mov eax, 1
0x2f0f51f 4889442428 mov qword ptr [rsp + 0x28], rax
0x2f0f532 48c744242000000000 mov qword ptr [rsp + 0x20], 0
0x2f0f571 7259 jb 0x2f0f5cc
0x2f0f5bc 660f294c2460 movapd xmmword ptr [rsp + 0x60], xmm1
0x2f0f5c2 b801000000 mov eax, 1
0x2f0f5c7 4889442420 mov qword ptr [rsp + 0x20], rax
0x2f0f6bf 4c89642440 mov qword ptr [rsp + 0x40], r12
0x2f0f6c4 4c897c2410 mov qword ptr [rsp + 0x10], r15
0x2f0f6e3 f20f11442438 movsd qword ptr [rsp + 0x38], xmm0
0x2f0f77b 4c8b7c2410 mov r15, qword ptr [rsp + 0x10]
0x2f0f7a4 49c70702000000 mov qword ptr [r15], 2
0x2f0f7ab 4c89f8 mov rax, r15
0x2f0f7ae 4881c4a8000000 add rsp, 0xa8
0x2f0f7b5 5b pop rbx
0x2f0f7b6 415c pop r12
0x2f0f7b8 415d pop r13
0x2f0f7ba 415e pop r14
0x2f0f7bc 415f pop r15
0x2f0f7be 5d pop rbp
0x2f0f7bf c3 ret
0x2f0f7c0 660f57c0 xorpd xmm0, xmm0
0x2f0f7c4 eb0f jmp 0x2f0f7d5
0x2f0f7c6 4c39f0 cmp rax, r14
0x2f0f7c9 4c0f42f0 cmovb r14, rax
0x2f0f7cd 0f57c0 xorps xmm0, xmm0
0x2f0f7d0 f2490f2ac6 cvtsi2sd xmm0, r14
0x2f0f7d5 488b442440 mov rax, qword ptr [rsp + 0x40]
0x2f0f7da 488b0c24 mov rcx, qword ptr [rsp]
0x2f0f7de 483b4828 cmp rcx, qword ptr [rax + 0x28]
0x2f0f7e2 0f286c2470 movaps xmm5, xmmword ptr [rsp + 0x70]
0x2f0f7e7 488b742408 mov rsi, qword ptr [rsp + 8]
0x2f0f7ec 0f28742450 movaps xmm6, xmmword ptr [rsp + 0x50]
0x2f0f7f1 f20f107c2438 movsd xmm7, qword ptr [rsp + 0x38]
0x2f0f7f7 0f8316010000 jae 0x2f0f913
0x2f0f7fd f20f100d739b54fd movsd xmm1, qword ptr [rip - 0x2ab648d]
0x2f0f805 f20f5ec1 divsd xmm0, xmm1
0x2f0f809 488b542418 mov rdx, qword ptr [rsp + 0x18]
0x2f0f80e f20f105278 movsd xmm2, qword ptr [rdx + 0x78]
0x2f0f813 0f1415f61954fd unpcklps xmm2, xmmword ptr [rip - 0x2abe60a]
0x2f0f81a 660f5c154e0954fd subpd xmm2, xmmword ptr [rip - 0x2abf6b2]
0x2f0f822 660f28da movapd xmm3, xmm2
0x2f0f826 660f15da unpckhpd xmm3, xmm2
0x2f0f82a f20f58da addsd xmm3, xmm2
0x2f0f82e f20f5ed9 divsd xmm3, xmm1
0x2f0f832 f20f100d769a54fd movsd xmm1, qword ptr [rip - 0x2ab658a]
0x2f0f83a f2410f106518 movsd xmm4, qword ptr [r13 + 0x18]
0x2f0f840 0f1425c91954fd unpcklps xmm4, xmmword ptr [rip - 0x2abe637]
0x2f0f847 660f5c25210954fd subpd xmm4, xmmword ptr [rip - 0x2abf6df]
0x2f0f84f f20f5ccb subsd xmm1, xmm3
0x2f0f853 660f28d4 movapd xmm2, xmm4
0x2f0f857 660f15d4 unpckhpd xmm2, xmm4
0x2f0f85b f20f58d4 addsd xmm2, xmm4
0x2f0f85f 660f28df movapd xmm3, xmm7
0x2f0f863 f20f59d8 mulsd xmm3, xmm0
0x2f0f867 488b4020 mov rax, qword ptr [rax + 0x20]
0x2f0f86b 4869c958010000 imul rcx, rcx, 0x158
0x2f0f872 0fb6440849 movzx eax, byte ptr [rax + rcx + 0x49]
0x2f0f877 488d0deab28bfd lea rcx, [rip - 0x2744d16]
0x2f0f87e f20f5e14c1 divsd xmm2, qword ptr [rcx + rax*8]
0x2f0f883 f20f59cb mulsd xmm1, xmm3
0x2f0f887 660f57db xorpd xmm3, xmm3
0x2f0f88b 41837d0001 cmp dword ptr [r13], 1
0x2f0f890 7521 jne 0x2f0f8b3
0x2f0f892 f2410f106508 movsd xmm4, qword ptr [r13 + 8]
0x2f0f898 0f1425711954fd unpcklps xmm4, xmmword ptr [rip - 0x2abe68f]
0x2f0f89f 660f5c25c90854fd subpd xmm4, xmmword ptr [rip - 0x2abf737]
0x2f0f8a7 660f28dc movapd xmm3, xmm4
0x2f0f8ab 660f15dc unpckhpd xmm3, xmm4
0x2f0f8af f20f58dc addsd xmm3, xmm4
0x2f0f8b3 f20f5e1dbd9a54fd divsd xmm3, qword ptr [rip - 0x2ab6543]
0x2f0f8bb 49c70701000000 mov qword ptr [r15], 1
0x2f0f8c2 f2410f114708 movsd qword ptr [r15 + 8], xmm0
0x2f0f8c8 49897710 mov qword ptr [r15 + 0x10], rsi
0x2f0f8cc f2410f117718 movsd qword ptr [r15 + 0x18], xmm6
0x2f0f8d2 488b442420 mov rax, qword ptr [rsp + 0x20]
0x2f0f8d7 49894720 mov qword ptr [r15 + 0x20], rax
0x2f0f8db 660f28442460 movapd xmm0, xmmword ptr [rsp + 0x60]
0x2f0f8e1 f2410f114728 movsd qword ptr [r15 + 0x28], xmm0
0x2f0f8e7 488b442428 mov rax, qword ptr [rsp + 0x28]
0x2f0f8ec 49894730 mov qword ptr [r15 + 0x30], rax
0x2f0f8f0 f2410f116f38 movsd qword ptr [r15 + 0x38], xmm5
0x2f0f8f6 f2410f117f40 movsd qword ptr [r15 + 0x40], xmm7
0x2f0f8fc f2410f114f48 movsd qword ptr [r15 + 0x48], xmm1
0x2f0f902 f2410f115750 movsd qword ptr [r15 + 0x50], xmm2
0x2f0f908 f2410f115f58 movsd qword ptr [r15 + 0x58], xmm3
0x2f0f90e e998feffff jmp 0x2f0f7ab
