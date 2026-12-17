2b954f0 4889f8 mov rax, rdi
2b954f3 488d4aff lea rcx, [rdx - 1]
2b954f7 4883f910 cmp rcx, 0x10
2b954fb 0f8788000000 ja 0x2b95589
2b95501 488d3da020a7fd lea rdi, [rip - 0x258df60]
2b95508 48630c8f movsxd rcx, dword ptr [rdi + rcx*4]
2b9550c 4801f9 add rcx, rdi
2b9550f ffe1 jmp rcx
2b95511 66813e4e61 cmp word ptr [rsi], 0x614e
2b95516 7571 jne 0x2b95589
2b95518 c6400100 mov byte ptr [rax + 1], 0
2b9551c 31c9 xor ecx, ecx
2b9551e 8808 mov byte ptr [rax], cl
2b95520 c3 ret
2b95521 48b95573657244697361 movabs rcx, 0x6173694472657355
2b9552b 48330e xor rcx, qword ptr [rsi]
2b9552e 8b7e08 mov edi, dword ptr [rsi + 8]
2b95531 4881f7626c6564 xor rdi, 0x64656c62
2b95538 4809cf or rdi, rcx
2b9553b 754c jne 0x2b95589
2b9553d c6400101 mov byte ptr [rax + 1], 1
2b95541 31c9 xor ecx, ecx
2b95543 8808 mov byte ptr [rax], cl
2b95545 c3 ret
2b95546 f30f6f06 movdqu xmm0, xmmword ptr [rsi]
2b9554a 0fb64e10 movzx ecx, byte ptr [rsi + 0x10]
2b9554e 660f6ec9 movd xmm1, ecx
2b95552 660f7405f6af8bfd pcmpeqb xmm0, xmmword ptr [rip - 0x274500a]
2b9555a 660f740d4eba8bfd pcmpeqb xmm1, xmmword ptr [rip - 0x27445b2]
2b95562 660fdbc8 pand xmm1, xmm0
2b95566 660fd7c9 pmovmskb ecx, xmm1
2b9556a 81f9ffff0000 cmp ecx, 0xffff
2b95570 7517 jne 0x2b95589
2b95572 c6400102 mov byte ptr [rax + 1], 2
2b95576 31c9 xor ecx, ecx
2b95578 8808 mov byte ptr [rax], cl
2b9557a c3 ret
2b9557b 803e6d cmp byte ptr [rsi], 0x6d
2b9557e 7509 jne 0x2b95589
2b95580 c6400103 mov byte ptr [rax + 1], 3
2b95584 31c9 xor ecx, ecx
2b95586 8808 mov byte ptr [rax], cl
2b95588 c3 ret
2b95589 53 push rbx
2b9558a 4c8d0557768b03 lea r8, [rip + 0x38b7657]
2b95591 b904000000 mov ecx, 4
2b95596 4889f7 mov rdi, rsi
2b95599 4889d6 mov rsi, rdx
2b9559c 4c89c2 mov rdx, r8
2b9559f 4889c3 mov rbx, rax
2b955a2 e8b9bd1500 call 0x2cf1360
2b955a7 4889c1 mov rcx, rax
2b955aa 4889d8 mov rax, rbx
2b955ad 48894b08 mov qword ptr [rbx + 8], rcx
2b955b1 b101 mov cl, 1
2b955b3 5b pop rbx
2b955b4 8808 mov byte ptr [rax], cl
2b955b6 c3 ret
