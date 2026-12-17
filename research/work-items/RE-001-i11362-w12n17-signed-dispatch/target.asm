0x546ba50 488b4f30 mov rcx, qword ptr [rdi + 0x30]
0x546ba54 4883f902 cmp rcx, 2
0x546ba58 0f82dc000000 jb 0x546bb3a
0x546ba5e 48ffc9 dec rcx
0x546ba61 48894f30 mov qword ptr [rdi + 0x30], rcx
0x546ba65 488b5728 mov rdx, qword ptr [rdi + 0x28]
0x546ba69 48c1e105 shl rcx, 5
0x546ba6d 488d040a lea rax, [rdx + rcx]
0x546ba71 f30f6f040a movdqu xmm0, xmmword ptr [rdx + rcx]
0x546ba76 f30f6f4c0a10 movdqu xmm1, xmmword ptr [rdx + rcx + 0x10]
0x546ba7c 660f7f4c24e8 movdqa xmmword ptr [rsp - 0x18], xmm1
0x546ba82 660f7f4424d8 movdqa xmmword ptr [rsp - 0x28], xmm0
0x546ba88 488b4c24f0 mov rcx, qword ptr [rsp - 0x10]
0x546ba8d 40b6ff mov sil, 0xff
0x546ba90 40b7ff mov dil, 0xff
0x546ba93 4885c9 test rcx, rcx
0x546ba96 781e js 0x546bab6
0x546ba98 660f6f4424d8 movdqa xmm0, xmmword ptr [rsp - 0x28]
0x546ba9e 660feb4424e8 por xmm0, xmmword ptr [rsp - 0x18]
0x546baa4 660fefc9 pxor xmm1, xmm1
0x546baa8 660f76c8 pcmpeqd xmm1, xmm0
0x546baac 0f50d1 movmskps edx, xmm1
0x546baaf 83f20f xor edx, 0xf
0x546bab2 400f95c7 setne dil
0x546bab6 488b50f8 mov rdx, qword ptr [rax - 8]
0x546baba 4885d2 test rdx, rdx
0x546babd 7820 js 0x546badf
0x546babf f30f6f40e0 movdqu xmm0, xmmword ptr [rax - 0x20]
0x546bac4 f30f6f48f0 movdqu xmm1, xmmword ptr [rax - 0x10]
0x546bac9 660febc8 por xmm1, xmm0
0x546bacd 660fefc0 pxor xmm0, xmm0
0x546bad1 660f76c1 pcmpeqd xmm0, xmm1
0x546bad5 0f50f0 movmskps esi, xmm0
0x546bad8 83f60f xor esi, 0xf
0x546badb 400f95c6 setne sil
0x546badf 4038f7 cmp dil, sil
0x546bae2 400f9cc6 setl sil
0x546bae6 7536 jne 0x546bb1e
0x546bae8 488b7424d8 mov rsi, qword ptr [rsp - 0x28]
0x546baed 482b70e0 sub rsi, qword ptr [rax - 0x20]
0x546baf1 488b7c24e0 mov rdi, qword ptr [rsp - 0x20]
0x546baf6 481b78e8 sbb rdi, qword ptr [rax - 0x18]
0x546bafa 4c8b4424e8 mov r8, qword ptr [rsp - 0x18]
0x546baff 4c1b40f0 sbb r8, qword ptr [rax - 0x10]
0x546bb03 4819d1 sbb rcx, rdx
0x546bb06 0f92c2 setb dl
0x546bb09 4809f7 or rdi, rsi
0x546bb0c 4c09c7 or rdi, r8
0x546bb0f 84d2 test dl, dl
0x546bb11 0f95c2 setne dl
0x546bb14 4809cf or rdi, rcx
0x546bb17 400f95c6 setne sil
0x546bb1b 4020d6 and sil, dl
0x546bb1e 400fb6ce movzx ecx, sil
0x546bb22 488948e0 mov qword ptr [rax - 0x20], rcx
0x546bb26 660fefc0 pxor xmm0, xmm0
0x546bb2a f30f7f40e8 movdqu xmmword ptr [rax - 0x18], xmm0
0x546bb2f 48c740f800000000 mov qword ptr [rax - 8], 0
0x546bb37 31c0 xor eax, eax
0x546bb39 c3 ret
0x546bb3a b02c mov al, 0x2c
0x546bb3c c3 ret
0x546b6f0 488b4f30 mov rcx, qword ptr [rdi + 0x30]
0x546b6f4 4883f902 cmp rcx, 2
0x546b6f8 0f82dc000000 jb 0x546b7da
0x546b6fe 48ffc9 dec rcx
0x546b701 48894f30 mov qword ptr [rdi + 0x30], rcx
0x546b705 488b5728 mov rdx, qword ptr [rdi + 0x28]
0x546b709 48c1e105 shl rcx, 5
0x546b70d 488d040a lea rax, [rdx + rcx]
0x546b711 f30f6f040a movdqu xmm0, xmmword ptr [rdx + rcx]
0x546b716 f30f6f4c0a10 movdqu xmm1, xmmword ptr [rdx + rcx + 0x10]
0x546b71c 660f7f4c24e8 movdqa xmmword ptr [rsp - 0x18], xmm1
0x546b722 660f7f4424d8 movdqa xmmword ptr [rsp - 0x28], xmm0
0x546b728 488b4c24f0 mov rcx, qword ptr [rsp - 0x10]
0x546b72d 40b6ff mov sil, 0xff
0x546b730 40b7ff mov dil, 0xff
0x546b733 4885c9 test rcx, rcx
0x546b736 781e js 0x546b756
0x546b738 660f6f4424d8 movdqa xmm0, xmmword ptr [rsp - 0x28]
0x546b73e 660feb4424e8 por xmm0, xmmword ptr [rsp - 0x18]
0x546b744 660fefc9 pxor xmm1, xmm1
0x546b748 660f76c8 pcmpeqd xmm1, xmm0
0x546b74c 0f50d1 movmskps edx, xmm1
0x546b74f 83f20f xor edx, 0xf
0x546b752 400f95c7 setne dil
0x546b756 488b50f8 mov rdx, qword ptr [rax - 8]
0x546b75a 4885d2 test rdx, rdx
0x546b75d 7820 js 0x546b77f
0x546b75f f30f6f40e0 movdqu xmm0, xmmword ptr [rax - 0x20]
0x546b764 f30f6f48f0 movdqu xmm1, xmmword ptr [rax - 0x10]
0x546b769 660febc8 por xmm1, xmm0
0x546b76d 660fefc0 pxor xmm0, xmm0
0x546b771 660f76c1 pcmpeqd xmm0, xmm1
0x546b775 0f50f0 movmskps esi, xmm0
0x546b778 83f60f xor esi, 0xf
0x546b77b 400f95c6 setne sil
0x546b77f 4038f7 cmp dil, sil
0x546b782 400f9fc6 setg sil
0x546b786 7536 jne 0x546b7be
0x546b788 488b7424d8 mov rsi, qword ptr [rsp - 0x28]
0x546b78d 482b70e0 sub rsi, qword ptr [rax - 0x20]
0x546b791 488b7c24e0 mov rdi, qword ptr [rsp - 0x20]
0x546b796 481b78e8 sbb rdi, qword ptr [rax - 0x18]
0x546b79a 4c8b4424e8 mov r8, qword ptr [rsp - 0x18]
0x546b79f 4c1b40f0 sbb r8, qword ptr [rax - 0x10]
0x546b7a3 4819d1 sbb rcx, rdx
0x546b7a6 0f92c2 setb dl
0x546b7a9 4809f7 or rdi, rsi
0x546b7ac 4c09c7 or rdi, r8
0x546b7af 84d2 test dl, dl
0x546b7b1 0f94c2 sete dl
0x546b7b4 4809cf or rdi, rcx
0x546b7b7 400f95c6 setne sil
0x546b7bb 4020d6 and sil, dl
0x546b7be 400fb6ce movzx ecx, sil
0x546b7c2 488948e0 mov qword ptr [rax - 0x20], rcx
0x546b7c6 660fefc0 pxor xmm0, xmm0
0x546b7ca f30f7f40e8 movdqu xmmword ptr [rax - 0x18], xmm0
0x546b7cf 48c740f800000000 mov qword ptr [rax - 8], 0
0x546b7d7 31c0 xor eax, eax
0x546b7d9 c3 ret
0x546b7da b02c mov al, 0x2c
0x546b7dc c3 ret
0x4f00fe2 488d35b7de5901 lea rsi, [rip + 0x159deb7]
0x4f00fe9 488d7c2438 lea rdi, [rsp + 0x38]
0x4f00fee ba00080000 mov edx, 0x800
0x4f00ff3 ff150fe55d01 call qword ptr [rip + 0x15de50f]
