0x546b7e0 80bfa901000005 cmp byte ptr [rdi + 0x1a9], 5
0x546b7e7 0f8222010000 jb 0x546b90f
0x546b7ed 488b4f30 mov rcx, qword ptr [rdi + 0x30]
0x546b7f1 4883f901 cmp rcx, 1
0x546b7f5 0f8617010000 jbe 0x546b912
0x546b7fb 4157 push r15
0x546b7fd 4156 push r14
0x546b7ff 4154 push r12
0x546b801 53 push rbx
0x546b802 48ffc9 dec rcx
0x546b805 48894f30 mov qword ptr [rdi + 0x30], rcx
0x546b809 488b7728 mov rsi, qword ptr [rdi + 0x28]
0x546b80d 48c1e105 shl rcx, 5
0x546b811 488d140e lea rdx, [rsi + rcx]
0x546b815 488b7c0e10 mov rdi, qword ptr [rsi + rcx + 0x10]
0x546b81a 480b7c0e08 or rdi, qword ptr [rsi + rcx + 8]
0x546b81f 488b040e mov rax, qword ptr [rsi + rcx]
0x546b823 480b7c0e18 or rdi, qword ptr [rsi + rcx + 0x18]
0x546b828 0f94c1 sete cl
0x546b82b 483d00010000 cmp rax, 0x100
0x546b831 400f92c6 setb sil
0x546b835 4020ce and sil, cl
0x546b838 4080fe01 cmp sil, 1
0x546b83c 0f85a9000000 jne 0x546b8eb
0x546b842 4c8b4ae0 mov r9, qword ptr [rdx - 0x20]
0x546b846 4c89ce mov rsi, r9
0x546b849 89c1 mov ecx, eax
0x546b84b 48d3e6 shl rsi, cl
0x546b84e 4c8b42e8 mov r8, qword ptr [rdx - 0x18]
0x546b852 4c89c7 mov rdi, r8
0x546b855 4c0fa5cf shld rdi, r9, cl
0x546b859 4c8b52f0 mov r10, qword ptr [rdx - 0x10]
0x546b85d 4c8b72f8 mov r14, qword ptr [rdx - 8]
0x546b861 4d0fa5d6 shld r14, r10, cl
0x546b865 49d3e2 shl r10, cl
0x546b868 31db xor ebx, ebx
0x546b86a a840 test al, 0x40
0x546b86c 480f45fe cmovne rdi, rsi
0x546b870 480f45f3 cmovne rsi, rbx
0x546b874 4d0f45f2 cmovne r14, r10
0x546b878 4c0f45d3 cmovne r10, rbx
0x546b87c b980000000 mov ecx, 0x80
0x546b881 29c1 sub ecx, eax
0x546b883 4d89c3 mov r11, r8
0x546b886 49d3eb shr r11, cl
0x546b889 4d89cf mov r15, r9
0x546b88c 4d0fadc7 shrd r15, r8, cl
0x546b890 f6c140 test cl, 0x40
0x546b893 4d0f45fb cmovne r15, r11
0x546b897 4c0f45db cmovne r11, rbx
0x546b89b 81f980000000 cmp ecx, 0x80
0x546b8a1 4c0f43fb cmovae r15, rbx
0x546b8a5 4c0f43db cmovae r11, rbx
0x546b8a9 8d4880 lea ecx, [rax - 0x80]
0x546b8ac 4d89cc mov r12, r9
0x546b8af 49d3e4 shl r12, cl
0x546b8b2 4d0fa5c8 shld r8, r9, cl
0x546b8b6 f6c140 test cl, 0x40
0x546b8b9 4d0f45c4 cmovne r8, r12
0x546b8bd 4c0f45e3 cmovne r12, rbx
0x546b8c1 81f980000000 cmp ecx, 0x80
0x546b8c7 4c0f43c3 cmovae r8, rbx
0x546b8cb 4c0f43e3 cmovae r12, rbx
0x546b8cf 4d09f3 or r11, r14
0x546b8d2 4d09d7 or r15, r10
0x546b8d5 4883f87f cmp rax, 0x7f
0x546b8d9 480f47f3 cmova rsi, rbx
0x546b8dd 480f47fb cmova rdi, rbx
0x546b8e1 4d0f47fc cmova r15, r12
0x546b8e5 4d0f47d8 cmova r11, r8
0x546b8e9 eb0a jmp 0x546b8f5
0x546b8eb 31f6 xor esi, esi
0x546b8ed 31ff xor edi, edi
0x546b8ef 4531ff xor r15d, r15d
0x546b8f2 4531db xor r11d, r11d
0x546b8f5 488972e0 mov qword ptr [rdx - 0x20], rsi
0x546b8f9 48897ae8 mov qword ptr [rdx - 0x18], rdi
0x546b8fd 4c897af0 mov qword ptr [rdx - 0x10], r15
0x546b901 4c895af8 mov qword ptr [rdx - 8], r11
0x546b905 31c0 xor eax, eax
0x546b907 5b pop rbx
0x546b908 415c pop r12
0x546b90a 415e pop r14
0x546b90c 415f pop r15
0x546b90e c3 ret
0x546b90f b02b mov al, 0x2b
0x546b911 c3 ret
0x546b912 b02c mov al, 0x2c
0x546b914 c3 ret
0x546b920 80bfa901000005 cmp byte ptr [rdi + 0x1a9], 5
0x546b927 0f821b010000 jb 0x546ba48
0x546b92d 488b4f30 mov rcx, qword ptr [rdi + 0x30]
0x546b931 4883f901 cmp rcx, 1
0x546b935 0f8610010000 jbe 0x546ba4b
0x546b93b 4157 push r15
0x546b93d 4156 push r14
0x546b93f 53 push rbx
0x546b940 48ffc9 dec rcx
0x546b943 48894f30 mov qword ptr [rdi + 0x30], rcx
0x546b947 488b7728 mov rsi, qword ptr [rdi + 0x28]
0x546b94b 48c1e105 shl rcx, 5
0x546b94f 488d140e lea rdx, [rsi + rcx]
0x546b953 488b7c0e10 mov rdi, qword ptr [rsi + rcx + 0x10]
0x546b958 480b7c0e08 or rdi, qword ptr [rsi + rcx + 8]
0x546b95d 488b040e mov rax, qword ptr [rsi + rcx]
0x546b961 480b7c0e18 or rdi, qword ptr [rsi + rcx + 0x18]
0x546b966 0f94c1 sete cl
0x546b969 483d00010000 cmp rax, 0x100
0x546b96f 400f92c6 setb sil
0x546b973 4020ce and sil, cl
0x546b976 4080fe01 cmp sil, 1
0x546b97a 0f85a7000000 jne 0x546ba27
0x546b980 4c8b42f8 mov r8, qword ptr [rdx - 8]
0x546b984 4c8b4af0 mov r9, qword ptr [rdx - 0x10]
0x546b988 4c89ce mov rsi, r9
0x546b98b 89c1 mov ecx, eax
0x546b98d 4c0fadc6 shrd rsi, r8, cl
0x546b991 4c8b52e0 mov r10, qword ptr [rdx - 0x20]
0x546b995 4c8b5ae8 mov r11, qword ptr [rdx - 0x18]
0x546b999 4c89c7 mov rdi, r8
0x546b99c 48d3ef shr rdi, cl
0x546b99f 4d0fadda shrd r10, r11, cl
0x546b9a3 49d3eb shr r11, cl
0x546b9a6 4531ff xor r15d, r15d
0x546b9a9 a840 test al, 0x40
0x546b9ab 480f45f7 cmovne rsi, rdi
0x546b9af 490f45ff cmovne rdi, r15
0x546b9b3 4d0f45d3 cmovne r10, r11
0x546b9b7 4d0f45df cmovne r11, r15
0x546b9bb b980000000 mov ecx, 0x80
0x546b9c0 29c1 sub ecx, eax
0x546b9c2 4c89c3 mov rbx, r8
0x546b9c5 4c0fa5cb shld rbx, r9, cl
0x546b9c9 4d89ce mov r14, r9
0x546b9cc 49d3e6 shl r14, cl
0x546b9cf f6c140 test cl, 0x40
0x546b9d2 490f45de cmovne rbx, r14
0x546b9d6 4d0f45f7 cmovne r14, r15
0x546b9da 81f980000000 cmp ecx, 0x80
0x546b9e0 490f43df cmovae rbx, r15
0x546b9e4 4d0f43f7 cmovae r14, r15
0x546b9e8 8d4880 lea ecx, [rax - 0x80]
0x546b9eb 4d0fadc1 shrd r9, r8, cl
0x546b9ef 49d3e8 shr r8, cl
0x546b9f2 f6c140 test cl, 0x40
0x546b9f5 4d0f45c8 cmovne r9, r8
0x546b9f9 4d0f45c7 cmovne r8, r15
0x546b9fd 81f980000000 cmp ecx, 0x80
0x546ba03 4d0f43cf cmovae r9, r15
0x546ba07 4d0f43c7 cmovae r8, r15
0x546ba0b 4c09db or rbx, r11
0x546ba0e 4d09d6 or r14, r10
0x546ba11 4883f87f cmp rax, 0x7f
0x546ba15 490f47f7 cmova rsi, r15
0x546ba19 490f47ff cmova rdi, r15
0x546ba1d 4d0f47f1 cmova r14, r9
0x546ba21 490f47d8 cmova rbx, r8
0x546ba25 eb09 jmp 0x546ba30
0x546ba27 4531f6 xor r14d, r14d
0x546ba2a 31db xor ebx, ebx
0x546ba2c 31f6 xor esi, esi
0x546ba2e 31ff xor edi, edi
0x546ba30 4c8972e0 mov qword ptr [rdx - 0x20], r14
0x546ba34 48895ae8 mov qword ptr [rdx - 0x18], rbx
0x546ba38 488972f0 mov qword ptr [rdx - 0x10], rsi
0x546ba3c 48897af8 mov qword ptr [rdx - 8], rdi
0x546ba40 31c0 xor eax, eax
0x546ba42 5b pop rbx
0x546ba43 415e pop r14
0x546ba45 415f pop r15
0x546ba47 c3 ret
0x546ba48 b02b mov al, 0x2b
0x546ba4a c3 ret
0x546ba4b b02c mov al, 0x2c
0x546ba4d c3 ret
0x4f00fe2 488d35b7de5901 lea rsi, [rip + 0x159deb7]
0x4f00fe9 488d7c2438 lea rdi, [rsp + 0x38]
0x4f00fee ba00080000 mov edx, 0x800
0x4f00ff3 ff150fe55d01 call qword ptr [rip + 0x15de50f]
