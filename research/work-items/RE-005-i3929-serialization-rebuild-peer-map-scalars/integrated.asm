0000  55                              push rbp
0001  4157                            push r15
0003  4156                            push r14
0005  4155                            push r13
0007  4154                            push r12
0009  53                              push rbx
000a  4883ec38                        sub rsp, 0x38
000e  4989d6                          mov r14, rdx
0011  4989f5                          mov r13, rsi
0014  4889fb                          mov rbx, rdi
0017  4c8b7e10                        mov r15, qword ptr [rsi + 0x10]
001b  488d7210                        lea rsi, [rdx + 0x10]
001f  488d7c2410                      lea rdi, [rsp + 0x10]
0024  4c89fa                          mov rdx, r15
0027  e800000000                      call 0x2c
002c  837c241008                      cmp dword ptr [rsp + 0x10], 8
0031  0f85cf020000                    jne 0x306
0037  48895c2408                      mov qword ptr [rsp + 8], rbx
003c  498b4500                        mov rax, qword ptr [r13]
0040  4885c0                          test rax, rax
0043  0f94c1                          sete cl
0046  4d85ff                          test r15, r15
0049  0f94c2                          sete dl
004c  08ca                            or dl, cl
004e  0f85c5020000                    jne 0x319
0054  4d8b6508                        mov r12, qword ptr [r13 + 8]
0058  4531ed                          xor r13d, r13d
005b  0f1f440000                      nop dword ptr [rax + rax]
0060  4d85ed                          test r13, r13
0063  741b                            je 0x80
0065  410fb78de6000000                movzx ecx, word ptr [r13 + 0xe6]
006d  4939cc                          cmp r12, rcx
0070  0f83ba000000                    jae 0x130
0076  4c89ed                          mov rbp, r13
0079  e9da000000                      jmp 0x158
007e  6690                            nop
0080  4d85e4                          test r12, r12
0083  7438                            je 0xbd
0085  4c89e1                          mov rcx, r12
0088  4989c5                          mov r13, rax
008b  4883e107                        and rcx, 7
008f  7431                            je 0xc2
0091  31d2                            xor edx, edx
0093  666666662e0f1f840000000000      nop word ptr cs:[rax + rax]
00a0  4d8bade8000000                  mov r13, qword ptr [r13 + 0xe8]
00a7  48ffc2                          inc rdx
00aa  4839d1                          cmp rcx, rdx
00ad  75f1                            jne 0xa0
00af  4c89e0                          mov rax, r12
00b2  4829d0                          sub rax, rdx
00b5  4983fc08                        cmp r12, 8
00b9  7315                            jae 0xd0
00bb  eb51                            jmp 0x10e
00bd  4989c5                          mov r13, rax
00c0  eb4c                            jmp 0x10e
00c2  4c89e0                          mov rax, r12
00c5  4983fc08                        cmp r12, 8
00c9  7243                            jb 0x10e
00cb  0f1f440000                      nop dword ptr [rax + rax]
00d0  498b8de8000000                  mov rcx, qword ptr [r13 + 0xe8]
00d7  488b89e8000000                  mov rcx, qword ptr [rcx + 0xe8]
00de  488b89e8000000                  mov rcx, qword ptr [rcx + 0xe8]
00e5  488b89e8000000                  mov rcx, qword ptr [rcx + 0xe8]
00ec  488b89e8000000                  mov rcx, qword ptr [rcx + 0xe8]
00f3  488b89e8000000                  mov rcx, qword ptr [rcx + 0xe8]
00fa  488b89e8000000                  mov rcx, qword ptr [rcx + 0xe8]
0101  4c8ba9e8000000                  mov r13, qword ptr [rcx + 0xe8]
0108  4883c0f8                        add rax, -8
010c  75c2                            jne 0xd0
010e  31c0                            xor eax, eax
0110  4531e4                          xor r12d, r12d
0113  410fb78de6000000                movzx ecx, word ptr [r13 + 0xe6]
011b  4939cc                          cmp r12, rcx
011e  0f8252ffffff                    jb 0x76
0124  6666662e0f1f840000000000        nop word ptr cs:[rax + rax]
0130  498badb0000000                  mov rbp, qword ptr [r13 + 0xb0]
0137  4885ed                          test rbp, rbp
013a  0f8413020000                    je 0x353
0140  48ffc0                          inc rax
0143  450fb7a5e4000000                movzx r12d, word ptr [r13 + 0xe4]
014b  4989ed                          mov r13, rbp
014e  66443ba5e6000000                cmp r12w, word ptr [rbp + 0xe6]
0156  73d8                            jae 0x130
0158  4885c0                          test rax, rax
015b  0f848f000000                    je 0x1f0
0161  4a8d0ce5f0000000                lea rcx, [r12*8 + 0xf0]
0169  4801e9                          add rcx, rbp
016c  4889c2                          mov rdx, rax
016f  4883e207                        and rdx, 7
0173  0f8437010000                    je 0x2b0
0179  31f6                            xor esi, esi
017b  0f1f440000                      nop dword ptr [rax + rax]
0180  4c8b29                          mov r13, qword ptr [rcx]
0183  498d8de8000000                  lea rcx, [r13 + 0xe8]
018a  48ffc6                          inc rsi
018d  4839f2                          cmp rdx, rsi
0190  75ee                            jne 0x180
0192  4889c2                          mov rdx, rax
0195  4829f2                          sub rdx, rsi
0198  4883f808                        cmp rax, 8
019c  7243                            jb 0x1e1
019e  6690                            nop
01a0  488b01                          mov rax, qword ptr [rcx]
01a3  488b80e8000000                  mov rax, qword ptr [rax + 0xe8]
01aa  488b80e8000000                  mov rax, qword ptr [rax + 0xe8]
01b1  488b80e8000000                  mov rax, qword ptr [rax + 0xe8]
01b8  488b80e8000000                  mov rax, qword ptr [rax + 0xe8]
01bf  488b80e8000000                  mov rax, qword ptr [rax + 0xe8]
01c6  488b80e8000000                  mov rax, qword ptr [rax + 0xe8]
01cd  4c8ba8e8000000                  mov r13, qword ptr [rax + 0xe8]
01d4  498d8de8000000                  lea rcx, [r13 + 0xe8]
01db  4883c2f8                        add rdx, -8
01df  75bf                            jne 0x1a0
01e1  31db                            xor ebx, ebx
01e3  eb13                            jmp 0x1f8
01e5  66662e0f1f840000000000          nop word ptr cs:[rax + rax]
01f0  498d5c2401                      lea rbx, [r12 + 1]
01f5  4989ed                          mov r13, rbp
01f8  488d7c2410                      lea rdi, [rsp + 0x10]
01fd  488d3500000000                  lea rsi, [rip]
0204  4c89f2                          mov rdx, r14
0207  e800000000                      call 0x20c
020c  488b442410                      mov rax, qword ptr [rsp + 0x10]
0211  4883f808                        cmp rax, 8
0215  0f850c010000                    jne 0x327
021b  48895c2430                      mov qword ptr [rsp + 0x30], rbx
0220  498b4610                        mov rax, qword ptr [r14 + 0x10]
0224  498b7620                        mov rsi, qword ptr [r14 + 0x20]
0228  4829f0                          sub rax, rsi
022b  4c89fb                          mov rbx, r15
022e  4883f803                        cmp rax, 3
0232  0f868a000000                    jbe 0x2c2
0238  4d89e7                          mov r15, r12
023b  49c1e704                        shl r15, 4
023f  4901ef                          add r15, rbp
0242  498b4618                        mov rax, qword ptr [r14 + 0x18]
0246  428b8ca5b8000000                mov ecx, dword ptr [rbp + r12*4 + 0xb8]
024e  890c30                          mov dword ptr [rax + rsi], ecx
0251  4883c604                        add rsi, 4
0255  49897620                        mov qword ptr [r14 + 0x20], rsi
0259  410fb66f08                      movzx ebp, byte ptr [r15 + 8]
025e  49397610                        cmp qword ptr [r14 + 0x10], rsi
0262  0f847c000000                    je 0x2e4
0268  498b4618                        mov rax, qword ptr [r14 + 0x18]
026c  40882c30                        mov byte ptr [rax + rsi], bpl
0270  48ffc6                          inc rsi
0273  49897620                        mov qword ptr [r14 + 0x20], rsi
0277  498b17                          mov rdx, qword ptr [r15]
027a  488d7c2410                      lea rdi, [rsp + 0x10]
027f  498d7610                        lea rsi, [r14 + 0x10]
0283  e800000000                      call 0x288
0288  488b442410                      mov rax, qword ptr [rsp + 0x10]
028d  4883f808                        cmp rax, 8
0291  0f8590000000                    jne 0x327
0297  b800000000                      mov eax, 0
029c  4989df                          mov r15, rbx
029f  49ffcf                          dec r15
02a2  4c8b642430                      mov r12, qword ptr [rsp + 0x30]
02a7  0f85b3fdffff                    jne 0x60
02ad  eb6a                            jmp 0x319
02af  90                              nop
02b0  4889c2                          mov rdx, rax
02b3  4883f808                        cmp rax, 8
02b7  0f83e3feffff                    jae 0x1a0
02bd  e91fffffff                      jmp 0x1e1
02c2  ba04000000                      mov edx, 4
02c7  b901000000                      mov ecx, 1
02cc  41b801000000                    mov r8d, 1
02d2  498d7e10                        lea rdi, [r14 + 0x10]
02d6  e800000000                      call 0x2db
02db  498b7620                        mov rsi, qword ptr [r14 + 0x20]
02df  e954ffffff                      jmp 0x238
02e4  ba01000000                      mov edx, 1
02e9  b901000000                      mov ecx, 1
02ee  41b801000000                    mov r8d, 1
02f4  498d7e10                        lea rdi, [r14 + 0x10]
02f8  e800000000                      call 0x2fd
02fd  498b7620                        mov rsi, qword ptr [r14 + 0x20]
0301  e962ffffff                      jmp 0x268
0306  0f10442410                      movups xmm0, xmmword ptr [rsp + 0x10]
030b  0f104c2420                      movups xmm1, xmmword ptr [rsp + 0x20]
0310  0f114b10                        movups xmmword ptr [rbx + 0x10], xmm1
0314  0f1103                          movups xmmword ptr [rbx], xmm0
0317  eb28                            jmp 0x341
0319  488b5c2408                      mov rbx, qword ptr [rsp + 8]
031e  48c70308000000                  mov qword ptr [rbx], 8
0325  eb1a                            jmp 0x341
0327  488b4c2428                      mov rcx, qword ptr [rsp + 0x28]
032c  488b5c2408                      mov rbx, qword ptr [rsp + 8]
0331  48894b18                        mov qword ptr [rbx + 0x18], rcx
0335  0f10442418                      movups xmm0, xmmword ptr [rsp + 0x18]
033a  0f114308                        movups xmmword ptr [rbx + 8], xmm0
033e  488903                          mov qword ptr [rbx], rax
0341  4889d8                          mov rax, rbx
0344  4883c438                        add rsp, 0x38
0348  5b                              pop rbx
0349  415c                            pop r12
034b  415d                            pop r13
034d  415e                            pop r14
034f  415f                            pop r15
0351  5d                              pop rbp
0352  c3                              ret
0353  488d3d00000000                  lea rdi, [rip]
035a  ff1500000000                    call qword ptr [rip]
0360  0f0b                            ud2
0362  0f0b                            ud2
