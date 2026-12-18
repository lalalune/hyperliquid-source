04e09fe0  55                              push rbp
04e09fe1  4157                            push r15
04e09fe3  4156                            push r14
04e09fe5  4155                            push r13
04e09fe7  4154                            push r12
04e09fe9  53                              push rbx
04e09fea  4883ec38                        sub rsp, 0x38
04e09fee  4989d6                          mov r14, rdx
04e09ff1  4989f7                          mov r15, rsi
04e09ff4  4889fb                          mov rbx, rdi
04e09ff7  4c8d6210                        lea r12, [rdx + 0x10]
04e09ffb  488b9690000000                  mov rdx, qword ptr [rsi + 0x90]
04e0a002  4889e7                          mov rdi, rsp
04e0a005  4c89e6                          mov rsi, r12
04e0a008  e80389a100                      call 0x5822910
04e0a00d  488b0424                        mov rax, qword ptr [rsp]
04e0a011  4883f808                        cmp rax, 8
04e0a015  0f855e010000                    jne 0x4e0a179
04e0a01b  4d8b6f10                        mov r13, qword ptr [r15 + 0x10]
04e0a01f  4889e7                          mov rdi, rsp
04e0a022  4c89e6                          mov rsi, r12
04e0a025  4c89ea                          mov rdx, r13
04e0a028  e8e388a100                      call 0x5822910
04e0a02d  488b0424                        mov rax, qword ptr [rsp]
04e0a031  4883f808                        cmp rax, 8
04e0a035  0f85a3000000                    jne 0x4e0a0de
04e0a03b  4d85ed                          test r13, r13
04e0a03e  7432                            je 0x4e0a072
04e0a040  498b6f08                        mov rbp, qword ptr [r15 + 8]
04e0a044  49c1e505                        shl r13, 5
04e0a048  4989e4                          mov r12, rsp
04e0a04b  0f1f440000                      nop dword ptr [rax + rax]
04e0a050  4c89e7                          mov rdi, r12
04e0a053  4889ee                          mov rsi, rbp
04e0a056  4c89f2                          mov rdx, r14
04e0a059  e822286200                      call 0x542c880
04e0a05e  488b0424                        mov rax, qword ptr [rsp]
04e0a062  4883f808                        cmp rax, 8
04e0a066  7576                            jne 0x4e0a0de
04e0a068  4883c520                        add rbp, 0x20
04e0a06c  4983c5e0                        add r13, -0x20
04e0a070  75de                            jne 0x4e0a050
04e0a072  498d7718                        lea rsi, [r15 + 0x18]
04e0a076  4889e7                          mov rdi, rsp
04e0a079  4c89f2                          mov rdx, r14
04e0a07c  e86fcbd400                      call 0x5b56bf0
04e0a081  833c2408                        cmp dword ptr [rsp], 8
04e0a085  0f8505010000                    jne 0x4e0a190
04e0a08b  498db798000000                  lea rsi, [r15 + 0x98]
04e0a092  4889e7                          mov rdi, rsp
04e0a095  4c89f2                          mov rdx, r14
04e0a098  e823326200                      call 0x542d2c0
04e0a09d  833c2408                        cmp dword ptr [rsp], 8
04e0a0a1  0f85e9000000                    jne 0x4e0a190
04e0a0a7  49bc0000000000000080            movabs r12, 0x8000000000000000
04e0a0b1  4d8b6f30                        mov r13, qword ptr [r15 + 0x30]
04e0a0b5  498d442401                      lea rax, [r12 + 1]
04e0a0ba  4939c5                          cmp r13, rax
04e0a0bd  754d                            jne 0x4e0a10c
04e0a0bf  498b7620                        mov rsi, qword ptr [r14 + 0x20]
04e0a0c3  49397610                        cmp qword ptr [r14 + 0x10], rsi
04e0a0c7  0f84e5000000                    je 0x4e0a1b2
04e0a0cd  498b4618                        mov rax, qword ptr [r14 + 0x18]
04e0a0d1  c6043000                        mov byte ptr [rax + rsi], 0
04e0a0d5  48ffc6                          inc rsi
04e0a0d8  49897620                        mov qword ptr [r14 + 0x20], rsi
04e0a0dc  eb7a                            jmp 0x4e0a158
04e0a0de  488b4c2418                      mov rcx, qword ptr [rsp + 0x18]
04e0a0e3  48894c2430                      mov qword ptr [rsp + 0x30], rcx
04e0a0e8  0f10442408                      movups xmm0, xmmword ptr [rsp + 8]
04e0a0ed  0f29442420                      movaps xmmword ptr [rsp + 0x20], xmm0
04e0a0f2  488903                          mov qword ptr [rbx], rax
04e0a0f5  0f28442420                      movaps xmm0, xmmword ptr [rsp + 0x20]
04e0a0fa  0f114308                        movups xmmword ptr [rbx + 8], xmm0
04e0a0fe  488b442430                      mov rax, qword ptr [rsp + 0x30]
04e0a103  48894318                        mov qword ptr [rbx + 0x18], rax
04e0a107  e994000000                      jmp 0x4e0a1a0
04e0a10c  498b7620                        mov rsi, qword ptr [r14 + 0x20]
04e0a110  49397610                        cmp qword ptr [r14 + 0x10], rsi
04e0a114  0f84ba000000                    je 0x4e0a1d4
04e0a11a  498b4618                        mov rax, qword ptr [r14 + 0x18]
04e0a11e  c6043001                        mov byte ptr [rax + rsi], 1
04e0a122  48ffc6                          inc rsi
04e0a125  49897620                        mov qword ptr [r14 + 0x20], rsi
04e0a129  4d39e5                          cmp r13, r12
04e0a12c  7511                            jne 0x4e0a13f
04e0a12e  498d7738                        lea rsi, [r15 + 0x38]
04e0a132  4889e7                          mov rdi, rsp
04e0a135  4c89f2                          mov rdx, r14
04e0a138  e8f3693f00                      call 0x5200b30
04e0a13d  eb0f                            jmp 0x4e0a14e
04e0a13f  498d7730                        lea rsi, [r15 + 0x30]
04e0a143  4889e7                          mov rdi, rsp
04e0a146  4c89f2                          mov rdx, r14
04e0a149  e842c8a100                      call 0x5826990
04e0a14e  488b0424                        mov rax, qword ptr [rsp]
04e0a152  4883f808                        cmp rax, 8
04e0a156  7521                            jne 0x4e0a179
04e0a158  4983c750                        add r15, 0x50
04e0a15c  4889e7                          mov rdi, rsp
04e0a15f  4c89fe                          mov rsi, r15
04e0a162  4c89f2                          mov rdx, r14
04e0a165  e8961da200                      call 0x582bf00
04e0a16a  833c2408                        cmp dword ptr [rsp], 8
04e0a16e  7520                            jne 0x4e0a190
04e0a170  48c70308000000                  mov qword ptr [rbx], 8
04e0a177  eb27                            jmp 0x4e0a1a0
04e0a179  488b4c2418                      mov rcx, qword ptr [rsp + 0x18]
04e0a17e  48894b18                        mov qword ptr [rbx + 0x18], rcx
04e0a182  0f10442408                      movups xmm0, xmmword ptr [rsp + 8]
04e0a187  0f114308                        movups xmmword ptr [rbx + 8], xmm0
04e0a18b  488903                          mov qword ptr [rbx], rax
04e0a18e  eb10                            jmp 0x4e0a1a0
04e0a190  0f100424                        movups xmm0, xmmword ptr [rsp]
04e0a194  0f104c2410                      movups xmm1, xmmword ptr [rsp + 0x10]
04e0a199  0f114b10                        movups xmmword ptr [rbx + 0x10], xmm1
04e0a19d  0f1103                          movups xmmword ptr [rbx], xmm0
04e0a1a0  4889d8                          mov rax, rbx
04e0a1a3  4883c438                        add rsp, 0x38
04e0a1a7  5b                              pop rbx
04e0a1a8  415c                            pop r12
04e0a1aa  415d                            pop r13
04e0a1ac  415e                            pop r14
04e0a1ae  415f                            pop r15
04e0a1b0  5d                              pop rbp
04e0a1b1  c3                              ret
04e0a1b2  ba01000000                      mov edx, 1
04e0a1b7  b901000000                      mov ecx, 1
04e0a1bc  41b801000000                    mov r8d, 1
04e0a1c2  498d7e10                        lea rdi, [r14 + 0x10]
04e0a1c6  e84598b500                      call 0x5963a10
04e0a1cb  498b7620                        mov rsi, qword ptr [r14 + 0x20]
04e0a1cf  e9f9feffff                      jmp 0x4e0a0cd
04e0a1d4  ba01000000                      mov edx, 1
04e0a1d9  b901000000                      mov ecx, 1
04e0a1de  41b801000000                    mov r8d, 1
04e0a1e4  498d7e10                        lea rdi, [r14 + 0x10]
04e0a1e8  e82398b500                      call 0x5963a10
04e0a1ed  498b7620                        mov rsi, qword ptr [r14 + 0x20]
04e0a1f1  e924ffffff                      jmp 0x4e0a11a
