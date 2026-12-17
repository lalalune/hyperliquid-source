05200490  55                              push rbp
05200491  4157                            push r15
05200493  4156                            push r14
05200495  4155                            push r13
05200497  4154                            push r12
05200499  53                              push rbx
0520049a  4883ec38                        sub rsp, 0x38
0520049e  4989d6                          mov r14, rdx
052004a1  4989f5                          mov r13, rsi
052004a4  4889fb                          mov rbx, rdi
052004a7  4c8b7e10                        mov r15, qword ptr [rsi + 0x10]
052004ab  488d7210                        lea rsi, [rdx + 0x10]
052004af  488d7c2410                      lea rdi, [rsp + 0x10]
052004b4  4c89fa                          mov rdx, r15
052004b7  e854246200                      call 0x5822910
052004bc  837c241008                      cmp dword ptr [rsp + 0x10], 8
052004c1  0f85e1020000                    jne 0x52007a8
052004c7  48895c2408                      mov qword ptr [rsp + 8], rbx
052004cc  498b4500                        mov rax, qword ptr [r13]
052004d0  4885c0                          test rax, rax
052004d3  0f94c1                          sete cl
052004d6  4d85ff                          test r15, r15
052004d9  0f94c2                          sete dl
052004dc  08ca                            or dl, cl
052004de  0f85d7020000                    jne 0x52007bb
052004e4  498b5d08                        mov rbx, qword ptr [r13 + 8]
052004e8  4531ed                          xor r13d, r13d
052004eb  0f1f440000                      nop dword ptr [rax + rax]
052004f0  4d85ed                          test r13, r13
052004f3  742b                            je 0x5200520
052004f5  410fb78de6000000                movzx ecx, word ptr [r13 + 0xe6]
052004fd  4839cb                          cmp rbx, rcx
05200500  0f83ba000000                    jae 0x52005c0
05200506  4c89ed                          mov rbp, r13
05200509  4989dc                          mov r12, rbx
0520050c  e9d7000000                      jmp 0x52005e8
05200511  6666666666662e0f1f840000000000  nop word ptr cs:[rax + rax]
05200520  4885db                          test rbx, rbx
05200523  747d                            je 0x52005a2
05200525  4889d9                          mov rcx, rbx
05200528  4989c5                          mov r13, rax
0520052b  4883e107                        and rcx, 7
0520052f  0f841d020000                    je 0x5200752
05200535  31d2                            xor edx, edx
05200537  660f1f840000000000              nop word ptr [rax + rax]
05200540  4d8bade8000000                  mov r13, qword ptr [r13 + 0xe8]
05200547  48ffc2                          inc rdx
0520054a  4839d1                          cmp rcx, rdx
0520054d  75f1                            jne 0x5200540
0520054f  4889d8                          mov rax, rbx
05200552  4829d0                          sub rax, rdx
05200555  4883fb08                        cmp rbx, 8
05200559  7243                            jb 0x520059e
0520055b  0f1f440000                      nop dword ptr [rax + rax]
05200560  498b8de8000000                  mov rcx, qword ptr [r13 + 0xe8]
05200567  488b89e8000000                  mov rcx, qword ptr [rcx + 0xe8]
0520056e  488b89e8000000                  mov rcx, qword ptr [rcx + 0xe8]
05200575  488b89e8000000                  mov rcx, qword ptr [rcx + 0xe8]
0520057c  488b89e8000000                  mov rcx, qword ptr [rcx + 0xe8]
05200583  488b89e8000000                  mov rcx, qword ptr [rcx + 0xe8]
0520058a  488b89e8000000                  mov rcx, qword ptr [rcx + 0xe8]
05200591  4c8ba9e8000000                  mov r13, qword ptr [rcx + 0xe8]
05200598  4883c0f8                        add rax, -8
0520059c  75c2                            jne 0x5200560
0520059e  31db                            xor ebx, ebx
052005a0  eb05                            jmp 0x52005a7
052005a2  31db                            xor ebx, ebx
052005a4  4989c5                          mov r13, rax
052005a7  31c0                            xor eax, eax
052005a9  410fb78de6000000                movzx ecx, word ptr [r13 + 0xe6]
052005b1  4839cb                          cmp rbx, rcx
052005b4  0f824cffffff                    jb 0x5200506
052005ba  660f1f440000                    nop word ptr [rax + rax]
052005c0  498badb0000000                  mov rbp, qword ptr [r13 + 0xb0]
052005c7  4885ed                          test rbp, rbp
052005ca  0f8425020000                    je 0x52007f5
052005d0  48ffc0                          inc rax
052005d3  450fb7a5e4000000                movzx r12d, word ptr [r13 + 0xe4]
052005db  4989ed                          mov r13, rbp
052005de  66443ba5e6000000                cmp r12w, word ptr [rbp + 0xe6]
052005e6  73d8                            jae 0x52005c0
052005e8  4885c0                          test rax, rax
052005eb  0f848f000000                    je 0x5200680
052005f1  4a8d0ce5f0000000                lea rcx, [r12*8 + 0xf0]
052005f9  4801e9                          add rcx, rbp
052005fc  4889c2                          mov rdx, rax
052005ff  4883e207                        and rdx, 7
05200603  0f8437010000                    je 0x5200740
05200609  31f6                            xor esi, esi
0520060b  0f1f440000                      nop dword ptr [rax + rax]
05200610  4c8b29                          mov r13, qword ptr [rcx]
05200613  498d8de8000000                  lea rcx, [r13 + 0xe8]
0520061a  48ffc6                          inc rsi
0520061d  4839f2                          cmp rdx, rsi
05200620  75ee                            jne 0x5200610
05200622  4889c2                          mov rdx, rax
05200625  4829f2                          sub rdx, rsi
05200628  4883f808                        cmp rax, 8
0520062c  7243                            jb 0x5200671
0520062e  6690                            nop
05200630  488b01                          mov rax, qword ptr [rcx]
05200633  488b80e8000000                  mov rax, qword ptr [rax + 0xe8]
0520063a  488b80e8000000                  mov rax, qword ptr [rax + 0xe8]
05200641  488b80e8000000                  mov rax, qword ptr [rax + 0xe8]
05200648  488b80e8000000                  mov rax, qword ptr [rax + 0xe8]
0520064f  488b80e8000000                  mov rax, qword ptr [rax + 0xe8]
05200656  488b80e8000000                  mov rax, qword ptr [rax + 0xe8]
0520065d  4c8ba8e8000000                  mov r13, qword ptr [rax + 0xe8]
05200664  498d8de8000000                  lea rcx, [r13 + 0xe8]
0520066b  4883c2f8                        add rdx, -8
0520066f  75bf                            jne 0x5200630
05200671  31db                            xor ebx, ebx
05200673  eb13                            jmp 0x5200688
05200675  66662e0f1f840000000000          nop word ptr cs:[rax + rax]
05200680  498d5c2401                      lea rbx, [r12 + 1]
05200685  4989ed                          mov r13, rbp
05200688  488d7c2410                      lea rdi, [rsp + 0x10]
0520068d  488d35d89725fb                  lea rsi, [rip - 0x4da6828]
05200694  4c89f2                          mov rdx, r14
05200697  e894186200                      call 0x5821f30
0520069c  488b442410                      mov rax, qword ptr [rsp + 0x10]
052006a1  4883f808                        cmp rax, 8
052006a5  0f851e010000                    jne 0x52007c9
052006ab  4c897c2430                      mov qword ptr [rsp + 0x30], r15
052006b0  468bbca5b8000000                mov r15d, dword ptr [rbp + r12*4 + 0xb8]
052006b8  498b4610                        mov rax, qword ptr [r14 + 0x10]
052006bc  498b7620                        mov rsi, qword ptr [r14 + 0x20]
052006c0  4829f0                          sub rax, rsi
052006c3  4883f803                        cmp rax, 3
052006c7  0f8697000000                    jbe 0x5200764
052006cd  49c1e404                        shl r12, 4
052006d1  4c01e5                          add rbp, r12
052006d4  498b4618                        mov rax, qword ptr [r14 + 0x18]
052006d8  44893c30                        mov dword ptr [rax + rsi], r15d
052006dc  4883c604                        add rsi, 4
052006e0  49897620                        mov qword ptr [r14 + 0x20], rsi
052006e4  440fb67d08                      movzx r15d, byte ptr [rbp + 8]
052006e9  49397610                        cmp qword ptr [r14 + 0x10], rsi
052006ed  0f8493000000                    je 0x5200786
052006f3  498b4618                        mov rax, qword ptr [r14 + 0x18]
052006f7  44883c30                        mov byte ptr [rax + rsi], r15b
052006fb  48ffc6                          inc rsi
052006fe  49897620                        mov qword ptr [r14 + 0x20], rsi
05200702  488b5500                        mov rdx, qword ptr [rbp]
05200706  488d7c2410                      lea rdi, [rsp + 0x10]
0520070b  498d7610                        lea rsi, [r14 + 0x10]
0520070f  e8fc216200                      call 0x5822910
05200714  488b442410                      mov rax, qword ptr [rsp + 0x10]
05200719  4883f808                        cmp rax, 8
0520071d  0f85a6000000                    jne 0x52007c9
05200723  b800000000                      mov eax, 0
05200728  4c8b7c2430                      mov r15, qword ptr [rsp + 0x30]
0520072d  49ffcf                          dec r15
05200730  0f85bafdffff                    jne 0x52004f0
05200736  e980000000                      jmp 0x52007bb
0520073b  0f1f440000                      nop dword ptr [rax + rax]
05200740  4889c2                          mov rdx, rax
05200743  4883f808                        cmp rax, 8
05200747  0f83e3feffff                    jae 0x5200630
0520074d  e91fffffff                      jmp 0x5200671
05200752  4889d8                          mov rax, rbx
05200755  4883fb08                        cmp rbx, 8
05200759  0f8301feffff                    jae 0x5200560
0520075f  e93afeffff                      jmp 0x520059e
05200764  ba04000000                      mov edx, 4
05200769  b901000000                      mov ecx, 1
0520076e  41b801000000                    mov r8d, 1
05200774  498d7e10                        lea rdi, [r14 + 0x10]
05200778  e893327600                      call 0x5963a10
0520077d  498b7620                        mov rsi, qword ptr [r14 + 0x20]
05200781  e947ffffff                      jmp 0x52006cd
05200786  ba01000000                      mov edx, 1
0520078b  b901000000                      mov ecx, 1
05200790  41b801000000                    mov r8d, 1
05200796  498d7e10                        lea rdi, [r14 + 0x10]
0520079a  e871327600                      call 0x5963a10
0520079f  498b7620                        mov rsi, qword ptr [r14 + 0x20]
052007a3  e94bffffff                      jmp 0x52006f3
052007a8  0f10442410                      movups xmm0, xmmword ptr [rsp + 0x10]
052007ad  0f104c2420                      movups xmm1, xmmword ptr [rsp + 0x20]
052007b2  0f114b10                        movups xmmword ptr [rbx + 0x10], xmm1
052007b6  0f1103                          movups xmmword ptr [rbx], xmm0
052007b9  eb28                            jmp 0x52007e3
052007bb  488b5c2408                      mov rbx, qword ptr [rsp + 8]
052007c0  48c70308000000                  mov qword ptr [rbx], 8
052007c7  eb1a                            jmp 0x52007e3
052007c9  488b4c2428                      mov rcx, qword ptr [rsp + 0x28]
052007ce  488b5c2408                      mov rbx, qword ptr [rsp + 8]
052007d3  48894b18                        mov qword ptr [rbx + 0x18], rcx
052007d7  0f10442418                      movups xmm0, xmmword ptr [rsp + 0x18]
052007dc  0f114308                        movups xmmword ptr [rbx + 8], xmm0
052007e0  488903                          mov qword ptr [rbx], rax
052007e3  4889d8                          mov rax, rbx
052007e6  4883c438                        add rsp, 0x38
052007ea  5b                              pop rbx
052007eb  415c                            pop r12
052007ed  415d                            pop r13
052007ef  415e                            pop r14
052007f1  415f                            pop r15
052007f3  5d                              pop rbp
052007f4  c3                              ret
052007f5  488d3d1c2f2a01                  lea rdi, [rip + 0x12a2f1c]
052007fc  ff152ef02d01                    call qword ptr [rip + 0x12df02e]
05200802  0f0b                            ud2
05200804  0f0b                            ud2
