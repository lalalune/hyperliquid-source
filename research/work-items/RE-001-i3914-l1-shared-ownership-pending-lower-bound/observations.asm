035c0cf0  55                              push rbp
035c0cf1  4157                            push r15
035c0cf3  4156                            push r14
035c0cf5  4155                            push r13
035c0cf7  4154                            push r12
035c0cf9  53                              push rbx
035c0cfa  4883ec38                        sub rsp, 0x38
035c0cfe  4c89442420                      mov qword ptr [rsp + 0x20], r8
035c0d03  4989cd                          mov r13, rcx
035c0d06  4989f7                          mov r15, rsi
035c0d09  48897c2428                      mov qword ptr [rsp + 0x28], rdi
035c0d0e  4531e4                          xor r12d, r12d
035c0d11  488d0d646f1dfd                  lea rcx, [rip - 0x2e2909c]
035c0d18  4a6304a9                        movsxd rax, dword ptr [rcx + r13*4]
035c0d1c  4801c8                          add rax, rcx
035c0d1f  ffe0                            jmp rax
035c0d21  4889542408                      mov qword ptr [rsp + 8], rdx
035c0d26  450fb7a76a010000                movzx r12d, word ptr [r15 + 0x16a]
035c0d2e  488b442420                      mov rax, qword ptr [rsp + 0x20]
035c0d33  8b4814                          mov ecx, dword ptr [rax + 0x14]
035c0d36  894c241c                        mov dword ptr [rsp + 0x1c], ecx
035c0d3a  8b4818                          mov ecx, dword ptr [rax + 0x18]
035c0d3d  894c2418                        mov dword ptr [rsp + 0x18], ecx
035c0d41  8b401c                          mov eax, dword ptr [rax + 0x1c]
035c0d44  89442414                        mov dword ptr [rsp + 0x14], eax
035c0d48  4589e6                          mov r14d, r12d
035c0d4b  41c1e605                        shl r14d, 5
035c0d4f  48c7c3ffffffff                  mov rbx, 0xffffffffffffffff
035c0d56  4531ed                          xor r13d, r13d
035c0d59  4c89fd                          mov rbp, r15
035c0d5c  eb13                            jmp 0x35c0d71
035c0d5e  6690                            nop
035c0d60  28c8                            sub al, cl
035c0d62  4883c520                        add rbp, 0x20
035c0d66  48ffc3                          inc rbx
035c0d69  4983c6e0                        add r14, -0x20
035c0d6d  3c01                            cmp al, 1
035c0d6f  755b                            jne 0x35c0dcc
035c0d71  4d85f6                          test r14, r14
035c0d74  0f8441010000                    je 0x35c0ebb
035c0d7a  ba14000000                      mov edx, 0x14
035c0d7f  488b7c2420                      mov rdi, qword ptr [rsp + 0x20]
035c0d84  4889ee                          mov rsi, rbp
035c0d87  ff15c3edf102                    call qword ptr [rip + 0x2f1edc3]
035c0d8d  4863d0                          movsxd rdx, eax
035c0d90  4885d2                          test rdx, rdx
035c0d93  0f98c1                          sets cl
035c0d96  0f9fc0                          setg al
035c0d99  85d2                            test edx, edx
035c0d9b  75c3                            jne 0x35c0d60
035c0d9d  8b4514                          mov eax, dword ptr [rbp + 0x14]
035c0da0  3944241c                        cmp dword ptr [rsp + 0x1c], eax
035c0da4  0f9cc1                          setl cl
035c0da7  0f9fc0                          setg al
035c0daa  75b4                            jne 0x35c0d60
035c0dac  8b4d18                          mov ecx, dword ptr [rbp + 0x18]
035c0daf  8b542418                        mov edx, dword ptr [rsp + 0x18]
035c0db3  39ca                            cmp edx, ecx
035c0db5  0f97c0                          seta al
035c0db8  1c00                            sbb al, 0
035c0dba  39ca                            cmp edx, ecx
035c0dbc  75a4                            jne 0x35c0d62
035c0dbe  8b442414                        mov eax, dword ptr [rsp + 0x14]
035c0dc2  3b451c                          cmp eax, dword ptr [rbp + 0x1c]
035c0dc5  0f97c0                          seta al
035c0dc8  1c00                            sbb al, 0
035c0dca  eb96                            jmp 0x35c0d62
035c0dcc  0fb6c0                          movzx eax, al
035c0dcf  85c0                            test eax, eax
035c0dd1  750e                            jne 0x35c0de1
035c0dd3  41bd03000000                    mov r13d, 3
035c0dd9  4989dc                          mov r12, rbx
035c0ddc  e9da000000                      jmp 0x35c0ebb
035c0de1  4531ed                          xor r13d, r13d
035c0de4  4989dc                          mov r12, rbx
035c0de7  e9cf000000                      jmp 0x35c0ebb
035c0dec  4889542408                      mov qword ptr [rsp + 8], rdx
035c0df1  450fb7b76a010000                movzx r14d, word ptr [r15 + 0x16a]
035c0df9  488b442420                      mov rax, qword ptr [rsp + 0x20]
035c0dfe  8b4814                          mov ecx, dword ptr [rax + 0x14]
035c0e01  894c241c                        mov dword ptr [rsp + 0x1c], ecx
035c0e05  8b4818                          mov ecx, dword ptr [rax + 0x18]
035c0e08  894c2418                        mov dword ptr [rsp + 0x18], ecx
035c0e0c  8b401c                          mov eax, dword ptr [rax + 0x1c]
035c0e0f  89442414                        mov dword ptr [rsp + 0x14], eax
035c0e13  4c89742430                      mov qword ptr [rsp + 0x30], r14
035c0e18  41c1e605                        shl r14d, 5
035c0e1c  49c7c4ffffffff                  mov r12, 0xffffffffffffffff
035c0e23  488b1d26edf102                  mov rbx, qword ptr [rip + 0x2f1ed26]
035c0e2a  4c89fd                          mov rbp, r15
035c0e2d  41bd01000000                    mov r13d, 1
035c0e33  eb1c                            jmp 0x35c0e51
035c0e35  66662e0f1f840000000000          nop word ptr cs:[rax + rax]
035c0e40  28c8                            sub al, cl
035c0e42  4883c520                        add rbp, 0x20
035c0e46  49ffc4                          inc r12
035c0e49  4983c6e0                        add r14, -0x20
035c0e4d  3c01                            cmp al, 1
035c0e4f  7553                            jne 0x35c0ea4
035c0e51  4d85f6                          test r14, r14
035c0e54  7460                            je 0x35c0eb6
035c0e56  ba14000000                      mov edx, 0x14
035c0e5b  488b7c2420                      mov rdi, qword ptr [rsp + 0x20]
035c0e60  4889ee                          mov rsi, rbp
035c0e63  ffd3                            call rbx
035c0e65  4863d0                          movsxd rdx, eax
035c0e68  4885d2                          test rdx, rdx
035c0e6b  0f98c1                          sets cl
035c0e6e  0f9fc0                          setg al
035c0e71  85d2                            test edx, edx
035c0e73  75cb                            jne 0x35c0e40
035c0e75  8b4514                          mov eax, dword ptr [rbp + 0x14]
035c0e78  3944241c                        cmp dword ptr [rsp + 0x1c], eax
035c0e7c  0f9cc1                          setl cl
035c0e7f  0f9fc0                          setg al
035c0e82  75bc                            jne 0x35c0e40
035c0e84  8b4d18                          mov ecx, dword ptr [rbp + 0x18]
035c0e87  8b542418                        mov edx, dword ptr [rsp + 0x18]
035c0e8b  39ca                            cmp edx, ecx
035c0e8d  0f97c0                          seta al
035c0e90  1c00                            sbb al, 0
035c0e92  39ca                            cmp edx, ecx
035c0e94  75ac                            jne 0x35c0e42
035c0e96  8b442414                        mov eax, dword ptr [rsp + 0x14]
035c0e9a  3b451c                          cmp eax, dword ptr [rbp + 0x1c]
035c0e9d  0f97c0                          seta al
035c0ea0  1c00                            sbb al, 0
035c0ea2  eb9e                            jmp 0x35c0e42
035c0ea4  0fb6c0                          movzx eax, al
035c0ea7  85c0                            test eax, eax
035c0ea9  7510                            jne 0x35c0ebb
035c0eab  49ffc4                          inc r12
035c0eae  41bd02000000                    mov r13d, 2
035c0eb4  eb05                            jmp 0x35c0ebb
035c0eb6  4c8b642430                      mov r12, qword ptr [rsp + 0x30]
035c0ebb  488b542408                      mov rdx, qword ptr [rsp + 8]
035c0ec0  488d0db56d1dfd                  lea rcx, [rip - 0x2e2924b]
035c0ec7  4883ea01                        sub rdx, 1
035c0ecb  7224                            jb 0x35c0ef1
035c0ecd  4f8bbce770010000                mov r15, qword ptr [r15 + r12*8 + 0x170]
035c0ed5  4531e4                          xor r12d, r12d
035c0ed8  4a6304a9                        movsxd rax, dword ptr [rcx + r13*4]
035c0edc  4801c8                          add rax, rcx
035c0edf  ffe0                            jmp rax
035c0ee1  450fb7a76a010000                movzx r12d, word ptr [r15 + 0x16a]
035c0ee9  41bd03000000                    mov r13d, 3
035c0eef  ebd6                            jmp 0x35c0ec7
035c0ef1  488b442428                      mov rax, qword ptr [rsp + 0x28]
035c0ef6  4c8938                          mov qword ptr [rax], r15
035c0ef9  48c7400800000000                mov qword ptr [rax + 8], 0
035c0f01  4c896010                        mov qword ptr [rax + 0x10], r12
035c0f05  4883c438                        add rsp, 0x38
035c0f09  5b                              pop rbx
035c0f0a  415c                            pop r12
035c0f0c  415d                            pop r13
035c0f0e  415e                            pop r14
035c0f10  415f                            pop r15
035c0f12  5d                              pop rbp
035c0f13  c3                              ret

# caller slice 0x3d96f15..0x3d96f37
03d96f15  488b740208                      mov rsi, qword ptr [rdx + rax + 8]
03d96f1a  4885f6                          test rsi, rsi
03d96f1d  4c89742428                      mov qword ptr [rsp + 0x28], r14
03d96f22  741c                            je 0x3d96f40
03d96f24  498b5510                        mov rdx, qword ptr [r13 + 0x10]
03d96f28  b902000000                      mov ecx, 2
03d96f2d  488d7c2468                      lea rdi, [rsp + 0x68]
03d96f32  e8b99d82ff                      call 0x35c0cf0

# caller slice 0x3d970d6..0x3d97100
03d970d6  488b740208                      mov rsi, qword ptr [rdx + rax + 8]
03d970db  4885f6                          test rsi, rsi
03d970de  48899c24a0000000                mov qword ptr [rsp + 0xa0], rbx
03d970e6  48897c2428                      mov qword ptr [rsp + 0x28], rdi
03d970eb  741d                            je 0x3d9710a
03d970ed  488b5710                        mov rdx, qword ptr [rdi + 0x10]
03d970f1  b902000000                      mov ecx, 2
03d970f6  488d7c2468                      lea rdi, [rsp + 0x68]
03d970fb  e8f09b82ff                      call 0x35c0cf0
