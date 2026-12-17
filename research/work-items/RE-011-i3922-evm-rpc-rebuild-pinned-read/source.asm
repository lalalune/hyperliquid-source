0x0  55  push rbp
0x1  4157  push r15
0x3  4156  push r14
0x5  4155  push r13
0x7  4154  push r12
0x9  53  push rbx
0xa  4883ec68  sub rsp, 0x68
0xe  4989d5  mov r13, rdx
0x11  4989f4  mov r12, rsi
0x14  4989fe  mov r14, rdi
0x17  48bb0000000000000080  movabs rbx, 0x8000000000000000
0x21  ff1500000000  call qword ptr [rip]
0x27  4989c7  mov r15, rax
0x2a  48895c2430  mov qword ptr [rsp + 0x30], rbx
0x2f  48895c2448  mov qword ptr [rsp + 0x48], rbx
0x34  4889442460  mov qword ptr [rsp + 0x60], rax
0x39  4885c0  test rax, rax
0x3c  4c896c2408  mov qword ptr [rsp + 8], r13
0x41  0f8499000000  je 0xe0
0x47  48c744241000000000  mov qword ptr [rsp + 0x10], 0
0x50  498b5508  mov rdx, qword ptr [r13 + 8]
0x54  498b4d10  mov rcx, qword ptr [r13 + 0x10]
0x58  4c8d442410  lea r8, [rsp + 0x10]
0x5d  4c89e7  mov rdi, r12
0x60  4c89fe  mov rsi, r15
0x63  ff1500000000  call qword ptr [rip]
0x69  4c8b6c2410  mov r13, qword ptr [rsp + 0x10]
0x6e  4d85ed  test r13, r13
0x71  0f84a8000000  je 0x11f
0x77  4c89ef  mov rdi, r13
0x7a  ff1500000000  call qword ptr [rip]
0x80  488d7c2418  lea rdi, [rsp + 0x18]
0x85  4c89ee  mov rsi, r13
0x88  4889c2  mov rdx, rax
0x8b  ff1500000000  call qword ptr [rip]
0x91  488b6c2418  mov rbp, qword ptr [rsp + 0x18]
0x96  4c8b6c2420  mov r13, qword ptr [rsp + 0x20]
0x9b  4c8b642428  mov r12, qword ptr [rsp + 0x28]
0xa0  4839dd  cmp rbp, rbx
0xa3  0f8593000000  jne 0x13c
0xa9  4d85e4  test r12, r12
0xac  0f88d8000000  js 0x18a
0xb2  747d  je 0x131
0xb4  4c89e7  mov rdi, r12
0xb7  ff1500000000  call qword ptr [rip]
0xbd  4885c0  test rax, rax
0xc0  0f84bd000000  je 0x183
0xc6  4889c3  mov rbx, rax
0xc9  4889c7  mov rdi, rax
0xcc  4c89ee  mov rsi, r13
0xcf  4c89e2  mov rdx, r12
0xd2  ff1500000000  call qword ptr [rip]
0xd8  4c89e5  mov rbp, r12
0xdb  4989dd  mov r13, rbx
0xde  eb5c  jmp 0x13c
0xe0  41bc98000000  mov r12d, 0x98
0xe6  bf98000000  mov edi, 0x98
0xeb  ff1500000000  call qword ptr [rip]
0xf1  4885c0  test rax, rax
0xf4  0f8489000000  je 0x183
0xfa  4989c5  mov r13, rax
0xfd  488d3500000000  lea rsi, [rip]
0x104  41bc98000000  mov r12d, 0x98
0x10a  ba98000000  mov edx, 0x98
0x10f  4889c7  mov rdi, rax
0x112  ff1500000000  call qword ptr [rip]
0x118  bd98000000  mov ebp, 0x98
0x11d  eb28  jmp 0x147
0x11f  4989c4  mov r12, rax
0x122  4531ed  xor r13d, r13d
0x125  4885c0  test rax, rax
0x128  410f95c5  setne r13b
0x12c  4889dd  mov rbp, rbx
0x12f  eb16  jmp 0x147
0x131  41bd01000000  mov r13d, 1
0x137  31ed  xor ebp, ebp
0x139  4531e4  xor r12d, r12d
0x13c  488b7c2410  mov rdi, qword ptr [rsp + 0x10]
0x141  ff1500000000  call qword ptr [rip]
0x147  488b442408  mov rax, qword ptr [rsp + 8]
0x14c  488b30  mov rsi, qword ptr [rax]
0x14f  4885f6  test rsi, rsi
0x152  740c  je 0x160
0x154  488b7808  mov rdi, qword ptr [rax + 8]
0x158  31d2  xor edx, edx
0x15a  ff1500000000  call qword ptr [rip]
0x160  49892e  mov qword ptr [r14], rbp
0x163  4d896e08  mov qword ptr [r14 + 8], r13
0x167  4d896610  mov qword ptr [r14 + 0x10], r12
0x16b  4c89ff  mov rdi, r15
0x16e  ff1500000000  call qword ptr [rip]
0x174  4883c468  add rsp, 0x68
0x178  5b  pop rbx
0x179  415c  pop r12
0x17b  415d  pop r13
0x17d  415e  pop r14
0x17f  415f  pop r15
0x181  5d  pop rbp
0x182  c3  ret
0x183  bf01000000  mov edi, 1
0x188  eb02  jmp 0x18c
0x18a  31ff  xor edi, edi
0x18c  4c89e6  mov rsi, r12
0x18f  ff1500000000  call qword ptr [rip]
0x195  0f0b  ud2
0x197  4989c6  mov r14, rax
0x19a  488b442408  mov rax, qword ptr [rsp + 8]
0x19f  488b30  mov rsi, qword ptr [rax]
0x1a2  4885f6  test rsi, rsi
0x1a5  7411  je 0x1b8
0x1a7  488b442408  mov rax, qword ptr [rsp + 8]
0x1ac  488b7808  mov rdi, qword ptr [rax + 8]
0x1b0  31d2  xor edx, edx
0x1b2  ff1500000000  call qword ptr [rip]
0x1b8  488d7c2430  lea rdi, [rsp + 0x30]
0x1bd  e800000000  call 0x1c2
0x1c2  4c89f7  mov rdi, r14
0x1c5  e800000000  call 0x1ca
