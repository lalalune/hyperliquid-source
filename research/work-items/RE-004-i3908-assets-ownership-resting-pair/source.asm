0x0 4157 push r15
0x2 4156 push r14
0x4 4154 push r12
0x6 53 push rbx
0x7 50 push rax
0x8 89cb mov ebx, ecx
0xa 4989d6 mov r14, rdx
0xd 48891424 mov qword ptr [rsp], rdx
0x11 ff1500000000 call qword ptr [rip]
0x17 4885c0 test rax, rax
0x1a 747a je 0x96
0x1c 488b5010 mov rdx, qword ptr [rax + 0x10]
0x20 4883fa01 cmp rdx, 1
0x24 740a je 0x30
0x26 4885d2 test rdx, rdx
0x29 7518 jne 0x43
0x2b 4889d0 mov rax, rdx
0x2e eb6a jmp 0x9a
0x30 488b4808 mov rcx, qword ptr [rax + 8]
0x34 31d2 xor edx, edx
0x36 b800000000 mov eax, 0
0x3b 4c397140 cmp qword ptr [rcx + 0x40], r14
0x3f 743e je 0x7f
0x41 eb57 jmp 0x9a
0x43 4989d7 mov r15, rdx
0x46 488b7838 mov rdi, qword ptr [rax + 0x38]
0x4a 488b7040 mov rsi, qword ptr [rax + 0x40]
0x4e 4c89f2 mov rdx, r14
0x51 4989c6 mov r14, rax
0x54 ff1500000000 call qword ptr [rip]
0x5a 4889e2 mov rdx, rsp
0x5d 4d89f4 mov r12, r14
0x60 4c89f7 mov rdi, r14
0x63 4889c6 mov rsi, rax
0x66 ff1500000000 call qword ptr [rip]
0x6c a801 test al, 1
0x6e 7426 je 0x96
0x70 4c39fa cmp rdx, r15
0x73 7331 jae 0xa6
0x75 498b4c2408 mov rcx, qword ptr [r12 + 8]
0x7a 4885c9 test rcx, rcx
0x7d 7417 je 0x96
0x7f 488d04d2 lea rax, [rdx + rdx*8]
0x83 488d0cc1 lea rcx, [rcx + rax*8]
0x87 0fb6d3 movzx edx, bl
0x8a 488b44d108 mov rax, qword ptr [rcx + rdx*8 + 8]
0x8f 488b54d118 mov rdx, qword ptr [rcx + rdx*8 + 0x18]
0x94 eb04 jmp 0x9a
0x96 31d2 xor edx, edx
0x98 31c0 xor eax, eax
0x9a 4883c408 add rsp, 8
0x9e 5b pop rbx
0x9f 415c pop r12
0xa1 415e pop r14
0xa3 415f pop r15
0xa5 c3 ret
0xa6 488d3d00000000 lea rdi, [rip]
0xad 488d1500000000 lea rdx, [rip]
0xb4 be1d000000 mov esi, 0x1d
0xb9 ff1500000000 call qword ptr [rip]
