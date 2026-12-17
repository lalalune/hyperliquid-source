44e6af0 4157 push r15
44e6af2 4156 push r14
44e6af4 4155 push r13
44e6af6 4154 push r12
44e6af8 53 push rbx
44e6af9 4883ec20 sub rsp, 0x20
44e6afd 4989f7 mov r15, rsi
44e6b00 4989fe mov r14, rdi
44e6b03 bf78000000 mov edi, 0x78
44e6b08 ff157289ff01 call qword ptr [rip + 0x1ff8972]
44e6b0e 4885c0 test rax, rax
44e6b11 0f84c1000000 je 0x44e6bd8
44e6b17 4889c3 mov rbx, rax
44e6b1a 498b07 mov rax, qword ptr [r15]
44e6b1d 0f57c0 xorps xmm0, xmm0
44e6b20 0f114310 movups xmmword ptr [rbx + 0x10], xmm0
44e6b24 48c7432000000000 mov qword ptr [rbx + 0x20], 0
44e6b2c 498b4f08 mov rcx, qword ptr [r15 + 8]
44e6b30 0f114338 movups xmmword ptr [rbx + 0x38], xmm0
44e6b34 48c7434800000000 mov qword ptr [rbx + 0x48], 0
44e6b3c 498b5710 mov rdx, qword ptr [r15 + 0x10]
44e6b40 0f114360 movups xmmword ptr [rbx + 0x60], xmm0
44e6b44 48c7437000000000 mov qword ptr [rbx + 0x70], 0
44e6b4c c60304 mov byte ptr [rbx], 4
44e6b4f 48894308 mov qword ptr [rbx + 8], rax
44e6b53 c6432804 mov byte ptr [rbx + 0x28], 4
44e6b57 48894b30 mov qword ptr [rbx + 0x30], rcx
44e6b5b c6435004 mov byte ptr [rbx + 0x50], 4
44e6b5f 48895358 mov qword ptr [rbx + 0x58], rdx
44e6b63 48c744240803000000 mov qword ptr [rsp + 8], 3
44e6b6c 48895c2410 mov qword ptr [rsp + 0x10], rbx
44e6b71 48c744241803000000 mov qword ptr [rsp + 0x18], 3
44e6b7a ba03000000 mov edx, 3
44e6b7f 4c89f7 mov rdi, r14
44e6b82 4889de mov rsi, rbx
44e6b85 ff15b595ff01 call qword ptr [rip + 0x1ff95b5]
44e6b8b 41bc04000000 mov r12d, 4
44e6b91 4889df mov rdi, rbx
44e6b94 6666662e0f1f840000000000 nop word ptr cs:[rax + rax]
44e6ba0 4983fc01 cmp r12, 1
44e6ba4 7411 je 0x44e6bb7
44e6ba6 4c8d7f28 lea r15, [rdi + 0x28]
44e6baa 49ffcc dec r12
44e6bad e82e8f8aff call 0x3d8fae0
44e6bb2 4c89ff mov rdi, r15
44e6bb5 ebe9 jmp 0x44e6ba0
44e6bb7 be78000000 mov esi, 0x78
44e6bbc 4889df mov rdi, rbx
44e6bbf 31d2 xor edx, edx
44e6bc1 ff15d988ff01 call qword ptr [rip + 0x1ff88d9]
44e6bc7 4c89f0 mov rax, r14
44e6bca 4883c420 add rsp, 0x20
44e6bce 5b pop rbx
44e6bcf 415c pop r12
44e6bd1 415d pop r13
44e6bd3 415e pop r14
44e6bd5 415f pop r15
44e6bd7 c3 ret
44e6bd8 bf08000000 mov edi, 8
44e6bdd be78000000 mov esi, 0x78
44e6be2 ff15a888ff01 call qword ptr [rip + 0x1ff88a8]
44e6be8 4989c6 mov r14, rax
44e6beb 488d7c2408 lea rdi, [rsp + 8]
44e6bf0 e80bc9ffff call 0x44e3500
44e6bf5 eb2f jmp 0x44e6c26
44e6bf7 ff15c388ff01 call qword ptr [rip + 0x1ff88c3]
44e6bfd 4989c6 mov r14, rax
44e6c00 49ffcc dec r12
44e6c03 7411 je 0x44e6c16
44e6c05 4d8d6f28 lea r13, [r15 + 0x28]
44e6c09 4c89ff mov rdi, r15
44e6c0c e8cf8e8aff call 0x3d8fae0
44e6c11 4d89ef mov r15, r13
44e6c14 ebea jmp 0x44e6c00
44e6c16 be78000000 mov esi, 0x78
44e6c1b 4889df mov rdi, rbx
44e6c1e 31d2 xor edx, edx
44e6c20 ff157a88ff01 call qword ptr [rip + 0x1ff887a]
44e6c26 4c89f7 mov rdi, r14
44e6c29 e8229ef001 call 0x63f0a50
44e6c2e ff158c88ff01 call qword ptr [rip + 0x1ff888c]
