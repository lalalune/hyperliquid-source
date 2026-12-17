0x4483860 4157 push r15
0x4483862 4156 push r14
0x4483864 4154 push r12
0x4483866 53 push rbx
0x4483867 50 push rax
0x4483868 89cb mov ebx, ecx
0x448386a 4989d6 mov r14, rdx
0x448386d 48891424 mov qword ptr [rsp], rdx
0x4483871 e87a392900 call 0x47171f0
0x4483876 4885c0 test rax, rax
0x4483879 747f je 0x44838fa
0x448387b 488b5010 mov rdx, qword ptr [rax + 0x10]
0x448387f 4885d2 test rdx, rdx
0x4483882 7419 je 0x448389d
0x4483884 4883fa01 cmp rdx, 1
0x4483888 7518 jne 0x44838a2
0x448388a 488b4808 mov rcx, qword ptr [rax + 8]
0x448388e 31c0 xor eax, eax
0x4483890 ba00000000 mov edx, 0
0x4483895 4c3b7140 cmp r14, qword ptr [rcx + 0x40]
0x4483899 7448 je 0x44838e3
0x448389b eb61 jmp 0x44838fe
0x448389d 4889d0 mov rax, rdx
0x44838a0 eb5c jmp 0x44838fe
0x44838a2 4989d7 mov r15, rdx
0x44838a5 488b7838 mov rdi, qword ptr [rax + 0x38]
0x44838a9 488b7040 mov rsi, qword ptr [rax + 0x40]
0x44838ad 4c89f2 mov rdx, r14
0x44838b0 4989c6 mov r14, rax
0x44838b3 e8083a2900 call 0x47172c0
0x44838b8 4889e2 mov rdx, rsp
0x44838bb 4d89f4 mov r12, r14
0x44838be 4c89f7 mov rdi, r14
0x44838c1 4889c6 mov rsi, rax
0x44838c4 e847f4a4ff call 0x3ed2d10
0x44838c9 4889c1 mov rcx, rax
0x44838cc f6c101 test cl, 1
0x44838cf 7429 je 0x44838fa
0x44838d1 4889d0 mov rax, rdx
0x44838d4 4c39fa cmp rdx, r15
0x44838d7 7331 jae 0x448390a
0x44838d9 498b4c2408 mov rcx, qword ptr [r12 + 8]
0x44838de 4885c9 test rcx, rcx
0x44838e1 7417 je 0x44838fa
0x44838e3 488d04c0 lea rax, [rax + rax*8]
0x44838e7 488d0cc1 lea rcx, [rcx + rax*8]
0x44838eb 0fb6d3 movzx edx, bl
0x44838ee 488b44d108 mov rax, qword ptr [rcx + rdx*8 + 8]
0x44838f3 488b54d118 mov rdx, qword ptr [rcx + rdx*8 + 0x18]
0x44838f8 eb04 jmp 0x44838fe
0x44838fa 31d2 xor edx, edx
0x44838fc 31c0 xor eax, eax
0x44838fe 4883c408 add rsp, 8
0x4483902 5b pop rbx
0x4483903 415c pop r12
0x4483905 415e pop r14
0x4483907 415f pop r15
0x4483909 c3 ret
0x448390a 4c89fe mov rsi, r15
0x448390d 488d151c020102 lea rdx, [rip + 0x201021c]
0x4483914 4889c7 mov rdi, rax
0x4483917 ff1503bd0502 call qword ptr [rip + 0x205bd03]
0x2ef3f85 4981c4a8000000 add r12, 0xa8
0x2ef3f8c 8b4310 mov eax, dword ptr [rbx + 0x10]
0x2ef3f8f 89442430 mov dword ptr [rsp + 0x30], eax
0x2ef3f93 0f1003 movups xmm0, xmmword ptr [rbx]
0x2ef3f96 0f29442420 movaps xmmword ptr [rsp + 0x20], xmm0
0x2ef3f9b 488b5500 mov rdx, qword ptr [rbp]
0x2ef3f9f 488d742420 lea rsi, [rsp + 0x20]
0x2ef3fa4 4c89e7 mov rdi, r12
0x2ef3fa7 4489e9 mov ecx, r13d
0x2ef3faa ff15f04b5f03 call qword ptr [rip + 0x35f4bf0]
0x2ef3fb0 488b442440 mov rax, qword ptr [rsp + 0x40]
0x2ef3fb5 488b08 mov rcx, qword ptr [rax]
0x2ef3fb8 4885c9 test rcx, rcx
0x2ef3fbb 0f98c0 sets al
0x2ef3fbe 400f9fc6 setg sil
0x2ef3fc2 4028c6 sub sil, al
0x2ef3fc5 400fb6c6 movzx eax, sil
0x2ef3fc9 84c0 test al, al
0x2ef3fcb 742e je 0x2ef3ffb
0x2ef3fcd 83f801 cmp eax, 1
0x2ef3fd0 7520 jne 0x2ef3ff2
0x2ef3fd2 b001 mov al, 1
0x2ef3fd4 4438e8 cmp al, r13b
0x2ef3fd7 7520 jne 0x2ef3ff9
0x2ef3fd9 4889c8 mov rax, rcx
0x2ef3fdc 48f7d8 neg rax
0x2ef3fdf 480f48c1 cmovs rax, rcx
0x2ef3fe3 4885c0 test rax, rax
0x2ef3fe6 7840 js 0x2ef4028
0x2ef3fe8 4885d2 test rdx, rdx
0x2ef3feb 783b js 0x2ef4028
0x2ef3fed 4829d0 sub rax, rdx
0x2ef3ff0 eb09 jmp 0x2ef3ffb
0x2ef3ff2 31c0 xor eax, eax
0x2ef3ff4 4438e8 cmp al, r13b
0x2ef3ff7 74e0 je 0x2ef3fd9
0x2ef3ff9 31c0 xor eax, eax
0x2ef3ffb 4d85f6 test r14, r14
0x2ef3ffe 7828 js 0x2ef4028
0x2ef4000 4d85ff test r15, r15
0x2ef4003 7823 js 0x2ef4028
0x2ef4005 4c39f0 cmp rax, r14
0x2ef4008 4c0f4ff0 cmovg r14, rax
0x2ef400c 4c39f8 cmp rax, r15
0x2ef400f 4c0f4ff8 cmovg r15, rax
0x2ef4013 4c89f0 mov rax, r14
0x2ef4016 4c89fa mov rdx, r15
