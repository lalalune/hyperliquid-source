0169e5a0 55                               push rbp
0169e5a1 4157                             push r15
0169e5a3 4156                             push r14
0169e5a5 53                               push rbx
0169e5a6 50                               push rax
0169e5a7 4889f3                           mov rbx, rsi
0169e5aa 8b07                             mov eax, dword ptr [rdi]
0169e5ac 8d48fe                           lea ecx, [rax - 2]
0169e5af 83f903                           cmp ecx, 3
0169e5b2 7345                             jae 0x169e5f9
0169e5b4 0fca                             bswap edx
0169e5b6 4c8b7310                         mov r14, qword ptr [rbx + 0x10]
0169e5ba 4c3b33                           cmp r14, qword ptr [rbx]
0169e5bd 750d                             jne 0x169e5cc
0169e5bf 4889df                           mov rdi, rbx
0169e5c2 89d5                             mov ebp, edx
0169e5c4 ff15963be404                     call qword ptr [rip + 0x4e43b96]
0169e5ca 89ea                             mov edx, ebp
0169e5cc 488b4308                         mov rax, qword ptr [rbx + 8]
0169e5d0 4c89f1                           mov rcx, r14
0169e5d3 48c1e105                         shl rcx, 5
0169e5d7 0f57c0                           xorps xmm0, xmm0
0169e5da 0f1144080c                       movups xmmword ptr [rax + rcx + 0xc], xmm0
0169e5df 0f110408                         movups xmmword ptr [rax + rcx], xmm0
0169e5e3 8954081c                         mov dword ptr [rax + rcx + 0x1c], edx
0169e5e7 49ffc6                           inc r14
0169e5ea 4c897310                         mov qword ptr [rbx + 0x10], r14
0169e5ee 4883c408                         add rsp, 8
0169e5f2 5b                               pop rbx
0169e5f3 415e                             pop r14
0169e5f5 415f                             pop r15
0169e5f7 5d                               pop rbp
0169e5f8 c3                               ret
0169e5f9 85c0                             test eax, eax
0169e5fb 7516                             jne 0x169e613
0169e5fd 488b7708                         mov rsi, qword ptr [rdi + 8]
0169e601 4889df                           mov rdi, rbx
0169e604 4883c408                         add rsp, 8
0169e608 5b                               pop rbx
0169e609 415e                             pop r14
0169e60b 415f                             pop r15
0169e60d 5d                               pop rbp
0169e60e e96df9ffff                       jmp 0x169df80
0169e613 4c8b7f18                         mov r15, qword ptr [rdi + 0x18]
0169e617 4d85ff                           test r15, r15
0169e61a 74d2                             je 0x169e5ee
0169e61c 4c8b7710                         mov r14, qword ptr [rdi + 0x10]
0169e620 49c1e705                         shl r15, 5
0169e624 6666662e0f1f840000000000         nop word ptr cs:[rax + rax]
0169e630 4c89f7                           mov rdi, r14
0169e633 4889de                           mov rsi, rbx
0169e636 31d2                             xor edx, edx
0169e638 e863ffffff                       call 0x169e5a0
0169e63d 4983c620                         add r14, 0x20
0169e641 4983c7e0                         add r15, -0x20
0169e645 75e9                             jne 0x169e630
0169e647 eba5                             jmp 0x169e5ee
