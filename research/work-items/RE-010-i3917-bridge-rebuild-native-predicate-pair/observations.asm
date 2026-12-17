0169da90 4157                           push r15
0169da92 4156                           push r14
0169da94 53                             push rbx
0169da95 0fb607                         movzx eax, byte ptr [rdi]
0169da98 31db                           xor ebx, ebx
0169da9a 83c0fe                         add eax, -2
0169da9d 83f807                         cmp eax, 7
0169daa0 7712                           ja 0x169dab4
0169daa2 488d0d0fdcddfe                 lea rcx, [rip - 0x12223f1]
0169daa9 48630481                       movsxd rax, dword ptr [rcx + rax*4]
0169daad 4801c8                         add rax, rcx
0169dab0 ffe0                           jmp rax
0169dab2 b301                           mov bl, 1
0169dab4 89d8                           mov eax, ebx
0169dab6 5b                             pop rbx
0169dab7 415e                           pop r14
0169dab9 415f                           pop r15
0169dabb c3                             ret
0169dabc 4c8b7710                       mov r14, qword ptr [rdi + 0x10]
0169dac0 488b4718                       mov rax, qword ptr [rdi + 0x18]
0169dac4 4983c6d8                       add r14, -0x28
0169dac8 48c1e003                       shl rax, 3
0169dacc 4c8d3c80                       lea r15, [rax + rax*4]
0169dad0 4d85ff                         test r15, r15
0169dad3 0f95c3                         setne bl
0169dad6 74dc                           je 0x169dab4
0169dad8 4983c628                       add r14, 0x28
0169dadc 4983c7d8                       add r15, -0x28
0169dae0 4c89f7                         mov rdi, r14
0169dae3 e848000000                     call 0x169db30
0169dae8 84c0                           test al, al
0169daea 74e4                           je 0x169dad0
0169daec ebc6                           jmp 0x169dab4
0169daee 4c8b7710                       mov r14, qword ptr [rdi + 0x10]
0169daf2 488b4718                       mov rax, qword ptr [rdi + 0x18]
0169daf6 4983c6d8                       add r14, -0x28
0169dafa 48c1e003                       shl rax, 3
0169dafe 4c8d3c80                       lea r15, [rax + rax*4]
0169db02 66666666662e0f1f840000000000   nop word ptr cs:[rax + rax]
0169db10 4d85ff                         test r15, r15
0169db13 0f95c3                         setne bl
0169db16 749c                           je 0x169dab4
0169db18 4983c628                       add r14, 0x28
0169db1c 4983c7d8                       add r15, -0x28
0169db20 4c89f7                         mov rdi, r14
0169db23 e868ffffff                     call 0x169da90
0169db28 84c0                           test al, al
0169db2a 74e4                           je 0x169db10
0169db2c eb86                           jmp 0x169dab4
0169db30 4157                           push r15
0169db32 4156                           push r14
0169db34 53                             push rbx
0169db35 0fb607                         movzx eax, byte ptr [rdi]
0169db38 31db                           xor ebx, ebx
0169db3a 83c0fe                         add eax, -2
0169db3d 83f807                         cmp eax, 7
0169db40 7712                           ja 0x169db54
0169db42 488d0d8fdbddfe                 lea rcx, [rip - 0x1222471]
0169db49 48630481                       movsxd rax, dword ptr [rcx + rax*4]
0169db4d 4801c8                         add rax, rcx
0169db50 ffe0                           jmp rax
0169db52 b301                           mov bl, 1
0169db54 89d8                           mov eax, ebx
0169db56 5b                             pop rbx
0169db57 415e                           pop r14
0169db59 415f                           pop r15
0169db5b c3                             ret
0169db5c 4c8b7710                       mov r14, qword ptr [rdi + 0x10]
0169db60 488b4718                       mov rax, qword ptr [rdi + 0x18]
0169db64 4983c6d8                       add r14, -0x28
0169db68 48c1e003                       shl rax, 3
0169db6c 4c8d3c80                       lea r15, [rax + rax*4]
0169db70 4d85ff                         test r15, r15
0169db73 0f95c3                         setne bl
0169db76 74dc                           je 0x169db54
0169db78 4983c628                       add r14, 0x28
0169db7c 4983c7d8                       add r15, -0x28
0169db80 4c89f7                         mov rdi, r14
0169db83 e8a8ffffff                     call 0x169db30
0169db88 84c0                           test al, al
0169db8a 74e4                           je 0x169db70
0169db8c ebc6                           jmp 0x169db54
0169db8e 4c8b7710                       mov r14, qword ptr [rdi + 0x10]
0169db92 488b4718                       mov rax, qword ptr [rdi + 0x18]
0169db96 4983c6d8                       add r14, -0x28
0169db9a 48c1e003                       shl rax, 3
0169db9e 4c8d3c80                       lea r15, [rax + rax*4]
0169dba2 66666666662e0f1f840000000000   nop word ptr cs:[rax + rax]
0169dbb0 4d85ff                         test r15, r15
0169dbb3 0f95c3                         setne bl
0169dbb6 749c                           je 0x169db54
0169dbb8 4983c628                       add r14, 0x28
0169dbbc 4983c7d8                       add r15, -0x28
0169dbc0 4c89f7                         mov rdi, r14
0169dbc3 e8c8feffff                     call 0x169da90
0169dbc8 84c0                           test al, al
0169dbca 74e4                           je 0x169dbb0
0169dbcc eb86                           jmp 0x169db54
