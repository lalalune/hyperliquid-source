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
0169dcc0 55                             push rbp
0169dcc1 4157                           push r15
0169dcc3 4156                           push r14
0169dcc5 4154                           push r12
0169dcc7 53                             push rbx
0169dcc8 4883ec20                       sub rsp, 0x20
0169dccc 4889fb                         mov rbx, rdi
0169dccf 440fb626                       movzx r12d, byte ptr [rsi]
0169dcd3 488d0552daddfe                 lea rax, [rip - 0x12225ae]
0169dcda 4a630ca0                       movsxd rcx, dword ptr [rax + r12*4]
0169dcde 4801c1                         add rcx, rax
0169dce1 ffe1                           jmp rcx
0169dce3 48897308                       mov qword ptr [rbx + 8], rsi
0169dce7 48b80000000001000000           movabs rax, 0x100000000
0169dcf1 488903                         mov qword ptr [rbx], rax
0169dcf4 e92b010000                     jmp 0x169de24
0169dcf9 4c8b7610                       mov r14, qword ptr [rsi + 0x10]
0169dcfd 4c8b7e18                       mov r15, qword ptr [rsi + 0x18]
0169dd01 4b8d04bf                       lea rax, [r15 + r15*4]
0169dd05 498d14c6                       lea rdx, [r14 + rax*8]
0169dd09 488d7c2408                     lea rdi, [rsp + 8]
0169dd0e 4c89f6                         mov rsi, r14
0169dd11 e87ae4ffff                     call 0x169c190
0169dd16 bd03000000                     mov ebp, 3
0169dd1b 4183fc09                       cmp r12d, 9
0169dd1f 0f84b9000000                   je 0x169ddde
0169dd25 4183fc08                       cmp r12d, 8
0169dd29 0f84e1000000                   je 0x169de10
0169dd2f 4983c6d8                       add r14, -0x28
0169dd33 49c1e703                       shl r15, 3
0169dd37 4f8d3cbf                       lea r15, [r15 + r15*4]
0169dd3b 0f1f440000                     nop dword ptr [rax + rax]
0169dd40 4d85ff                         test r15, r15
0169dd43 0f84c2000000                   je 0x169de0b
0169dd49 4983c628                       add r14, 0x28
0169dd4d 4983c7d8                       add r15, -0x28
0169dd51 4c89f7                         mov rdi, r14
0169dd54 e8d7fdffff                     call 0x169db30
0169dd59 84c0                           test al, al
0169dd5b 74e3                           je 0x169dd40
0169dd5d e9ae000000                     jmp 0x169de10
0169dd62 488b4618                       mov rax, qword ptr [rsi + 0x18]
0169dd66 4883f8e0                       cmp rax, -0x20
0169dd6a 0f87c4000000                   ja 0x169de34
0169dd70 4883c01f                       add rax, 0x1f
0169dd74 48c1e805                       shr rax, 5
0169dd78 83f8ff                         cmp eax, -1
0169dd7b 0f84c0000000                   je 0x169de41
0169dd81 ffc0                           inc eax
0169dd83 894304                         mov dword ptr [rbx + 4], eax
0169dd86 48897308                       mov qword ptr [rbx + 8], rsi
0169dd8a c70302000000                   mov dword ptr [rbx], 2
0169dd90 e98f000000                     jmp 0x169de24
0169dd95 488b4610                       mov rax, qword ptr [rsi + 0x10]
0169dd99 488b4e18                       mov rcx, qword ptr [rsi + 0x18]
0169dd9d 488d0c89                       lea rcx, [rcx + rcx*4]
0169dda1 488d14c8                       lea rdx, [rax + rcx*8]
0169dda5 488d7b08                       lea rdi, [rbx + 8]
0169dda9 4889c6                         mov rsi, rax
0169ddac e8dfe3ffff                     call 0x169c190
0169ddb1 c70304000000                   mov dword ptr [rbx], 4
0169ddb7 eb6b                           jmp 0x169de24
0169ddb9 488b4618                       mov rax, qword ptr [rsi + 0x18]
0169ddbd 4883f8e0                       cmp rax, -0x20
0169ddc1 0f8787000000                   ja 0x169de4e
0169ddc7 4883c01f                       add rax, 0x1f
0169ddcb 48c1e805                       shr rax, 5
0169ddcf 894304                         mov dword ptr [rbx + 4], eax
0169ddd2 48897308                       mov qword ptr [rbx + 8], rsi
0169ddd6 c70300000000                   mov dword ptr [rbx], 0
0169dddc eb46                           jmp 0x169de24
0169ddde 4983c6d8                       add r14, -0x28
0169dde2 49c1e703                       shl r15, 3
0169dde6 4f8d3cbf                       lea r15, [r15 + r15*4]
0169ddea 660f1f440000                   nop word ptr [rax + rax]
0169ddf0 4d85ff                         test r15, r15
0169ddf3 7416                           je 0x169de0b
0169ddf5 4983c628                       add r14, 0x28
0169ddf9 4983c7d8                       add r15, -0x28
0169ddfd 4c89f7                         mov rdi, r14
0169de00 e88bfcffff                     call 0x169da90
0169de05 84c0                           test al, al
0169de07 74e7                           je 0x169ddf0
0169de09 eb05                           jmp 0x169de10
0169de0b bd01000000                     mov ebp, 1
0169de10 488b442418                     mov rax, qword ptr [rsp + 0x18]
0169de15 48894318                       mov qword ptr [rbx + 0x18], rax
0169de19 0f10442408                     movups xmm0, xmmword ptr [rsp + 8]
0169de1e 0f114308                       movups xmmword ptr [rbx + 8], xmm0
0169de22 892b                           mov dword ptr [rbx], ebp
0169de24 4889d8                         mov rax, rbx
0169de27 4883c420                       add rsp, 0x20
0169de2b 5b                             pop rbx
0169de2c 415c                           pop r12
0169de2e 415e                           pop r14
0169de30 415f                           pop r15
0169de32 5d                             pop rbp
0169de33 c3                             ret
0169de34 488d3d4dafd604                 lea rdi, [rip + 0x4d6af4d]
0169de3b ff15df16e404                   call qword ptr [rip + 0x4e416df]
0169de41 488d3d58afd604                 lea rdi, [rip + 0x4d6af58]
0169de48 ff15d216e404                   call qword ptr [rip + 0x4e416d2]
0169de4e 488d3d1bafd604                 lea rdi, [rip + 0x4d6af1b]
0169de55 ff15c516e404                   call qword ptr [rip + 0x4e416c5]
