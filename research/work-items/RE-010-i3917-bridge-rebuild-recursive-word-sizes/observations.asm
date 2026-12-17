0169e650  55                             push rbp
0169e651  4156                           push r14
0169e653  53                             push rbx
0169e654  8b0f                           mov ecx, dword ptr [rdi]
0169e656  b820000000                     mov eax, 0x20
0169e65b  8d51fe                         lea edx, [rcx - 2]
0169e65e  83fa03                         cmp edx, 3
0169e661  7305                           jae 0x169e668
0169e663  5b                             pop rbx
0169e664  415e                           pop r14
0169e666  5d                             pop rbp
0169e667  c3                             ret
0169e668  85c9                           test ecx, ecx
0169e66a  7512                           jne 0x169e67e
0169e66c  8b4704                         mov eax, dword ptr [rdi + 4]
0169e66f  3dffffff07                     cmp eax, 0x7ffffff
0169e674  7747                           ja 0x169e6bd
0169e676  c1e005                         shl eax, 5
0169e679  5b                             pop rbx
0169e67a  415e                           pop r14
0169e67c  5d                             pop rbp
0169e67d  c3                             ret
0169e67e  4c8b7718                       mov r14, qword ptr [rdi + 0x18]
0169e682  4d85f6                         test r14, r14
0169e685  7422                           je 0x169e6a9
0169e687  488b5f10                       mov rbx, qword ptr [rdi + 0x10]
0169e68b  31c0                           xor eax, eax
0169e68d  0f1f00                         nop dword ptr [rax]
0169e690  89c5                           mov ebp, eax
0169e692  4889df                         mov rdi, rbx
0169e695  e8b6ffffff                     call 0x169e650
0169e69a  01e8                           add eax, ebp
0169e69c  7212                           jb 0x169e6b0
0169e69e  4883c320                       add rbx, 0x20
0169e6a2  49ffce                         dec r14
0169e6a5  75e9                           jne 0x169e690
0169e6a7  ebba                           jmp 0x169e663
0169e6a9  31c0                           xor eax, eax
0169e6ab  5b                             pop rbx
0169e6ac  415e                           pop r14
0169e6ae  5d                             pop rbp
0169e6af  c3                             ret
0169e6b0  488d3da1a6d604                 lea rdi, [rip + 0x4d6a6a1]
0169e6b7  ff15630ee404                   call qword ptr [rip + 0x4e40e63]
0169e6bd  488d3d9ca7d604                 lea rdi, [rip + 0x4d6a79c]
0169e6c4  ff15a611e404                   call qword ptr [rip + 0x4e411a6]
0169e6d0  55                             push rbp
0169e6d1  4157                           push r15
0169e6d3  4156                           push r14
0169e6d5  53                             push rbx
0169e6d6  50                             push rax
0169e6d7  8b07                           mov eax, dword ptr [rdi]
0169e6d9  31db                           xor ebx, ebx
0169e6db  488d0da2d0ddfe                 lea rcx, [rip - 0x1222f5e]
0169e6e2  48630481                       movsxd rax, dword ptr [rcx + rax*4]
0169e6e6  4801c8                         add rax, rcx
0169e6e9  ffe0                           jmp rax
0169e6eb  8b5f04                         mov ebx, dword ptr [rdi + 4]
0169e6ee  81fbffffff07                   cmp ebx, 0x7ffffff
0169e6f4  0f87b9000000                   ja 0x169e7b3
0169e6fa  c1e305                         shl ebx, 5
0169e6fd  e98a000000                     jmp 0x169e78c
0169e702  4c8b7f18                       mov r15, qword ptr [rdi + 0x18]
0169e706  4d85ff                         test r15, r15
0169e709  747c                           je 0x169e787
0169e70b  4c8b7710                       mov r14, qword ptr [rdi + 0x10]
0169e70f  bb20000000                     mov ebx, 0x20
0169e714  6666662e0f1f840000000000       nop word ptr cs:[rax + rax]
0169e720  89dd                           mov ebp, ebx
0169e722  4c89f7                         mov rdi, r14
0169e725  e826ffffff                     call 0x169e650
0169e72a  89c3                           mov ebx, eax
0169e72c  01eb                           add ebx, ebp
0169e72e  7269                           jb 0x169e799
0169e730  4c89f7                         mov rdi, r14
0169e733  e898ffffff                     call 0x169e6d0
0169e738  01c3                           add ebx, eax
0169e73a  725d                           jb 0x169e799
0169e73c  4983c620                       add r14, 0x20
0169e740  49ffcf                         dec r15
0169e743  75db                           jne 0x169e720
0169e745  eb45                           jmp 0x169e78c
0169e747  4c8b7f18                       mov r15, qword ptr [rdi + 0x18]
0169e74b  4d85ff                         test r15, r15
0169e74e  743c                           je 0x169e78c
0169e750  4c8b7710                       mov r14, qword ptr [rdi + 0x10]
0169e754  31db                           xor ebx, ebx
0169e756  662e0f1f840000000000           nop word ptr cs:[rax + rax]
0169e760  89dd                           mov ebp, ebx
0169e762  4c89f7                         mov rdi, r14
0169e765  e8e6feffff                     call 0x169e650
0169e76a  89c3                           mov ebx, eax
0169e76c  01eb                           add ebx, ebp
0169e76e  7236                           jb 0x169e7a6
0169e770  4c89f7                         mov rdi, r14
0169e773  e858ffffff                     call 0x169e6d0
0169e778  01c3                           add ebx, eax
0169e77a  722a                           jb 0x169e7a6
0169e77c  4983c620                       add r14, 0x20
0169e780  49ffcf                         dec r15
0169e783  75db                           jne 0x169e760
0169e785  eb05                           jmp 0x169e78c
0169e787  bb20000000                     mov ebx, 0x20
0169e78c  89d8                           mov eax, ebx
0169e78e  4883c408                       add rsp, 8
0169e792  5b                             pop rbx
0169e793  415e                           pop r14
0169e795  415f                           pop r15
0169e797  5d                             pop rbp
0169e798  c3                             ret
0169e799  488d3d08a7d604                 lea rdi, [rip + 0x4d6a708]
0169e7a0  ff157a0de404                   call qword ptr [rip + 0x4e40d7a]
0169e7a6  488d3de3a6d604                 lea rdi, [rip + 0x4d6a6e3]
0169e7ad  ff156d0de404                   call qword ptr [rip + 0x4e40d6d]
0169e7b3  488d3dbea6d604                 lea rdi, [rip + 0x4d6a6be]
0169e7ba  ff15b010e404                   call qword ptr [rip + 0x4e410b0]
