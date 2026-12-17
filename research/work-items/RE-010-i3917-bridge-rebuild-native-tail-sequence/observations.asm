169e1d0 55                               push rbp
169e1d1 4157                             push r15
169e1d3 4156                             push r14
169e1d5 4155                             push r13
169e1d7 4154                             push r12
169e1d9 53                               push rbx
169e1da 4883ec18                         sub rsp, 0x18
169e1de 4885d2                           test rdx, rdx
169e1e1 0f844c010000                     je 0x169e333
169e1e7 4989d7                           mov r15, rdx
169e1ea 4889f3                           mov rbx, rsi
169e1ed 4989fe                           mov r14, rdi
169e1f0 4989d5                           mov r13, rdx
169e1f3 49c1e505                         shl r13, 5
169e1f7 31c0                             xor eax, eax
169e1f9 4989f4                           mov r12, rsi
169e1fc 0f1f4000                         nop dword ptr [rax]
169e200 89c5                             mov ebp, eax
169e202 4c89e7                           mov rdi, r12
169e205 e846040000                       call 0x169e650
169e20a 01e8                             add eax, ebp
169e20c 7259                             jb 0x169e267
169e20e 4983c420                         add r12, 0x20
169e212 49ffcf                           dec r15
169e215 75e9                             jne 0x169e200
169e217 4d89ec                           mov r12, r13
169e21a 4989df                           mov r15, rbx
169e21d 0f1f00                           nop dword ptr [rax]
169e220 89c5                             mov ebp, eax
169e222 4c89ff                           mov rdi, r15
169e225 4c89f6                           mov rsi, r14
169e228 89c2                             mov edx, eax
169e22a e871030000                       call 0x169e5a0
169e22f 4c89ff                           mov rdi, r15
169e232 e899040000                       call 0x169e6d0
169e237 01e8                             add eax, ebp
169e239 7239                             jb 0x169e274
169e23b 4983c720                         add r15, 0x20
169e23f 4983c4e0                         add r12, -0x20
169e243 75db                             jne 0x169e220
169e245 4531e4                           xor r12d, r12d
169e248 428b0423                         mov eax, dword ptr [rbx + r12]
169e24c 488d2d1dd5ddfe                   lea rbp, [rip - 0x1222ae3]
169e253 4863448500                       movsxd rax, dword ptr [rbp + rax*4]
169e258 4801e8                           add rax, rbp
169e25b 4c896c2410                       mov qword ptr [rsp + 0x10], r13
169e260 4c89742408                       mov qword ptr [rsp + 8], r14
169e265 ffe0                             jmp rax
169e267 488d3ddaabd604                   lea rdi, [rip + 0x4d6abda]
169e26e ff15ac12e404                     call qword ptr [rip + 0x4e412ac]
169e274 488d3db5abd604                   lea rdi, [rip + 0x4d6abb5]
169e27b ff159f12e404                     call qword ptr [rip + 0x4e4129f]
169e281 6666666666662e0f1f840000000000   nop word ptr cs:[rax + rax]
169e290 4983c420                         add r12, 0x20
169e294 4d39e5                           cmp r13, r12
169e297 0f8496000000                     je 0x169e333
169e29d 428b0423                         mov eax, dword ptr [rbx + r12]
169e2a1 4863448500                       movsxd rax, dword ptr [rbp + rax*4]
169e2a6 4801e8                           add rax, rbp
169e2a9 ffe0                             jmp rax
169e2ab 4a8b742308                       mov rsi, qword ptr [rbx + r12 + 8]
169e2b0 4c89f7                           mov rdi, r14
169e2b3 e8c8fcffff                       call 0x169df80
169e2b8 ebd6                             jmp 0x169e290
169e2ba 4a8b542318                       mov rdx, qword ptr [rbx + r12 + 0x18]
169e2bf 4189d7                           mov r15d, edx
169e2c2 410fcf                           bswap r15d
169e2c5 4d8b6e10                         mov r13, qword ptr [r14 + 0x10]
169e2c9 4d3b2e                           cmp r13, qword ptr [r14]
169e2cc 7514                             jne 0x169e2e2
169e2ce 4c89f7                           mov rdi, r14
169e2d1 4989d6                           mov r14, rdx
169e2d4 ff15863ee404                     call qword ptr [rip + 0x4e43e86]
169e2da 4c89f2                           mov rdx, r14
169e2dd 4c8b742408                       mov r14, qword ptr [rsp + 8]
169e2e2 498b4608                         mov rax, qword ptr [r14 + 8]
169e2e6 4c89e9                           mov rcx, r13
169e2e9 48c1e105                         shl rcx, 5
169e2ed 0f57c0                           xorps xmm0, xmm0
169e2f0 0f1144080c                       movups xmmword ptr [rax + rcx + 0xc], xmm0
169e2f5 0f110408                         movups xmmword ptr [rax + rcx], xmm0
169e2f9 44897c081c                       mov dword ptr [rax + rcx + 0x1c], r15d
169e2fe 49ffc5                           inc r13
169e301 4d896e10                         mov qword ptr [r14 + 0x10], r13
169e305 4a8b742310                       mov rsi, qword ptr [rbx + r12 + 0x10]
169e30a 4c89f7                           mov rdi, r14
169e30d e8befeffff                       call 0x169e1d0
169e312 4c8b6c2410                       mov r13, qword ptr [rsp + 0x10]
169e317 e974ffffff                       jmp 0x169e290
169e31c 4a8b742310                       mov rsi, qword ptr [rbx + r12 + 0x10]
169e321 4a8b542318                       mov rdx, qword ptr [rbx + r12 + 0x18]
169e326 4c89f7                           mov rdi, r14
169e329 e8a2feffff                       call 0x169e1d0
169e32e e95dffffff                       jmp 0x169e290
169e333 4883c418                         add rsp, 0x18
169e337 5b                               pop rbx
169e338 415c                             pop r12
169e33a 415d                             pop r13
169e33c 415e                             pop r14
169e33e 415f                             pop r15
169e340 5d                               pop rbp
169e341 c3                               ret
