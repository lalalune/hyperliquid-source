446ab10: 488d46fb                 lea rax, [rsi - 5]
446ab14: 4883f8fd                 cmp rax, -3
446ab18: 7303                     jae 0x446ab1d
446ab1a: 31c0                     xor eax, eax
446ab1c: c3                       ret
446ab1d: 4156                     push r14
446ab1f: 53                       push rbx
446ab20: 50                       push rax
446ab21: 4889f3                   mov rbx, rsi
446ab24: 4989fe                   mov r14, rdi
446ab27: 488d3d86f6fefb           lea rdi, [rip - 0x401097a]
446ab2e: be04000000               mov esi, 4
446ab33: 4c89f2                   mov rdx, r14
446ab36: 4889d9                   mov rcx, rbx
446ab39: e8722af6ff               call 0x43cd5b0
446ab3e: 89c1                     mov ecx, eax
446ab40: b001                     mov al, 1
446ab42: 84c9                     test cl, cl
446ab44: 0f8562010000             jne 0x446acac
446ab4a: 488d3d377836fc           lea rdi, [rip - 0x3c987c9]
446ab51: be03000000               mov esi, 3
446ab56: 4c89f2                   mov rdx, r14
446ab59: 4889d9                   mov rcx, rbx
446ab5c: e84f2af6ff               call 0x43cd5b0
446ab61: 84c0                     test al, al
446ab63: 0f8541010000             jne 0x446acaa
446ab69: 488d3d1b7836fc           lea rdi, [rip - 0x3c987e5]
446ab70: be02000000               mov esi, 2
446ab75: 4c89f2                   mov rdx, r14
446ab78: 4889d9                   mov rcx, rbx
446ab7b: e8302af6ff               call 0x43cd5b0
446ab80: 84c0                     test al, al
446ab82: 0f8522010000             jne 0x446acaa
446ab88: 488d3dfe7736fc           lea rdi, [rip - 0x3c98802]
446ab8f: be03000000               mov esi, 3
446ab94: 4c89f2                   mov rdx, r14
446ab97: 4889d9                   mov rcx, rbx
446ab9a: e8112af6ff               call 0x43cd5b0
446ab9f: 84c0                     test al, al
446aba1: 0f8503010000             jne 0x446acaa
446aba7: 488d3d8af3fefb           lea rdi, [rip - 0x4010c76]
446abae: be04000000               mov esi, 4
446abb3: 4c89f2                   mov rdx, r14
446abb6: 4889d9                   mov rcx, rbx
446abb9: e8f229f6ff               call 0x43cd5b0
446abbe: 84c0                     test al, al
446abc0: 0f85e4000000             jne 0x446acaa
446abc6: 488d3dc37736fc           lea rdi, [rip - 0x3c9883d]
446abcd: be03000000               mov esi, 3
446abd2: 4c89f2                   mov rdx, r14
446abd5: 4889d9                   mov rcx, rbx
446abd8: e8d329f6ff               call 0x43cd5b0
446abdd: 84c0                     test al, al
446abdf: 0f85c5000000             jne 0x446acaa
446abe5: 488d3da77736fc           lea rdi, [rip - 0x3c98859]
446abec: be03000000               mov esi, 3
446abf1: 4c89f2                   mov rdx, r14
446abf4: 4889d9                   mov rcx, rbx
446abf7: e8b429f6ff               call 0x43cd5b0
446abfc: 84c0                     test al, al
446abfe: 0f85a6000000             jne 0x446acaa
446ac04: 488d3d8b7736fc           lea rdi, [rip - 0x3c98875]
446ac0b: be03000000               mov esi, 3
446ac10: 4c89f2                   mov rdx, r14
446ac13: 4889d9                   mov rcx, rbx
446ac16: e89529f6ff               call 0x43cd5b0
446ac1b: 84c0                     test al, al
446ac1d: 0f8587000000             jne 0x446acaa
446ac23: 488d3d32f5fefb           lea rdi, [rip - 0x4010ace]
446ac2a: be04000000               mov esi, 4
446ac2f: 4c89f2                   mov rdx, r14
446ac32: 4889d9                   mov rcx, rbx
446ac35: e87629f6ff               call 0x43cd5b0
446ac3a: 84c0                     test al, al
446ac3c: 756c                     jne 0x446acaa
446ac3e: 488d3d547736fc           lea rdi, [rip - 0x3c988ac]
446ac45: be03000000               mov esi, 3
446ac4a: 4c89f2                   mov rdx, r14
446ac4d: 4889d9                   mov rcx, rbx
446ac50: e85b29f6ff               call 0x43cd5b0
446ac55: 84c0                     test al, al
446ac57: 7551                     jne 0x446acaa
446ac59: 488d3d686a36fc           lea rdi, [rip - 0x3c99598]
446ac60: be03000000               mov esi, 3
446ac65: 4c89f2                   mov rdx, r14
446ac68: 4889d9                   mov rcx, rbx
446ac6b: e84029f6ff               call 0x43cd5b0
446ac70: 84c0                     test al, al
446ac72: 7536                     jne 0x446acaa
446ac74: 488d3d217736fc           lea rdi, [rip - 0x3c988df]
446ac7b: be03000000               mov esi, 3
446ac80: 4c89f2                   mov rdx, r14
446ac83: 4889d9                   mov rcx, rbx
446ac86: e82529f6ff               call 0x43cd5b0
446ac8b: 84c0                     test al, al
446ac8d: 751b                     jne 0x446acaa
446ac8f: 488d3d097736fc           lea rdi, [rip - 0x3c988f7]
446ac96: be03000000               mov esi, 3
446ac9b: 4c89f2                   mov rdx, r14
446ac9e: 4889d9                   mov rcx, rbx
446aca1: e80a29f6ff               call 0x43cd5b0
446aca6: 84c0                     test al, al
446aca8: 740a                     je 0x446acb4
446acaa: b001                     mov al, 1
446acac: 4883c408                 add rsp, 8
446acb0: 5b                       pop rbx
446acb1: 415e                     pop r14
446acb3: c3                       ret
446acb4: 488d3de77636fc           lea rdi, [rip - 0x3c98919]
446acbb: be03000000               mov esi, 3
446acc0: 4c89f2                   mov rdx, r14
446acc3: 4889d9                   mov rcx, rbx
446acc6: e8e528f6ff               call 0x43cd5b0
446accb: 84c0                     test al, al
446accd: b001                     mov al, 1
446accf: 75db                     jne 0x446acac
446acd1: 4c01f3                   add rbx, r14
446acd4: eb0d                     jmp 0x446ace3
446acd6: 49ffc6                   inc r14
446acd9: 83c185                   add ecx, -0x7b
446acdc: b002                     mov al, 2
446acde: 83f9e5                   cmp ecx, -0x1b
446ace1: 76c9                     jbe 0x446acac
446ace3: b003                     mov al, 3
446ace5: 4939de                   cmp r14, rbx
446ace8: 74c2                     je 0x446acac
446acea: 410fb60e                 movzx ecx, byte ptr [r14]
446acee: 84c9                     test cl, cl
446acf0: 79e4                     jns 0x446acd6
446acf2: 89ca                     mov edx, ecx
446acf4: 83e21f                   and edx, 0x1f
446acf7: 410fb67e01               movzx edi, byte ptr [r14 + 1]
446acfc: 83e73f                   and edi, 0x3f
446acff: 80f9df                   cmp cl, 0xdf
446ad02: 7639                     jbe 0x446ad3d
446ad04: 410fb67602               movzx esi, byte ptr [r14 + 2]
446ad09: c1e706                   shl edi, 6
446ad0c: 83e63f                   and esi, 0x3f
446ad0f: 09fe                     or esi, edi
446ad11: 80f9f0                   cmp cl, 0xf0
446ad14: 7234                     jb 0x446ad4a
446ad16: 410fb64e03               movzx ecx, byte ptr [r14 + 3]
446ad1b: 83e207                   and edx, 7
446ad1e: c1e212                   shl edx, 0x12
446ad21: c1e606                   shl esi, 6
446ad24: 83e13f                   and ecx, 0x3f
446ad27: 09f1                     or ecx, esi
446ad29: 09d1                     or ecx, edx
446ad2b: 81f900001100             cmp ecx, 0x110000
446ad31: 0f8475ffffff             je 0x446acac
446ad37: 4983c604                 add r14, 4
446ad3b: eb9c                     jmp 0x446acd9
446ad3d: 4983c602                 add r14, 2
446ad41: c1e206                   shl edx, 6
446ad44: 09fa                     or edx, edi
446ad46: 89d1                     mov ecx, edx
446ad48: eb8f                     jmp 0x446acd9
446ad4a: 4983c603                 add r14, 3
446ad4e: c1e20c                   shl edx, 0xc
446ad51: 09d6                     or esi, edx
446ad53: 89f1                     mov ecx, esi
446ad55: eb82                     jmp 0x446acd9
