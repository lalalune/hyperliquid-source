6129b10: f30f1efa endbr64
6129b14: 4531c0 xor r8d, r8d
6129b17: 80bf8000000000 cmp byte ptr [rdi + 0x80], 0
6129b1e: 488b4740 mov rax, qword ptr [rdi + 0x40]
6129b22: 7421 je 0x6129b45
6129b24: f20f104f70 movsd xmm1, qword ptr [rdi + 0x70]
6129b29: 660fefc0 pxor xmm0, xmm0
6129b2d: 660f2fc8 comisd xmm1, xmm0
6129b31: 7612 jbe 0x6129b45
6129b33: f2440f2c4778 cvttsd2si r8d, qword ptr [rdi + 0x78]
6129b39: 4183c801 or r8d, 1
6129b3d: 450fb7c0 movzx r8d, r8w
6129b41: 4983c002 add r8, 2
6129b45: 488b4e08 mov rcx, qword ptr [rsi + 8]
6129b49: 0fb67705 movzx esi, byte ptr [rdi + 5]
6129b4d: 488b5208 mov rdx, qword ptr [rdx + 8]
6129b51: 4801c8 add rax, rcx
6129b54: 4c01c0 add rax, r8
6129b57: 448b4748 mov r8d, dword ptr [rdi + 0x48]
6129b5b: 8b3f mov edi, dword ptr [rdi]
6129b5d: 4084f6 test sil, sil
6129b60: 7466 je 0x6129bc8
6129b62: 4139f8 cmp r8d, edi
6129b65: 0f8c7d000000 jl 0x6129be8
6129b6b: 4801d0 add rax, rdx
6129b6e: 4c8d4808 lea r9, [rax + 8]
6129b72: 4883f97f cmp rcx, 0x7f
6129b76: 0f8684000000 jbe 0x6129c00
6129b7c: b801000000 mov eax, 1
6129b81: 0f1f8000000000 nop dword ptr [rax]
6129b88: 48c1e907 shr rcx, 7
6129b8c: 83c001 add eax, 1
6129b8f: 4883f97f cmp rcx, 0x7f
6129b93: 77f3 ja 0x6129b88
6129b95: 4898 cdqe
6129b97: 4c01c8 add rax, r9
6129b9a: 4080fe01 cmp sil, 1
6129b9e: 7505 jne 0x6129ba5
6129ba0: 4139f8 cmp r8d, edi
6129ba3: 7c3b jl 0x6129be0
6129ba5: 4883fa7f cmp rdx, 0x7f
6129ba9: 765b jbe 0x6129c06
6129bab: b901000000 mov ecx, 1
6129bb0: 48c1ea07 shr rdx, 7
6129bb4: 83c101 add ecx, 1
6129bb7: 4883fa7f cmp rdx, 0x7f
6129bbb: 77f3 ja 0x6129bb0
6129bbd: 4863c9 movsxd rcx, ecx
6129bc0: 4801c8 add rax, rcx
6129bc3: c3 ret
6129bc4: 0f1f4000 nop dword ptr [rax]
6129bc8: 4801d0 add rax, rdx
6129bcb: 4139f8 cmp r8d, edi
6129bce: 7d9e jge 0x6129b6e
6129bd0: 4c8d4804 lea r9, [rax + 4]
6129bd4: 4883c005 add rax, 5
6129bd8: 4883f97f cmp rcx, 0x7f
6129bdc: 779e ja 0x6129b7c
6129bde: ebc5 jmp 0x6129ba5
6129be0: c3 ret
6129be1: 0f1f8000000000 nop dword ptr [rax]
6129be8: 4989d1 mov r9, rdx
6129beb: 49d1e9 shr r9, 1
6129bee: 4c01c8 add rax, r9
6129bf1: 4c8d4804 lea r9, [rax + 4]
6129bf5: 4883f97f cmp rcx, 0x7f
6129bf9: 7781 ja 0x6129b7c
6129bfb: 4883c005 add rax, 5
6129bff: c3 ret
6129c00: 4883c009 add rax, 9
6129c04: eb9f jmp 0x6129ba5
6129c06: b901000000 mov ecx, 1
6129c0b: ebb3 jmp 0x6129bc0
