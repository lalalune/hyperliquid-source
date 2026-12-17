61bd990: f30f1efa endbr64 
61bd994: 488b4e08 mov rcx, qword ptr [rsi + 8]
61bd998: 4889f7 mov rdi, rsi
61bd99b: 4885c9 test rcx, rcx
61bd99e: 7438 je 0x61bd9d8
61bd9a0: 488b36 mov rsi, qword ptr [rsi]
61bd9a3: 4801f1 add rcx, rsi
61bd9a6: 4889f0 mov rax, rsi
61bd9a9: eb0e jmp 0x61bd9b9
61bd9ab: 0f1f440000 nop dword ptr [rax + rax]
61bd9b0: 4883c001 add rax, 1
61bd9b4: 4839c8 cmp rax, rcx
61bd9b7: 741f je 0x61bd9d8
61bd9b9: 0fb610 movzx edx, byte ptr [rax]
61bd9bc: 80faff cmp dl, 0xff
61bd9bf: 74ef je 0x61bd9b0
61bd9c1: 83c201 add edx, 1
61bd9c4: 8810 mov byte ptr [rax], dl
61bd9c6: 4829f0 sub rax, rsi
61bd9c9: 31d2 xor edx, edx
61bd9cb: 488d7001 lea rsi, [rax + 1]
61bd9cf: e91c362300 jmp 0x63f0ff0
61bd9d4: 0f1f4000 nop dword ptr [rax]
61bd9d8: c3 ret 
61bd9e0: f30f1efa endbr64 
61bd9e4: 4c8b4a08 mov r9, qword ptr [rdx + 8]
61bd9e8: 4c8b4608 mov r8, qword ptr [rsi + 8]
61bd9ec: 4889f7 mov rdi, rsi
61bd9ef: 4d39c1 cmp r9, r8
61bd9f2: 4c89c6 mov rsi, r8
61bd9f5: 490f46f1 cmovbe rsi, r9
61bd9f9: 4885f6 test rsi, rsi
61bd9fc: 0f8486000000 je 0x61bda88
61bda02: 488b0f mov rcx, qword ptr [rdi]
61bda05: 488b12 mov rdx, qword ptr [rdx]
61bda08: 31c0 xor eax, eax
61bda0a: eb11 jmp 0x61bda1d
61bda0c: 0f1f4000 nop dword ptr [rax]
61bda10: 4883c001 add rax, 1
61bda14: 4839c6 cmp rsi, rax
61bda17: 0f8483000000 je 0x61bdaa0
61bda1d: 440fb61c02 movzx r11d, byte ptr [rdx + rax]
61bda22: 44381c01 cmp byte ptr [rcx + rax], r11b
61bda26: 74e8 je 0x61bda10
61bda28: 4839f0 cmp rax, rsi
61bda2b: 735b jae 0x61bda88
61bda2d: 4c8d1c01 lea r11, [rcx + rax]
61bda31: 0fb61402 movzx edx, byte ptr [rdx + rax]
61bda35: 450fb613 movzx r10d, byte ptr [r11]
61bda39: 4138d2 cmp r10b, dl
61bda3c: 734a jae 0x61bda88
61bda3e: 4983e901 sub r9, 1
61bda42: 488d7001 lea rsi, [rax + 1]
61bda46: 4c39c8 cmp rax, r9
61bda49: 7245 jb 0x61bda90
61bda4b: 410fb6c2 movzx eax, r10b
61bda4f: 83c001 add eax, 1
61bda52: 39d0 cmp eax, edx
61bda54: 7c3a jl 0x61bda90
61bda56: 4c39c6 cmp rsi, r8
61bda59: 720a jb 0x61bda65
61bda5b: c3 ret 
61bda5c: 0f1f4000 nop dword ptr [rax]
61bda60: 4c39c6 cmp rsi, r8
61bda63: 7323 jae 0x61bda88
61bda65: 0fb60431 movzx eax, byte ptr [rcx + rsi]
61bda69: 4889f2 mov rdx, rsi
61bda6c: 4883c601 add rsi, 1
61bda70: 3cff cmp al, 0xff
61bda72: 74ec je 0x61bda60
61bda74: 83c001 add eax, 1
61bda77: 880411 mov byte ptr [rcx + rdx], al
61bda7a: 31d2 xor edx, edx
61bda7c: e96f352300 jmp 0x63f0ff0
61bda81: 0f1f8000000000 nop dword ptr [rax]
61bda88: c3 ret 
61bda89: 0f1f8000000000 nop dword ptr [rax]
61bda90: 4183c201 add r10d, 1
61bda94: 31d2 xor edx, edx
61bda96: 458813 mov byte ptr [r11], r10b
61bda99: e952352300 jmp 0x63f0ff0
61bda9e: 6690 nop 
61bdaa0: c3 ret 
61bdab0: f30f1efa endbr64 
61bdab4: 488b4a08 mov rcx, qword ptr [rdx + 8]
61bdab8: 4889f7 mov rdi, rsi
61bdabb: 488b7608 mov rsi, qword ptr [rsi + 8]
61bdabf: 4839ce cmp rsi, rcx
61bdac2: 480f46ce cmovbe rcx, rsi
61bdac6: 4885c9 test rcx, rcx
61bdac9: 7435 je 0x61bdb00
61bdacb: 4c8b0f mov r9, qword ptr [rdi]
61bdace: 4c8b02 mov r8, qword ptr [rdx]
61bdad1: 31c0 xor eax, eax
61bdad3: eb0c jmp 0x61bdae1
61bdad5: 0f1f00 nop dword ptr [rax]
61bdad8: 4883c001 add rax, 1
61bdadc: 4839c1 cmp rcx, rax
61bdadf: 7427 je 0x61bdb08
61bdae1: 410fb61401 movzx edx, byte ptr [r9 + rax]
61bdae6: 413a1400 cmp dl, byte ptr [r8 + rax]
61bdaea: 74ec je 0x61bdad8
61bdaec: 4839c8 cmp rax, rcx
61bdaef: 740f je 0x61bdb00
61bdaf1: 41381400 cmp byte ptr [r8 + rax], dl
61bdaf5: 7309 jae 0x61bdb00
61bdaf7: 4883ee01 sub rsi, 1
61bdafb: 4839f0 cmp rax, rsi
61bdafe: 7210 jb 0x61bdb10
61bdb00: c3 ret 
61bdb01: 0f1f8000000000 nop dword ptr [rax]
61bdb08: c3 ret 
61bdb09: 0f1f8000000000 nop dword ptr [rax]
61bdb10: 488d7001 lea rsi, [rax + 1]
61bdb14: 31d2 xor edx, edx
61bdb16: e9d5342300 jmp 0x63f0ff0
