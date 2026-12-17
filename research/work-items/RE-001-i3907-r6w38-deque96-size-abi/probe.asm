0: 4889f8                 mov rax, rdi
3: 4c8b4618               mov r8, qword ptr [rsi + 0x18]
7: 4d85c0                 test r8, r8
a: 742b                   je 0x37
c: 488b16                 mov rdx, qword ptr [rsi]
f: 488b4e10               mov rcx, qword ptr [rsi + 0x10]
13: 31ff                   xor edi, edi
15: 4839d1                 cmp rcx, rdx
18: 480f43fa               cmovae rdi, rdx
1c: 4829f9                 sub rcx, rdi
1f: 4989d1                 mov r9, rdx
22: 4929c9                 sub r9, rcx
25: 4c89c7                 mov rdi, r8
28: 4c29cf                 sub rdi, r9
2b: 7710                   ja 0x3d
2d: 4901c8                 add r8, rcx
30: 31ff                   xor edi, edi
32: 4c89c2                 mov rdx, r8
35: eb06                   jmp 0x3d
37: 31c9                   xor ecx, ecx
39: 31d2                   xor edx, edx
3b: 31ff                   xor edi, edi
3d: 488b7608               mov rsi, qword ptr [rsi + 8]
41: 4c8d0449               lea r8, [rcx + rcx*2]
45: 49c1e005               shl r8, 5
49: 4901f0                 add r8, rsi
4c: 4829ca                 sub rdx, rcx
4f: 4c8900                 mov qword ptr [rax], r8
52: 48895008               mov qword ptr [rax + 8], rdx
56: 48897010               mov qword ptr [rax + 0x10], rsi
5a: 48897818               mov qword ptr [rax + 0x18], rdi
5e: c3                     ret
