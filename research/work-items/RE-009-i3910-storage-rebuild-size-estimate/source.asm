0: 4531c0 xor r8d, r8d
3: 80bf8000000000 cmp byte ptr [rdi + 0x80], 0
a: 7463 je 0x6f
c: f20f104770 movsd xmm0, qword ptr [rdi + 0x70]
11: 660f57c9 xorpd xmm1, xmm1
15: 660f2ec1 ucomisd xmm0, xmm1
19: 7654 jbe 0x6f
1b: f20f104778 movsd xmm0, qword ptr [rdi + 0x78]
20: f20f100d00000000 movsd xmm1, qword ptr [rip]
28: 660f28d0 movapd xmm2, xmm0
2c: f20f5fd1 maxsd xmm2, xmm1
30: f20f5d1500000000 minsd xmm2, qword ptr [rip]
38: f20f2cc2 cvttsd2si eax, xmm2
3c: 4531c0 xor r8d, r8d
3f: 660f2ec0 ucomisd xmm0, xmm0
43: 440f4bc0 cmovnp r8d, eax
47: 4181e0feff0000 and r8d, 0xfffe
4e: 4183c003 add r8d, 3
52: f20f101500000000 movsd xmm2, qword ptr [rip]
5a: 660f2ed0 ucomisd xmm2, xmm0
5e: b803000000 mov eax, 3
63: 4c0f46c0 cmovbe r8, rax
67: 660f2ec1 ucomisd xmm0, xmm1
6b: 4c0f42c0 cmovb r8, rax
6f: 8b4748 mov eax, dword ptr [rdi + 0x48]
72: 4531db xor r11d, r11d
75: 3b07 cmp eax, dword ptr [rdi]
77: 410f9dc3 setge r11b
7b: 0f9cc0 setl al
7e: 440fb64f05 movzx r9d, byte ptr [rdi + 5]
83: 4584c9 test r9b, r9b
86: 0f95c1 setne cl
89: 20c1 and cl, al
8b: 488b5208 mov rdx, qword ptr [rdx + 8]
8f: 4989d2 mov r10, rdx
92: 49d3ea shr r10, cl
95: 488b7f40 mov rdi, qword ptr [rdi + 0x40]
99: 488b7608 mov rsi, qword ptr [rsi + 8]
9d: 4a8d049d04000000 lea rax, [r11*4 + 4]
a5: 41bb01000000 mov r11d, 1
ab: 4881fe80000000 cmp rsi, 0x80
b2: 7232 jb 0xe6
b4: 4156 push r14
b6: 53 push rbx
b7: 41bb01000000 mov r11d, 1
bd: 4989f6 mov r14, rsi
c0: 4889f3 mov rbx, rsi
c3: 666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
d0: 48c1eb07 shr rbx, 7
d4: 49ffc3 inc r11
d7: 4981feff3f0000 cmp r14, 0x3fff
de: 4989de mov r14, rbx
e1: 77ed ja 0xd0
e3: 5b pop rbx
e4: 415e pop r14
e6: 4c01c0 add rax, r8
e9: 4801f8 add rax, rdi
ec: 4801f0 add rax, rsi
ef: 4c01d0 add rax, r10
f2: 4c01d8 add rax, r11
f5: 84c9 test cl, cl
f7: 7417 je 0x110
f9: 4881fe80000000 cmp rsi, 0x80
100: 0f92c1 setb cl
103: 4180f901 cmp r9b, 1
107: 400f94c6 sete sil
10b: 4008ce or sil, cl
10e: 7536 jne 0x146
110: b901000000 mov ecx, 1
115: 4881fa80000000 cmp rdx, 0x80
11c: 7225 jb 0x143
11e: 4889d6 mov rsi, rdx
121: 6666666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
130: 48c1ee07 shr rsi, 7
134: 48ffc1 inc rcx
137: 4881faff3f0000 cmp rdx, 0x3fff
13e: 4889f2 mov rdx, rsi
141: 77ed ja 0x130
143: 4801c8 add rax, rcx
146: c3 ret
