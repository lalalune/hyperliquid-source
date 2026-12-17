0: 69c693a7a4c6 imul eax, esi, 0xc6a4a793
6: 31d0 xor eax, edx
8: 89f2 mov edx, esi
a: 83e203 and edx, 3
d: 48b9fcffffffffffff7f movabs rcx, 0x7ffffffffffffffc
17: 4821f1 and rcx, rsi
1a: 0f84be000000 je 0xde
20: 4c8d49fc lea r9, [rcx - 4]
24: 4489ce mov esi, r9d
27: f7d6 not esi
29: 40f6c60c test sil, 0xc
2d: 7508 jne 0x37
2f: 4889fe mov rsi, rdi
32: 4989c8 mov r8, rcx
35: eb38 jmp 0x6f
37: 4589ca mov r10d, r9d
3a: 41c1ea02 shr r10d, 2
3e: 41ffc2 inc r10d
41: 4183e203 and r10d, 3
45: 4889fe mov rsi, rdi
48: 4989c8 mov r8, rcx
4b: 0f1f440000 nop dword ptr [rax + rax]
50: 4983c0fc add r8, -4
54: 0306 add eax, dword ptr [rsi]
56: 4883c604 add rsi, 4
5a: 4469d893a7a4c6 imul r11d, eax, 0xc6a4a793
61: 4489d8 mov eax, r11d
64: c1e810 shr eax, 0x10
67: 4431d8 xor eax, r11d
6a: 49ffca dec r10
6d: 75e1 jne 0x50
6f: 4983f90c cmp r9, 0xc
73: 7269 jb 0xde
75: 4531c9 xor r9d, r9d
78: 0f1f840000000000 nop dword ptr [rax + rax]
80: 4203040e add eax, dword ptr [rsi + r9]
84: 69c093a7a4c6 imul eax, eax, 0xc6a4a793
8a: 4189c2 mov r10d, eax
8d: 41c1ea10 shr r10d, 0x10
91: 4131c2 xor r10d, eax
94: 4603540e04 add r10d, dword ptr [rsi + r9 + 4]
99: 4169c293a7a4c6 imul eax, r10d, 0xc6a4a793
a0: 4189c2 mov r10d, eax
a3: 41c1ea10 shr r10d, 0x10
a7: 4131c2 xor r10d, eax
aa: 4603540e08 add r10d, dword ptr [rsi + r9 + 8]
af: 4169c293a7a4c6 imul eax, r10d, 0xc6a4a793
b6: 4189c2 mov r10d, eax
b9: 41c1ea10 shr r10d, 0x10
bd: 4131c2 xor r10d, eax
c0: 4603540e0c add r10d, dword ptr [rsi + r9 + 0xc]
c5: 4569d293a7a4c6 imul r10d, r10d, 0xc6a4a793
cc: 4489d0 mov eax, r10d
cf: c1e810 shr eax, 0x10
d2: 4431d0 xor eax, r10d
d5: 4983c110 add r9, 0x10
d9: 4d39c8 cmp r8, r9
dc: 75a2 jne 0x80
de: 4885d2 test rdx, rdx
e1: 7431 je 0x114
e3: 0fbe340f movsx esi, byte ptr [rdi + rcx]
e7: 01f0 add eax, esi
e9: 83fa01 cmp edx, 1
ec: 7419 je 0x107
ee: 0fbe740f01 movsx esi, byte ptr [rdi + rcx + 1]
f3: c1e608 shl esi, 8
f6: 01f0 add eax, esi
f8: 83fa02 cmp edx, 2
fb: 740a je 0x107
fd: 0fbe4c0f02 movsx ecx, byte ptr [rdi + rcx + 2]
102: c1e110 shl ecx, 0x10
105: 01c8 add eax, ecx
107: 69c893a7a4c6 imul ecx, eax, 0xc6a4a793
10d: 89c8 mov eax, ecx
10f: c1e818 shr eax, 0x18
112: 31c8 xor eax, ecx
114: c3 ret
