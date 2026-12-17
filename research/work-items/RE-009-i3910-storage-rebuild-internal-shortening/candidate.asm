internal_separator
0: 55 push rbp
1: 4157 push r15
3: 4156 push r14
5: 4155 push r13
7: 4154 push r12
9: 53 push rbx
a: 4883ec38 sub rsp, 0x38
e: 4c8b7a10 mov r15, qword ptr [rdx + 0x10]
12: b002 mov al, 2
14: 4983ff08 cmp r15, 8
18: 0f82d3000000 jb 0xf1
1e: 4983f808 cmp r8, 8
22: 0f82c9000000 jb 0xf1
28: 4989f6 mov r14, rsi
2b: 4889542418 mov qword ptr [rsp + 0x18], rdx
30: 488b5a08 mov rbx, qword ptr [rdx + 8]
34: 4983c7f8 add r15, -8
38: 744e je 0x88
3a: 4989cc mov r12, rcx
3d: 4c89c5 mov rbp, r8
40: 4989fd mov r13, rdi
43: ff1500000000 call qword ptr [rip]
49: be01000000 mov esi, 1
4e: 4c89ff mov rdi, r15
51: ff1500000000 call qword ptr [rip]
57: 4885c0 test rax, rax
5a: 0f841f010000 je 0x17f
60: 4c893c24 mov qword ptr [rsp], r15
64: 4889442408 mov qword ptr [rsp + 8], rax
69: 4889c7 mov rdi, rax
6c: 4889de mov rsi, rbx
6f: 4c89fa mov rdx, r15
72: ff1500000000 call qword ptr [rip]
78: 4c897c2410 mov qword ptr [rsp + 0x10], r15
7d: 4c89ef mov rdi, r13
80: 4989e8 mov r8, rbp
83: 4c89e1 mov rcx, r12
86: eb1a jmp 0xa2
88: 48c7042400000000 mov qword ptr [rsp], 0
90: 48c744240801000000 mov qword ptr [rsp + 8], 1
99: 48c744241000000000 mov qword ptr [rsp + 0x10], 0
a2: 4983c0f8 add r8, -8
a6: 4889e6 mov rsi, rsp
a9: 4989fc mov r12, rdi
ac: 4889ca mov rdx, rcx
af: 4c89c1 mov rcx, r8
b2: 41ff5618 call qword ptr [r14 + 0x18]
b6: 4c8b442410 mov r8, qword ptr [rsp + 0x10]
bb: 4d39f8 cmp r8, r15
be: 7716 ja 0xd6
c0: 488b4c2408 mov rcx, qword ptr [rsp + 8]
c5: 4c89e7 mov rdi, r12
c8: 4889de mov rsi, rbx
cb: 4c89fa mov rdx, r15
ce: 41ff5628 call qword ptr [r14 + 0x28]
d2: 85c0 test eax, eax
d4: 782a js 0x100
d6: 488b3424 mov rsi, qword ptr [rsp]
da: 4885f6 test rsi, rsi
dd: 7410 je 0xef
df: 488b7c2408 mov rdi, qword ptr [rsp + 8]
e4: ba01000000 mov edx, 1
e9: ff1500000000 call qword ptr [rip]
ef: 31c0 xor eax, eax
f1: 4883c438 add rsp, 0x38
f5: 5b pop rbx
f6: 415c pop r12
f8: 415d pop r13
fa: 415e pop r14
fc: 415f pop r15
fe: 5d pop rbp
ff: c3 ret 
100: 488b0424 mov rax, qword ptr [rsp]
104: 488b742410 mov rsi, qword ptr [rsp + 0x10]
109: 4829f0 sub rax, rsi
10c: 4883f807 cmp rax, 7
110: 488b442418 mov rax, qword ptr [rsp + 0x18]
115: 7654 jbe 0x16b
117: 488b4c2408 mov rcx, qword ptr [rsp + 8]
11c: 48c7043116ffffff mov qword ptr [rcx + rsi], 0xffffffffffffff16
124: 4883c608 add rsi, 8
128: 4889742410 mov qword ptr [rsp + 0x10], rsi
12d: 4889742430 mov qword ptr [rsp + 0x30], rsi
132: 0f100424 movups xmm0, xmmword ptr [rsp]
136: 0f29442420 movaps xmmword ptr [rsp + 0x20], xmm0
13b: 488b30 mov rsi, qword ptr [rax]
13e: 4885f6 test rsi, rsi
141: 7413 je 0x156
143: ba01000000 mov edx, 1
148: 4889df mov rdi, rbx
14b: ff1500000000 call qword ptr [rip]
151: 488b442418 mov rax, qword ptr [rsp + 0x18]
156: 488b4c2430 mov rcx, qword ptr [rsp + 0x30]
15b: 48894810 mov qword ptr [rax + 0x10], rcx
15f: 0f28442420 movaps xmm0, xmmword ptr [rsp + 0x20]
164: 0f1100 movups xmmword ptr [rax], xmm0
167: b001 mov al, 1
169: eb86 jmp 0xf1
16b: 4889e7 mov rdi, rsp
16e: e800000000 call 0x173
173: 488b442418 mov rax, qword ptr [rsp + 0x18]
178: 488b742410 mov rsi, qword ptr [rsp + 0x10]
17d: eb98 jmp 0x117
17f: bf01000000 mov edi, 1
184: 4c89fe mov rsi, r15
187: ff1500000000 call qword ptr [rip]
internal_successor
0: 4157 push r15
2: 4156 push r14
4: 4155 push r13
6: 4154 push r12
8: 53 push rbx
9: 4883ec40 sub rsp, 0x40
d: 4c8b7a10 mov r15, qword ptr [rdx + 0x10]
11: b002 mov al, 2
13: 4983ff08 cmp r15, 8
17: 0f82b3000000 jb 0xd0
1d: 4989f6 mov r14, rsi
20: 4989fc mov r12, rdi
23: 4989d5 mov r13, rdx
26: 488b5a08 mov rbx, qword ptr [rdx + 8]
2a: 4983c7f8 add r15, -8
2e: 743d je 0x6d
30: ff1500000000 call qword ptr [rip]
36: be01000000 mov esi, 1
3b: 4c89ff mov rdi, r15
3e: ff1500000000 call qword ptr [rip]
44: 4885c0 test rax, rax
47: 0f840e010000 je 0x15b
4d: 4c897c2408 mov qword ptr [rsp + 8], r15
52: 4889442410 mov qword ptr [rsp + 0x10], rax
57: 4889c7 mov rdi, rax
5a: 4889de mov rsi, rbx
5d: 4c89fa mov rdx, r15
60: ff1500000000 call qword ptr [rip]
66: 4c897c2418 mov qword ptr [rsp + 0x18], r15
6b: eb1b jmp 0x88
6d: 48c744240800000000 mov qword ptr [rsp + 8], 0
76: 48c744241001000000 mov qword ptr [rsp + 0x10], 1
7f: 48c744241800000000 mov qword ptr [rsp + 0x18], 0
88: 488d742408 lea rsi, [rsp + 8]
8d: 4c89e7 mov rdi, r12
90: 41ff5620 call qword ptr [r14 + 0x20]
94: 4c8b442418 mov r8, qword ptr [rsp + 0x18]
99: 4d39f8 cmp r8, r15
9c: 7716 ja 0xb4
9e: 488b4c2410 mov rcx, qword ptr [rsp + 0x10]
a3: 4c89e7 mov rdi, r12
a6: 4889de mov rsi, rbx
a9: 4c89fa mov rdx, r15
ac: 41ff5628 call qword ptr [r14 + 0x28]
b0: 85c0 test eax, eax
b2: 782a js 0xde
b4: 488b742408 mov rsi, qword ptr [rsp + 8]
b9: 4885f6 test rsi, rsi
bc: 7410 je 0xce
be: 488b7c2410 mov rdi, qword ptr [rsp + 0x10]
c3: ba01000000 mov edx, 1
c8: ff1500000000 call qword ptr [rip]
ce: 31c0 xor eax, eax
d0: 4883c440 add rsp, 0x40
d4: 5b pop rbx
d5: 415c pop r12
d7: 415d pop r13
d9: 415e pop r14
db: 415f pop r15
dd: c3 ret 
de: 488b442408 mov rax, qword ptr [rsp + 8]
e3: 488b742418 mov rsi, qword ptr [rsp + 0x18]
e8: 4829f0 sub rax, rsi
eb: 4883f807 cmp rax, 7
ef: 7656 jbe 0x147
f1: 4c89e8 mov rax, r13
f4: 488b4c2410 mov rcx, qword ptr [rsp + 0x10]
f9: 48c7043116ffffff mov qword ptr [rcx + rsi], 0xffffffffffffff16
101: 4883c608 add rsi, 8
105: 4889742418 mov qword ptr [rsp + 0x18], rsi
10a: 4889742430 mov qword ptr [rsp + 0x30], rsi
10f: 0f10442408 movups xmm0, xmmword ptr [rsp + 8]
114: 0f29442420 movaps xmmword ptr [rsp + 0x20], xmm0
119: 488b30 mov rsi, qword ptr [rax]
11c: 4885f6 test rsi, rsi
11f: 7411 je 0x132
121: ba01000000 mov edx, 1
126: 4889df mov rdi, rbx
129: ff1500000000 call qword ptr [rip]
12f: 4c89e8 mov rax, r13
132: 488b4c2430 mov rcx, qword ptr [rsp + 0x30]
137: 48894810 mov qword ptr [rax + 0x10], rcx
13b: 0f28442420 movaps xmm0, xmmword ptr [rsp + 0x20]
140: 0f1100 movups xmmword ptr [rax], xmm0
143: b001 mov al, 1
145: eb89 jmp 0xd0
147: 488d7c2408 lea rdi, [rsp + 8]
14c: e800000000 call 0x151
151: 4c89e8 mov rax, r13
154: 488b742418 mov rsi, qword ptr [rsp + 0x18]
159: eb99 jmp 0xf4
15b: bf01000000 mov edi, 1
160: 4c89fe mov rsi, r15
163: ff1500000000 call qword ptr [rip]
