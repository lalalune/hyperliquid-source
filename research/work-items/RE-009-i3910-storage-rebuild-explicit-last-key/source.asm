0: 55 push rbp
1: 4157 push r15
3: 4156 push r14
5: 4155 push r13
7: 4154 push r12
9: 53 push rbx
a: 4883ec68 sub rsp, 0x68
e: 80bf9200000000 cmp byte ptr [rdi + 0x92], 0
15: 0f95c0 setne al
18: f20f108780000000 movsd xmm0, qword ptr [rdi + 0x80]
20: 660f57c9 xorpd xmm1, xmm1
24: 660f2ec1 ucomisd xmm0, xmm1
28: 400f97c5 seta bpl
2c: 4020c5 and bpl, al
2f: 4883fa08 cmp rdx, 8
33: 0f92c0 setb al
36: 4084e8 test al, bpl
39: 7407 je 0x42
3b: 31c0 xor eax, eax
3d: e9b9030000 jmp 0x3fb
42: 4889d3 mov rbx, rdx
45: 4989fe mov r14, rdi
48: 4c8b7f10 mov r15, qword ptr [rdi + 0x10]
4c: 8b878c000000 mov eax, dword ptr [rdi + 0x8c]
52: 3b8788000000 cmp eax, dword ptr [rdi + 0x88]
58: 4c89442440 mov qword ptr [rsp + 0x40], r8
5d: 4889742438 mov qword ptr [rsp + 0x38], rsi
62: 48894c2460 mov qword ptr [rsp + 0x60], rcx
67: 7d61 jge 0xca
69: 4180be9000000000 cmp byte ptr [r14 + 0x90], 0
71: 0f848b000000 je 0x102
77: 488bbc24a0000000 mov rdi, qword ptr [rsp + 0xa0]
7f: 4839fb cmp rbx, rdi
82: 4889f8 mov rax, rdi
85: 480f42c3 cmovb rax, rbx
89: 4939c7 cmp r15, rax
8c: 490f42c7 cmovb rax, r15
90: 4531ed xor r13d, r13d
93: 4885c0 test rax, rax
96: 746d je 0x105
98: 0f1f840000000000 nop dword ptr [rax + rax]
a0: 4c39ef cmp rdi, r13
a3: 0f84f6050000 je 0x69f
a9: 4c39eb cmp rbx, r13
ac: 0f84fd050000 je 0x6af
b2: 430fb60c29 movzx ecx, byte ptr [r9 + r13]
b7: 423a0c2e cmp cl, byte ptr [rsi + r13]
bb: 7548 jne 0x105
bd: 49ffc5 inc r13
c0: 4c39e8 cmp rax, r13
c3: 75db jne 0xa0
c5: 4989c5 mov r13, rax
c8: eb3b jmp 0x105
ca: 4989dc mov r12, rbx
cd: 498b5e28 mov rbx, qword ptr [r14 + 0x28]
d1: 493b5e18 cmp rbx, qword ptr [r14 + 0x18]
d5: 0f84d9030000 je 0x4b4
db: 498b4620 mov rax, qword ptr [r14 + 0x20]
df: 44893c98 mov dword ptr [rax + rbx*4], r15d
e3: 48ffc3 inc rbx
e6: 49895e28 mov qword ptr [r14 + 0x28], rbx
ea: 4983467804 add qword ptr [r14 + 0x78], 4
ef: 41c7868c00000000000000 mov dword ptr [r14 + 0x8c], 0
fa: 4531ed xor r13d, r13d
fd: 4c89e3 mov rbx, r12
100: eb03 jmp 0x105
102: 4531ed xor r13d, r13d
105: ff1500000000 call qword ptr [rip]
10b: bf0f000000 mov edi, 0xf
110: be01000000 mov esi, 1
115: ff1500000000 call qword ptr [rip]
11b: 4885c0 test rax, rax
11e: 0f84eb040000 je 0x60f
124: 40886c240f mov byte ptr [rsp + 0xf], bpl
129: 4c897c2458 mov qword ptr [rsp + 0x58], r15
12e: 48c74424100f000000 mov qword ptr [rsp + 0x10], 0xf
137: 4889442418 mov qword ptr [rsp + 0x18], rax
13c: 48c744242000000000 mov qword ptr [rsp + 0x20], 0
145: 4181fd80000000 cmp r13d, 0x80
14c: 4c89742430 mov qword ptr [rsp + 0x30], r14
151: 48895c2428 mov qword ptr [rsp + 0x28], rbx
156: 724d jb 0x1a5
158: 31ed xor ebp, ebp
15a: 4c8d742410 lea r14, [rsp + 0x10]
15f: 4c8b3d00000000 mov r15, qword ptr [rip]
166: 4489eb mov ebx, r13d
169: eb2b jmp 0x196
16b: 0f1f440000 nop dword ptr [rax + rax]
170: 89d8 mov eax, ebx
172: 0c80 or al, 0x80
174: 488b4c2418 mov rcx, qword ptr [rsp + 0x18]
179: 880429 mov byte ptr [rcx + rbp], al
17c: 48ffc5 inc rbp
17f: 48896c2420 mov qword ptr [rsp + 0x20], rbp
184: 4189dc mov r12d, ebx
187: 41c1ec07 shr r12d, 7
18b: 81fbff3f0000 cmp ebx, 0x3fff
191: 4489e3 mov ebx, r12d
194: 7616 jbe 0x1ac
196: 483b6c2410 cmp rbp, qword ptr [rsp + 0x10]
19b: 75d3 jne 0x170
19d: 4c89f7 mov rdi, r14
1a0: 41ffd7 call r15
1a3: ebcb jmp 0x170
1a5: 31ed xor ebp, ebp
1a7: 4589ec mov r12d, r13d
1aa: eb17 jmp 0x1c3
1ac: 48396c2410 cmp qword ptr [rsp + 0x10], rbp
1b1: 488b5c2428 mov rbx, qword ptr [rsp + 0x28]
1b6: 750b jne 0x1c3
1b8: 488d7c2410 lea rdi, [rsp + 0x10]
1bd: ff1500000000 call qword ptr [rip]
1c3: 488b442418 mov rax, qword ptr [rsp + 0x18]
1c8: 44882428 mov byte ptr [rax + rbp], r12b
1cc: 48ffc5 inc rbp
1cf: 48896c2420 mov qword ptr [rsp + 0x20], rbp
1d4: 4c29eb sub rbx, r13
1d7: 81fb80000000 cmp ebx, 0x80
1dd: 48895c2448 mov qword ptr [rsp + 0x48], rbx
1e2: 7252 jb 0x236
1e4: 4c8d642410 lea r12, [rsp + 0x10]
1e9: 4c8b3d00000000 mov r15, qword ptr [rip]
1f0: 4189de mov r14d, ebx
1f3: eb32 jmp 0x227
1f5: 66662e0f1f840000000000 nop word ptr cs:[rax + rax]
200: 4489f0 mov eax, r14d
203: 0c80 or al, 0x80
205: 488b4c2418 mov rcx, qword ptr [rsp + 0x18]
20a: 880429 mov byte ptr [rcx + rbp], al
20d: 48ffc5 inc rbp
210: 48896c2420 mov qword ptr [rsp + 0x20], rbp
215: 4489f3 mov ebx, r14d
218: c1eb07 shr ebx, 7
21b: 4181feff3f0000 cmp r14d, 0x3fff
222: 4189de mov r14d, ebx
225: 760f jbe 0x236
227: 483b6c2410 cmp rbp, qword ptr [rsp + 0x10]
22c: 75d2 jne 0x200
22e: 4c89e7 mov rdi, r12
231: 41ffd7 call r15
234: ebca jmp 0x200
236: 483b6c2410 cmp rbp, qword ptr [rsp + 0x10]
23b: 750b jne 0x248
23d: 488d7c2410 lea rdi, [rsp + 0x10]
242: ff1500000000 call qword ptr [rip]
248: 488b442418 mov rax, qword ptr [rsp + 0x18]
24d: 881c28 mov byte ptr [rax + rbp], bl
250: 48ffc5 inc rbp
253: 48896c2420 mov qword ptr [rsp + 0x20], rbp
258: 4c8b742430 mov r14, qword ptr [rsp + 0x30]
25d: 4180be9100000000 cmp byte ptr [r14 + 0x91], 0
265: 0f8584000000 jne 0x2ef
26b: 488b442440 mov rax, qword ptr [rsp + 0x40]
270: 3d80000000 cmp eax, 0x80
275: 724f jb 0x2c6
277: 4c8d642410 lea r12, [rsp + 0x10]
27c: 4c8b3d00000000 mov r15, qword ptr [rip]
283: 4189c6 mov r14d, eax
286: eb2f jmp 0x2b7
288: 0f1f840000000000 nop dword ptr [rax + rax]
290: 4489f0 mov eax, r14d
293: 0c80 or al, 0x80
295: 488b4c2418 mov rcx, qword ptr [rsp + 0x18]
29a: 880429 mov byte ptr [rcx + rbp], al
29d: 48ffc5 inc rbp
2a0: 48896c2420 mov qword ptr [rsp + 0x20], rbp
2a5: 4489f3 mov ebx, r14d
2a8: c1eb07 shr ebx, 7
2ab: 4181feff3f0000 cmp r14d, 0x3fff
2b2: 4189de mov r14d, ebx
2b5: 7611 jbe 0x2c8
2b7: 483b6c2410 cmp rbp, qword ptr [rsp + 0x10]
2bc: 75d2 jne 0x290
2be: 4c89e7 mov rdi, r12
2c1: 41ffd7 call r15
2c4: ebca jmp 0x290
2c6: 89c3 mov ebx, eax
2c8: 483b6c2410 cmp rbp, qword ptr [rsp + 0x10]
2cd: 4c8b742430 mov r14, qword ptr [rsp + 0x30]
2d2: 750b jne 0x2df
2d4: 488d7c2410 lea rdi, [rsp + 0x10]
2d9: ff1500000000 call qword ptr [rip]
2df: 488b442418 mov rax, qword ptr [rsp + 0x18]
2e4: 881c28 mov byte ptr [rax + rbp], bl
2e7: 48ffc5 inc rbp
2ea: 48896c2420 mov qword ptr [rsp + 0x20], rbp
2ef: 488b5c2428 mov rbx, qword ptr [rsp + 0x28]
2f4: 49bfffffffffffffff3f movabs r15, 0x3fffffffffffffff
2fe: 4d8b6610 mov r12, qword ptr [r14 + 0x10]
302: 4c89f8 mov rax, r15
305: 4c29e0 sub rax, r12
308: 4839e8 cmp rax, rbp
30b: 0f82ca000000 jb 0x3db
311: 488b742418 mov rsi, qword ptr [rsp + 0x18]
316: 498b06 mov rax, qword ptr [r14]
319: 4c29e0 sub rax, r12
31c: 4839c5 cmp rbp, rax
31f: 0f87fa020000 ja 0x61f
325: 4885ed test rbp, rbp
328: 7410 je 0x33a
32a: 498b7e08 mov rdi, qword ptr [r14 + 8]
32e: 4c01e7 add rdi, r12
331: 4889ea mov rdx, rbp
334: ff1500000000 call qword ptr [rip]
33a: 4901ec add r12, rbp
33d: 4d896610 mov qword ptr [r14 + 0x10], r12
341: 4c39eb cmp rbx, r13
344: 0f82f6020000 jb 0x640
34a: 4c89f8 mov rax, r15
34d: 4c29e0 sub rax, r12
350: 483b442448 cmp rax, qword ptr [rsp + 0x48]
355: 0f8280000000 jb 0x3db
35b: 488bac24b0000000 mov rbp, qword ptr [rsp + 0xb0]
363: 488bb424a8000000 mov rsi, qword ptr [rsp + 0xa8]
36b: 498b06 mov rax, qword ptr [r14]
36e: 4c29e0 sub rax, r12
371: 488b542448 mov rdx, qword ptr [rsp + 0x48]
376: 4839c2 cmp rdx, rax
379: 0f87d7020000 ja 0x656
37f: 4c39eb cmp rbx, r13
382: 7429 je 0x3ad
384: 4889d3 mov rbx, rdx
387: 488b442438 mov rax, qword ptr [rsp + 0x38]
38c: 4a8d3428 lea rsi, [rax + r13]
390: 498b7e08 mov rdi, qword ptr [r14 + 8]
394: 4c01e7 add rdi, r12
397: ff1500000000 call qword ptr [rip]
39d: 488bb424a8000000 mov rsi, qword ptr [rsp + 0xa8]
3a5: 4889da mov rdx, rbx
3a8: 488b5c2428 mov rbx, qword ptr [rsp + 0x28]
3ad: 4901d4 add r12, rdx
3b0: 4d896610 mov qword ptr [r14 + 0x10], r12
3b4: 4d85ed test r13, r13
3b7: 0f94c0 sete al
3ba: 4180be9100000000 cmp byte ptr [r14 + 0x91], 0
3c2: 0f94c1 sete cl
3c5: 08c1 or cl, al
3c7: 480f456c2440 cmovne rbp, qword ptr [rsp + 0x40]
3cd: 480f45742460 cmovne rsi, qword ptr [rsp + 0x60]
3d3: 4d29e7 sub r15, r12
3d6: 4939ef cmp r15, rbp
3d9: 732f jae 0x40a
3db: 488b742410 mov rsi, qword ptr [rsp + 0x10]
3e0: b001 mov al, 1
3e2: 4885f6 test rsi, rsi
3e5: 7414 je 0x3fb
3e7: 488b7c2418 mov rdi, qword ptr [rsp + 0x18]
3ec: ba01000000 mov edx, 1
3f1: 89c3 mov ebx, eax
3f3: ff1500000000 call qword ptr [rip]
3f9: 89d8 mov eax, ebx
3fb: 4883c468 add rsp, 0x68
3ff: 5b pop rbx
400: 415c pop r12
402: 415d pop r13
404: 415e pop r14
406: 415f pop r15
408: 5d pop rbp
409: c3 ret
40a: 498b06 mov rax, qword ptr [r14]
40d: 4c29e0 sub rax, r12
410: 4839c5 cmp rbp, rax
413: 0f8757020000 ja 0x670
419: 4885ed test rbp, rbp
41c: 7410 je 0x42e
41e: 498b7e08 mov rdi, qword ptr [r14 + 8]
422: 4c01e7 add rdi, r12
425: 4889ea mov rdx, rbp
428: ff1500000000 call qword ptr [rip]
42e: 4901ec add r12, rbp
431: 4d896610 mov qword ptr [r14 + 0x10], r12
435: 807c240f00 cmp byte ptr [rsp + 0xf], 0
43a: 4c8b642458 mov r12, qword ptr [rsp + 0x58]
43f: 0f8493010000 je 0x5d8
445: 4889de mov rsi, rbx
448: 4883ee08 sub rsi, 8
44c: 0f823b020000 jb 0x68d
452: 4c89f1 mov rcx, r14
455: 4d8b7628 mov r14, qword ptr [r14 + 0x28]
459: 49ffce dec r14
45c: 4981fefd000000 cmp r14, 0xfd
463: 488b442438 mov rax, qword ptr [rsp + 0x38]
468: 7613 jbe 0x47d
46a: c6415800 mov byte ptr [rcx + 0x58], 0
46e: 4989ce mov r14, rcx
471: c6819200000000 mov byte ptr [rcx + 0x92], 0
478: e95b010000 jmp 0x5d8
47d: 69ee93a7a4c6 imul ebp, esi, 0xc6a4a793
483: 81f58d010000 xor ebp, 0x18d
489: 83e303 and ebx, 3
48c: 48b9fcffffffffffff7f movabs rcx, 0x7ffffffffffffffc
496: 4821f1 and rcx, rsi
499: 0f84bd000000 je 0x55c
49f: 488d79fc lea rdi, [rcx - 4]
4a3: 89fa mov edx, edi
4a5: f7d2 not edx
4a7: f6c20c test dl, 0xc
4aa: 7517 jne 0x4c3
4ac: 4889c2 mov rdx, rax
4af: 4889ce mov rsi, rcx
4b2: eb42 jmp 0x4f6
4b4: 498d7e18 lea rdi, [r14 + 0x18]
4b8: ff1500000000 call qword ptr [rip]
4be: e918fcffff jmp 0xdb
4c3: 4189f8 mov r8d, edi
4c6: 41c1e802 shr r8d, 2
4ca: 41ffc0 inc r8d
4cd: 4183e003 and r8d, 3
4d1: 4889c2 mov rdx, rax
4d4: 4889ce mov rsi, rcx
4d7: 4883c6fc add rsi, -4
4db: 032a add ebp, dword ptr [rdx]
4dd: 4883c204 add rdx, 4
4e1: 4469cd93a7a4c6 imul r9d, ebp, 0xc6a4a793
4e8: 4489cd mov ebp, r9d
4eb: c1ed10 shr ebp, 0x10
4ee: 4431cd xor ebp, r9d
4f1: 49ffc8 dec r8
4f4: 75e1 jne 0x4d7
4f6: 4883ff0c cmp rdi, 0xc
4fa: 7260 jb 0x55c
4fc: 31ff xor edi, edi
4fe: 032c3a add ebp, dword ptr [rdx + rdi]
501: 4469c593a7a4c6 imul r8d, ebp, 0xc6a4a793
508: 4589c1 mov r9d, r8d
50b: 41c1e910 shr r9d, 0x10
50f: 4531c1 xor r9d, r8d
512: 44034c3a04 add r9d, dword ptr [rdx + rdi + 4]
517: 4569c193a7a4c6 imul r8d, r9d, 0xc6a4a793
51e: 4589c1 mov r9d, r8d
521: 41c1e910 shr r9d, 0x10
525: 4531c1 xor r9d, r8d
528: 44034c3a08 add r9d, dword ptr [rdx + rdi + 8]
52d: 4569c193a7a4c6 imul r8d, r9d, 0xc6a4a793
534: 4589c1 mov r9d, r8d
537: 41c1e910 shr r9d, 0x10
53b: 4531c1 xor r9d, r8d
53e: 44034c3a0c add r9d, dword ptr [rdx + rdi + 0xc]
543: 4569c193a7a4c6 imul r8d, r9d, 0xc6a4a793
54a: 4489c5 mov ebp, r8d
54d: c1ed10 shr ebp, 0x10
550: 4431c5 xor ebp, r8d
553: 4883c710 add rdi, 0x10
557: 4839fe cmp rsi, rdi
55a: 75a2 jne 0x4fe
55c: 4885db test rbx, rbx
55f: 7431 je 0x592
561: 0fbe1408 movsx edx, byte ptr [rax + rcx]
565: 01d5 add ebp, edx
567: 83fb01 cmp ebx, 1
56a: 7419 je 0x585
56c: 0fbe540801 movsx edx, byte ptr [rax + rcx + 1]
571: c1e208 shl edx, 8
574: 01d5 add ebp, edx
576: 83fb02 cmp ebx, 2
579: 740a je 0x585
57b: 0fbe440802 movsx eax, byte ptr [rax + rcx + 2]
580: c1e010 shl eax, 0x10
583: 01c5 add ebp, eax
585: 69c593a7a4c6 imul eax, ebp, 0xc6a4a793
58b: 89c5 mov ebp, eax
58d: c1ed18 shr ebp, 0x18
590: 31c5 xor ebp, eax
592: 4c8b7c2430 mov r15, qword ptr [rsp + 0x30]
597: 498b5f40 mov rbx, qword ptr [r15 + 0x40]
59b: 493b5f30 cmp rbx, qword ptr [r15 + 0x30]
59f: 7462 je 0x603
5a1: 498b4738 mov rax, qword ptr [r15 + 0x38]
5a5: 892cd8 mov dword ptr [rax + rbx*8], ebp
5a8: 448874d804 mov byte ptr [rax + rbx*8 + 4], r14b
5ad: 48ffc3 inc rbx
5b0: 49895f40 mov qword ptr [r15 + 0x40], rbx
5b4: f2410f104748 movsd xmm0, qword ptr [r15 + 0x48]
5ba: f2410f584750 addsd xmm0, qword ptr [r15 + 0x50]
5c0: f2410f114750 movsd qword ptr [r15 + 0x50], xmm0
5c6: 41807f5800 cmp byte ptr [r15 + 0x58], 0
5cb: 4d89fe mov r14, r15
5ce: 7508 jne 0x5d8
5d0: 41c6869200000000 mov byte ptr [r14 + 0x92], 0
5d8: 498b4678 mov rax, qword ptr [r14 + 0x78]
5dc: 4c29e0 sub rax, r12
5df: 49034610 add rax, qword ptr [r14 + 0x10]
5e3: 49894678 mov qword ptr [r14 + 0x78], rax
5e7: 41ff868c000000 inc dword ptr [r14 + 0x8c]
5ee: 488b742410 mov rsi, qword ptr [rsp + 0x10]
5f3: b002 mov al, 2
5f5: 4885f6 test rsi, rsi
5f8: 0f85e9fdffff jne 0x3e7
5fe: e9f8fdffff jmp 0x3fb
603: 498d7f30 lea rdi, [r15 + 0x30]
607: ff1500000000 call qword ptr [rip]
60d: eb92 jmp 0x5a1
60f: bf01000000 mov edi, 1
614: be0f000000 mov esi, 0xf
619: ff1500000000 call qword ptr [rip]
61f: 4c89f7 mov rdi, r14
622: 4889742450 mov qword ptr [rsp + 0x50], rsi
627: 4c89e6 mov rsi, r12
62a: 4889ea mov rdx, rbp
62d: e800000000 call 0x632
632: 488b742450 mov rsi, qword ptr [rsp + 0x50]
637: 4d8b6610 mov r12, qword ptr [r14 + 0x10]
63b: e9eafcffff jmp 0x32a
640: 488d0d00000000 lea rcx, [rip]
647: 4c89ef mov rdi, r13
64a: 4889de mov rsi, rbx
64d: 4889da mov rdx, rbx
650: ff1500000000 call qword ptr [rip]
656: 4c89f7 mov rdi, r14
659: 4c89e6 mov rsi, r12
65c: 4889d3 mov rbx, rdx
65f: e800000000 call 0x664
664: 4889da mov rdx, rbx
667: 4d8b6610 mov r12, qword ptr [r14 + 0x10]
66b: e914fdffff jmp 0x384
670: 4c89f7 mov rdi, r14
673: 4989f7 mov r15, rsi
676: 4c89e6 mov rsi, r12
679: 4889ea mov rdx, rbp
67c: e800000000 call 0x681
681: 4c89fe mov rsi, r15
684: 4d8b6610 mov r12, qword ptr [r14 + 0x10]
688: e991fdffff jmp 0x41e
68d: 488d0d00000000 lea rcx, [rip]
694: 31ff xor edi, edi
696: 4889da mov rdx, rbx
699: ff1500000000 call qword ptr [rip]
69f: 488d1500000000 lea rdx, [rip]
6a6: 4889fe mov rsi, rdi
6a9: ff1500000000 call qword ptr [rip]
6af: 488d1500000000 lea rdx, [rip]
6b6: 4889df mov rdi, rbx
6b9: 4889de mov rsi, rbx
6bc: ff1500000000 call qword ptr [rip]
