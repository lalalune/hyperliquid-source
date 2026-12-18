
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002975ca3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x33d278d>:
 2975ca3:	48 8b 43 68          	mov    rax,QWORD PTR [rbx+0x68]
 2975ca7:	0f b6 4b 70          	movzx  ecx,BYTE PTR [rbx+0x70]
 2975cab:	f3 0f 6f 43 48       	movdqu xmm0,XMMWORD PTR [rbx+0x48]
 2975cb0:	f3 0f 7f 83 e0 00 00 	movdqu XMMWORD PTR [rbx+0xe0],xmm0
 2975cb7:	00
 2975cb8:	48 89 83 f0 00 00 00 	mov    QWORD PTR [rbx+0xf0],rax
 2975cbf:	48 89 bb 00 01 00 00 	mov    QWORD PTR [rbx+0x100],rdi
 2975cc6:	c6 83 0b 01 00 00 00 	mov    BYTE PTR [rbx+0x10b],0x0
 2975ccd:	88 8b 0c 01 00 00    	mov    BYTE PTR [rbx+0x10c],cl
 2975cd3:	4c 8d a3 d0 00 00 00 	lea    r12,[rbx+0xd0]
 2975cda:	48 8d 7c 24 70       	lea    rdi,[rsp+0x70]
 2975cdf:	4c 89 e6             	mov    rsi,r12
 2975ce2:	e8 e9 3b ff ff       	call   29698d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x33deb60>
 2975ce7:	4c 8b 7c 24 70       	mov    r15,QWORD PTR [rsp+0x70]
 2975cec:	49 83 ff 04          	cmp    r15,0x4
 2975cf0:	75 0e                	jne    2975d00 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x33d2730>
 2975cf2:	49 c7 06 3a 00 00 00 	mov    QWORD PTR [r14],0x3a
 2975cf9:	b0 31                	mov    al,0x31
 2975cfb:	e9 58 ff ff ff       	jmp    2975c58 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x33d27d8>
 2975d00:	0f 10 44 24 78       	movups xmm0,XMMWORD PTR [rsp+0x78]
 2975d05:	0f 29 04 24          	movaps XMMWORD PTR [rsp],xmm0
 2975d09:	0f 10 84 24 88 00 00 	movups xmm0,XMMWORD PTR [rsp+0x88]
 2975d10:	00
 2975d11:	0f 29 44 24 10       	movaps XMMWORD PTR [rsp+0x10],xmm0
 2975d16:	0f 10 84 24 98 00 00 	movups xmm0,XMMWORD PTR [rsp+0x98]
 2975d1d:	00
 2975d1e:	0f 29 44 24 20       	movaps XMMWORD PTR [rsp+0x20],xmm0
 2975d23:	0f 10 84 24 a8 00 00 	movups xmm0,XMMWORD PTR [rsp+0xa8]
 2975d2a:	00
 2975d2b:	0f 29 44 24 30       	movaps XMMWORD PTR [rsp+0x30],xmm0
 2975d30:	0f 10 84 24 b8 00 00 	movups xmm0,XMMWORD PTR [rsp+0xb8]
 2975d37:	00
 2975d38:	0f 29 44 24 60       	movaps XMMWORD PTR [rsp+0x60],xmm0
 2975d3d:	0f 10 84 24 c8 00 00 	movups xmm0,XMMWORD PTR [rsp+0xc8]
 2975d44:	00
 2975d45:	0f 29 44 24 50       	movaps XMMWORD PTR [rsp+0x50],xmm0
 2975d4a:	f3 0f 6f 84 24 d8 00 	movdqu xmm0,XMMWORD PTR [rsp+0xd8]
 2975d51:	00 00
 2975d53:	66 0f 7f 44 24 40    	movdqa XMMWORD PTR [rsp+0x40],xmm0
 2975d59:	48 8d b4 24 e8 00 00 	lea    rsi,[rsp+0xe8]
 2975d60:	00
 2975d61:	48 8d bc 24 70 03 00 	lea    rdi,[rsp+0x370]
 2975d68:	00
 2975d69:	ba 88 00 00 00       	mov    edx,0x88
 2975d6e:	ff 15 94 97 b6 03    	call   QWORD PTR [rip+0x3b69794]        # 64df508 <__register_atfork@plt+0xed978>
 2975d74:	4c 89 e7             	mov    rdi,r12
 2975d77:	e8 64 44 07 00       	call   29ea1e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x335e250>
 2975d7c:	48 8d bc 24 d0 02 00 	lea    rdi,[rsp+0x2d0]
 2975d83:	00
 2975d84:	48 8d b4 24 70 03 00 	lea    rsi,[rsp+0x370]
 2975d8b:	00
 2975d8c:	ba 88 00 00 00       	mov    edx,0x88
 2975d91:	ff 15 71 97 b6 03    	call   QWORD PTR [rip+0x3b69771]        # 64df508 <__register_atfork@plt+0xed978>
 2975d97:	41 bd 32 00 00 00    	mov    r13d,0x32

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000029699de <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x33dea52>:
 29699de:	48 8b 73 50          	mov    rsi,QWORD PTR [rbx+0x50]
 29699e2:	48 8b 43 58          	mov    rax,QWORD PTR [rbx+0x58]
 29699e6:	48 8d 7c 24 20       	lea    rdi,[rsp+0x20]
 29699eb:	4c 89 fa             	mov    rdx,r15
 29699ee:	ff 50 18             	call   QWORD PTR [rax+0x18]

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002969c13 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x33de81d>:
 2969c13:	48 8d 05 96 95 ad 03 	lea    rax,[rip+0x3ad9596]        # 64431b0 <__register_atfork@plt+0x51620>
 2969c1a:	48 89 43 58          	mov    QWORD PTR [rbx+0x58],rax
 2969c1e:	e9 c3 fd ff ff       	jmp    29699e6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x33dea4a>

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000297e8b7 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x33c9b79>:
 297e8b7:	48 8d 05 02 40 ac 03 	lea    rax,[rip+0x3ac4002]        # 64428c0 <__register_atfork@plt+0x50d30>
 297e8be:	48 89 43 30          	mov    QWORD PTR [rbx+0x30],rax
 297e8c2:	4c 89 fa             	mov    rdx,r15
 297e8c5:	eb 08                	jmp    297e8cf <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x33c9b61>
 297e8c7:	48 8b 73 28          	mov    rsi,QWORD PTR [rbx+0x28]
 297e8cb:	48 8b 43 30          	mov    rax,QWORD PTR [rbx+0x30]
 297e8cf:	48 8d 7c 24 68       	lea    rdi,[rsp+0x68]
 297e8d4:	ff 50 18             	call   QWORD PTR [rax+0x18]

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002979ece <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x33ce562>:
 2979ece:	4c 8d 05 0b 8f ac 03 	lea    r8,[rip+0x3ac8f0b]        # 6442de0 <__register_atfork@plt+0x51250>
 2979ed5:	48 8d 7c 24 38       	lea    rdi,[rsp+0x38]
 2979eda:	48 89 e2             	mov    rdx,rsp
 2979edd:	31 c9                	xor    ecx,ecx
 2979edf:	e8 5c df 04 00       	call   29c7e40 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x33805f0>

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000029c7eb4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x338057c>:
 29c7eb4:	48 89 fb             	mov    rbx,rdi
 29c7eb7:	48 89 d6             	mov    rsi,rdx
 29c7eba:	e8 f1 4f 07 00       	call   2a3ceb0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x330b580>

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002a3d21c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x330b214>:
 2a3d21c:	49 8d 94 24 38 04 00 	lea    rdx,[r12+0x438]
 2a3d223:	00
 2a3d224:	49 81 c4 90 00 00 00 	add    r12,0x90
 2a3d22b:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 2a3d230:	4c 89 f6             	mov    rsi,r14
 2a3d233:	4c 89 e1             	mov    rcx,r12
 2a3d236:	ff 15 34 9e aa 03    	call   QWORD PTR [rip+0x3aa9e34]        # 64e7070 <__register_atfork@plt+0xf54e0>

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002a3d3a4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x330b08c>:
 2a3d3a4:	49 8d 95 38 04 00 00 	lea    rdx,[r13+0x438]
 2a3d3ab:	49 81 c5 90 00 00 00 	add    r13,0x90
 2a3d3b2:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 2a3d3b7:	4c 89 f6             	mov    rsi,r14
 2a3d3ba:	4c 89 e9             	mov    rcx,r13
 2a3d3bd:	ff 15 ad 9c aa 03    	call   QWORD PTR [rip+0x3aa9cad]        # 64e7070 <__register_atfork@plt+0xf54e0>
