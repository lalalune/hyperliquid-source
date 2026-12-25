
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000005ab80d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x290360>:
 5ab80d0:	55                   	push   rbp
 5ab80d1:	41 57                	push   r15
 5ab80d3:	41 56                	push   r14
 5ab80d5:	41 55                	push   r13
 5ab80d7:	41 54                	push   r12
 5ab80d9:	53                   	push   rbx
 5ab80da:	48 83 ec 48          	sub    rsp,0x48
 5ab80de:	48 89 f0             	mov    rax,rsi
 5ab80e1:	48 89 54 24 10       	mov    QWORD PTR [rsp+0x10],rdx
 5ab80e6:	0f b6 4f 30          	movzx  ecx,BYTE PTR [rdi+0x30]
 5ab80ea:	80 f9 02             	cmp    cl,0x2
 5ab80ed:	74 3c                	je     5ab812b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x290305>
 5ab80ef:	48 8d 54 24 10       	lea    rdx,[rsp+0x10]
 5ab80f4:	48 89 14 24          	mov    QWORD PTR [rsp],rdx
 5ab80f8:	80 f9 01             	cmp    cl,0x1
 5ab80fb:	75 2e                	jne    5ab812b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x290305>
 5ab80fd:	48 8d 54 24 30       	lea    rdx,[rsp+0x30]
 5ab8102:	8b 4f 41             	mov    ecx,DWORD PTR [rdi+0x41]
 5ab8105:	89 4c 24 40          	mov    DWORD PTR [rsp+0x40],ecx
 5ab8109:	0f 10 47 31          	movups xmm0,XMMWORD PTR [rdi+0x31]
 5ab810d:	0f 11 44 24 30       	movups XMMWORD PTR [rsp+0x30],xmm0
 5ab8112:	48 89 44 24 28       	mov    QWORD PTR [rsp+0x28],rax
 5ab8117:	48 89 e1             	mov    rcx,rsp
 5ab811a:	48 89 fb             	mov    rbx,rdi
 5ab811d:	48 89 cf             	mov    rdi,rcx
 5ab8120:	48 89 c6             	mov    rsi,rax
 5ab8123:	e8 78 14 b6 ff       	call   56195a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x72ee90>
 5ab8128:	48 89 df             	mov    rdi,rbx
 5ab812b:	48 8b 17             	mov    rdx,QWORD PTR [rdi]
 5ab812e:	48 83 fa 02          	cmp    rdx,0x2
 5ab8132:	0f 84 f4 00 00 00    	je     5ab822c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x290204>
 5ab8138:	48 8b 77 08          	mov    rsi,QWORD PTR [rdi+0x8]
 5ab813c:	48 8b 5f 10          	mov    rbx,QWORD PTR [rdi+0x10]
 5ab8140:	48 8b 6f 18          	mov    rbp,QWORD PTR [rdi+0x18]
 5ab8144:	4c 8b 67 20          	mov    r12,QWORD PTR [rdi+0x20]
 5ab8148:	4c 8b 6f 28          	mov    r13,QWORD PTR [rdi+0x28]
 5ab814c:	48 8b 4c 24 10       	mov    rcx,QWORD PTR [rsp+0x10]
 5ab8151:	48 89 4c 24 08       	mov    QWORD PTR [rsp+0x8],rcx
 5ab8156:	48 85 db             	test   rbx,rbx
 5ab8159:	74 69                	je     5ab81c4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x29026c>
 5ab815b:	48 89 54 24 18       	mov    QWORD PTR [rsp+0x18],rdx
 5ab8160:	48 89 74 24 20       	mov    QWORD PTR [rsp+0x20],rsi
 5ab8165:	48 8d 4c 24 08       	lea    rcx,[rsp+0x8]
 5ab816a:	48 89 0c 24          	mov    QWORD PTR [rsp],rcx
 5ab816e:	48 39 eb             	cmp    rbx,rbp
 5ab8171:	74 47                	je     5ab81ba <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x290276>
 5ab8173:	48 29 dd             	sub    rbp,rbx
 5ab8176:	48 c1 ed 06          	shr    rbp,0x6
 5ab817a:	4c 8d 74 24 30       	lea    r14,[rsp+0x30]
 5ab817f:	48 83 c3 18          	add    rbx,0x18
 5ab8183:	49 89 e7             	mov    r15,rsp
 5ab8186:	66 2e 0f 1f 84 00 00 	cs nop WORD PTR [rax+rax*1+0x0]
 5ab818d:	00 00 00
 5ab8190:	8b 4b 10             	mov    ecx,DWORD PTR [rbx+0x10]
 5ab8193:	41 89 4e 10          	mov    DWORD PTR [r14+0x10],ecx
 5ab8197:	0f 10 03             	movups xmm0,XMMWORD PTR [rbx]
 5ab819a:	41 0f 11 06          	movups XMMWORD PTR [r14],xmm0
 5ab819e:	48 89 44 24 28       	mov    QWORD PTR [rsp+0x28],rax
 5ab81a3:	4c 89 ff             	mov    rdi,r15
 5ab81a6:	48 89 c6             	mov    rsi,rax
 5ab81a9:	4c 89 f2             	mov    rdx,r14
 5ab81ac:	e8 ef 13 b6 ff       	call   56195a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x72ee90>
 5ab81b1:	48 83 c3 40          	add    rbx,0x40
 5ab81b5:	48 ff cd             	dec    rbp
 5ab81b8:	75 d6                	jne    5ab8190 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2902a0>
 5ab81ba:	48 8b 74 24 20       	mov    rsi,QWORD PTR [rsp+0x20]
 5ab81bf:	48 8b 54 24 18       	mov    rdx,QWORD PTR [rsp+0x18]
 5ab81c4:	83 fa 01             	cmp    edx,0x1
 5ab81c7:	75 10                	jne    5ab81d9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x290257>
 5ab81c9:	48 8d 54 24 08       	lea    rdx,[rsp+0x8]
 5ab81ce:	48 89 f7             	mov    rdi,rsi
 5ab81d1:	48 89 c6             	mov    rsi,rax
 5ab81d4:	e8 77 5a 98 ff       	call   543dc50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x90a7e0>
 5ab81d9:	4d 85 e4             	test   r12,r12
 5ab81dc:	74 4e                	je     5ab822c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x290204>
 5ab81de:	48 8d 4c 24 08       	lea    rcx,[rsp+0x8]
 5ab81e3:	48 89 0c 24          	mov    QWORD PTR [rsp],rcx
 5ab81e7:	4d 39 ec             	cmp    r12,r13
 5ab81ea:	74 40                	je     5ab822c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x290204>
 5ab81ec:	4d 29 e5             	sub    r13,r12
 5ab81ef:	49 c1 ed 06          	shr    r13,0x6
 5ab81f3:	48 8d 5c 24 30       	lea    rbx,[rsp+0x30]
 5ab81f8:	49 83 c4 18          	add    r12,0x18
 5ab81fc:	49 89 e6             	mov    r14,rsp
 5ab81ff:	90                   	nop
 5ab8200:	41 8b 4c 24 10       	mov    ecx,DWORD PTR [r12+0x10]
 5ab8205:	89 4b 10             	mov    DWORD PTR [rbx+0x10],ecx
 5ab8208:	41 0f 10 04 24       	movups xmm0,XMMWORD PTR [r12]
 5ab820d:	0f 11 03             	movups XMMWORD PTR [rbx],xmm0
 5ab8210:	48 89 44 24 28       	mov    QWORD PTR [rsp+0x28],rax
 5ab8215:	4c 89 f7             	mov    rdi,r14
 5ab8218:	48 89 c6             	mov    rsi,rax
 5ab821b:	48 89 da             	mov    rdx,rbx
 5ab821e:	e8 7d 13 b6 ff       	call   56195a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x72ee90>
 5ab8223:	49 83 c4 40          	add    r12,0x40
 5ab8227:	49 ff cd             	dec    r13
 5ab822a:	75 d4                	jne    5ab8200 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x290230>
 5ab822c:	48 83 c4 48          	add    rsp,0x48
 5ab8230:	5b                   	pop    rbx
 5ab8231:	41 5c                	pop    r12
 5ab8233:	41 5d                	pop    r13
 5ab8235:	41 5e                	pop    r14
 5ab8237:	41 5f                	pop    r15
 5ab8239:	5d                   	pop    rbp
 5ab823a:	c3                   	ret
