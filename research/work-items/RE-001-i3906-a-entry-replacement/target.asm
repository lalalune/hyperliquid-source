
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002421010 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3927420>:
 2421010:	55                   	push   rbp
 2421011:	41 57                	push   r15
 2421013:	41 56                	push   r14
 2421015:	41 55                	push   r13
 2421017:	41 54                	push   r12
 2421019:	53                   	push   rbx
 242101a:	48 81 ec 98 00 00 00 	sub    rsp,0x98
 2421021:	49 89 d7             	mov    r15,rdx
 2421024:	48 89 fb             	mov    rbx,rdi
 2421027:	48 8b 6e 08          	mov    rbp,QWORD PTR [rsi+0x8]
 242102b:	4c 8b 76 10          	mov    r14,QWORD PTR [rsi+0x10]
 242102f:	4c 8b 66 18          	mov    r12,QWORD PTR [rsi+0x18]
 2421033:	4c 8b 6e 20          	mov    r13,QWORD PTR [rsi+0x20]
 2421037:	83 3e 01             	cmp    DWORD PTR [rsi],0x1
 242103a:	75 0e                	jne    242104a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39273e6>
 242103c:	48 85 ed             	test   rbp,rbp
 242103f:	74 59                	je     242109a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3927396>
 2421041:	49 6b c4 70          	imul   rax,r12,0x70
 2421045:	48 01 e8             	add    rax,rbp
 2421048:	eb 7f                	jmp    24210c9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3927367>
 242104a:	48 85 ed             	test   rbp,rbp
 242104d:	0f 84 0b 01 00 00    	je     242115e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39272d2>
 2421053:	48 8b 46 28          	mov    rax,QWORD PTR [rsi+0x28]
 2421057:	48 89 2c 24          	mov    QWORD PTR [rsp],rbp
 242105b:	4c 89 74 24 08       	mov    QWORD PTR [rsp+0x8],r14
 2421060:	4c 89 64 24 10       	mov    QWORD PTR [rsp+0x10],r12
 2421065:	4c 89 6c 24 18       	mov    QWORD PTR [rsp+0x18],r13
 242106a:	48 89 44 24 20       	mov    QWORD PTR [rsp+0x20],rax
 242106f:	48 8d 7c 24 78       	lea    rdi,[rsp+0x78]
 2421074:	48 89 e6             	mov    rsi,rsp
 2421077:	4c 89 fa             	mov    rdx,r15
 242107a:	e8 21 d9 2b 00       	call   26de9a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3669a90>
 242107f:	48 8b 44 24 78       	mov    rax,QWORD PTR [rsp+0x78]
 2421084:	4c 8b b4 24 80 00 00 	mov    r14,QWORD PTR [rsp+0x80]
 242108b:	00 
 242108c:	f3 0f 6f 84 24 88 00 	movdqu xmm0,XMMWORD PTR [rsp+0x88]
 2421093:	00 00 
 2421095:	e9 22 01 00 00       	jmp    24211bc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3927274>
 242109a:	4d 3b 66 18          	cmp    r12,QWORD PTR [r14+0x18]
 242109e:	0f 83 39 01 00 00    	jae    24211dd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3927253>
 24210a4:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 24210a8:	4c 01 e0             	add    rax,r12
 24210ab:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 24210ae:	31 d2                	xor    edx,edx
 24210b0:	48 39 c8             	cmp    rax,rcx
 24210b3:	48 0f 43 d1          	cmovae rdx,rcx
 24210b7:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 24210bb:	48 29 d0             	sub    rax,rdx
 24210be:	48 6b c0 78          	imul   rax,rax,0x78
 24210c2:	48 01 c8             	add    rax,rcx
 24210c5:	48 83 c0 08          	add    rax,0x8
 24210c9:	0f 10 40 60          	movups xmm0,XMMWORD PTR [rax+0x60]
 24210cd:	0f 29 44 24 60       	movaps XMMWORD PTR [rsp+0x60],xmm0
 24210d2:	0f 10 40 50          	movups xmm0,XMMWORD PTR [rax+0x50]
 24210d6:	0f 29 44 24 50       	movaps XMMWORD PTR [rsp+0x50],xmm0
 24210db:	0f 10 40 40          	movups xmm0,XMMWORD PTR [rax+0x40]
 24210df:	0f 29 44 24 40       	movaps XMMWORD PTR [rsp+0x40],xmm0
 24210e4:	0f 10 00             	movups xmm0,XMMWORD PTR [rax]
 24210e7:	0f 10 48 10          	movups xmm1,XMMWORD PTR [rax+0x10]
 24210eb:	0f 10 50 20          	movups xmm2,XMMWORD PTR [rax+0x20]
 24210ef:	0f 10 58 30          	movups xmm3,XMMWORD PTR [rax+0x30]
 24210f3:	0f 29 5c 24 30       	movaps XMMWORD PTR [rsp+0x30],xmm3
 24210f8:	0f 29 54 24 20       	movaps XMMWORD PTR [rsp+0x20],xmm2
 24210fd:	0f 29 4c 24 10       	movaps XMMWORD PTR [rsp+0x10],xmm1
 2421102:	0f 29 04 24          	movaps XMMWORD PTR [rsp],xmm0
 2421106:	41 0f 10 07          	movups xmm0,XMMWORD PTR [r15]
 242110a:	41 0f 10 4f 10       	movups xmm1,XMMWORD PTR [r15+0x10]
 242110f:	41 0f 10 57 20       	movups xmm2,XMMWORD PTR [r15+0x20]
 2421114:	41 0f 10 5f 30       	movups xmm3,XMMWORD PTR [r15+0x30]
 2421119:	0f 11 00             	movups XMMWORD PTR [rax],xmm0
 242111c:	0f 11 48 10          	movups XMMWORD PTR [rax+0x10],xmm1
 2421120:	0f 11 50 20          	movups XMMWORD PTR [rax+0x20],xmm2
 2421124:	0f 11 58 30          	movups XMMWORD PTR [rax+0x30],xmm3
 2421128:	41 0f 10 47 40       	movups xmm0,XMMWORD PTR [r15+0x40]
 242112d:	0f 11 40 40          	movups XMMWORD PTR [rax+0x40],xmm0
 2421131:	41 0f 10 47 50       	movups xmm0,XMMWORD PTR [r15+0x50]
 2421136:	0f 11 40 50          	movups XMMWORD PTR [rax+0x50],xmm0
 242113a:	f3 41 0f 6f 47 60    	movdqu xmm0,XMMWORD PTR [r15+0x60]
 2421140:	f3 0f 7f 40 60       	movdqu XMMWORD PTR [rax+0x60],xmm0
 2421145:	48 89 e7             	mov    rdi,rsp
 2421148:	e8 33 65 01 00       	call   2437680 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3910db0>
 242114d:	48 89 2b             	mov    QWORD PTR [rbx],rbp
 2421150:	4c 89 73 08          	mov    QWORD PTR [rbx+0x8],r14
 2421154:	4c 89 63 10          	mov    QWORD PTR [rbx+0x10],r12
 2421158:	4c 89 6b 18          	mov    QWORD PTR [rbx+0x18],r13
 242115c:	eb 6a                	jmp    24211c8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3927268>
 242115e:	4c 89 2c 24          	mov    QWORD PTR [rsp],r13
 2421162:	41 0f 10 07          	movups xmm0,XMMWORD PTR [r15]
 2421166:	41 0f 10 4f 10       	movups xmm1,XMMWORD PTR [r15+0x10]
 242116b:	41 0f 10 57 20       	movups xmm2,XMMWORD PTR [r15+0x20]
 2421170:	41 0f 10 5f 30       	movups xmm3,XMMWORD PTR [r15+0x30]
 2421175:	0f 11 44 24 08       	movups XMMWORD PTR [rsp+0x8],xmm0
 242117a:	0f 11 4c 24 18       	movups XMMWORD PTR [rsp+0x18],xmm1
 242117f:	0f 11 54 24 28       	movups XMMWORD PTR [rsp+0x28],xmm2
 2421184:	0f 11 5c 24 38       	movups XMMWORD PTR [rsp+0x38],xmm3
 2421189:	41 0f 10 47 40       	movups xmm0,XMMWORD PTR [r15+0x40]
 242118e:	0f 11 44 24 48       	movups XMMWORD PTR [rsp+0x48],xmm0
 2421193:	41 0f 10 47 50       	movups xmm0,XMMWORD PTR [r15+0x50]
 2421198:	0f 11 44 24 58       	movups XMMWORD PTR [rsp+0x58],xmm0
 242119d:	41 0f 10 47 60       	movups xmm0,XMMWORD PTR [r15+0x60]
 24211a2:	0f 11 44 24 68       	movups XMMWORD PTR [rsp+0x68],xmm0
 24211a7:	48 89 e2             	mov    rdx,rsp
 24211aa:	4c 89 f7             	mov    rdi,r14
 24211ad:	4c 89 e6             	mov    rsi,r12
 24211b0:	e8 fb c1 09 00       	call   24bd3b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x388b080>
 24211b5:	66 49 0f 6e c4       	movq   xmm0,r12
 24211ba:	31 c0                	xor    eax,eax
 24211bc:	48 89 03             	mov    QWORD PTR [rbx],rax
 24211bf:	4c 89 73 08          	mov    QWORD PTR [rbx+0x8],r14
 24211c3:	f3 0f 7f 43 10       	movdqu XMMWORD PTR [rbx+0x10],xmm0
 24211c8:	48 89 d8             	mov    rax,rbx
 24211cb:	48 81 c4 98 00 00 00 	add    rsp,0x98
 24211d2:	5b                   	pop    rbx
 24211d3:	41 5c                	pop    r12
 24211d5:	41 5d                	pop    r13
 24211d7:	41 5e                	pop    r14
 24211d9:	41 5f                	pop    r15
 24211db:	5d                   	pop    rbp
 24211dc:	c3                   	ret
 24211dd:	48 8d 3d 7b cf 1c fe 	lea    rdi,[rip+0xfffffffffe1ccf7b]        # 5ee15f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x575a2d1>
 24211e4:	48 8d 15 05 e9 00 04 	lea    rdx,[rip+0x400e905]        # 642faf0 <__register_atfork@plt+0x3df60>
 24211eb:	be 14 00 00 00       	mov    esi,0x14
 24211f0:	ff 15 7a e5 0b 04    	call   QWORD PTR [rip+0x40be57a]        # 64df770 <__register_atfork@plt+0xedbe0>
 24211f6:	0f 0b                	ud2
 24211f8:	48 89 c3             	mov    rbx,rax
 24211fb:	4c 89 ff             	mov    rdi,r15
 24211fe:	e8 7d 64 01 00       	call   2437680 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3910db0>
 2421203:	48 89 df             	mov    rdi,rbx
 2421206:	e8 45 f8 fc 03       	call   63f0a50 <_Unwind_Resume@plt>
