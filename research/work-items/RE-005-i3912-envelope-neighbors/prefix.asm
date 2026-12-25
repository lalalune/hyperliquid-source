
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000036ac200 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x269c230>:
 36ac200:	41 57                	push   r15
 36ac202:	41 56                	push   r14
 36ac204:	41 54                	push   r12
 36ac206:	53                   	push   rbx
 36ac207:	48 81 ec 58 02 00 00 	sub    rsp,0x258
 36ac20e:	48 89 fb             	mov    rbx,rdi
 36ac211:	48 81 fa 86 00 00 00 	cmp    rdx,0x86
 36ac218:	77 0a                	ja     36ac224 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x269c20c>
 36ac21a:	66 c7 03 8a 00       	mov    WORD PTR [rbx],0x8a
 36ac21f:	e9 e6 01 00 00       	jmp    36ac40a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x269c026>
 36ac224:	4c 8d 72 bf          	lea    r14,[rdx-0x41]
 36ac228:	66 c7 84 24 70 01 00 	mov    WORD PTR [rsp+0x170],0x8b
 36ac22f:	00 8b 00
 36ac232:	48 8d bc 24 70 01 00 	lea    rdi,[rsp+0x170]
 36ac239:	00
 36ac23a:	49 89 f7             	mov    r15,rsi
 36ac23d:	49 89 d4             	mov    r12,rdx
 36ac240:	e8 db a0 24 00       	call   38f6320 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2452110>
 36ac245:	4b 8b 44 27 bf       	mov    rax,QWORD PTR [r15+r12*1-0x41]
 36ac24a:	4b 8b 4c 27 c7       	mov    rcx,QWORD PTR [r15+r12*1-0x39]
 36ac24f:	4b 8b 54 27 cf       	mov    rdx,QWORD PTR [r15+r12*1-0x31]
 36ac254:	4b 8b 74 27 d7       	mov    rsi,QWORD PTR [r15+r12*1-0x29]
 36ac259:	48 0f c8             	bswap  rax
 36ac25c:	48 0f c9             	bswap  rcx
 36ac25f:	48 0f ca             	bswap  rdx
 36ac262:	48 0f ce             	bswap  rsi
 36ac265:	48 89 74 24 28       	mov    QWORD PTR [rsp+0x28],rsi
 36ac26a:	48 89 54 24 30       	mov    QWORD PTR [rsp+0x30],rdx
 36ac26f:	48 89 4c 24 38       	mov    QWORD PTR [rsp+0x38],rcx
 36ac274:	48 89 44 24 40       	mov    QWORD PTR [rsp+0x40],rax
 36ac279:	4b 8b 44 27 df       	mov    rax,QWORD PTR [r15+r12*1-0x21]
 36ac27e:	4b 8b 4c 27 e7       	mov    rcx,QWORD PTR [r15+r12*1-0x19]
 36ac283:	4b 8b 54 27 ef       	mov    rdx,QWORD PTR [r15+r12*1-0x11]
 36ac288:	4b 8b 74 27 f7       	mov    rsi,QWORD PTR [r15+r12*1-0x9]
 36ac28d:	48 0f c8             	bswap  rax
 36ac290:	48 0f c9             	bswap  rcx
 36ac293:	48 0f ca             	bswap  rdx
 36ac296:	48 0f ce             	bswap  rsi
 36ac299:	48 89 74 24 48       	mov    QWORD PTR [rsp+0x48],rsi
 36ac29e:	48 89 54 24 50       	mov    QWORD PTR [rsp+0x50],rdx
 36ac2a3:	48 89 4c 24 58       	mov    QWORD PTR [rsp+0x58],rcx
 36ac2a8:	48 89 44 24 60       	mov    QWORD PTR [rsp+0x60],rax
 36ac2ad:	43 0f b6 44 27 ff    	movzx  eax,BYTE PTR [r15+r12*1-0x1]
 36ac2b3:	88 44 24 68          	mov    BYTE PTR [rsp+0x68],al
 36ac2b7:	0f 57 c0             	xorps  xmm0,xmm0
 36ac2ba:	0f 29 44 24 10       	movaps XMMWORD PTR [rsp+0x10],xmm0
 36ac2bf:	0f 29 04 24          	movaps XMMWORD PTR [rsp],xmm0
 36ac2c3:	0f 29 84 24 50 01 00 	movaps XMMWORD PTR [rsp+0x150],xmm0
 36ac2ca:	00
 36ac2cb:	0f 29 84 24 40 01 00 	movaps XMMWORD PTR [rsp+0x140],xmm0
 36ac2d2:	00
 36ac2d3:	0f 29 84 24 30 01 00 	movaps XMMWORD PTR [rsp+0x130],xmm0
 36ac2da:	00
 36ac2db:	0f 29 84 24 20 01 00 	movaps XMMWORD PTR [rsp+0x120],xmm0
 36ac2e2:	00
 36ac2e3:	0f 29 84 24 10 01 00 	movaps XMMWORD PTR [rsp+0x110],xmm0
 36ac2ea:	00
 36ac2eb:	0f 29 84 24 00 01 00 	movaps XMMWORD PTR [rsp+0x100],xmm0
 36ac2f2:	00
 36ac2f3:	0f 29 84 24 f0 00 00 	movaps XMMWORD PTR [rsp+0xf0],xmm0
 36ac2fa:	00
 36ac2fb:	0f 29 84 24 e0 00 00 	movaps XMMWORD PTR [rsp+0xe0],xmm0
 36ac302:	00
 36ac303:	0f 29 84 24 d0 00 00 	movaps XMMWORD PTR [rsp+0xd0],xmm0
 36ac30a:	00
 36ac30b:	0f 29 84 24 c0 00 00 	movaps XMMWORD PTR [rsp+0xc0],xmm0
 36ac312:	00
 36ac313:	0f 29 84 24 b0 00 00 	movaps XMMWORD PTR [rsp+0xb0],xmm0
 36ac31a:	00
 36ac31b:	0f 29 84 24 a0 00 00 	movaps XMMWORD PTR [rsp+0xa0],xmm0
 36ac322:	00
 36ac323:	0f 29 84 24 90 00 00 	movaps XMMWORD PTR [rsp+0x90],xmm0
 36ac32a:	00
 36ac32b:	48 c7 84 24 60 01 00 	mov    QWORD PTR [rsp+0x160],0x88
 36ac332:	00 88 00 00 00
 36ac337:	66 c7 84 24 68 01 00 	mov    WORD PTR [rsp+0x168],0x1
 36ac33e:	00 01 00
 36ac341:	4c 8d a4 24 90 00 00 	lea    r12,[rsp+0x90]
 36ac348:	00
 36ac349:	4c 89 e7             	mov    rdi,r12
 36ac34c:	4c 89 fe             	mov    rsi,r15
 36ac34f:	4c 89 f2             	mov    rdx,r14
 36ac352:	ff 15 f0 3d e3 02    	call   QWORD PTR [rip+0x2e33df0]        # 64e0148 <__register_atfork@plt+0xee5b8>
 36ac358:	4c 8d b4 24 70 01 00 	lea    r14,[rsp+0x170]
 36ac35f:	00
 36ac360:	ba e0 00 00 00       	mov    edx,0xe0
 36ac365:	4c 89 f7             	mov    rdi,r14
 36ac368:	4c 89 e6             	mov    rsi,r12
 36ac36b:	ff 15 97 31 e3 02    	call   QWORD PTR [rip+0x2e33197]        # 64df508 <__register_atfork@plt+0xed978>
 36ac371:	48 89 e6             	mov    rsi,rsp
 36ac374:	ba 20 00 00 00       	mov    edx,0x20
 36ac379:	4c 89 f7             	mov    rdi,r14
 36ac37c:	ff 15 ce 3d e3 02    	call   QWORD PTR [rip+0x2e33dce]        # 64e0150 <__register_atfork@plt+0xee5c0>
 36ac382:	0f 28 04 24          	movaps xmm0,XMMWORD PTR [rsp]
 36ac386:	0f 28 4c 24 10       	movaps xmm1,XMMWORD PTR [rsp+0x10]
 36ac38b:	0f 29 44 24 70       	movaps XMMWORD PTR [rsp+0x70],xmm0
 36ac390:	0f 29 8c 24 80 00 00 	movaps XMMWORD PTR [rsp+0x80],xmm1
 36ac397:	00
 36ac398:	48 8d bc 24 70 01 00 	lea    rdi,[rsp+0x170]
 36ac39f:	00
 36ac3a0:	48 8d 74 24 28       	lea    rsi,[rsp+0x28]
 36ac3a5:	48 8d 54 24 70       	lea    rdx,[rsp+0x70]
 36ac3aa:	ff 15 28 47 e3 02    	call   QWORD PTR [rip+0x2e34728]        # 64e0ad8 <__register_atfork@plt+0xeef48>
 36ac3b0:	80 bc 24 70 01 00 00 	cmp    BYTE PTR [rsp+0x170],0x1
 36ac3b7:	01
 36ac3b8:	75 13                	jne    36ac3cd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x269c063>
 36ac3ba:	48 8b 84 24 78 01 00 	mov    rax,QWORD PTR [rsp+0x178]
 36ac3c1:	00
 36ac3c2:	66 c7 03 7e 00       	mov    WORD PTR [rbx],0x7e
 36ac3c7:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 36ac3cb:	eb 3d                	jmp    36ac40a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x269c026>
 36ac3cd:	0f b7 84 24 75 01 00 	movzx  eax,WORD PTR [rsp+0x175]
 36ac3d4:	00
 36ac3d5:	66 89 43 06          	mov    WORD PTR [rbx+0x6],ax
 36ac3d9:	8b 84 24 71 01 00 00 	mov    eax,DWORD PTR [rsp+0x171]
 36ac3e0:	89 43 02             	mov    DWORD PTR [rbx+0x2],eax
 36ac3e3:	48 8b 84 24 77 01 00 	mov    rax,QWORD PTR [rsp+0x177]
 36ac3ea:	00
 36ac3eb:	0f b7 8c 24 83 01 00 	movzx  ecx,WORD PTR [rsp+0x183]
 36ac3f2:	00
 36ac3f3:	66 89 4b 14          	mov    WORD PTR [rbx+0x14],cx
 36ac3f7:	8b 8c 24 7f 01 00 00 	mov    ecx,DWORD PTR [rsp+0x17f]
 36ac3fe:	89 4b 10             	mov    DWORD PTR [rbx+0x10],ecx
 36ac401:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 36ac405:	66 c7 03 a2 01       	mov    WORD PTR [rbx],0x1a2
 36ac40a:	48 89 d8             	mov    rax,rbx
 36ac40d:	48 81 c4 58 02 00 00 	add    rsp,0x258
 36ac414:	5b                   	pop    rbx
 36ac415:	41 5c                	pop    r12
 36ac417:	41 5e                	pop    r14
 36ac419:	41 5f                	pop    r15
 36ac41b:	c3                   	ret
