
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000005f3a2e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f1eb0>:
 5f3a2e0:	f3 0f 1e fa          	endbr64
 5f3a2e4:	41 57                	push   r15
 5f3a2e6:	41 56                	push   r14
 5f3a2e8:	41 55                	push   r13
 5f3a2ea:	41 54                	push   r12
 5f3a2ec:	55                   	push   rbp
 5f3a2ed:	48 89 fd             	mov    rbp,rdi
 5f3a2f0:	53                   	push   rbx
 5f3a2f1:	48 83 ec 78          	sub    rsp,0x78
 5f3a2f5:	48 8b 3a             	mov    rdi,QWORD PTR [rdx]
 5f3a2f8:	64 48 8b 04 25 28 00 	mov    rax,QWORD PTR fs:0x28
 5f3a2ff:	00 00
 5f3a301:	48 89 44 24 68       	mov    QWORD PTR [rsp+0x68],rax
 5f3a306:	31 c0                	xor    eax,eax
 5f3a308:	48 8b 42 08          	mov    rax,QWORD PTR [rdx+0x8]
 5f3a30c:	48 89 7c 24 30       	mov    QWORD PTR [rsp+0x30],rdi
 5f3a311:	48 89 44 24 38       	mov    QWORD PTR [rsp+0x38],rax
 5f3a316:	48 85 c0             	test   rax,rax
 5f3a319:	75 45                	jne    5f3a360 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f1f30>
 5f3a31b:	31 c0                	xor    eax,eax
 5f3a31d:	c7 45 00 00 00 00 00 	mov    DWORD PTR [rbp+0x0],0x0
 5f3a324:	66 89 45 04          	mov    WORD PTR [rbp+0x4],ax
 5f3a328:	48 c7 45 08 00 00 00 	mov    QWORD PTR [rbp+0x8],0x0
 5f3a32f:	00
 5f3a330:	48 8b 44 24 68       	mov    rax,QWORD PTR [rsp+0x68]
 5f3a335:	64 48 2b 04 25 28 00 	sub    rax,QWORD PTR fs:0x28
 5f3a33c:	00 00
 5f3a33e:	0f 85 6a 02 00 00    	jne    5f3a5ae <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f217e>
 5f3a344:	48 83 c4 78          	add    rsp,0x78
 5f3a348:	48 89 e8             	mov    rax,rbp
 5f3a34b:	5b                   	pop    rbx
 5f3a34c:	5d                   	pop    rbp
 5f3a34d:	41 5c                	pop    r12
 5f3a34f:	41 5d                	pop    r13
 5f3a351:	41 5e                	pop    r14
 5f3a353:	41 5f                	pop    r15
 5f3a355:	c3                   	ret
 5f3a356:	66 2e 0f 1f 84 00 00 	cs nop WORD PTR [rax+rax*1+0x0]
 5f3a35d:	00 00 00
 5f3a360:	4c 8d 24 07          	lea    r12,[rdi+rax*1]
 5f3a364:	48 89 f3             	mov    rbx,rsi
 5f3a367:	48 8d 54 24 28       	lea    rdx,[rsp+0x28]
 5f3a36c:	4c 89 e6             	mov    rsi,r12
 5f3a36f:	e8 cc 31 28 00       	call   61bd540 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x475110>
 5f3a374:	48 85 c0             	test   rax,rax
 5f3a377:	0f 84 c3 01 00 00    	je     5f3a540 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f2110>
 5f3a37d:	49 29 c4             	sub    r12,rax
 5f3a380:	48 83 7c 24 28 00    	cmp    QWORD PTR [rsp+0x28],0x0
 5f3a386:	48 89 44 24 30       	mov    QWORD PTR [rsp+0x30],rax
 5f3a38b:	4c 89 64 24 38       	mov    QWORD PTR [rsp+0x38],r12
 5f3a390:	c6 43 60 00          	mov    BYTE PTR [rbx+0x60],0x0
 5f3a394:	74 85                	je     5f3a31b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f1eeb>
 5f3a396:	48 8d 44 24 40       	lea    rax,[rsp+0x40]
 5f3a39b:	66 0f ef c9          	pxor   xmm1,xmm1
 5f3a39f:	66 0f ef c0          	pxor   xmm0,xmm0
 5f3a3a3:	45 31 e4             	xor    r12d,r12d
 5f3a3a6:	48 89 44 24 10       	mov    QWORD PTR [rsp+0x10],rax
 5f3a3ab:	4c 8d 6c 24 50       	lea    r13,[rsp+0x50]
 5f3a3b0:	4c 8d 74 24 30       	lea    r14,[rsp+0x30]
 5f3a3b5:	0f 1f 00             	nop    DWORD PTR [rax]
 5f3a3b8:	66 0f 6f d0          	movdqa xmm2,xmm0
 5f3a3bc:	48 8b 74 24 10       	mov    rsi,QWORD PTR [rsp+0x10]
 5f3a3c1:	66 0f ef c0          	pxor   xmm0,xmm0
 5f3a3c5:	4c 89 f2             	mov    rdx,r14
 5f3a3c8:	66 0f 6c d1          	punpcklqdq xmm2,xmm1
 5f3a3cc:	4c 89 ef             	mov    rdi,r13
 5f3a3cf:	0f 29 44 24 40       	movaps XMMWORD PTR [rsp+0x40],xmm0
 5f3a3d4:	0f 29 14 24          	movaps XMMWORD PTR [rsp],xmm2
 5f3a3d8:	e8 03 e8 ff ff       	call   5f38be0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f07b0>
 5f3a3dd:	80 7c 24 50 00       	cmp    BYTE PTR [rsp+0x50],0x0
 5f3a3e2:	0f 85 a8 01 00 00    	jne    5f3a590 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f2160>
 5f3a3e8:	48 8b 4b 50          	mov    rcx,QWORD PTR [rbx+0x50]
 5f3a3ec:	66 0f 6f 04 24       	movdqa xmm0,XMMWORD PTR [rsp]
 5f3a3f1:	48 8b 43 40          	mov    rax,QWORD PTR [rbx+0x40]
 5f3a3f5:	66 0f d4 44 24 40    	paddq  xmm0,XMMWORD PTR [rsp+0x40]
 5f3a3fb:	48 8d 51 f0          	lea    rdx,[rcx-0x10]
 5f3a3ff:	0f 29 44 24 40       	movaps XMMWORD PTR [rsp+0x40],xmm0
 5f3a404:	48 39 d0             	cmp    rax,rdx
 5f3a407:	74 6f                	je     5f3a478 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f2048>
 5f3a409:	66 0f 6f 5c 24 40    	movdqa xmm3,XMMWORD PTR [rsp+0x40]
 5f3a40f:	48 83 c0 10          	add    rax,0x10
 5f3a413:	0f 11 58 f0          	movups XMMWORD PTR [rax-0x10],xmm3
 5f3a417:	48 8b 7c 24 58       	mov    rdi,QWORD PTR [rsp+0x58]
 5f3a41c:	48 89 43 40          	mov    QWORD PTR [rbx+0x40],rax
 5f3a420:	f3 0f 7e 44 24 40    	movq   xmm0,QWORD PTR [rsp+0x40]
 5f3a426:	f3 0f 7e 4c 24 48    	movq   xmm1,QWORD PTR [rsp+0x48]
 5f3a42c:	48 85 ff             	test   rdi,rdi
 5f3a42f:	74 2f                	je     5f3a460 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f2030>
 5f3a431:	66 0f d6 4c 24 18    	movq   QWORD PTR [rsp+0x18],xmm1
 5f3a437:	49 83 c4 01          	add    r12,0x1
 5f3a43b:	66 0f d6 04 24       	movq   QWORD PTR [rsp],xmm0
 5f3a440:	e8 7b 69 4b 00       	call   63f0dc0 <_ZdaPv@plt>
 5f3a445:	4c 3b 64 24 28       	cmp    r12,QWORD PTR [rsp+0x28]
 5f3a44a:	f3 0f 7e 04 24       	movq   xmm0,QWORD PTR [rsp]
 5f3a44f:	f3 0f 7e 4c 24 18    	movq   xmm1,QWORD PTR [rsp+0x18]
 5f3a455:	0f 82 5d ff ff ff    	jb     5f3a3b8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f1f88>
 5f3a45b:	e9 bb fe ff ff       	jmp    5f3a31b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f1eeb>
 5f3a460:	49 83 c4 01          	add    r12,0x1
 5f3a464:	4c 3b 64 24 28       	cmp    r12,QWORD PTR [rsp+0x28]
 5f3a469:	0f 82 49 ff ff ff    	jb     5f3a3b8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f1f88>
 5f3a46f:	e9 a7 fe ff ff       	jmp    5f3a31b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f1eeb>
 5f3a474:	0f 1f 40 00          	nop    DWORD PTR [rax+0x0]
 5f3a478:	48 b9 ff ff ff ff ff 	movabs rcx,0x7ffffffffffffff
 5f3a47f:	ff ff 07
 5f3a482:	4c 8b 7b 58          	mov    r15,QWORD PTR [rbx+0x58]
 5f3a486:	4c 89 fa             	mov    rdx,r15
 5f3a489:	48 2b 53 38          	sub    rdx,QWORD PTR [rbx+0x38]
 5f3a48d:	48 c1 fa 03          	sar    rdx,0x3
 5f3a491:	49 83 ff 01          	cmp    r15,0x1
 5f3a495:	48 83 d2 ff          	adc    rdx,0xffffffffffffffff
 5f3a499:	48 2b 43 48          	sub    rax,QWORD PTR [rbx+0x48]
 5f3a49d:	48 c1 e2 05          	shl    rdx,0x5
 5f3a4a1:	48 c1 f8 04          	sar    rax,0x4
 5f3a4a5:	48 01 d0             	add    rax,rdx
 5f3a4a8:	48 8b 53 30          	mov    rdx,QWORD PTR [rbx+0x30]
 5f3a4ac:	48 2b 53 20          	sub    rdx,QWORD PTR [rbx+0x20]
 5f3a4b0:	48 c1 fa 04          	sar    rdx,0x4
 5f3a4b4:	48 01 d0             	add    rax,rdx
 5f3a4b7:	48 39 c8             	cmp    rax,rcx
 5f3a4ba:	0f 84 f3 00 00 00    	je     5f3a5b3 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f2183>
 5f3a4c0:	48 8b 43 18          	mov    rax,QWORD PTR [rbx+0x18]
 5f3a4c4:	4c 89 fa             	mov    rdx,r15
 5f3a4c7:	48 2b 53 10          	sub    rdx,QWORD PTR [rbx+0x10]
 5f3a4cb:	48 c1 fa 03          	sar    rdx,0x3
 5f3a4cf:	48 29 d0             	sub    rax,rdx
 5f3a4d2:	48 83 f8 01          	cmp    rax,0x1
 5f3a4d6:	76 50                	jbe    5f3a528 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f20f8>
 5f3a4d8:	bf 00 02 00 00       	mov    edi,0x200
 5f3a4dd:	e8 ee 68 4b 00       	call   63f0dd0 <_Znwm@plt>
 5f3a4e2:	49 89 47 08          	mov    QWORD PTR [r15+0x8],rax
 5f3a4e6:	66 0f 6f 64 24 40    	movdqa xmm4,XMMWORD PTR [rsp+0x40]
 5f3a4ec:	48 8b 43 40          	mov    rax,QWORD PTR [rbx+0x40]
 5f3a4f0:	0f 11 20             	movups XMMWORD PTR [rax],xmm4
 5f3a4f3:	48 8b 43 58          	mov    rax,QWORD PTR [rbx+0x58]
 5f3a4f7:	48 8d 50 08          	lea    rdx,[rax+0x8]
 5f3a4fb:	48 8b 40 08          	mov    rax,QWORD PTR [rax+0x8]
 5f3a4ff:	48 89 53 58          	mov    QWORD PTR [rbx+0x58],rdx
 5f3a503:	48 8d 90 00 02 00 00 	lea    rdx,[rax+0x200]
 5f3a50a:	66 48 0f 6e c0       	movq   xmm0,rax
 5f3a50f:	66 48 0f 6e ea       	movq   xmm5,rdx
 5f3a514:	66 0f 6c c5          	punpcklqdq xmm0,xmm5
 5f3a518:	0f 11 43 48          	movups XMMWORD PTR [rbx+0x48],xmm0
 5f3a51c:	e9 f6 fe ff ff       	jmp    5f3a417 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f1fe7>
 5f3a521:	0f 1f 80 00 00 00 00 	nop    DWORD PTR [rax+0x0]
 5f3a528:	48 8d 7b 10          	lea    rdi,[rbx+0x10]
 5f3a52c:	31 d2                	xor    edx,edx
 5f3a52e:	be 01 00 00 00       	mov    esi,0x1
 5f3a533:	e8 88 ea ff ff       	call   5f38fc0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f0b90>
 5f3a538:	4c 8b 7b 58          	mov    r15,QWORD PTR [rbx+0x58]
 5f3a53c:	eb 9a                	jmp    5f3a4d8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f20a8>
 5f3a53e:	66 90                	xchg   ax,ax
 5f3a540:	48 8d 05 b6 d1 4f fa 	lea    rax,[rip+0xfffffffffa4fd1b6]        # 4376fd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5910d33>
 5f3a547:	45 31 c9             	xor    r9d,r9d
 5f3a54a:	31 d2                	xor    edx,edx
 5f3a54c:	48 89 ef             	mov    rdi,rbp
 5f3a54f:	48 89 44 24 50       	mov    QWORD PTR [rsp+0x50],rax
 5f3a554:	48 8d 4c 24 40       	lea    rcx,[rsp+0x40]
 5f3a559:	48 8d 05 78 13 a3 fa 	lea    rax,[rip+0xfffffffffaa31378]        # 96b8d8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x53dcb58>
 5f3a560:	be 02 00 00 00       	mov    esi,0x2
 5f3a565:	4c 8d 44 24 50       	lea    r8,[rsp+0x50]
 5f3a56a:	48 89 44 24 40       	mov    QWORD PTR [rsp+0x40],rax
 5f3a56f:	48 c7 44 24 58 00 00 	mov    QWORD PTR [rsp+0x58],0x0
 5f3a576:	00 00
 5f3a578:	48 c7 44 24 48 21 00 	mov    QWORD PTR [rsp+0x48],0x21
 5f3a57f:	00 00
 5f3a581:	e8 ea 50 29 00       	call   61cf670 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x487240>
 5f3a586:	e9 a5 fd ff ff       	jmp    5f3a330 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f1f00>
 5f3a58b:	0f 1f 44 00 00       	nop    DWORD PTR [rax+rax*1+0x0]
 5f3a590:	0f b7 44 24 50       	movzx  eax,WORD PTR [rsp+0x50]
 5f3a595:	66 89 45 00          	mov    WORD PTR [rbp+0x0],ax
 5f3a599:	8b 44 24 52          	mov    eax,DWORD PTR [rsp+0x52]
 5f3a59d:	89 45 02             	mov    DWORD PTR [rbp+0x2],eax
 5f3a5a0:	48 8b 44 24 58       	mov    rax,QWORD PTR [rsp+0x58]
 5f3a5a5:	48 89 45 08          	mov    QWORD PTR [rbp+0x8],rax
 5f3a5a9:	e9 82 fd ff ff       	jmp    5f3a330 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f1f00>
 5f3a5ae:	e8 bd 67 4b 00       	call   63f0d70 <__stack_chk_fail@plt>
 5f3a5b3:	48 8b 44 24 68       	mov    rax,QWORD PTR [rsp+0x68]
 5f3a5b8:	64 48 2b 04 25 28 00 	sub    rax,QWORD PTR fs:0x28
 5f3a5bf:	00 00
 5f3a5c1:	75 eb                	jne    5f3a5ae <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f217e>
 5f3a5c3:	48 8d 3d c6 73 a2 fa 	lea    rdi,[rip+0xfffffffffaa273c6]        # 961990 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x53e6aa0>
 5f3a5ca:	e8 11 68 4b 00       	call   63f0de0 <_ZSt20__throw_length_errorPKc@plt>
 5f3a5cf:	f3 0f 1e fa          	endbr64
 5f3a5d3:	48 89 c3             	mov    rbx,rax
 5f3a5d6:	e9 d7 fc ff ff       	jmp    5f3a2b2 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f1e82>
