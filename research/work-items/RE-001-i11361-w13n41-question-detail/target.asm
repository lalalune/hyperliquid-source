
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002f173b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e31080>:
 2f173b0:	55                   	push   rbp
 2f173b1:	41 57                	push   r15
 2f173b3:	41 56                	push   r14
 2f173b5:	41 55                	push   r13
 2f173b7:	41 54                	push   r12
 2f173b9:	53                   	push   rbx
 2f173ba:	48 81 ec 88 00 00 00 	sub    rsp,0x88
 2f173c1:	48 89 d0             	mov    rax,rdx
 2f173c4:	48 89 fb             	mov    rbx,rdi
 2f173c7:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 2f173cc:	48 89 ca             	mov    rdx,rcx
 2f173cf:	48 89 c1             	mov    rcx,rax
 2f173d2:	ff 15 08 18 5d 03    	call   QWORD PTR [rip+0x35d1808]        # 64e8be0 <__register_atfork@plt+0xf7050>
 2f173d8:	0f b7 44 24 10       	movzx  eax,WORD PTR [rsp+0x10]
 2f173dd:	3d a2 01 00 00       	cmp    eax,0x1a2
 2f173e2:	0f 85 9d 00 00 00    	jne    2f17485 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30fab>
 2f173e8:	0f 10 44 24 18       	movups xmm0,XMMWORD PTR [rsp+0x18]
 2f173ed:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 2f173f2:	48 8b 6c 24 28       	mov    rbp,QWORD PTR [rsp+0x28]
 2f173f7:	48 85 c0             	test   rax,rax
 2f173fa:	0f 84 dc 00 00 00    	je     2f174dc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30f54>
 2f17400:	48 83 f8 01          	cmp    rax,0x1
 2f17404:	0f 85 4a 01 00 00    	jne    2f17554 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30edc>
 2f1740a:	4c 8b 75 10          	mov    r14,QWORD PTR [rbp+0x10]
 2f1740e:	41 bc 01 00 00 00    	mov    r12d,0x1
 2f17414:	41 bf 01 00 00 00    	mov    r15d,0x1
 2f1741a:	4d 85 f6             	test   r14,r14
 2f1741d:	0f 29 04 24          	movaps XMMWORD PTR [rsp],xmm0
 2f17421:	74 2c                	je     2f1744f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30fe1>
 2f17423:	4c 8b 6d 08          	mov    r13,QWORD PTR [rbp+0x8]
 2f17427:	4c 89 f7             	mov    rdi,r14
 2f1742a:	ff 15 50 80 5c 03    	call   QWORD PTR [rip+0x35c8050]        # 64df480 <__register_atfork@plt+0xed8f0>
 2f17430:	48 85 c0             	test   rax,rax
 2f17433:	0f 84 5e 01 00 00    	je     2f17597 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30e99>
 2f17439:	49 89 c7             	mov    r15,rax
 2f1743c:	48 89 c7             	mov    rdi,rax
 2f1743f:	4c 89 ee             	mov    rsi,r13
 2f17442:	4c 89 f2             	mov    rdx,r14
 2f17445:	ff 15 bd 80 5c 03    	call   QWORD PTR [rip+0x35c80bd]        # 64df508 <__register_atfork@plt+0xed978>
 2f1744b:	0f 28 04 24          	movaps xmm0,XMMWORD PTR [rsp]
 2f1744f:	4c 8b 6d 28          	mov    r13,QWORD PTR [rbp+0x28]
 2f17453:	4d 85 ed             	test   r13,r13
 2f17456:	0f 84 02 01 00 00    	je     2f1755e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30ed2>
 2f1745c:	48 8b 6d 20          	mov    rbp,QWORD PTR [rbp+0x20]
 2f17460:	4c 89 ef             	mov    rdi,r13
 2f17463:	ff 15 17 80 5c 03    	call   QWORD PTR [rip+0x35c8017]        # 64df480 <__register_atfork@plt+0xed8f0>
 2f17469:	48 85 c0             	test   rax,rax
 2f1746c:	0f 85 ca 00 00 00    	jne    2f1753c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30ef4>
 2f17472:	bf 01 00 00 00       	mov    edi,0x1
 2f17477:	4c 89 ee             	mov    rsi,r13
 2f1747a:	ff 15 18 80 5c 03    	call   QWORD PTR [rip+0x35c8018]        # 64df498 <__register_atfork@plt+0xed908>
 2f17480:	e9 2e 01 00 00       	jmp    2f175b3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30e7d>
 2f17485:	0f b7 4c 24 16       	movzx  ecx,WORD PTR [rsp+0x16]
 2f1748a:	66 89 4b 06          	mov    WORD PTR [rbx+0x6],cx
 2f1748e:	8b 4c 24 12          	mov    ecx,DWORD PTR [rsp+0x12]
 2f17492:	89 4b 02             	mov    DWORD PTR [rbx+0x2],ecx
 2f17495:	48 8b 4c 24 28       	mov    rcx,QWORD PTR [rsp+0x28]
 2f1749a:	0f 28 44 24 40       	movaps xmm0,XMMWORD PTR [rsp+0x40]
 2f1749f:	0f 29 43 30          	movaps XMMWORD PTR [rbx+0x30],xmm0
 2f174a3:	0f 28 44 24 50       	movaps xmm0,XMMWORD PTR [rsp+0x50]
 2f174a8:	0f 29 43 40          	movaps XMMWORD PTR [rbx+0x40],xmm0
 2f174ac:	0f 28 44 24 60       	movaps xmm0,XMMWORD PTR [rsp+0x60]
 2f174b1:	0f 29 43 50          	movaps XMMWORD PTR [rbx+0x50],xmm0
 2f174b5:	0f 28 44 24 70       	movaps xmm0,XMMWORD PTR [rsp+0x70]
 2f174ba:	0f 29 43 60          	movaps XMMWORD PTR [rbx+0x60],xmm0
 2f174be:	0f 28 44 24 30       	movaps xmm0,XMMWORD PTR [rsp+0x30]
 2f174c3:	0f 29 43 20          	movaps XMMWORD PTR [rbx+0x20],xmm0
 2f174c7:	0f 10 44 24 18       	movups xmm0,XMMWORD PTR [rsp+0x18]
 2f174cc:	66 89 03             	mov    WORD PTR [rbx],ax
 2f174cf:	0f 11 43 08          	movups XMMWORD PTR [rbx+0x8],xmm0
 2f174d3:	48 89 4b 18          	mov    QWORD PTR [rbx+0x18],rcx
 2f174d7:	e9 a6 00 00 00       	jmp    2f17582 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30eae>
 2f174dc:	4c 8b 75 10          	mov    r14,QWORD PTR [rbp+0x10]
 2f174e0:	41 bc 01 00 00 00    	mov    r12d,0x1
 2f174e6:	41 bf 01 00 00 00    	mov    r15d,0x1
 2f174ec:	4d 85 f6             	test   r14,r14
 2f174ef:	0f 29 04 24          	movaps XMMWORD PTR [rsp],xmm0
 2f174f3:	74 2c                	je     2f17521 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30f0f>
 2f174f5:	4c 8b 6d 08          	mov    r13,QWORD PTR [rbp+0x8]
 2f174f9:	4c 89 f7             	mov    rdi,r14
 2f174fc:	ff 15 7e 7f 5c 03    	call   QWORD PTR [rip+0x35c7f7e]        # 64df480 <__register_atfork@plt+0xed8f0>
 2f17502:	48 85 c0             	test   rax,rax
 2f17505:	0f 84 8c 00 00 00    	je     2f17597 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30e99>
 2f1750b:	49 89 c7             	mov    r15,rax
 2f1750e:	48 89 c7             	mov    rdi,rax
 2f17511:	4c 89 ee             	mov    rsi,r13
 2f17514:	4c 89 f2             	mov    rdx,r14
 2f17517:	ff 15 eb 7f 5c 03    	call   QWORD PTR [rip+0x35c7feb]        # 64df508 <__register_atfork@plt+0xed978>
 2f1751d:	0f 28 04 24          	movaps xmm0,XMMWORD PTR [rsp]
 2f17521:	4c 8b 6d 28          	mov    r13,QWORD PTR [rbp+0x28]
 2f17525:	4d 85 ed             	test   r13,r13
 2f17528:	74 34                	je     2f1755e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30ed2>
 2f1752a:	48 8b 6d 20          	mov    rbp,QWORD PTR [rbp+0x20]
 2f1752e:	4c 89 ef             	mov    rdi,r13
 2f17531:	ff 15 49 7f 5c 03    	call   QWORD PTR [rip+0x35c7f49]        # 64df480 <__register_atfork@plt+0xed8f0>
 2f17537:	48 85 c0             	test   rax,rax
 2f1753a:	74 69                	je     2f175a5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30e8b>
 2f1753c:	49 89 c4             	mov    r12,rax
 2f1753f:	48 89 c7             	mov    rdi,rax
 2f17542:	48 89 ee             	mov    rsi,rbp
 2f17545:	4c 89 ea             	mov    rdx,r13
 2f17548:	ff 15 ba 7f 5c 03    	call   QWORD PTR [rip+0x35c7fba]        # 64df508 <__register_atfork@plt+0xed978>
 2f1754e:	0f 28 04 24          	movaps xmm0,XMMWORD PTR [rsp]
 2f17552:	eb 0d                	jmp    2f17561 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30ecf>
 2f17554:	48 c7 43 08 02 00 00 	mov    QWORD PTR [rbx+0x8],0x2
 2f1755b:	00
 2f1755c:	eb 1f                	jmp    2f1757d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30eb3>
 2f1755e:	45 31 ed             	xor    r13d,r13d
 2f17561:	0f 11 43 08          	movups XMMWORD PTR [rbx+0x8],xmm0
 2f17565:	4c 89 73 18          	mov    QWORD PTR [rbx+0x18],r14
 2f17569:	4c 89 7b 20          	mov    QWORD PTR [rbx+0x20],r15
 2f1756d:	4c 89 73 28          	mov    QWORD PTR [rbx+0x28],r14
 2f17571:	4c 89 6b 30          	mov    QWORD PTR [rbx+0x30],r13
 2f17575:	4c 89 63 38          	mov    QWORD PTR [rbx+0x38],r12
 2f17579:	4c 89 6b 40          	mov    QWORD PTR [rbx+0x40],r13
 2f1757d:	66 c7 03 a2 01       	mov    WORD PTR [rbx],0x1a2
 2f17582:	48 89 d8             	mov    rax,rbx
 2f17585:	48 81 c4 88 00 00 00 	add    rsp,0x88
 2f1758c:	5b                   	pop    rbx
 2f1758d:	41 5c                	pop    r12
 2f1758f:	41 5d                	pop    r13
 2f17591:	41 5e                	pop    r14
 2f17593:	41 5f                	pop    r15
 2f17595:	5d                   	pop    rbp
 2f17596:	c3                   	ret
 2f17597:	bf 01 00 00 00       	mov    edi,0x1
 2f1759c:	4c 89 f6             	mov    rsi,r14
 2f1759f:	ff 15 f3 7e 5c 03    	call   QWORD PTR [rip+0x35c7ef3]        # 64df498 <__register_atfork@plt+0xed908>
 2f175a5:	bf 01 00 00 00       	mov    edi,0x1
 2f175aa:	4c 89 ee             	mov    rsi,r13
 2f175ad:	ff 15 e5 7e 5c 03    	call   QWORD PTR [rip+0x35c7ee5]        # 64df498 <__register_atfork@plt+0xed908>
 2f175b3:	0f 0b                	ud2
 2f175b5:	eb 00                	jmp    2f175b7 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30e79>
 2f175b7:	48 89 c3             	mov    rbx,rax
 2f175ba:	4d 85 f6             	test   r14,r14
 2f175bd:	74 0e                	je     2f175cd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e30e63>
 2f175bf:	4c 89 ff             	mov    rdi,r15
 2f175c2:	4c 89 f6             	mov    rsi,r14
 2f175c5:	31 d2                	xor    edx,edx
 2f175c7:	ff 15 d3 7e 5c 03    	call   QWORD PTR [rip+0x35c7ed3]        # 64df4a0 <__register_atfork@plt+0xed910>
 2f175cd:	48 89 df             	mov    rdi,rbx
 2f175d0:	e8 7b 94 4d 03       	call   63f0a50 <_Unwind_Resume@plt>
