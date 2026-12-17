
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000241d410
 241d410:	55                   	push   rbp
 241d411:	41 57                	push   r15
 241d413:	41 56                	push   r14
 241d415:	41 55                	push   r13
 241d417:	41 54                	push   r12
 241d419:	53                   	push   rbx
 241d41a:	48 83 ec 18          	sub    rsp,0x18
 241d41e:	49 89 d6             	mov    r14,rdx
 241d421:	49 89 f7             	mov    r15,rsi
 241d424:	48 89 fb             	mov    rbx,rdi
 241d427:	0f b6 6a 1b          	movzx  ebp,BYTE PTR [rdx+0x1b]
 241d42b:	48 8b 72 10          	mov    rsi,QWORD PTR [rdx+0x10]
 241d42f:	40 80 f5 01          	xor    bpl,0x1
 241d433:	40 c0 e5 04          	shl    bpl,0x4
 241d437:	40 80 cd 87          	or     bpl,0x87
 241d43b:	48 39 32             	cmp    QWORD PTR [rdx],rsi
 241d43e:	0f 84 52 02 00 00    	je     241d696
 241d444:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 241d448:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 241d44c:	48 ff c6             	inc    rsi
 241d44f:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 241d453:	4d 8b 67 08          	mov    r12,QWORD PTR [r15+0x8]
 241d457:	49 8b 57 10          	mov    rdx,QWORD PTR [r15+0x10]
 241d45b:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 241d460:	75 3c                	jne    241d49e
 241d462:	49 8b 06             	mov    rax,QWORD PTR [r14]
 241d465:	48 39 f0             	cmp    rax,rsi
 241d468:	0f 84 49 02 00 00    	je     241d6b7
 241d46e:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 241d472:	c6 04 31 a5          	mov    BYTE PTR [rcx+rsi*1],0xa5
 241d476:	48 ff c6             	inc    rsi
 241d479:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 241d47d:	48 29 f0             	sub    rax,rsi
 241d480:	48 83 f8 04          	cmp    rax,0x4
 241d484:	0f 86 57 02 00 00    	jbe    241d6e1
 241d48a:	c6 44 31 04 65       	mov    BYTE PTR [rcx+rsi*1+0x4],0x65
 241d48f:	c7 04 31 74 69 74 6c 	mov    DWORD PTR [rcx+rsi*1],0x6c746974
 241d496:	48 83 c6 05          	add    rsi,0x5
 241d49a:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 241d49e:	49 bd 04 00 00 00 00 	movabs r13,0x8000000000000004
 241d4a5:	00 00 80
 241d4a8:	4c 89 f7             	mov    rdi,r14
 241d4ab:	4c 89 e6             	mov    rsi,r12
 241d4ae:	e8 3d b7 1c 00       	call   25e8bf0
 241d4b3:	48 83 f8 02          	cmp    rax,0x2
 241d4b7:	0f 85 79 01 00 00    	jne    241d636
 241d4bd:	49 8b 77 20          	mov    rsi,QWORD PTR [r15+0x20]
 241d4c1:	49 8b 57 28          	mov    rdx,QWORD PTR [r15+0x28]
 241d4c5:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 241d4ca:	75 4a                	jne    241d516
 241d4cc:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 241d4cf:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 241d4d3:	48 39 c1             	cmp    rcx,rax
 241d4d6:	0f 84 30 02 00 00    	je     241d70c
 241d4dc:	49 8b 7e 08          	mov    rdi,QWORD PTR [r14+0x8]
 241d4e0:	c6 04 07 ab          	mov    BYTE PTR [rdi+rax*1],0xab
 241d4e4:	48 ff c0             	inc    rax
 241d4e7:	49 89 46 10          	mov    QWORD PTR [r14+0x10],rax
 241d4eb:	48 29 c1             	sub    rcx,rax
 241d4ee:	48 83 f9 0a          	cmp    rcx,0xa
 241d4f2:	0f 86 47 02 00 00    	jbe    241d73f
 241d4f8:	48 b9 64 65 73 63 72 	movabs rcx,0x7470697263736564
 241d4ff:	69 70 74
 241d502:	48 89 0c 07          	mov    QWORD PTR [rdi+rax*1],rcx
 241d506:	c7 44 07 07 74 69 6f 	mov    DWORD PTR [rdi+rax*1+0x7],0x6e6f6974
 241d50d:	6e
 241d50e:	48 83 c0 0b          	add    rax,0xb
 241d512:	49 89 46 10          	mov    QWORD PTR [r14+0x10],rax
 241d516:	4c 89 f7             	mov    rdi,r14
 241d519:	e8 d2 b6 1c 00       	call   25e8bf0
 241d51e:	48 83 f8 02          	cmp    rax,0x2
 241d522:	0f 85 0e 01 00 00    	jne    241d636
 241d528:	4d 8d 47 58          	lea    r8,[r15+0x58]
 241d52c:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 241d531:	75 3f                	jne    241d572
 241d533:	49 8b 06             	mov    rax,QWORD PTR [r14]
 241d536:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 241d53a:	48 39 f0             	cmp    rax,rsi
 241d53d:	0f 84 30 02 00 00    	je     241d773
 241d543:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 241d547:	c6 04 31 a3          	mov    BYTE PTR [rcx+rsi*1],0xa3
 241d54b:	48 ff c6             	inc    rsi
 241d54e:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 241d552:	48 29 f0             	sub    rax,rsi
 241d555:	48 83 f8 02          	cmp    rax,0x2
 241d559:	0f 86 3e 02 00 00    	jbe    241d79d
 241d55f:	c6 44 31 02 64       	mov    BYTE PTR [rcx+rsi*1+0x2],0x64
 241d564:	66 c7 04 31 65 6e    	mov    WORD PTR [rcx+rsi*1],0x6e65
 241d56a:	48 83 c6 03          	add    rsi,0x3
 241d56e:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 241d572:	48 8d 15 ff c9 03 fe 	lea    rdx,[rip+0xfffffffffe03c9ff]        # 459f78
 241d579:	48 89 e7             	mov    rdi,rsp
 241d57c:	b9 04 00 00 00       	mov    ecx,0x4
 241d581:	4c 89 f6             	mov    rsi,r14
 241d584:	e8 e7 f9 e4 ff       	call   226cf70
 241d589:	4c 39 2c 24          	cmp    QWORD PTR [rsp],r13
 241d58d:	0f 85 c4 00 00 00    	jne    241d657
 241d593:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 241d598:	75 1e                	jne    241d5b8
 241d59a:	48 8d 35 33 fe 1c fe 	lea    rsi,[rip+0xfffffffffe1cfe33]        # 5ed3d4
 241d5a1:	ba 05 00 00 00       	mov    edx,0x5
 241d5a6:	4c 89 f7             	mov    rdi,r14
 241d5a9:	e8 42 b6 1c 00       	call   25e8bf0
 241d5ae:	48 83 f8 02          	cmp    rax,0x2
 241d5b2:	0f 85 b1 00 00 00    	jne    241d669
 241d5b8:	49 8d 77 30          	lea    rsi,[r15+0x30]
 241d5bc:	48 89 e7             	mov    rdi,rsp
 241d5bf:	4c 89 f2             	mov    rdx,r14
 241d5c2:	e8 c9 9d 93 00       	call   2d57390
 241d5c7:	4c 39 2c 24          	cmp    QWORD PTR [rsp],r13
 241d5cb:	0f 85 aa 00 00 00    	jne    241d67b
 241d5d1:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 241d5d6:	75 1a                	jne    241d5f2
 241d5d8:	48 8d 35 f1 c4 03 fe 	lea    rsi,[rip+0xfffffffffe03c4f1]        # 459ad0
 241d5df:	ba 08 00 00 00       	mov    edx,0x8
 241d5e4:	4c 89 f7             	mov    rdi,r14
 241d5e7:	e8 04 b6 1c 00       	call   25e8bf0
 241d5ec:	48 83 f8 02          	cmp    rax,0x2
 241d5f0:	75 77                	jne    241d669
 241d5f2:	49 8d 77 64          	lea    rsi,[r15+0x64]
 241d5f6:	48 89 e7             	mov    rdi,rsp
 241d5f9:	4c 89 f2             	mov    rdx,r14
 241d5fc:	e8 4f 82 08 00       	call   24a5850
 241d601:	4c 39 2c 24          	cmp    QWORD PTR [rsp],r13
 241d605:	75 74                	jne    241d67b
 241d607:	49 8b 57 50          	mov    rdx,QWORD PTR [r15+0x50]
 241d60b:	48 89 e7             	mov    rdi,rsp
 241d60e:	4c 89 f6             	mov    rsi,r14
 241d611:	e8 8a c5 03 00       	call   2459ba0
 241d616:	4c 39 2c 24          	cmp    QWORD PTR [rsp],r13
 241d61a:	75 3b                	jne    241d657
 241d61c:	41 8b 57 78          	mov    edx,DWORD PTR [r15+0x78]
 241d620:	48 89 e7             	mov    rdi,rsp
 241d623:	4c 89 f6             	mov    rsi,r14
 241d626:	e8 65 cf 03 00       	call   245a590
 241d62b:	4c 39 2c 24          	cmp    QWORD PTR [rsp],r13
 241d62f:	75 26                	jne    241d657
 241d631:	4c 89 2b             	mov    QWORD PTR [rbx],r13
 241d634:	eb 0f                	jmp    241d645
 241d636:	49 83 c5 fc          	add    r13,0xfffffffffffffffc
 241d63a:	4c 89 2b             	mov    QWORD PTR [rbx],r13
 241d63d:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 241d641:	48 89 53 10          	mov    QWORD PTR [rbx+0x10],rdx
 241d645:	48 89 d8             	mov    rax,rbx
 241d648:	48 83 c4 18          	add    rsp,0x18
 241d64c:	5b                   	pop    rbx
 241d64d:	41 5c                	pop    r12
 241d64f:	41 5d                	pop    r13
 241d651:	41 5e                	pop    r14
 241d653:	41 5f                	pop    r15
 241d655:	5d                   	pop    rbp
 241d656:	c3                   	ret
 241d657:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 241d65c:	48 89 43 10          	mov    QWORD PTR [rbx+0x10],rax
 241d660:	0f 10 04 24          	movups xmm0,XMMWORD PTR [rsp]
 241d664:	0f 11 03             	movups XMMWORD PTR [rbx],xmm0
 241d667:	eb dc                	jmp    241d645
 241d669:	49 83 c5 fc          	add    r13,0xfffffffffffffffc
 241d66d:	4c 89 2c 24          	mov    QWORD PTR [rsp],r13
 241d671:	48 89 44 24 08       	mov    QWORD PTR [rsp+0x8],rax
 241d676:	48 89 54 24 10       	mov    QWORD PTR [rsp+0x10],rdx
 241d67b:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 241d680:	48 89 43 10          	mov    QWORD PTR [rbx+0x10],rax
 241d684:	48 8b 04 24          	mov    rax,QWORD PTR [rsp]
 241d688:	48 89 03             	mov    QWORD PTR [rbx],rax
 241d68b:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 241d690:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 241d694:	eb af                	jmp    241d645
 241d696:	ba 01 00 00 00       	mov    edx,0x1
 241d69b:	b9 01 00 00 00       	mov    ecx,0x1
 241d6a0:	41 b8 01 00 00 00    	mov    r8d,0x1
 241d6a6:	4c 89 f7             	mov    rdi,r14
 241d6a9:	e8 a2 09 f0 ff       	call   231e050
 241d6ae:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 241d6b2:	e9 8d fd ff ff       	jmp    241d444
 241d6b7:	49 89 d5             	mov    r13,rdx
 241d6ba:	ba 01 00 00 00       	mov    edx,0x1
 241d6bf:	b9 01 00 00 00       	mov    ecx,0x1
 241d6c4:	41 b8 01 00 00 00    	mov    r8d,0x1
 241d6ca:	4c 89 f7             	mov    rdi,r14
 241d6cd:	e8 7e 09 f0 ff       	call   231e050
 241d6d2:	4c 89 ea             	mov    rdx,r13
 241d6d5:	49 8b 06             	mov    rax,QWORD PTR [r14]
 241d6d8:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 241d6dc:	e9 8d fd ff ff       	jmp    241d46e
 241d6e1:	49 89 d5             	mov    r13,rdx
 241d6e4:	ba 05 00 00 00       	mov    edx,0x5
 241d6e9:	b9 01 00 00 00       	mov    ecx,0x1
 241d6ee:	41 b8 01 00 00 00    	mov    r8d,0x1
 241d6f4:	4c 89 f7             	mov    rdi,r14
 241d6f7:	e8 54 09 f0 ff       	call   231e050
 241d6fc:	4c 89 ea             	mov    rdx,r13
 241d6ff:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 241d703:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 241d707:	e9 7e fd ff ff       	jmp    241d48a
 241d70c:	49 89 d4             	mov    r12,rdx
 241d70f:	ba 01 00 00 00       	mov    edx,0x1
 241d714:	b9 01 00 00 00       	mov    ecx,0x1
 241d719:	41 b8 01 00 00 00    	mov    r8d,0x1
 241d71f:	4c 89 f7             	mov    rdi,r14
 241d722:	48 89 f5             	mov    rbp,rsi
 241d725:	48 89 c6             	mov    rsi,rax
 241d728:	e8 23 09 f0 ff       	call   231e050
 241d72d:	4c 89 e2             	mov    rdx,r12
 241d730:	48 89 ee             	mov    rsi,rbp
 241d733:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 241d736:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 241d73a:	e9 9d fd ff ff       	jmp    241d4dc
 241d73f:	49 89 d4             	mov    r12,rdx
 241d742:	ba 0b 00 00 00       	mov    edx,0xb
 241d747:	b9 01 00 00 00       	mov    ecx,0x1
 241d74c:	41 b8 01 00 00 00    	mov    r8d,0x1
 241d752:	4c 89 f7             	mov    rdi,r14
 241d755:	48 89 f5             	mov    rbp,rsi
 241d758:	48 89 c6             	mov    rsi,rax
 241d75b:	e8 f0 08 f0 ff       	call   231e050
 241d760:	4c 89 e2             	mov    rdx,r12
 241d763:	48 89 ee             	mov    rsi,rbp
 241d766:	49 8b 7e 08          	mov    rdi,QWORD PTR [r14+0x8]
 241d76a:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 241d76e:	e9 85 fd ff ff       	jmp    241d4f8
 241d773:	ba 01 00 00 00       	mov    edx,0x1
 241d778:	b9 01 00 00 00       	mov    ecx,0x1
 241d77d:	4d 89 c4             	mov    r12,r8
 241d780:	41 b8 01 00 00 00    	mov    r8d,0x1
 241d786:	4c 89 f7             	mov    rdi,r14
 241d789:	e8 c2 08 f0 ff       	call   231e050
 241d78e:	4d 89 e0             	mov    r8,r12
 241d791:	49 8b 06             	mov    rax,QWORD PTR [r14]
 241d794:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 241d798:	e9 a6 fd ff ff       	jmp    241d543
 241d79d:	ba 03 00 00 00       	mov    edx,0x3
 241d7a2:	b9 01 00 00 00       	mov    ecx,0x1
 241d7a7:	4d 89 c4             	mov    r12,r8
 241d7aa:	41 b8 01 00 00 00    	mov    r8d,0x1
 241d7b0:	4c 89 f7             	mov    rdi,r14
 241d7b3:	e8 98 08 f0 ff       	call   231e050
 241d7b8:	4d 89 e0             	mov    r8,r12
 241d7bb:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 241d7bf:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 241d7c3:	e9 97 fd ff ff       	jmp    241d55f
