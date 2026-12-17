
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000003bf6520
 3bf6520:	55                   	push   rbp
 3bf6521:	41 57                	push   r15
 3bf6523:	41 56                	push   r14
 3bf6525:	41 55                	push   r13
 3bf6527:	41 54                	push   r12
 3bf6529:	53                   	push   rbx
 3bf652a:	48 81 ec 18 01 00 00 	sub    rsp,0x118
 3bf6531:	48 89 fb             	mov    rbx,rdi
 3bf6534:	48 89 74 24 48       	mov    QWORD PTR [rsp+0x48],rsi
 3bf6539:	4c 8b bf a0 03 00 00 	mov    r15,QWORD PTR [rdi+0x3a0]
 3bf6540:	0f 10 87 78 03 00 00 	movups xmm0,XMMWORD PTR [rdi+0x378]
 3bf6547:	0f 11 04 24          	movups XMMWORD PTR [rsp],xmm0
 3bf654b:	48 8d 44 24 48       	lea    rax,[rsp+0x48]
 3bf6550:	48 89 44 24 10       	mov    QWORD PTR [rsp+0x10],rax
 3bf6555:	48 8d bc 24 90 00 00 00 	lea    rdi,[rsp+0x90]
 3bf655d:	48 89 e6             	mov    rsi,rsp
 3bf6560:	e8 4b 72 07 00       	call   3c6d7b0
 3bf6565:	4c 8b b4 24 a8 00 00 00 	mov    r14,QWORD PTR [rsp+0xa8]
 3bf656d:	4c 89 f7             	mov    rdi,r14
 3bf6570:	4c 89 fe             	mov    rsi,r15
 3bf6573:	ff 15 6f 30 8f 02    	call   QWORD PTR [rip+0x28f306f]        # 64e95e8
 3bf6579:	48 8b b4 24 90 00 00 00 	mov    rsi,QWORD PTR [rsp+0x90]
 3bf6581:	48 8b 8c 24 98 00 00 00 	mov    rcx,QWORD PTR [rsp+0x98]
 3bf6589:	48 8b 94 24 a0 00 00 00 	mov    rdx,QWORD PTR [rsp+0xa0]
 3bf6591:	48 89 f0             	mov    rax,rsi
 3bf6594:	48 f7 d8             	neg    rax
 3bf6597:	71 16                	jno    3bf65af
 3bf6599:	31 c0                	xor    eax,eax
 3bf659b:	48 85 c9             	test   rcx,rcx
 3bf659e:	0f 95 c0             	setne  al
 3bf65a1:	4c 89 f7             	mov    rdi,r14
 3bf65a4:	48 0f 44 f9          	cmove  rdi,rcx
 3bf65a8:	31 f6                	xor    esi,esi
 3bf65aa:	49 89 c6             	mov    r14,rax
 3bf65ad:	eb 05                	jmp    3bf65b4
 3bf65af:	b8 02 00 00 00       	mov    eax,0x2
 3bf65b4:	48 81 c3 70 03 00 00 	add    rbx,0x370
 3bf65bb:	48 89 44 24 48       	mov    QWORD PTR [rsp+0x48],rax
 3bf65c0:	48 89 74 24 50       	mov    QWORD PTR [rsp+0x50],rsi
 3bf65c5:	48 89 4c 24 58       	mov    QWORD PTR [rsp+0x58],rcx
 3bf65ca:	48 89 54 24 60       	mov    QWORD PTR [rsp+0x60],rdx
 3bf65cf:	4c 89 74 24 68       	mov    QWORD PTR [rsp+0x68],r14
 3bf65d4:	48 c7 44 24 70 00 00 00 00 	mov    QWORD PTR [rsp+0x70],0x0
 3bf65dd:	48 89 4c 24 78       	mov    QWORD PTR [rsp+0x78],rcx
 3bf65e2:	48 89 94 24 80 00 00 00 	mov    QWORD PTR [rsp+0x80],rdx
 3bf65ea:	48 89 bc 24 88 00 00 00 	mov    QWORD PTR [rsp+0x88],rdi
 3bf65f2:	4c 8d bc 24 90 00 00 00 	lea    r15,[rsp+0x90]
 3bf65fa:	4c 8d a4 24 e0 00 00 00 	lea    r12,[rsp+0xe0]
 3bf6602:	4c 8d ac 24 00 01 00 00 	lea    r13,[rsp+0x100]
 3bf660a:	48 89 e5             	mov    rbp,rsp
 3bf660d:	49 be 01 00 00 00 00 00 00 80 	movabs r14,0x8000000000000001
 3bf6617:	48 83 f8 02          	cmp    rax,0x2
 3bf661b:	74 0e                	je     3bf662b
 3bf661d:	eb 71                	jmp    3bf6690
 3bf661f:	90                   	nop
 3bf6620:	48 8b 44 24 48       	mov    rax,QWORD PTR [rsp+0x48]
 3bf6625:	48 83 f8 02          	cmp    rax,0x2
 3bf6629:	75 65                	jne    3bf6690
 3bf662b:	48 8b 44 24 68       	mov    rax,QWORD PTR [rsp+0x68]
 3bf6630:	48 85 c0             	test   rax,rax
 3bf6633:	0f 84 69 02 00 00    	je     3bf68a2
 3bf6639:	48 8b 4c 24 60       	mov    rcx,QWORD PTR [rsp+0x60]
 3bf663e:	48 8d 51 01          	lea    rdx,[rcx+0x1]
 3bf6642:	48 8b 74 24 50       	mov    rsi,QWORD PTR [rsp+0x50]
 3bf6647:	48 8b 7c 24 58       	mov    rdi,QWORD PTR [rsp+0x58]
 3bf664c:	48 39 f2             	cmp    rdx,rsi
 3bf664f:	ba 00 00 00 00       	mov    edx,0x0
 3bf6654:	48 0f 42 f2          	cmovb  rsi,rdx
 3bf6658:	48 f7 de             	neg    rsi
 3bf665b:	48 8d 14 31          	lea    rdx,[rcx+rsi*1]
 3bf665f:	48 ff c2             	inc    rdx
 3bf6662:	48 89 54 24 60       	mov    QWORD PTR [rsp+0x60],rdx
 3bf6667:	48 ff c8             	dec    rax
 3bf666a:	48 89 44 24 68       	mov    QWORD PTR [rsp+0x68],rax
 3bf666f:	48 8d 04 89          	lea    rax,[rcx+rcx*4]
 3bf6673:	0f 10 04 87          	movups xmm0,XMMWORD PTR [rdi+rax*4]
 3bf6677:	0f 29 04 24          	movaps XMMWORD PTR [rsp],xmm0
 3bf667b:	8b 44 87 10          	mov    eax,DWORD PTR [rdi+rax*4+0x10]
 3bf667f:	eb 46                	jmp    3bf66c7
 3bf6681:	66 66 66 66 66 66 2e 0f 1f 84 00 00 00 00 00 	data16 data16 data16 data16 data16 cs nop WORD PTR [rax+rax*1+0x0]
 3bf6690:	4c 89 ff             	mov    rdi,r15
 3bf6693:	48 8d 74 24 48       	lea    rsi,[rsp+0x48]
 3bf6698:	e8 43 2e d1 ff       	call   39094e0
 3bf669d:	48 8b 84 24 90 00 00 00 	mov    rax,QWORD PTR [rsp+0x90]
 3bf66a5:	48 85 c0             	test   rax,rax
 3bf66a8:	0f 84 ed 01 00 00    	je     3bf689b
 3bf66ae:	48 8b 8c 24 a0 00 00 00 	mov    rcx,QWORD PTR [rsp+0xa0]
 3bf66b6:	48 8d 0c 89          	lea    rcx,[rcx+rcx*4]
 3bf66ba:	0f 10 44 88 08       	movups xmm0,XMMWORD PTR [rax+rcx*4+0x8]
 3bf66bf:	0f 29 04 24          	movaps XMMWORD PTR [rsp],xmm0
 3bf66c3:	8b 44 88 18          	mov    eax,DWORD PTR [rax+rcx*4+0x18]
 3bf66c7:	89 44 24 10          	mov    DWORD PTR [rsp+0x10],eax
 3bf66cb:	8b 44 24 10          	mov    eax,DWORD PTR [rsp+0x10]
 3bf66cf:	89 84 24 f0 00 00 00 	mov    DWORD PTR [rsp+0xf0],eax
 3bf66d6:	0f 28 04 24          	movaps xmm0,XMMWORD PTR [rsp]
 3bf66da:	0f 29 84 24 e0 00 00 00 	movaps XMMWORD PTR [rsp+0xe0],xmm0
 3bf66e2:	4c 89 ff             	mov    rdi,r15
 3bf66e5:	48 89 de             	mov    rsi,rbx
 3bf66e8:	4c 89 e2             	mov    rdx,r12
 3bf66eb:	e8 10 f6 b1 00       	call   4715d00
 3bf66f0:	48 8b b4 24 90 00 00 00 	mov    rsi,QWORD PTR [rsp+0x90]
 3bf66f8:	48 89 f0             	mov    rax,rsi
 3bf66fb:	48 f7 d8             	neg    rax
 3bf66fe:	70 30                	jo     3bf6730
 3bf6700:	4c 39 f6             	cmp    rsi,r14
 3bf6703:	0f 84 17 ff ff ff    	je     3bf6620
 3bf6709:	48 85 f6             	test   rsi,rsi
 3bf670c:	0f 84 a4 00 00 00    	je     3bf67b6
 3bf6712:	48 8b bc 24 98 00 00 00 	mov    rdi,QWORD PTR [rsp+0x98]
 3bf671a:	48 c1 e6 05          	shl    rsi,0x5
 3bf671e:	31 d2                	xor    edx,edx
 3bf6720:	ff 15 7a 8d 8e 02    	call   QWORD PTR [rip+0x28e8d7a]        # 64df4a0
 3bf6726:	e9 8b 00 00 00       	jmp    3bf67b6
 3bf672b:	0f 1f 44 00 00       	nop    DWORD PTR [rax+rax*1+0x0]
 3bf6730:	48 8b 8c 24 98 00 00 00 	mov    rcx,QWORD PTR [rsp+0x98]
 3bf6738:	48 85 c9             	test   rcx,rcx
 3bf673b:	74 43                	je     3bf6780
 3bf673d:	48 8b 94 24 a0 00 00 00 	mov    rdx,QWORD PTR [rsp+0xa0]
 3bf6745:	48 8b 84 24 a8 00 00 00 	mov    rax,QWORD PTR [rsp+0xa8]
 3bf674d:	48 c7 44 24 08 00 00 00 00 	mov    QWORD PTR [rsp+0x8],0x0
 3bf6756:	48 89 4c 24 10       	mov    QWORD PTR [rsp+0x10],rcx
 3bf675b:	48 89 54 24 18       	mov    QWORD PTR [rsp+0x18],rdx
 3bf6760:	48 c7 44 24 28 00 00 00 00 	mov    QWORD PTR [rsp+0x28],0x0
 3bf6769:	48 89 4c 24 30       	mov    QWORD PTR [rsp+0x30],rcx
 3bf676e:	48 89 54 24 38       	mov    QWORD PTR [rsp+0x38],rdx
 3bf6773:	b9 01 00 00 00       	mov    ecx,0x1
 3bf6778:	eb 0a                	jmp    3bf6784
 3bf677a:	66 0f 1f 44 00 00    	nop    WORD PTR [rax+rax*1+0x0]
 3bf6780:	31 c9                	xor    ecx,ecx
 3bf6782:	31 c0                	xor    eax,eax
 3bf6784:	48 89 0c 24          	mov    QWORD PTR [rsp],rcx
 3bf6788:	48 89 4c 24 20       	mov    QWORD PTR [rsp+0x20],rcx
 3bf678d:	48 89 44 24 40       	mov    QWORD PTR [rsp+0x40],rax
 3bf6792:	66 66 66 66 66 2e 0f 1f 84 00 00 00 00 00 	data16 data16 data16 data16 cs nop WORD PTR [rax+rax*1+0x0]
 3bf67a0:	4c 89 ef             	mov    rdi,r13
 3bf67a3:	48 89 ee             	mov    rsi,rbp
 3bf67a6:	e8 95 f2 d0 ff       	call   3905a40
 3bf67ab:	48 83 bc 24 00 01 00 00 00 	cmp    QWORD PTR [rsp+0x100],0x0
 3bf67b4:	75 ea                	jne    3bf67a0
 3bf67b6:	48 8b 84 24 b0 00 00 00 	mov    rax,QWORD PTR [rsp+0xb0]
 3bf67be:	48 b9 00 00 00 00 00 00 00 80 	movabs rcx,0x8000000000000000
 3bf67c8:	48 39 c8             	cmp    rax,rcx
 3bf67cb:	75 53                	jne    3bf6820
 3bf67cd:	48 8b 8c 24 b8 00 00 00 	mov    rcx,QWORD PTR [rsp+0xb8]
 3bf67d5:	48 85 c9             	test   rcx,rcx
 3bf67d8:	0f 84 82 00 00 00    	je     3bf6860
 3bf67de:	48 8b 94 24 c0 00 00 00 	mov    rdx,QWORD PTR [rsp+0xc0]
 3bf67e6:	48 8b 84 24 c8 00 00 00 	mov    rax,QWORD PTR [rsp+0xc8]
 3bf67ee:	48 c7 44 24 08 00 00 00 00 	mov    QWORD PTR [rsp+0x8],0x0
 3bf67f7:	48 89 4c 24 10       	mov    QWORD PTR [rsp+0x10],rcx
 3bf67fc:	48 89 54 24 18       	mov    QWORD PTR [rsp+0x18],rdx
 3bf6801:	48 c7 44 24 28 00 00 00 00 	mov    QWORD PTR [rsp+0x28],0x0
 3bf680a:	48 89 4c 24 30       	mov    QWORD PTR [rsp+0x30],rcx
 3bf680f:	48 89 54 24 38       	mov    QWORD PTR [rsp+0x38],rdx
 3bf6814:	b9 01 00 00 00       	mov    ecx,0x1
 3bf6819:	eb 49                	jmp    3bf6864
 3bf681b:	0f 1f 44 00 00       	nop    DWORD PTR [rax+rax*1+0x0]
 3bf6820:	48 85 c0             	test   rax,rax
 3bf6823:	0f 84 f7 fd ff ff    	je     3bf6620
 3bf6829:	48 8b bc 24 b8 00 00 00 	mov    rdi,QWORD PTR [rsp+0xb8]
 3bf6831:	48 c1 e0 03          	shl    rax,0x3
 3bf6835:	48 8d 34 40          	lea    rsi,[rax+rax*2]
 3bf6839:	31 d2                	xor    edx,edx
 3bf683b:	ff 15 5f 8c 8e 02    	call   QWORD PTR [rip+0x28e8c5f]        # 64df4a0
 3bf6841:	48 8b 44 24 48       	mov    rax,QWORD PTR [rsp+0x48]
 3bf6846:	48 83 f8 02          	cmp    rax,0x2
 3bf684a:	0f 85 40 fe ff ff    	jne    3bf6690
 3bf6850:	e9 d6 fd ff ff       	jmp    3bf662b
 3bf6855:	66 66 2e 0f 1f 84 00 00 00 00 00 	data16 cs nop WORD PTR [rax+rax*1+0x0]
 3bf6860:	31 c9                	xor    ecx,ecx
 3bf6862:	31 c0                	xor    eax,eax
 3bf6864:	48 89 0c 24          	mov    QWORD PTR [rsp],rcx
 3bf6868:	48 89 4c 24 20       	mov    QWORD PTR [rsp+0x20],rcx
 3bf686d:	48 89 44 24 40       	mov    QWORD PTR [rsp+0x40],rax
 3bf6872:	66 66 66 66 66 2e 0f 1f 84 00 00 00 00 00 	data16 data16 data16 data16 cs nop WORD PTR [rax+rax*1+0x0]
 3bf6880:	4c 89 ef             	mov    rdi,r13
 3bf6883:	48 89 ee             	mov    rsi,rbp
 3bf6886:	e8 05 79 d1 ff       	call   390e190
 3bf688b:	48 83 bc 24 00 01 00 00 00 	cmp    QWORD PTR [rsp+0x100],0x0
 3bf6894:	75 ea                	jne    3bf6880
 3bf6896:	e9 85 fd ff ff       	jmp    3bf6620
 3bf689b:	83 7c 24 48 02       	cmp    DWORD PTR [rsp+0x48],0x2
 3bf68a0:	75 21                	jne    3bf68c3
 3bf68a2:	48 8b 44 24 50       	mov    rax,QWORD PTR [rsp+0x50]
 3bf68a7:	48 85 c0             	test   rax,rax
 3bf68aa:	74 3a                	je     3bf68e6
 3bf68ac:	48 8b 7c 24 58       	mov    rdi,QWORD PTR [rsp+0x58]
 3bf68b1:	48 c1 e0 02          	shl    rax,0x2
 3bf68b5:	48 8d 34 80          	lea    rsi,[rax+rax*4]
 3bf68b9:	31 d2                	xor    edx,edx
 3bf68bb:	ff 15 df 8b 8e 02    	call   QWORD PTR [rip+0x28e8bdf]        # 64df4a0
 3bf68c1:	eb 23                	jmp    3bf68e6
 3bf68c3:	48 8d 9c 24 90 00 00 00 	lea    rbx,[rsp+0x90]
 3bf68cb:	4c 8d 74 24 48       	lea    r14,[rsp+0x48]
 3bf68d0:	48 89 df             	mov    rdi,rbx
 3bf68d3:	4c 89 f6             	mov    rsi,r14
 3bf68d6:	e8 05 2c d1 ff       	call   39094e0
 3bf68db:	48 83 bc 24 90 00 00 00 00 	cmp    QWORD PTR [rsp+0x90],0x0
 3bf68e4:	75 ea                	jne    3bf68d0
 3bf68e6:	48 81 c4 18 01 00 00 	add    rsp,0x118
 3bf68ed:	5b                   	pop    rbx
 3bf68ee:	41 5c                	pop    r12
 3bf68f0:	41 5d                	pop    r13
 3bf68f2:	41 5e                	pop    r14
 3bf68f4:	41 5f                	pop    r15
 3bf68f6:	5d                   	pop    rbp
 3bf68f7:	c3                   	ret
 3bf68f8:	48 89 c3             	mov    rbx,rax
 3bf68fb:	48 8d bc 24 90 00 00 00 	lea    rdi,[rsp+0x90]
 3bf6903:	e8 c8 80 af 00       	call   46ee9d0
 3bf6908:	eb 27                	jmp    3bf6931
 3bf690a:	ff 15 b0 8b 8e 02    	call   QWORD PTR [rip+0x28e8bb0]        # 64df4c0
 3bf6910:	eb 00                	jmp    3bf6912
 3bf6912:	48 89 c3             	mov    rbx,rax
 3bf6915:	eb 10                	jmp    3bf6927
 3bf6917:	48 89 c3             	mov    rbx,rax
 3bf691a:	48 8d bc 24 b0 00 00 00 	lea    rdi,[rsp+0xb0]
 3bf6922:	e8 19 87 11 00       	call   3d0f040
 3bf6927:	48 8d 7c 24 48       	lea    rdi,[rsp+0x48]
 3bf692c:	e8 5f c3 10 00       	call   3d02c90
 3bf6931:	48 89 df             	mov    rdi,rbx
 3bf6934:	e8 17 a1 7f 02       	call   63f0a50
 3bf6939:	ff 15 81 8b 8e 02    	call   QWORD PTR [rip+0x28e8b81]        # 64df4c0
 3bf693f:	ff 15 7b 8b 8e 02    	call   QWORD PTR [rip+0x28e8b7b]        # 64df4c0
