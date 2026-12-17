
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000245a590
 245a590:	41 57                	push   r15
 245a592:	41 56                	push   r14
 245a594:	53                   	push   rbx
 245a595:	80 7e 1b 00          	cmp    BYTE PTR [rsi+0x1b],0x0
 245a599:	0f b6 da             	movzx  ebx,dl
 245a59c:	74 52                	je     245a5f0
 245a59e:	48 8b 0e             	mov    rcx,QWORD PTR [rsi]
 245a5a1:	48 8b 46 10          	mov    rax,QWORD PTR [rsi+0x10]
 245a5a5:	48 39 c1             	cmp    rcx,rax
 245a5a8:	0f 84 87 01 00 00    	je     245a735
 245a5ae:	48 8b 56 08          	mov    rdx,QWORD PTR [rsi+0x8]
 245a5b2:	c6 04 02 a8          	mov    BYTE PTR [rdx+rax*1],0xa8
 245a5b6:	48 ff c0             	inc    rax
 245a5b9:	48 89 46 10          	mov    QWORD PTR [rsi+0x10],rax
 245a5bd:	48 29 c1             	sub    rcx,rax
 245a5c0:	48 83 f9 07          	cmp    rcx,0x7
 245a5c4:	0f 86 9e 01 00 00    	jbe    245a768
 245a5ca:	48 b9 63 61 74 65 67 	movabs rcx,0x79726f6765746163
 245a5d1:	6f 72 79
 245a5d4:	48 89 0c 02          	mov    QWORD PTR [rdx+rax*1],rcx
 245a5d8:	48 83 c0 08          	add    rax,0x8
 245a5dc:	48 89 46 10          	mov    QWORD PTR [rsi+0x10],rax
 245a5e0:	48 8d 05 5d 2b 19 fe 	lea    rax,[rip+0xfffffffffe192b5d]        # 5ed144
 245a5e7:	48 63 0c 98          	movsxd rcx,DWORD PTR [rax+rbx*4]
 245a5eb:	48 01 c1             	add    rcx,rax
 245a5ee:	ff e1                	jmp    rcx
 245a5f0:	48 8d 05 4d 2b 19 fe 	lea    rax,[rip+0xfffffffffe192b4d]        # 5ed144
 245a5f7:	48 63 0c 98          	movsxd rcx,DWORD PTR [rax+rbx*4]
 245a5fb:	48 01 c1             	add    rcx,rax
 245a5fe:	ff e1                	jmp    rcx
 245a600:	48 8b 0e             	mov    rcx,QWORD PTR [rsi]
 245a603:	48 8b 46 10          	mov    rax,QWORD PTR [rsi+0x10]
 245a607:	48 39 c1             	cmp    rcx,rax
 245a60a:	0f 84 5a 02 00 00    	je     245a86a
 245a610:	48 8b 56 08          	mov    rdx,QWORD PTR [rsi+0x8]
 245a614:	c6 04 02 ab          	mov    BYTE PTR [rdx+rax*1],0xab
 245a618:	48 ff c0             	inc    rax
 245a61b:	48 89 46 10          	mov    QWORD PTR [rsi+0x10],rax
 245a61f:	48 29 c1             	sub    rcx,rax
 245a622:	48 83 f9 0a          	cmp    rcx,0xa
 245a626:	0f 86 71 02 00 00    	jbe    245a89d
 245a62c:	48 b9 61 63 63 65 6c 	movabs rcx,0x6172656c65636361
 245a633:	65 72 61
 245a636:	48 89 0c 02          	mov    QWORD PTR [rdx+rax*1],rcx
 245a63a:	c7 44 02 07 61 74 65 	mov    DWORD PTR [rdx+rax*1+0x7],0x64657461
 245a641:	64
 245a642:	48 83 c0 0b          	add    rax,0xb
 245a646:	e9 d3 00 00 00       	jmp    245a71e
 245a64b:	48 8b 0e             	mov    rcx,QWORD PTR [rsi]
 245a64e:	48 8b 46 10          	mov    rax,QWORD PTR [rsi+0x10]
 245a652:	48 39 c1             	cmp    rcx,rax
 245a655:	0f 84 41 01 00 00    	je     245a79c
 245a65b:	48 8b 56 08          	mov    rdx,QWORD PTR [rsi+0x8]
 245a65f:	c6 04 02 a9          	mov    BYTE PTR [rdx+rax*1],0xa9
 245a663:	48 ff c0             	inc    rax
 245a666:	48 89 46 10          	mov    QWORD PTR [rsi+0x10],rax
 245a66a:	48 29 c1             	sub    rcx,rax
 245a66d:	48 83 f9 08          	cmp    rcx,0x8
 245a671:	0f 86 58 01 00 00    	jbe    245a7cf
 245a677:	48 b9 65 63 6f 73 79 	movabs rcx,0x65747379736f6365
 245a67e:	73 74 65
 245a681:	48 89 0c 02          	mov    QWORD PTR [rdx+rax*1],rcx
 245a685:	c6 44 02 08 6d       	mov    BYTE PTR [rdx+rax*1+0x8],0x6d
 245a68a:	eb 3f                	jmp    245a6cb
 245a68c:	48 8b 0e             	mov    rcx,QWORD PTR [rsi]
 245a68f:	48 8b 46 10          	mov    rax,QWORD PTR [rsi+0x10]
 245a693:	48 39 c1             	cmp    rcx,rax
 245a696:	0f 84 67 01 00 00    	je     245a803
 245a69c:	48 8b 56 08          	mov    rdx,QWORD PTR [rsi+0x8]
 245a6a0:	c6 04 02 a9          	mov    BYTE PTR [rdx+rax*1],0xa9
 245a6a4:	48 ff c0             	inc    rax
 245a6a7:	48 89 46 10          	mov    QWORD PTR [rsi+0x10],rax
 245a6ab:	48 29 c1             	sub    rcx,rax
 245a6ae:	48 83 f9 08          	cmp    rcx,0x8
 245a6b2:	0f 86 7e 01 00 00    	jbe    245a836
 245a6b8:	48 b9 65 6c 65 63 74 	movabs rcx,0x61726f7463656c65
 245a6bf:	6f 72 61
 245a6c2:	48 89 0c 02          	mov    QWORD PTR [rdx+rax*1],rcx
 245a6c6:	c6 44 02 08 6c       	mov    BYTE PTR [rdx+rax*1+0x8],0x6c
 245a6cb:	48 83 c0 09          	add    rax,0x9
 245a6cf:	eb 4d                	jmp    245a71e
 245a6d1:	48 8b 16             	mov    rdx,QWORD PTR [rsi]
 245a6d4:	48 8b 46 10          	mov    rax,QWORD PTR [rsi+0x10]
 245a6d8:	48 39 c2             	cmp    rdx,rax
 245a6db:	0f 84 f0 01 00 00    	je     245a8d1
 245a6e1:	48 8b 4e 08          	mov    rcx,QWORD PTR [rsi+0x8]
 245a6e5:	c6 04 01 ae          	mov    BYTE PTR [rcx+rax*1],0xae
 245a6e9:	48 ff c0             	inc    rax
 245a6ec:	48 89 46 10          	mov    QWORD PTR [rsi+0x10],rax
 245a6f0:	48 29 c2             	sub    rdx,rax
 245a6f3:	48 83 fa 0d          	cmp    rdx,0xd
 245a6f7:	0f 86 07 02 00 00    	jbe    245a904
 245a6fd:	48 ba 74 75 74 69 6f 	movabs rdx,0x6c616e6f69747574
 245a704:	6e 61 6c
 245a707:	48 89 54 01 06       	mov    QWORD PTR [rcx+rax*1+0x6],rdx
 245a70c:	48 ba 63 6f 6e 73 74 	movabs rdx,0x75746974736e6f63
 245a713:	69 74 75
 245a716:	48 89 14 01          	mov    QWORD PTR [rcx+rax*1],rdx
 245a71a:	48 83 c0 0e          	add    rax,0xe
 245a71e:	48 89 46 10          	mov    QWORD PTR [rsi+0x10],rax
 245a722:	48 b8 04 00 00 00 00 	movabs rax,0x8000000000000004
 245a729:	00 00 80
 245a72c:	48 89 07             	mov    QWORD PTR [rdi],rax
 245a72f:	5b                   	pop    rbx
 245a730:	41 5e                	pop    r14
 245a732:	41 5f                	pop    r15
 245a734:	c3                   	ret
 245a735:	ba 01 00 00 00       	mov    edx,0x1
 245a73a:	b9 01 00 00 00       	mov    ecx,0x1
 245a73f:	41 b8 01 00 00 00    	mov    r8d,0x1
 245a745:	49 89 fe             	mov    r14,rdi
 245a748:	48 89 f7             	mov    rdi,rsi
 245a74b:	49 89 f7             	mov    r15,rsi
 245a74e:	48 89 c6             	mov    rsi,rax
 245a751:	e8 fa 38 ec ff       	call   231e050
 245a756:	4c 89 fe             	mov    rsi,r15
 245a759:	4c 89 f7             	mov    rdi,r14
 245a75c:	49 8b 0f             	mov    rcx,QWORD PTR [r15]
 245a75f:	49 8b 47 10          	mov    rax,QWORD PTR [r15+0x10]
 245a763:	e9 46 fe ff ff       	jmp    245a5ae
 245a768:	ba 08 00 00 00       	mov    edx,0x8
 245a76d:	b9 01 00 00 00       	mov    ecx,0x1
 245a772:	41 b8 01 00 00 00    	mov    r8d,0x1
 245a778:	49 89 fe             	mov    r14,rdi
 245a77b:	48 89 f7             	mov    rdi,rsi
 245a77e:	49 89 f7             	mov    r15,rsi
 245a781:	48 89 c6             	mov    rsi,rax
 245a784:	e8 c7 38 ec ff       	call   231e050
 245a789:	4c 89 fe             	mov    rsi,r15
 245a78c:	4c 89 f7             	mov    rdi,r14
 245a78f:	49 8b 57 08          	mov    rdx,QWORD PTR [r15+0x8]
 245a793:	49 8b 47 10          	mov    rax,QWORD PTR [r15+0x10]
 245a797:	e9 2e fe ff ff       	jmp    245a5ca
 245a79c:	ba 01 00 00 00       	mov    edx,0x1
 245a7a1:	b9 01 00 00 00       	mov    ecx,0x1
 245a7a6:	41 b8 01 00 00 00    	mov    r8d,0x1
 245a7ac:	48 89 fb             	mov    rbx,rdi
 245a7af:	48 89 f7             	mov    rdi,rsi
 245a7b2:	49 89 f6             	mov    r14,rsi
 245a7b5:	48 89 c6             	mov    rsi,rax
 245a7b8:	e8 93 38 ec ff       	call   231e050
 245a7bd:	4c 89 f6             	mov    rsi,r14
 245a7c0:	48 89 df             	mov    rdi,rbx
 245a7c3:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 245a7c6:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 245a7ca:	e9 8c fe ff ff       	jmp    245a65b
 245a7cf:	ba 09 00 00 00       	mov    edx,0x9
 245a7d4:	b9 01 00 00 00       	mov    ecx,0x1
 245a7d9:	41 b8 01 00 00 00    	mov    r8d,0x1
 245a7df:	48 89 fb             	mov    rbx,rdi
 245a7e2:	48 89 f7             	mov    rdi,rsi
 245a7e5:	49 89 f6             	mov    r14,rsi
 245a7e8:	48 89 c6             	mov    rsi,rax
 245a7eb:	e8 60 38 ec ff       	call   231e050
 245a7f0:	4c 89 f6             	mov    rsi,r14
 245a7f3:	48 89 df             	mov    rdi,rbx
 245a7f6:	49 8b 56 08          	mov    rdx,QWORD PTR [r14+0x8]
 245a7fa:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 245a7fe:	e9 74 fe ff ff       	jmp    245a677
 245a803:	ba 01 00 00 00       	mov    edx,0x1
 245a808:	b9 01 00 00 00       	mov    ecx,0x1
 245a80d:	41 b8 01 00 00 00    	mov    r8d,0x1
 245a813:	48 89 fb             	mov    rbx,rdi
 245a816:	48 89 f7             	mov    rdi,rsi
 245a819:	49 89 f6             	mov    r14,rsi
 245a81c:	48 89 c6             	mov    rsi,rax
 245a81f:	e8 2c 38 ec ff       	call   231e050
 245a824:	4c 89 f6             	mov    rsi,r14
 245a827:	48 89 df             	mov    rdi,rbx
 245a82a:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 245a82d:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 245a831:	e9 66 fe ff ff       	jmp    245a69c
 245a836:	ba 09 00 00 00       	mov    edx,0x9
 245a83b:	b9 01 00 00 00       	mov    ecx,0x1
 245a840:	41 b8 01 00 00 00    	mov    r8d,0x1
 245a846:	48 89 fb             	mov    rbx,rdi
 245a849:	48 89 f7             	mov    rdi,rsi
 245a84c:	49 89 f6             	mov    r14,rsi
 245a84f:	48 89 c6             	mov    rsi,rax
 245a852:	e8 f9 37 ec ff       	call   231e050
 245a857:	4c 89 f6             	mov    rsi,r14
 245a85a:	48 89 df             	mov    rdi,rbx
 245a85d:	49 8b 56 08          	mov    rdx,QWORD PTR [r14+0x8]
 245a861:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 245a865:	e9 4e fe ff ff       	jmp    245a6b8
 245a86a:	ba 01 00 00 00       	mov    edx,0x1
 245a86f:	b9 01 00 00 00       	mov    ecx,0x1
 245a874:	41 b8 01 00 00 00    	mov    r8d,0x1
 245a87a:	48 89 fb             	mov    rbx,rdi
 245a87d:	48 89 f7             	mov    rdi,rsi
 245a880:	49 89 f6             	mov    r14,rsi
 245a883:	48 89 c6             	mov    rsi,rax
 245a886:	e8 c5 37 ec ff       	call   231e050
 245a88b:	4c 89 f6             	mov    rsi,r14
 245a88e:	48 89 df             	mov    rdi,rbx
 245a891:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 245a894:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 245a898:	e9 73 fd ff ff       	jmp    245a610
 245a89d:	ba 0b 00 00 00       	mov    edx,0xb
 245a8a2:	b9 01 00 00 00       	mov    ecx,0x1
 245a8a7:	41 b8 01 00 00 00    	mov    r8d,0x1
 245a8ad:	48 89 fb             	mov    rbx,rdi
 245a8b0:	48 89 f7             	mov    rdi,rsi
 245a8b3:	49 89 f6             	mov    r14,rsi
 245a8b6:	48 89 c6             	mov    rsi,rax
 245a8b9:	e8 92 37 ec ff       	call   231e050
 245a8be:	4c 89 f6             	mov    rsi,r14
 245a8c1:	48 89 df             	mov    rdi,rbx
 245a8c4:	49 8b 56 08          	mov    rdx,QWORD PTR [r14+0x8]
 245a8c8:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 245a8cc:	e9 5b fd ff ff       	jmp    245a62c
 245a8d1:	ba 01 00 00 00       	mov    edx,0x1
 245a8d6:	b9 01 00 00 00       	mov    ecx,0x1
 245a8db:	41 b8 01 00 00 00    	mov    r8d,0x1
 245a8e1:	48 89 fb             	mov    rbx,rdi
 245a8e4:	48 89 f7             	mov    rdi,rsi
 245a8e7:	49 89 f6             	mov    r14,rsi
 245a8ea:	48 89 c6             	mov    rsi,rax
 245a8ed:	e8 5e 37 ec ff       	call   231e050
 245a8f2:	4c 89 f6             	mov    rsi,r14
 245a8f5:	48 89 df             	mov    rdi,rbx
 245a8f8:	49 8b 16             	mov    rdx,QWORD PTR [r14]
 245a8fb:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 245a8ff:	e9 dd fd ff ff       	jmp    245a6e1
 245a904:	ba 0e 00 00 00       	mov    edx,0xe
 245a909:	b9 01 00 00 00       	mov    ecx,0x1
 245a90e:	41 b8 01 00 00 00    	mov    r8d,0x1
 245a914:	48 89 fb             	mov    rbx,rdi
 245a917:	48 89 f7             	mov    rdi,rsi
 245a91a:	49 89 f6             	mov    r14,rsi
 245a91d:	48 89 c6             	mov    rsi,rax
 245a920:	e8 2b 37 ec ff       	call   231e050
 245a925:	4c 89 f6             	mov    rsi,r14
 245a928:	48 89 df             	mov    rdi,rbx
 245a92b:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 245a92f:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 245a933:	e9 c5 fd ff ff       	jmp    245a6fd
