
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000226cf70
 226cf70:	41 56                	push   r14
 226cf72:	53                   	push   rbx
 226cf73:	48 83 ec 28          	sub    rsp,0x28
 226cf77:	48 89 fb             	mov    rbx,rdi
 226cf7a:	48 83 f9 0a          	cmp    rcx,0xa
 226cf7e:	75 1d                	jne    226cf9d
 226cf80:	48 b8 5f 45 78 74 53 	movabs rax,0x757274537478455f
 226cf87:	74 72 75
 226cf8a:	48 33 02             	xor    rax,QWORD PTR [rdx]
 226cf8d:	0f b7 4a 08          	movzx  ecx,WORD PTR [rdx+0x8]
 226cf91:	48 81 f1 63 74 00 00 	xor    rcx,0x7463
 226cf98:	48 09 c1             	or     rcx,rax
 226cf9b:	74 24                	je     226cfc1
 226cf9d:	4c 89 04 24          	mov    QWORD PTR [rsp],r8
 226cfa1:	48 89 e0             	mov    rax,rsp
 226cfa4:	48 89 44 24 08       	mov    QWORD PTR [rsp+0x8],rax
 226cfa9:	48 8d 54 24 08       	lea    rdx,[rsp+0x8]
 226cfae:	48 89 df             	mov    rdi,rbx
 226cfb1:	e8 0a 16 01 00       	call   227e5c0
 226cfb6:	48 89 d8             	mov    rax,rbx
 226cfb9:	48 83 c4 28          	add    rsp,0x28
 226cfbd:	5b                   	pop    rbx
 226cfbe:	41 5e                	pop    r14
 226cfc0:	c3                   	ret
 226cfc1:	49 be 02 00 00 00 00 	movabs r14,0x8000000000000002
 226cfc8:	00 00 80
 226cfcb:	4c 89 44 24 20       	mov    QWORD PTR [rsp+0x20],r8
 226cfd0:	48 8d 44 24 20       	lea    rax,[rsp+0x20]
 226cfd5:	48 89 04 24          	mov    QWORD PTR [rsp],rax
 226cfd9:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 226cfde:	48 89 e2             	mov    rdx,rsp
 226cfe1:	e8 3a 17 01 00       	call   227e720
 226cfe6:	49 8d 46 02          	lea    rax,[r14+0x2]
 226cfea:	48 39 44 24 08       	cmp    QWORD PTR [rsp+0x8],rax
 226cfef:	75 18                	jne    226d009
 226cff1:	4c 89 33             	mov    QWORD PTR [rbx],r14
 226cff4:	48 8d 05 a6 c0 37 fe 	lea    rax,[rip+0xfffffffffe37c0a6]        # 5e90a1
 226cffb:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 226cfff:	48 c7 43 10 0e 00 00 	mov    QWORD PTR [rbx+0x10],0xe
 226d006:	00
 226d007:	eb ad                	jmp    226cfb6
 226d009:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 226d00e:	48 89 43 10          	mov    QWORD PTR [rbx+0x10],rax
 226d012:	0f 10 44 24 08       	movups xmm0,XMMWORD PTR [rsp+0x8]
 226d017:	0f 11 03             	movups XMMWORD PTR [rbx],xmm0
 226d01a:	eb 9a                	jmp    226cfb6

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000227e5c0
 227e5c0:	41 57                	push   r15
 227e5c2:	41 56                	push   r14
 227e5c4:	41 54                	push   r12
 227e5c6:	53                   	push   rbx
 227e5c7:	48 83 ec 38          	sub    rsp,0x38
 227e5cb:	49 89 f6             	mov    r14,rsi
 227e5ce:	48 89 fb             	mov    rbx,rdi
 227e5d1:	48 c7 44 24 08 00 00 	mov    QWORD PTR [rsp+0x8],0x0
 227e5d8:	00 00
 227e5da:	48 c7 44 24 10 01 00 	mov    QWORD PTR [rsp+0x10],0x1
 227e5e1:	00 00
 227e5e3:	48 c7 44 24 18 00 00 	mov    QWORD PTR [rsp+0x18],0x0
 227e5ea:	00 00
 227e5ec:	48 c7 44 24 30 20 00 	mov    QWORD PTR [rsp+0x30],0x60000020
 227e5f3:	00 60
 227e5f5:	48 8d 44 24 08       	lea    rax,[rsp+0x8]
 227e5fa:	48 89 44 24 20       	mov    QWORD PTR [rsp+0x20],rax
 227e5ff:	48 8d 05 f2 db 1a 04 	lea    rax,[rip+0x41adbf2]        # 642c1f8
 227e606:	48 89 44 24 28       	mov    QWORD PTR [rsp+0x28],rax
 227e60b:	48 8b 02             	mov    rax,QWORD PTR [rdx]
 227e60e:	4c 8b 38             	mov    r15,QWORD PTR [rax]
 227e611:	48 8d 74 24 20       	lea    rsi,[rsp+0x20]
 227e616:	4c 89 ff             	mov    rdi,r15
 227e619:	ff 15 39 2b 26 04    	call   QWORD PTR [rip+0x4262b39]        # 64e1158
 227e61f:	84 c0                	test   al,al
 227e621:	0f 85 91 00 00 00    	jne    227e6b8
 227e627:	48 8b 7c 24 20       	mov    rdi,QWORD PTR [rsp+0x20]
 227e62c:	48 8b 44 24 28       	mov    rax,QWORD PTR [rsp+0x28]
 227e631:	be 54 00 00 00       	mov    esi,0x54
 227e636:	ff 50 20             	call   QWORD PTR [rax+0x20]
 227e639:	84 c0                	test   al,al
 227e63b:	75 7b                	jne    227e6b8
 227e63d:	49 83 c7 04          	add    r15,0x4
 227e641:	48 8d 74 24 20       	lea    rsi,[rsp+0x20]
 227e646:	4c 89 ff             	mov    rdi,r15
 227e649:	ff 15 11 2b 26 04    	call   QWORD PTR [rip+0x4262b11]        # 64e1160
 227e64f:	84 c0                	test   al,al
 227e651:	75 65                	jne    227e6b8
 227e653:	4c 8b 7c 24 08       	mov    r15,QWORD PTR [rsp+0x8]
 227e658:	4c 8b 64 24 10       	mov    r12,QWORD PTR [rsp+0x10]
 227e65d:	48 8b 54 24 18       	mov    rdx,QWORD PTR [rsp+0x18]
 227e662:	4c 89 f7             	mov    rdi,r14
 227e665:	4c 89 e6             	mov    rsi,r12
 227e668:	e8 83 a5 36 00       	call   25e8bf0
 227e66d:	48 b9 00 00 00 00 00 	movabs rcx,0x8000000000000000
 227e674:	00 00 80
 227e677:	48 83 f8 02          	cmp    rax,0x2
 227e67b:	75 0e                	jne    227e68b
 227e67d:	48 83 c9 04          	or     rcx,0x4
 227e681:	48 89 0b             	mov    QWORD PTR [rbx],rcx
 227e684:	4d 85 ff             	test   r15,r15
 227e687:	75 12                	jne    227e69b
 227e689:	eb 1e                	jmp    227e6a9
 227e68b:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 227e68f:	48 89 53 10          	mov    QWORD PTR [rbx+0x10],rdx
 227e693:	48 89 0b             	mov    QWORD PTR [rbx],rcx
 227e696:	4d 85 ff             	test   r15,r15
 227e699:	74 0e                	je     227e6a9
 227e69b:	4c 89 e7             	mov    rdi,r12
 227e69e:	4c 89 fe             	mov    rsi,r15
 227e6a1:	31 d2                	xor    edx,edx
 227e6a3:	ff 15 f7 0d 26 04    	call   QWORD PTR [rip+0x4260df7]        # 64df4a0
 227e6a9:	48 89 d8             	mov    rax,rbx
 227e6ac:	48 83 c4 38          	add    rsp,0x38
 227e6b0:	5b                   	pop    rbx
 227e6b1:	41 5c                	pop    r12
 227e6b3:	41 5e                	pop    r14
 227e6b5:	41 5f                	pop    r15
 227e6b7:	c3                   	ret
 227e6b8:	48 8d 3d 0f aa 36 fe 	lea    rdi,[rip+0xfffffffffe36aa0f]        # 5e90ce
 227e6bf:	48 8d 0d 7a db 1a 04 	lea    rcx,[rip+0x41adb7a]        # 642c240
 227e6c6:	4c 8d 05 5b db 1a 04 	lea    r8,[rip+0x41adb5b]        # 642c228
 227e6cd:	48 8d 54 24 07       	lea    rdx,[rsp+0x7]
 227e6d2:	be 37 00 00 00       	mov    esi,0x37
 227e6d7:	ff 15 c3 0f 26 04    	call   QWORD PTR [rip+0x4260fc3]        # 64df6a0
 227e6dd:	0f 0b                	ud2
 227e6df:	48 89 c3             	mov    rbx,rax
 227e6e2:	4d 85 ff             	test   r15,r15
 227e6e5:	74 22                	je     227e709
 227e6e7:	4c 89 e7             	mov    rdi,r12
 227e6ea:	4c 89 fe             	mov    rsi,r15
 227e6ed:	eb 12                	jmp    227e701
 227e6ef:	48 89 c3             	mov    rbx,rax
 227e6f2:	48 8b 74 24 08       	mov    rsi,QWORD PTR [rsp+0x8]
 227e6f7:	48 85 f6             	test   rsi,rsi
 227e6fa:	74 0d                	je     227e709
 227e6fc:	48 8b 7c 24 10       	mov    rdi,QWORD PTR [rsp+0x10]
 227e701:	31 d2                	xor    edx,edx
 227e703:	ff 15 97 0d 26 04    	call   QWORD PTR [rip+0x4260d97]        # 64df4a0
 227e709:	48 89 df             	mov    rdi,rbx
 227e70c:	e8 3f 23 17 04       	call   63f0a50

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000162a760
 162a760:	55                   	push   rbp
 162a761:	41 57                	push   r15
 162a763:	41 56                	push   r14
 162a765:	41 55                	push   r13
 162a767:	41 54                	push   r12
 162a769:	53                   	push   rbx
 162a76a:	48 83 ec 38          	sub    rsp,0x38
 162a76e:	8b 07                	mov    eax,DWORD PTR [rdi]
 162a770:	8b 4f 04             	mov    ecx,DWORD PTR [rdi+0x4]
 162a773:	bb 89 88 88 88       	mov    ebx,0x88888889
 162a778:	48 0f af d8          	imul   rbx,rax
 162a77c:	48 c1 eb 25          	shr    rbx,0x25
 162a780:	6b d3 3c             	imul   edx,ebx,0x3c
 162a783:	41 89 c4             	mov    r12d,eax
 162a786:	41 29 d4             	sub    r12d,edx
 162a789:	81 f9 00 ca 9a 3b    	cmp    ecx,0x3b9aca00
 162a78f:	41 83 dc ff          	sbb    r12d,0xffffffff
 162a793:	41 89 cf             	mov    r15d,ecx
 162a796:	41 81 ef 00 ca 9a 3b 	sub    r15d,0x3b9aca00
 162a79d:	44 0f 42 f9          	cmovb  r15d,ecx
 162a7a1:	41 be c5 b3 a2 91    	mov    r14d,0x91a2b3c5
 162a7a7:	4c 0f af f0          	imul   r14,rax
 162a7ab:	49 c1 ee 2b          	shr    r14,0x2b
 162a7af:	44 89 7c 24 2c       	mov    DWORD PTR [rsp+0x2c],r15d
 162a7b4:	b0 01                	mov    al,0x1
 162a7b6:	41 80 fe 63          	cmp    r14b,0x63
 162a7ba:	0f 87 ea 00 00 00    	ja     162a8aa
 162a7c0:	41 0f b6 c6          	movzx  eax,r14b
 162a7c4:	69 e8 cd 00 00 00    	imul   ebp,eax,0xcd
 162a7ca:	c1 ed 0b             	shr    ebp,0xb
 162a7cd:	89 e8                	mov    eax,ebp
 162a7cf:	0c 30                	or     al,0x30
 162a7d1:	0f b6 c0             	movzx  eax,al
 162a7d4:	4c 8b 2e             	mov    r13,QWORD PTR [rsi]
 162a7d7:	48 8b 4e 08          	mov    rcx,QWORD PTR [rsi+0x8]
 162a7db:	48 89 4c 24 20       	mov    QWORD PTR [rsp+0x20],rcx
 162a7e0:	48 8b 49 20          	mov    rcx,QWORD PTR [rcx+0x20]
 162a7e4:	4c 89 ef             	mov    rdi,r13
 162a7e7:	89 c6                	mov    esi,eax
 162a7e9:	48 89 4c 24 30       	mov    QWORD PTR [rsp+0x30],rcx
 162a7ee:	ff d1                	call   rcx
 162a7f0:	84 c0                	test   al,al
 162a7f2:	0f 85 b0 00 00 00    	jne    162a8a8
 162a7f8:	01 ed                	add    ebp,ebp
 162a7fa:	8d 44 ad 00          	lea    eax,[rbp+rbp*4+0x0]
 162a7fe:	41 28 c6             	sub    r14b,al
 162a801:	41 80 ce 30          	or     r14b,0x30
 162a805:	41 0f b6 f6          	movzx  esi,r14b
 162a809:	4c 89 ef             	mov    rdi,r13
 162a80c:	4c 8b 74 24 30       	mov    r14,QWORD PTR [rsp+0x30]
 162a811:	41 ff d6             	call   r14
 162a814:	84 c0                	test   al,al
 162a816:	0f 85 8c 00 00 00    	jne    162a8a8
 162a81c:	4c 89 ef             	mov    rdi,r13
 162a81f:	be 3a 00 00 00       	mov    esi,0x3a
 162a824:	41 ff d6             	call   r14
 162a827:	84 c0                	test   al,al
 162a829:	75 7d                	jne    162a8a8
 162a82b:	48 69 c3 89 88 88 08 	imul   rax,rbx,0x8888889
 162a832:	48 c1 e8 21          	shr    rax,0x21
 162a836:	6b c0 3c             	imul   eax,eax,0x3c
 162a839:	29 c3                	sub    ebx,eax
 162a83b:	69 c3 cd 00 00 00    	imul   eax,ebx,0xcd
 162a841:	4c 89 f1             	mov    rcx,r14
 162a844:	44 0f b7 f0          	movzx  r14d,ax
 162a848:	41 c1 ee 0b          	shr    r14d,0xb
 162a84c:	44 89 f0             	mov    eax,r14d
 162a84f:	0c 30                	or     al,0x30
 162a851:	0f b6 f0             	movzx  esi,al
 162a854:	4c 89 ef             	mov    rdi,r13
 162a857:	ff d1                	call   rcx
 162a859:	84 c0                	test   al,al
 162a85b:	75 4b                	jne    162a8a8
 162a85d:	45 01 f6             	add    r14d,r14d
 162a860:	43 8d 04 b6          	lea    eax,[r14+r14*4]
 162a864:	28 c3                	sub    bl,al
 162a866:	80 cb 30             	or     bl,0x30
 162a869:	0f b6 f3             	movzx  esi,bl
 162a86c:	4c 89 ef             	mov    rdi,r13
 162a86f:	4c 8b 74 24 30       	mov    r14,QWORD PTR [rsp+0x30]
 162a874:	41 ff d6             	call   r14
 162a877:	84 c0                	test   al,al
 162a879:	75 2d                	jne    162a8a8
 162a87b:	4c 89 ef             	mov    rdi,r13
 162a87e:	be 3a 00 00 00       	mov    esi,0x3a
 162a883:	41 ff d6             	call   r14
 162a886:	84 c0                	test   al,al
 162a888:	75 1e                	jne    162a8a8
 162a88a:	41 69 c4 cd 00 00 00 	imul   eax,r12d,0xcd
 162a891:	0f b7 d8             	movzx  ebx,ax
 162a894:	c1 eb 0b             	shr    ebx,0xb
 162a897:	89 d8                	mov    eax,ebx
 162a899:	0c 30                	or     al,0x30
 162a89b:	0f b6 f0             	movzx  esi,al
 162a89e:	4c 89 ef             	mov    rdi,r13
 162a8a1:	41 ff d6             	call   r14
 162a8a4:	84 c0                	test   al,al
 162a8a6:	74 11                	je     162a8b9
 162a8a8:	b0 01                	mov    al,0x1
 162a8aa:	48 83 c4 38          	add    rsp,0x38
 162a8ae:	5b                   	pop    rbx
 162a8af:	41 5c                	pop    r12
 162a8b1:	41 5d                	pop    r13
 162a8b3:	41 5e                	pop    r14
 162a8b5:	41 5f                	pop    r15
 162a8b7:	5d                   	pop    rbp
 162a8b8:	c3                   	ret
 162a8b9:	01 db                	add    ebx,ebx
 162a8bb:	8d 04 9b             	lea    eax,[rbx+rbx*4]
 162a8be:	41 28 c4             	sub    r12b,al
 162a8c1:	41 80 cc 30          	or     r12b,0x30
 162a8c5:	41 0f b6 f4          	movzx  esi,r12b
 162a8c9:	4c 89 ef             	mov    rdi,r13
 162a8cc:	41 ff d6             	call   r14
 162a8cf:	84 c0                	test   al,al
 162a8d1:	b0 01                	mov    al,0x1
 162a8d3:	75 d5                	jne    162a8aa
 162a8d5:	45 85 ff             	test   r15d,r15d
 162a8d8:	74 46                	je     162a920
 162a8da:	44 89 f8             	mov    eax,r15d
 162a8dd:	41 69 cf 39 61 c2 68 	imul   ecx,r15d,0x68c26139
 162a8e4:	c1 c9 06             	ror    ecx,0x6
 162a8e7:	81 f9 c6 10 00 00    	cmp    ecx,0x10c6
 162a8ed:	76 35                	jbe    162a924
 162a8ef:	41 69 cf d5 78 e9 26 	imul   ecx,r15d,0x26e978d5
 162a8f6:	c1 c9 03             	ror    ecx,0x3
 162a8f9:	81 f9 37 89 41 00    	cmp    ecx,0x418937
 162a8ff:	76 51                	jbe    162a952
 162a901:	48 8d 44 24 2c       	lea    rax,[rsp+0x2c]
 162a906:	48 89 44 24 10       	mov    QWORD PTR [rsp+0x10],rax
 162a90b:	48 8b 05 5e 59 eb 04 	mov    rax,QWORD PTR [rip+0x4eb595e]        # 64e0270
 162a912:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
 162a917:	48 8d 15 9a 1e e4 fe 	lea    rdx,[rip+0xfffffffffee41e9a]        # 46c7b8
 162a91e:	eb 5e                	jmp    162a97e
 162a920:	31 c0                	xor    eax,eax
 162a922:	eb 86                	jmp    162a8aa
 162a924:	48 69 c0 83 de 1b 43 	imul   rax,rax,0x431bde83
 162a92b:	48 c1 e8 32          	shr    rax,0x32
 162a92f:	89 44 24 0c          	mov    DWORD PTR [rsp+0xc],eax
 162a933:	48 8d 44 24 0c       	lea    rax,[rsp+0xc]
 162a938:	48 89 44 24 10       	mov    QWORD PTR [rsp+0x10],rax
 162a93d:	48 8b 05 2c 59 eb 04 	mov    rax,QWORD PTR [rip+0x4eb592c]        # 64e0270
 162a944:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
 162a949:	48 8d 15 54 1e e4 fe 	lea    rdx,[rip+0xfffffffffee41e54]        # 46c7a4
 162a950:	eb 2c                	jmp    162a97e
 162a952:	48 69 c0 d3 4d 62 10 	imul   rax,rax,0x10624dd3
 162a959:	48 c1 e8 26          	shr    rax,0x26
 162a95d:	89 44 24 0c          	mov    DWORD PTR [rsp+0xc],eax
 162a961:	48 8d 44 24 0c       	lea    rax,[rsp+0xc]
 162a966:	48 89 44 24 10       	mov    QWORD PTR [rsp+0x10],rax
 162a96b:	48 8b 05 fe 58 eb 04 	mov    rax,QWORD PTR [rip+0x4eb58fe]        # 64e0270
 162a972:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
 162a977:	48 8d 15 30 1e e4 fe 	lea    rdx,[rip+0xfffffffffee41e30]        # 46c7ae
 162a97e:	48 8d 4c 24 10       	lea    rcx,[rsp+0x10]
 162a983:	4c 89 ef             	mov    rdi,r13
 162a986:	48 8b 74 24 20       	mov    rsi,QWORD PTR [rsp+0x20]
 162a98b:	ff 15 5f 4d eb 04    	call   QWORD PTR [rip+0x4eb4d5f]        # 64df6f0
 162a991:	e9 14 ff ff ff       	jmp    162a8aa

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000001628bc0
 1628bc0:	55                   	push   rbp
 1628bc1:	41 57                	push   r15
 1628bc3:	41 56                	push   r14
 1628bc5:	41 55                	push   r13
 1628bc7:	41 54                	push   r12
 1628bc9:	53                   	push   rbx
 1628bca:	48 83 ec 18          	sub    rsp,0x18
 1628bce:	8b 1f                	mov    ebx,DWORD PTR [rdi]
 1628bd0:	41 89 dd             	mov    r13d,ebx
 1628bd3:	41 c1 fd 0d          	sar    r13d,0xd
 1628bd7:	44 89 6c 24 04       	mov    DWORD PTR [rsp+0x4],r13d
 1628bdc:	c1 eb 03             	shr    ebx,0x3
 1628bdf:	81 e3 ff 03 00 00    	and    ebx,0x3ff
 1628be5:	81 fb dd 02 00 00    	cmp    ebx,0x2dd
 1628beb:	0f 83 c9 01 00 00    	jae    1628dba
 1628bf1:	48 8d 05 d3 33 e4 fe 	lea    rax,[rip+0xfffffffffee433d3]        # 46bfcb
 1628bf8:	0f b6 2c 03          	movzx  ebp,BYTE PTR [rbx+rax*1]
 1628bfc:	41 81 fd 10 27 00 00 	cmp    r13d,0x2710
 1628c03:	0f 83 be 00 00 00    	jae    1628cc7
 1628c09:	89 2c 24             	mov    DWORD PTR [rsp],ebp
 1628c0c:	41 0f b7 c5          	movzx  eax,r13w
 1628c10:	c1 e8 02             	shr    eax,0x2
 1628c13:	44 69 e0 7b 14 00 00 	imul   r12d,eax,0x147b
 1628c1a:	41 c1 ec 11          	shr    r12d,0x11
 1628c1e:	41 69 c4 cd 00 00 00 	imul   eax,r12d,0xcd
 1628c25:	44 0f b7 f8          	movzx  r15d,ax
 1628c29:	41 c1 ef 0b          	shr    r15d,0xb
 1628c2d:	44 89 f8             	mov    eax,r15d
 1628c30:	0c 30                	or     al,0x30
 1628c32:	0f b6 c0             	movzx  eax,al
 1628c35:	4c 8b 36             	mov    r14,QWORD PTR [rsi]
 1628c38:	48 8b 4e 08          	mov    rcx,QWORD PTR [rsi+0x8]
 1628c3c:	48 8b 49 20          	mov    rcx,QWORD PTR [rcx+0x20]
 1628c40:	4c 89 f7             	mov    rdi,r14
 1628c43:	89 c6                	mov    esi,eax
 1628c45:	48 89 cd             	mov    rbp,rcx
 1628c48:	ff d1                	call   rcx
 1628c4a:	b1 01                	mov    cl,0x1
 1628c4c:	84 c0                	test   al,al
 1628c4e:	0f 85 12 01 00 00    	jne    1628d66
 1628c54:	45 01 ff             	add    r15d,r15d
 1628c57:	43 8d 04 bf          	lea    eax,[r15+r15*4]
 1628c5b:	44 89 e1             	mov    ecx,r12d
 1628c5e:	28 c1                	sub    cl,al
 1628c60:	80 c9 30             	or     cl,0x30
 1628c63:	0f b6 f1             	movzx  esi,cl
 1628c66:	4c 89 f7             	mov    rdi,r14
 1628c69:	ff d5                	call   rbp
 1628c6b:	84 c0                	test   al,al
 1628c6d:	0f 85 f1 00 00 00    	jne    1628d64
 1628c73:	41 6b c4 64          	imul   eax,r12d,0x64
 1628c77:	41 29 c5             	sub    r13d,eax
 1628c7a:	41 69 c5 cd 00 00 00 	imul   eax,r13d,0xcd
 1628c81:	44 0f b7 f8          	movzx  r15d,ax
 1628c85:	41 c1 ef 0b          	shr    r15d,0xb
 1628c89:	44 89 f8             	mov    eax,r15d
 1628c8c:	0c 30                	or     al,0x30
 1628c8e:	0f b6 f0             	movzx  esi,al
 1628c91:	4c 89 f7             	mov    rdi,r14
 1628c94:	49 89 ec             	mov    r12,rbp
 1628c97:	ff d5                	call   rbp
 1628c99:	84 c0                	test   al,al
 1628c9b:	0f 85 c3 00 00 00    	jne    1628d64
 1628ca1:	45 01 ff             	add    r15d,r15d
 1628ca4:	43 8d 04 bf          	lea    eax,[r15+r15*4]
 1628ca8:	41 28 c5             	sub    r13b,al
 1628cab:	41 80 cd 30          	or     r13b,0x30
 1628caf:	41 0f b6 f5          	movzx  esi,r13b
 1628cb3:	4c 89 f7             	mov    rdi,r14
 1628cb6:	41 ff d4             	call   r12
 1628cb9:	84 c0                	test   al,al
 1628cbb:	b1 01                	mov    cl,0x1
 1628cbd:	8b 2c 24             	mov    ebp,DWORD PTR [rsp]
 1628cc0:	74 44                	je     1628d06
 1628cc2:	e9 9f 00 00 00       	jmp    1628d66
 1628cc7:	48 8d 44 24 04       	lea    rax,[rsp+0x4]
 1628ccc:	48 89 44 24 08       	mov    QWORD PTR [rsp+0x8],rax
 1628cd1:	48 8b 05 08 76 eb 04 	mov    rax,QWORD PTR [rip+0x4eb7608]        # 64e02e0
 1628cd8:	48 89 44 24 10       	mov    QWORD PTR [rsp+0x10],rax
 1628cdd:	4c 8b 36             	mov    r14,QWORD PTR [rsi]
 1628ce0:	4c 8b 7e 08          	mov    r15,QWORD PTR [rsi+0x8]
 1628ce4:	48 8d 15 75 0b e3 fe 	lea    rdx,[rip+0xfffffffffee30b75]        # 459860
 1628ceb:	48 8d 4c 24 08       	lea    rcx,[rsp+0x8]
 1628cf0:	4c 89 f7             	mov    rdi,r14
 1628cf3:	4c 89 fe             	mov    rsi,r15
 1628cf6:	ff 15 f4 69 eb 04    	call   QWORD PTR [rip+0x4eb69f4]        # 64df6f0
 1628cfc:	b1 01                	mov    cl,0x1
 1628cfe:	84 c0                	test   al,al
 1628d00:	75 64                	jne    1628d66
 1628d02:	4d 8b 67 20          	mov    r12,QWORD PTR [r15+0x20]
 1628d06:	4c 89 f7             	mov    rdi,r14
 1628d09:	be 2d 00 00 00       	mov    esi,0x2d
 1628d0e:	41 ff d4             	call   r12
 1628d11:	b1 01                	mov    cl,0x1
 1628d13:	84 c0                	test   al,al
 1628d15:	75 4f                	jne    1628d66
 1628d17:	01 eb                	add    ebx,ebp
 1628d19:	81 fb 80 02 00 00    	cmp    ebx,0x280
 1628d1f:	be 30 00 00 00       	mov    esi,0x30
 1628d24:	83 de ff             	sbb    esi,0xffffffff
 1628d27:	4c 89 f7             	mov    rdi,r14
 1628d2a:	41 ff d4             	call   r12
 1628d2d:	84 c0                	test   al,al
 1628d2f:	75 33                	jne    1628d64
 1628d31:	89 d8                	mov    eax,ebx
 1628d33:	c1 e8 06             	shr    eax,0x6
 1628d36:	8d 88 f6 00 00 00    	lea    ecx,[rax+0xf6]
 1628d3c:	81 fb 80 02 00 00    	cmp    ebx,0x280
 1628d42:	0f 42 c8             	cmovb  ecx,eax
 1628d45:	83 c9 30             	or     ecx,0x30
 1628d48:	0f b6 f1             	movzx  esi,cl
 1628d4b:	4c 89 f7             	mov    rdi,r14
 1628d4e:	41 ff d4             	call   r12
 1628d51:	84 c0                	test   al,al
 1628d53:	75 0f                	jne    1628d64
 1628d55:	4c 89 f7             	mov    rdi,r14
 1628d58:	be 2d 00 00 00       	mov    esi,0x2d
 1628d5d:	41 ff d4             	call   r12
 1628d60:	84 c0                	test   al,al
 1628d62:	74 13                	je     1628d77
 1628d64:	b1 01                	mov    cl,0x1
 1628d66:	89 c8                	mov    eax,ecx
 1628d68:	48 83 c4 18          	add    rsp,0x18
 1628d6c:	5b                   	pop    rbx
 1628d6d:	41 5c                	pop    r12
 1628d6f:	41 5d                	pop    r13
 1628d71:	41 5e                	pop    r14
 1628d73:	41 5f                	pop    r15
 1628d75:	5d                   	pop    rbp
 1628d76:	c3                   	ret
 1628d77:	d0 eb                	shr    bl,1
 1628d79:	80 e3 1f             	and    bl,0x1f
 1628d7c:	0f b6 c3             	movzx  eax,bl
 1628d7f:	8d 0c 80             	lea    ecx,[rax+rax*4]
 1628d82:	44 8d 3c 89          	lea    r15d,[rcx+rcx*4]
 1628d86:	41 01 c7             	add    r15d,eax
 1628d89:	41 c1 ef 08          	shr    r15d,0x8
 1628d8d:	44 89 f8             	mov    eax,r15d
 1628d90:	0c 30                	or     al,0x30
 1628d92:	0f b6 f0             	movzx  esi,al
 1628d95:	4c 89 f7             	mov    rdi,r14
 1628d98:	41 ff d4             	call   r12
 1628d9b:	84 c0                	test   al,al
 1628d9d:	b1 01                	mov    cl,0x1
 1628d9f:	75 c5                	jne    1628d66
 1628da1:	45 01 ff             	add    r15d,r15d
 1628da4:	43 8d 04 bf          	lea    eax,[r15+r15*4]
 1628da8:	28 c3                	sub    bl,al
 1628daa:	80 cb 30             	or     bl,0x30
 1628dad:	0f b6 f3             	movzx  esi,bl
 1628db0:	4c 89 f7             	mov    rdi,r14
 1628db3:	41 ff d4             	call   r12
 1628db6:	89 c1                	mov    ecx,eax
 1628db8:	eb ac                	jmp    1628d66
 1628dba:	48 8d 15 a7 c6 dd 04 	lea    rdx,[rip+0x4ddc6a7]        # 6405468
 1628dc1:	be dd 02 00 00       	mov    esi,0x2dd
 1628dc6:	48 89 df             	mov    rdi,rbx
 1628dc9:	ff 15 51 68 eb 04    	call   QWORD PTR [rip+0x4eb6851]        # 64df620
