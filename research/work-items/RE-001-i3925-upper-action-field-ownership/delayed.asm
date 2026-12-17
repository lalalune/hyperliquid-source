
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000004e0c590 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bea0>:
 4e0c590:	41 57                	push   r15
 4e0c592:	41 56                	push   r14
 4e0c594:	41 54                	push   r12
 4e0c596:	53                   	push   rbx
 4e0c597:	48 83 ec 18          	sub    rsp,0x18
 4e0c59b:	49 89 d7             	mov    r15,rdx
 4e0c59e:	49 89 f6             	mov    r14,rsi
 4e0c5a1:	48 89 fb             	mov    rbx,rdi
 4e0c5a4:	80 7e 1b 00          	cmp    BYTE PTR [rsi+0x1b],0x0
 4e0c5a8:	74 59                	je     4e0c603 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3be2d>
 4e0c5aa:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4e0c5ad:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4e0c5b1:	48 39 f0             	cmp    rax,rsi
 4e0c5b4:	0f 84 45 01 00 00    	je     4e0c6ff <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bd31>
 4e0c5ba:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4e0c5be:	c6 04 31 a4          	mov    BYTE PTR [rcx+rsi*1],0xa4
 4e0c5c2:	48 ff c6             	inc    rsi
 4e0c5c5:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4e0c5c9:	48 29 f0             	sub    rax,rsi
 4e0c5cc:	48 83 f8 03          	cmp    rax,0x3
 4e0c5d0:	0f 86 4d 01 00 00    	jbe    4e0c723 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bd0d>
 4e0c5d6:	c7 04 31 64 61 74 61 	mov    DWORD PTR [rcx+rsi*1],0x61746164
 4e0c5dd:	48 83 c6 04          	add    rsi,0x4
 4e0c5e1:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4e0c5e5:	41 80 7e 1b 00       	cmp    BYTE PTR [r14+0x1b],0x0
 4e0c5ea:	74 17                	je     4e0c603 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3be2d>
 4e0c5ec:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4e0c5f0:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4e0c5f3:	0f 84 a4 01 00 00    	je     4e0c79d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bc93>
 4e0c5f9:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4e0c5fd:	c6 04 30 82          	mov    BYTE PTR [rax+rsi*1],0x82
 4e0c601:	eb 15                	jmp    4e0c618 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3be18>
 4e0c603:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4e0c607:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4e0c60a:	0f 84 ce 00 00 00    	je     4e0c6de <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bd52>
 4e0c610:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4e0c614:	c6 04 30 92          	mov    BYTE PTR [rax+rsi*1],0x92
 4e0c618:	48 ff c6             	inc    rsi
 4e0c61b:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4e0c61f:	49 8b 57 10          	mov    rdx,QWORD PTR [r15+0x10]
 4e0c623:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4e0c628:	75 46                	jne    4e0c670 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bdc0>
 4e0c62a:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 4e0c62d:	48 39 f1             	cmp    rcx,rsi
 4e0c630:	0f 84 12 01 00 00    	je     4e0c748 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bce8>
 4e0c636:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4e0c63a:	c6 04 30 ac          	mov    BYTE PTR [rax+rsi*1],0xac
 4e0c63e:	48 ff c6             	inc    rsi
 4e0c641:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4e0c645:	48 29 f1             	sub    rcx,rsi
 4e0c648:	48 83 f9 0b          	cmp    rcx,0xb
 4e0c64c:	0f 86 20 01 00 00    	jbe    4e0c772 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bcbe>
 4e0c652:	48 b9 64 65 6c 61 79 	movabs rcx,0x55646579616c6564
 4e0c659:	65 64 55 
 4e0c65c:	48 89 0c 30          	mov    QWORD PTR [rax+rsi*1],rcx
 4e0c660:	c7 44 30 08 6e 74 69 	mov    DWORD PTR [rax+rsi*1+0x8],0x6c69746e
 4e0c667:	6c 
 4e0c668:	48 83 c6 0c          	add    rsi,0xc
 4e0c66c:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4e0c670:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4e0c677:	00 00 80 
 4e0c67a:	48 89 e7             	mov    rdi,rsp
 4e0c67d:	4c 89 f6             	mov    rsi,r14
 4e0c680:	e8 9b 36 9c 00       	call   57cfd20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578710>
 4e0c685:	48 8b 04 24          	mov    rax,QWORD PTR [rsp]
 4e0c689:	48 83 f8 02          	cmp    rax,0x2
 4e0c68d:	75 1d                	jne    4e0c6ac <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bd84>
 4e0c68f:	49 8b 17             	mov    rdx,QWORD PTR [r15]
 4e0c692:	49 8b 4f 08          	mov    rcx,QWORD PTR [r15+0x8]
 4e0c696:	48 89 e7             	mov    rdi,rsp
 4e0c699:	4c 89 f6             	mov    rsi,r14
 4e0c69c:	e8 9f 2f 00 00       	call   4e0f640 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf38df0>
 4e0c6a1:	4c 39 24 24          	cmp    QWORD PTR [rsp],r12
 4e0c6a5:	75 1b                	jne    4e0c6c2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bd6e>
 4e0c6a7:	4c 89 23             	mov    QWORD PTR [rbx],r12
 4e0c6aa:	eb 26                	jmp    4e0c6d2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bd5e>
 4e0c6ac:	48 8b 4c 24 08       	mov    rcx,QWORD PTR [rsp+0x8]
 4e0c6b1:	49 83 c4 fc          	add    r12,0xfffffffffffffffc
 4e0c6b5:	4c 89 23             	mov    QWORD PTR [rbx],r12
 4e0c6b8:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 4e0c6bc:	48 89 4b 10          	mov    QWORD PTR [rbx+0x10],rcx
 4e0c6c0:	eb 10                	jmp    4e0c6d2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bd5e>
 4e0c6c2:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 4e0c6c7:	48 89 43 10          	mov    QWORD PTR [rbx+0x10],rax
 4e0c6cb:	0f 10 04 24          	movups xmm0,XMMWORD PTR [rsp]
 4e0c6cf:	0f 11 03             	movups XMMWORD PTR [rbx],xmm0
 4e0c6d2:	48 83 c4 18          	add    rsp,0x18
 4e0c6d6:	5b                   	pop    rbx
 4e0c6d7:	41 5c                	pop    r12
 4e0c6d9:	41 5e                	pop    r14
 4e0c6db:	41 5f                	pop    r15
 4e0c6dd:	c3                   	ret
 4e0c6de:	ba 01 00 00 00       	mov    edx,0x1
 4e0c6e3:	b9 01 00 00 00       	mov    ecx,0x1
 4e0c6e8:	41 b8 01 00 00 00    	mov    r8d,0x1
 4e0c6ee:	4c 89 f7             	mov    rdi,r14
 4e0c6f1:	e8 1a 73 b5 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4e0c6f6:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4e0c6fa:	e9 11 ff ff ff       	jmp    4e0c610 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3be20>
 4e0c6ff:	ba 01 00 00 00       	mov    edx,0x1
 4e0c704:	b9 01 00 00 00       	mov    ecx,0x1
 4e0c709:	41 b8 01 00 00 00    	mov    r8d,0x1
 4e0c70f:	4c 89 f7             	mov    rdi,r14
 4e0c712:	e8 f9 72 b5 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4e0c717:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4e0c71a:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4e0c71e:	e9 97 fe ff ff       	jmp    4e0c5ba <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3be76>
 4e0c723:	ba 04 00 00 00       	mov    edx,0x4
 4e0c728:	b9 01 00 00 00       	mov    ecx,0x1
 4e0c72d:	41 b8 01 00 00 00    	mov    r8d,0x1
 4e0c733:	4c 89 f7             	mov    rdi,r14
 4e0c736:	e8 d5 72 b5 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4e0c73b:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4e0c73f:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4e0c743:	e9 8e fe ff ff       	jmp    4e0c5d6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3be5a>
 4e0c748:	49 89 d4             	mov    r12,rdx
 4e0c74b:	ba 01 00 00 00       	mov    edx,0x1
 4e0c750:	b9 01 00 00 00       	mov    ecx,0x1
 4e0c755:	41 b8 01 00 00 00    	mov    r8d,0x1
 4e0c75b:	4c 89 f7             	mov    rdi,r14
 4e0c75e:	e8 ad 72 b5 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4e0c763:	4c 89 e2             	mov    rdx,r12
 4e0c766:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 4e0c769:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4e0c76d:	e9 c4 fe ff ff       	jmp    4e0c636 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bdfa>
 4e0c772:	49 89 d4             	mov    r12,rdx
 4e0c775:	ba 0c 00 00 00       	mov    edx,0xc
 4e0c77a:	b9 01 00 00 00       	mov    ecx,0x1
 4e0c77f:	41 b8 01 00 00 00    	mov    r8d,0x1
 4e0c785:	4c 89 f7             	mov    rdi,r14
 4e0c788:	e8 83 72 b5 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4e0c78d:	4c 89 e2             	mov    rdx,r12
 4e0c790:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4e0c794:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4e0c798:	e9 b5 fe ff ff       	jmp    4e0c652 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bdde>
 4e0c79d:	ba 01 00 00 00       	mov    edx,0x1
 4e0c7a2:	b9 01 00 00 00       	mov    ecx,0x1
 4e0c7a7:	41 b8 01 00 00 00    	mov    r8d,0x1
 4e0c7ad:	4c 89 f7             	mov    rdi,r14
 4e0c7b0:	e8 5b 72 b5 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4e0c7b5:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4e0c7b9:	e9 3b fe ff ff       	jmp    4e0c5f9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3be37>
