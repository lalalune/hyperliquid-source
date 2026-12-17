
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002459ba0
 2459ba0:	41 57                	push   r15
 2459ba2:	41 56                	push   r14
 2459ba4:	53                   	push   rbx
 2459ba5:	48 83 ec 10          	sub    rsp,0x10
 2459ba9:	48 89 fb             	mov    rbx,rdi
 2459bac:	80 7e 1b 00          	cmp    BYTE PTR [rsi+0x1b],0x0
 2459bb0:	74 3e                	je     2459bf0
 2459bb2:	48 8b 0e             	mov    rcx,QWORD PTR [rsi]
 2459bb5:	48 8b 46 10          	mov    rax,QWORD PTR [rsi+0x10]
 2459bb9:	48 39 c1             	cmp    rcx,rax
 2459bbc:	74 6e                	je     2459c2c
 2459bbe:	48 8b 7e 08          	mov    rdi,QWORD PTR [rsi+0x8]
 2459bc2:	c6 04 07 a6          	mov    BYTE PTR [rdi+rax*1],0xa6
 2459bc6:	48 ff c0             	inc    rax
 2459bc9:	48 89 46 10          	mov    QWORD PTR [rsi+0x10],rax
 2459bcd:	48 29 c1             	sub    rcx,rax
 2459bd0:	48 83 f9 05          	cmp    rcx,0x5
 2459bd4:	0f 86 85 00 00 00    	jbe    2459c5f
 2459bda:	66 c7 44 07 04 75 6d 	mov    WORD PTR [rdi+rax*1+0x4],0x6d75
 2459be1:	c7 04 07 71 75 6f 72 	mov    DWORD PTR [rdi+rax*1],0x726f7571
 2459be8:	48 83 c0 06          	add    rax,0x6
 2459bec:	48 89 46 10          	mov    QWORD PTR [rsi+0x10],rax
 2459bf0:	49 be 00 00 00 00 00 	movabs r14,0x8000000000000000
 2459bf7:	00 00 80
 2459bfa:	48 89 e7             	mov    rdi,rsp
 2459bfd:	e8 0e 03 19 00       	call   25e9f10
 2459c02:	48 8b 04 24          	mov    rax,QWORD PTR [rsp]
 2459c06:	48 83 f8 02          	cmp    rax,0x2
 2459c0a:	75 06                	jne    2459c12
 2459c0c:	49 83 c6 04          	add    r14,0x4
 2459c10:	eb 0d                	jmp    2459c1f
 2459c12:	48 8b 4c 24 08       	mov    rcx,QWORD PTR [rsp+0x8]
 2459c17:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 2459c1b:	48 89 4b 10          	mov    QWORD PTR [rbx+0x10],rcx
 2459c1f:	4c 89 33             	mov    QWORD PTR [rbx],r14
 2459c22:	48 83 c4 10          	add    rsp,0x10
 2459c26:	5b                   	pop    rbx
 2459c27:	41 5e                	pop    r14
 2459c29:	41 5f                	pop    r15
 2459c2b:	c3                   	ret
 2459c2c:	49 89 d6             	mov    r14,rdx
 2459c2f:	ba 01 00 00 00       	mov    edx,0x1
 2459c34:	b9 01 00 00 00       	mov    ecx,0x1
 2459c39:	41 b8 01 00 00 00    	mov    r8d,0x1
 2459c3f:	48 89 f7             	mov    rdi,rsi
 2459c42:	49 89 f7             	mov    r15,rsi
 2459c45:	48 89 c6             	mov    rsi,rax
 2459c48:	e8 03 44 ec ff       	call   231e050
 2459c4d:	4c 89 fe             	mov    rsi,r15
 2459c50:	4c 89 f2             	mov    rdx,r14
 2459c53:	49 8b 0f             	mov    rcx,QWORD PTR [r15]
 2459c56:	49 8b 47 10          	mov    rax,QWORD PTR [r15+0x10]
 2459c5a:	e9 5f ff ff ff       	jmp    2459bbe
 2459c5f:	49 89 d6             	mov    r14,rdx
 2459c62:	ba 06 00 00 00       	mov    edx,0x6
 2459c67:	b9 01 00 00 00       	mov    ecx,0x1
 2459c6c:	41 b8 01 00 00 00    	mov    r8d,0x1
 2459c72:	48 89 f7             	mov    rdi,rsi
 2459c75:	49 89 f7             	mov    r15,rsi
 2459c78:	48 89 c6             	mov    rsi,rax
 2459c7b:	e8 d0 43 ec ff       	call   231e050
 2459c80:	4c 89 fe             	mov    rsi,r15
 2459c83:	4c 89 f2             	mov    rdx,r14
 2459c86:	49 8b 7f 08          	mov    rdi,QWORD PTR [r15+0x8]
 2459c8a:	49 8b 47 10          	mov    rax,QWORD PTR [r15+0x10]
 2459c8e:	e9 47 ff ff ff       	jmp    2459bda
