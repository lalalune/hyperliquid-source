
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000228dc90
 228dc90:	55                   	push   rbp
 228dc91:	41 57                	push   r15
 228dc93:	41 56                	push   r14
 228dc95:	41 55                	push   r13
 228dc97:	41 54                	push   r12
 228dc99:	53                   	push   rbx
 228dc9a:	48 83 ec 68          	sub    rsp,0x68
 228dc9e:	48 89 d5             	mov    rbp,rdx
 228dca1:	48 89 f2             	mov    rdx,rsi
 228dca4:	49 89 fe             	mov    r14,rdi
 228dca7:	48 bb 00 00 00 00 00 	movabs rbx,0x8000000000000000
 228dcae:	00 00 80
 228dcb1:	80 79 1c 02          	cmp    BYTE PTR [rcx+0x1c],0x2
 228dcb5:	75 04                	jne    228dcbb
 228dcb7:	31 c0                	xor    eax,eax
 228dcb9:	eb 1f                	jmp    228dcda
 228dcbb:	48 8b 71 10          	mov    rsi,QWORD PTR [rcx+0x10]
 228dcbf:	48 39 31             	cmp    QWORD PTR [rcx],rsi
 228dcc2:	0f 84 b6 01 00 00    	je     228de7e
 228dcc8:	48 8b 41 08          	mov    rax,QWORD PTR [rcx+0x8]
 228dccc:	c6 04 30 92          	mov    BYTE PTR [rax+rsi*1],0x92
 228dcd0:	48 ff c6             	inc    rsi
 228dcd3:	48 89 71 10          	mov    QWORD PTR [rcx+0x10],rsi
 228dcd7:	48 89 d8             	mov    rax,rbx
 228dcda:	48 89 44 24 28       	mov    QWORD PTR [rsp+0x28],rax
 228dcdf:	48 c7 44 24 30 01 00 	mov    QWORD PTR [rsp+0x30],0x1
 228dce6:	00 00
 228dce8:	48 c7 44 24 38 00 00 	mov    QWORD PTR [rsp+0x38],0x0
 228dcef:	00 00
 228dcf1:	48 89 4c 24 40       	mov    QWORD PTR [rsp+0x40],rcx
 228dcf6:	c7 44 24 48 02 00 00 	mov    DWORD PTR [rsp+0x48],0x2
 228dcfd:	00
 228dcfe:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 228dd03:	48 8d 74 24 28       	lea    rsi,[rsp+0x28]
 228dd08:	e8 93 85 00 00       	call   22962a0
 228dd0d:	4c 8d 63 04          	lea    r12,[rbx+0x4]
 228dd11:	4c 39 64 24 10       	cmp    QWORD PTR [rsp+0x10],r12
 228dd16:	0f 85 c7 00 00 00    	jne    228dde3
 228dd1c:	4c 8b 7c 24 28       	mov    r15,QWORD PTR [rsp+0x28]
 228dd21:	4c 8b 6c 24 40       	mov    r13,QWORD PTR [rsp+0x40]
 228dd26:	49 39 df             	cmp    r15,rbx
 228dd29:	0f 84 8e 00 00 00    	je     228ddbd
 228dd2f:	8b 54 24 48          	mov    edx,DWORD PTR [rsp+0x48]
 228dd33:	48 8d 7c 24 50       	lea    rdi,[rsp+0x50]
 228dd38:	4c 89 ee             	mov    rsi,r13
 228dd3b:	e8 d0 9e 35 00       	call   25e7c10
 228dd40:	48 8b 44 24 50       	mov    rax,QWORD PTR [rsp+0x50]
 228dd45:	48 83 f8 02          	cmp    rax,0x2
 228dd49:	0f 85 c7 00 00 00    	jne    228de16
 228dd4f:	4c 89 7c 24 08       	mov    QWORD PTR [rsp+0x8],r15
 228dd54:	48 89 6c 24 60       	mov    QWORD PTR [rsp+0x60],rbp
 228dd59:	48 8b 6c 24 30       	mov    rbp,QWORD PTR [rsp+0x30]
 228dd5e:	4c 8b 64 24 38       	mov    r12,QWORD PTR [rsp+0x38]
 228dd63:	4d 85 e4             	test   r12,r12
 228dd66:	74 32                	je     228dd9a
 228dd68:	45 31 ff             	xor    r15d,r15d
 228dd6b:	0f 1f 44 00 00       	nop    DWORD PTR [rax+rax*1+0x0]
 228dd70:	42 0f b6 54 3d 00    	movzx  edx,BYTE PTR [rbp+r15*1+0x0]
 228dd76:	48 8d 7c 24 50       	lea    rdi,[rsp+0x50]
 228dd7b:	4c 89 ee             	mov    rsi,r13
 228dd7e:	e8 8d c1 35 00       	call   25e9f10
 228dd83:	48 8b 44 24 50       	mov    rax,QWORD PTR [rsp+0x50]
 228dd88:	48 83 f8 02          	cmp    rax,0x2
 228dd8c:	0f 85 8b 00 00 00    	jne    228de1d
 228dd92:	49 ff c7             	inc    r15
 228dd95:	4d 39 fc             	cmp    r12,r15
 228dd98:	75 d6                	jne    228dd70
 228dd9a:	48 8b 74 24 08       	mov    rsi,QWORD PTR [rsp+0x8]
 228dd9f:	48 85 f6             	test   rsi,rsi
 228dda2:	74 0b                	je     228ddaf
 228dda4:	48 89 ef             	mov    rdi,rbp
 228dda7:	31 d2                	xor    edx,edx
 228dda9:	ff 15 f1 16 25 04    	call   QWORD PTR [rip+0x42516f1]        # 64df4a0
 228ddaf:	48 89 5c 24 28       	mov    QWORD PTR [rsp+0x28],rbx
 228ddb4:	48 8b 6c 24 60       	mov    rbp,QWORD PTR [rsp+0x60]
 228ddb9:	4c 8d 63 04          	lea    r12,[rbx+0x4]
 228ddbd:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 228ddc2:	48 89 ee             	mov    rsi,rbp
 228ddc5:	4c 89 ea             	mov    rdx,r13
 228ddc8:	e8 c3 ed 18 00       	call   241cb90
 228ddcd:	4c 39 64 24 10       	cmp    QWORD PTR [rsp+0x10],r12
 228ddd2:	75 65                	jne    228de39
 228ddd4:	48 8d 74 24 28       	lea    rsi,[rsp+0x28]
 228ddd9:	4c 89 f7             	mov    rdi,r14
 228dddc:	e8 ff bb 00 00       	call   22999e0
 228dde1:	eb 24                	jmp    228de07
 228dde3:	48 8b 44 24 20       	mov    rax,QWORD PTR [rsp+0x20]
 228dde8:	49 89 46 10          	mov    QWORD PTR [r14+0x10],rax
 228ddec:	0f 10 44 24 10       	movups xmm0,XMMWORD PTR [rsp+0x10]
 228ddf1:	41 0f 11 06          	movups XMMWORD PTR [r14],xmm0
 228ddf5:	48 8b 5c 24 28       	mov    rbx,QWORD PTR [rsp+0x28]
 228ddfa:	48 8d 04 5d 00 00 00 	lea    rax,[rbx*2+0x0]
 228de01:	00
 228de02:	48 85 c0             	test   rax,rax
 228de05:	75 59                	jne    228de60
 228de07:	48 83 c4 68          	add    rsp,0x68
 228de0b:	5b                   	pop    rbx
 228de0c:	41 5c                	pop    r12
 228de0e:	41 5d                	pop    r13
 228de10:	41 5e                	pop    r14
 228de12:	41 5f                	pop    r15
 228de14:	5d                   	pop    rbp
 228de15:	c3                   	ret
 228de16:	48 8b 4c 24 58       	mov    rcx,QWORD PTR [rsp+0x58]
 228de1b:	eb 0a                	jmp    228de27
 228de1d:	48 8b 4c 24 58       	mov    rcx,QWORD PTR [rsp+0x58]
 228de22:	4c 8b 7c 24 08       	mov    r15,QWORD PTR [rsp+0x8]
 228de27:	48 89 5c 24 10       	mov    QWORD PTR [rsp+0x10],rbx
 228de2c:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
 228de31:	48 89 4c 24 20       	mov    QWORD PTR [rsp+0x20],rcx
 228de36:	4c 89 fb             	mov    rbx,r15
 228de39:	48 8b 44 24 20       	mov    rax,QWORD PTR [rsp+0x20]
 228de3e:	49 89 46 10          	mov    QWORD PTR [r14+0x10],rax
 228de42:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 228de47:	49 89 06             	mov    QWORD PTR [r14],rax
 228de4a:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 228de4f:	49 89 46 08          	mov    QWORD PTR [r14+0x8],rax
 228de53:	48 8d 04 5d 00 00 00 	lea    rax,[rbx*2+0x0]
 228de5a:	00
 228de5b:	48 85 c0             	test   rax,rax
 228de5e:	74 a7                	je     228de07
 228de60:	48 8b 7c 24 30       	mov    rdi,QWORD PTR [rsp+0x30]
 228de65:	48 89 de             	mov    rsi,rbx
 228de68:	31 d2                	xor    edx,edx
 228de6a:	48 83 c4 68          	add    rsp,0x68
 228de6e:	5b                   	pop    rbx
 228de6f:	41 5c                	pop    r12
 228de71:	41 5d                	pop    r13
 228de73:	41 5e                	pop    r14
 228de75:	41 5f                	pop    r15
 228de77:	5d                   	pop    rbp
 228de78:	ff 25 22 16 25 04    	jmp    QWORD PTR [rip+0x4251622]        # 64df4a0
 228de7e:	49 89 d4             	mov    r12,rdx
 228de81:	ba 01 00 00 00       	mov    edx,0x1
 228de86:	49 89 cf             	mov    r15,rcx
 228de89:	b9 01 00 00 00       	mov    ecx,0x1
 228de8e:	41 b8 01 00 00 00    	mov    r8d,0x1
 228de94:	4c 89 ff             	mov    rdi,r15
 228de97:	e8 b4 01 09 00       	call   231e050
 228de9c:	4c 89 f9             	mov    rcx,r15
 228de9f:	4c 89 e2             	mov    rdx,r12
 228dea2:	49 8b 77 10          	mov    rsi,QWORD PTR [r15+0x10]
 228dea6:	e9 1d fe ff ff       	jmp    228dcc8
 228deab:	48 89 c3             	mov    rbx,rax
 228deae:	eb 0d                	jmp    228debd
 228deb0:	48 89 c3             	mov    rbx,rax
 228deb3:	48 8b 44 24 28       	mov    rax,QWORD PTR [rsp+0x28]
 228deb8:	48 89 44 24 08       	mov    QWORD PTR [rsp+0x8],rax
 228debd:	48 83 7c 24 08 00    	cmp    QWORD PTR [rsp+0x8],0x0
 228dec3:	7e 12                	jle    228ded7
 228dec5:	48 8b 7c 24 30       	mov    rdi,QWORD PTR [rsp+0x30]
 228deca:	48 8b 74 24 08       	mov    rsi,QWORD PTR [rsp+0x8]
 228decf:	31 d2                	xor    edx,edx
 228ded1:	ff 15 c9 15 25 04    	call   QWORD PTR [rip+0x42515c9]        # 64df4a0
 228ded7:	48 89 df             	mov    rdi,rbx
 228deda:	e8 71 2b 16 04       	call   63f0a50
