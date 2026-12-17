
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002407d40
 2407d40:	55                   	push   rbp
 2407d41:	41 57                	push   r15
 2407d43:	41 56                	push   r14
 2407d45:	41 55                	push   r13
 2407d47:	41 54                	push   r12
 2407d49:	53                   	push   rbx
 2407d4a:	48 81 ec 88 00 00 00 	sub    rsp,0x88
 2407d51:	49 89 f7             	mov    r15,rsi
 2407d54:	48 89 fb             	mov    rbx,rdi
 2407d57:	4c 8b 72 40          	mov    r14,QWORD PTR [rdx+0x40]
 2407d5b:	45 0f b6 66 1b       	movzx  r12d,BYTE PTR [r14+0x1b]
 2407d60:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 2407d64:	41 80 f4 01          	xor    r12b,0x1
 2407d68:	41 c0 e4 04          	shl    r12b,0x4
 2407d6c:	41 80 cc 87          	or     r12b,0x87
 2407d70:	49 39 36             	cmp    QWORD PTR [r14],rsi
 2407d73:	0f 84 90 02 00 00    	je     2408009
 2407d79:	48 bd 04 00 00 00 00 	movabs rbp,0x8000000000000004
 2407d80:	00 00 80
 2407d83:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 2407d87:	44 88 24 30          	mov    BYTE PTR [rax+rsi*1],r12b
 2407d8b:	48 ff c6             	inc    rsi
 2407d8e:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 2407d92:	4c 8b 62 30          	mov    r12,QWORD PTR [rdx+0x30]
 2407d96:	4c 8b 6a 38          	mov    r13,QWORD PTR [rdx+0x38]
 2407d9a:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 2407d9f:	75 1a                	jne    2407dbb
 2407da1:	48 8b 72 20          	mov    rsi,QWORD PTR [rdx+0x20]
 2407da5:	48 8b 52 28          	mov    rdx,QWORD PTR [rdx+0x28]
 2407da9:	4c 89 f7             	mov    rdi,r14
 2407dac:	e8 3f 0e 1e 00       	call   25e8bf0
 2407db1:	48 83 f8 02          	cmp    rax,0x2
 2407db5:	0f 85 08 02 00 00    	jne    2407fc3
 2407dbb:	4c 89 f7             	mov    rdi,r14
 2407dbe:	4c 89 e6             	mov    rsi,r12
 2407dc1:	4c 89 ea             	mov    rdx,r13
 2407dc4:	e8 27 0e 1e 00       	call   25e8bf0
 2407dc9:	48 83 f8 02          	cmp    rax,0x2
 2407dcd:	0f 85 f0 01 00 00    	jne    2407fc3
 2407dd3:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 2407dd8:	75 3f                	jne    2407e19
 2407dda:	49 8b 06             	mov    rax,QWORD PTR [r14]
 2407ddd:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 2407de1:	48 39 f0             	cmp    rax,rsi
 2407de4:	0f 84 46 02 00 00    	je     2408030
 2407dea:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 2407dee:	c6 04 31 b0          	mov    BYTE PTR [rcx+rsi*1],0xb0
 2407df2:	48 ff c6             	inc    rsi
 2407df5:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 2407df9:	48 29 f0             	sub    rax,rsi
 2407dfc:	48 83 f8 0f          	cmp    rax,0xf
 2407e00:	0f 86 4e 02 00 00    	jbe    2408054
 2407e06:	0f 10 05 43 d2 04 fe 	movups xmm0,XMMWORD PTR [rip+0xfffffffffe04d243]        # 455050
 2407e0d:	0f 11 04 31          	movups XMMWORD PTR [rcx+rsi*1],xmm0
 2407e11:	48 83 c6 10          	add    rsi,0x10
 2407e15:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 2407e19:	0f 57 c0             	xorps  xmm0,xmm0
 2407e1c:	0f 29 44 24 30       	movaps XMMWORD PTR [rsp+0x30],xmm0
 2407e21:	0f 29 44 24 20       	movaps XMMWORD PTR [rsp+0x20],xmm0
 2407e26:	0f 29 44 24 10       	movaps XMMWORD PTR [rsp+0x10],xmm0
 2407e2b:	0f 29 04 24          	movaps XMMWORD PTR [rsp],xmm0
 2407e2f:	66 c7 44 24 40 00 00 	mov    WORD PTR [rsp+0x40],0x0
 2407e36:	49 8b 47 48          	mov    rax,QWORD PTR [r15+0x48]
 2407e3a:	48 0f c8             	bswap  rax
 2407e3d:	48 89 44 24 68       	mov    QWORD PTR [rsp+0x68],rax
 2407e42:	49 8b 47 40          	mov    rax,QWORD PTR [r15+0x40]
 2407e46:	48 0f c8             	bswap  rax
 2407e49:	48 89 44 24 70       	mov    QWORD PTR [rsp+0x70],rax
 2407e4e:	49 8b 47 38          	mov    rax,QWORD PTR [r15+0x38]
 2407e52:	48 0f c8             	bswap  rax
 2407e55:	48 89 44 24 78       	mov    QWORD PTR [rsp+0x78],rax
 2407e5a:	49 8b 47 30          	mov    rax,QWORD PTR [r15+0x30]
 2407e5e:	48 0f c8             	bswap  rax
 2407e61:	48 89 84 24 80 00 00 	mov    QWORD PTR [rsp+0x80],rax
 2407e68:	00
 2407e69:	48 8d 7c 24 50       	lea    rdi,[rsp+0x50]
 2407e6e:	48 89 e6             	mov    rsi,rsp
 2407e71:	48 8d 4c 24 68       	lea    rcx,[rsp+0x68]
 2407e76:	ba 42 00 00 00       	mov    edx,0x42
 2407e7b:	41 b8 20 00 00 00    	mov    r8d,0x20
 2407e81:	4d 89 f1             	mov    r9,r14
 2407e84:	e8 b7 94 22 00       	call   2631340
 2407e89:	48 39 6c 24 50       	cmp    QWORD PTR [rsp+0x50],rbp
 2407e8e:	0f 85 40 01 00 00    	jne    2407fd4
 2407e94:	49 8d 77 58          	lea    rsi,[r15+0x58]
 2407e98:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 2407e9d:	75 3f                	jne    2407ede
 2407e9f:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 2407ea2:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 2407ea6:	48 39 c1             	cmp    rcx,rax
 2407ea9:	0f 84 ca 01 00 00    	je     2408079
 2407eaf:	49 8b 56 08          	mov    rdx,QWORD PTR [r14+0x8]
 2407eb3:	c6 04 02 b0          	mov    BYTE PTR [rdx+rax*1],0xb0
 2407eb7:	48 ff c0             	inc    rax
 2407eba:	49 89 46 10          	mov    QWORD PTR [r14+0x10],rax
 2407ebe:	48 29 c1             	sub    rcx,rax
 2407ec1:	48 83 f9 0f          	cmp    rcx,0xf
 2407ec5:	0f 86 db 01 00 00    	jbe    24080a6
 2407ecb:	0f 10 05 be db 04 fe 	movups xmm0,XMMWORD PTR [rip+0xfffffffffe04dbbe]        # 455a90
 2407ed2:	0f 11 04 02          	movups XMMWORD PTR [rdx+rax*1],xmm0
 2407ed6:	48 83 c0 10          	add    rax,0x10
 2407eda:	49 89 46 10          	mov    QWORD PTR [r14+0x10],rax
 2407ede:	48 89 e7             	mov    rdi,rsp
 2407ee1:	4c 89 f2             	mov    rdx,r14
 2407ee4:	e8 97 cc 26 00       	call   2674b80
 2407ee9:	48 39 2c 24          	cmp    QWORD PTR [rsp],rbp
 2407eed:	0f 85 f1 00 00 00    	jne    2407fe4
 2407ef3:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 2407ef8:	75 40                	jne    2407f3a
 2407efa:	49 8b 06             	mov    rax,QWORD PTR [r14]
 2407efd:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 2407f01:	48 39 f0             	cmp    rax,rsi
 2407f04:	0f 84 ca 01 00 00    	je     24080d4
 2407f0a:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 2407f0e:	c6 04 31 a5          	mov    BYTE PTR [rcx+rsi*1],0xa5
 2407f12:	48 ff c6             	inc    rsi
 2407f15:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 2407f19:	48 29 f0             	sub    rax,rsi
 2407f1c:	48 83 f8 04          	cmp    rax,0x4
 2407f20:	0f 86 d2 01 00 00    	jbe    24080f8
 2407f26:	c6 44 31 04 65       	mov    BYTE PTR [rcx+rsi*1+0x4],0x65
 2407f2b:	c7 04 31 74 69 74 6c 	mov    DWORD PTR [rcx+rsi*1],0x6c746974
 2407f32:	48 83 c6 05          	add    rsi,0x5
 2407f36:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 2407f3a:	49 8b 77 08          	mov    rsi,QWORD PTR [r15+0x8]
 2407f3e:	49 8b 57 10          	mov    rdx,QWORD PTR [r15+0x10]
 2407f42:	4c 89 f7             	mov    rdi,r14
 2407f45:	e8 a6 0c 1e 00       	call   25e8bf0
 2407f4a:	48 83 f8 02          	cmp    rax,0x2
 2407f4e:	75 73                	jne    2407fc3
 2407f50:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 2407f55:	75 1a                	jne    2407f71
 2407f57:	48 8d 35 68 54 1e fe 	lea    rsi,[rip+0xfffffffffe1e5468]        # 5ed3c6
 2407f5e:	ba 0b 00 00 00       	mov    edx,0xb
 2407f63:	4c 89 f7             	mov    rdi,r14
 2407f66:	e8 85 0c 1e 00       	call   25e8bf0
 2407f6b:	48 83 f8 02          	cmp    rax,0x2
 2407f6f:	75 52                	jne    2407fc3
 2407f71:	49 8b 77 20          	mov    rsi,QWORD PTR [r15+0x20]
 2407f75:	49 8b 57 28          	mov    rdx,QWORD PTR [r15+0x28]
 2407f79:	4c 89 f7             	mov    rdi,r14
 2407f7c:	e8 6f 0c 1e 00       	call   25e8bf0
 2407f81:	48 83 f8 02          	cmp    rax,0x2
 2407f85:	75 3c                	jne    2407fc3
 2407f87:	41 0f b6 57 59       	movzx  edx,BYTE PTR [r15+0x59]
 2407f8c:	48 89 e7             	mov    rdi,rsp
 2407f8f:	4c 89 f6             	mov    rsi,r14
 2407f92:	e8 f9 25 05 00       	call   245a590
 2407f97:	48 39 2c 24          	cmp    QWORD PTR [rsp],rbp
 2407f9b:	75 47                	jne    2407fe4
 2407f9d:	4d 8b 47 50          	mov    r8,QWORD PTR [r15+0x50]
 2407fa1:	48 8d 15 fb 51 1e fe 	lea    rdx,[rip+0xfffffffffe1e51fb]        # 5ed1a3
 2407fa8:	48 89 e7             	mov    rdi,rsp
 2407fab:	b9 05 00 00 00       	mov    ecx,0x5
 2407fb0:	4c 89 f6             	mov    rsi,r14
 2407fb3:	e8 78 16 05 00       	call   2459630
 2407fb8:	48 39 2c 24          	cmp    QWORD PTR [rsp],rbp
 2407fbc:	75 26                	jne    2407fe4
 2407fbe:	48 89 2b             	mov    QWORD PTR [rbx],rbp
 2407fc1:	eb 31                	jmp    2407ff4
 2407fc3:	48 83 c5 fc          	add    rbp,0xfffffffffffffffc
 2407fc7:	48 89 2b             	mov    QWORD PTR [rbx],rbp
 2407fca:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 2407fce:	48 89 53 10          	mov    QWORD PTR [rbx+0x10],rdx
 2407fd2:	eb 20                	jmp    2407ff4
 2407fd4:	48 8b 44 24 60       	mov    rax,QWORD PTR [rsp+0x60]
 2407fd9:	48 89 43 10          	mov    QWORD PTR [rbx+0x10],rax
 2407fdd:	0f 10 44 24 50       	movups xmm0,XMMWORD PTR [rsp+0x50]
 2407fe2:	eb 0d                	jmp    2407ff1
 2407fe4:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 2407fe9:	48 89 43 10          	mov    QWORD PTR [rbx+0x10],rax
 2407fed:	0f 10 04 24          	movups xmm0,XMMWORD PTR [rsp]
 2407ff1:	0f 11 03             	movups XMMWORD PTR [rbx],xmm0
 2407ff4:	48 89 d8             	mov    rax,rbx
 2407ff7:	48 81 c4 88 00 00 00 	add    rsp,0x88
 2407ffe:	5b                   	pop    rbx
 2407fff:	41 5c                	pop    r12
 2408001:	41 5d                	pop    r13
 2408003:	41 5e                	pop    r14
 2408005:	41 5f                	pop    r15
 2408007:	5d                   	pop    rbp
 2408008:	c3                   	ret
 2408009:	49 89 d5             	mov    r13,rdx
 240800c:	ba 01 00 00 00       	mov    edx,0x1
 2408011:	b9 01 00 00 00       	mov    ecx,0x1
 2408016:	41 b8 01 00 00 00    	mov    r8d,0x1
 240801c:	4c 89 f7             	mov    rdi,r14
 240801f:	e8 2c 60 f1 ff       	call   231e050
 2408024:	4c 89 ea             	mov    rdx,r13
 2408027:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 240802b:	e9 49 fd ff ff       	jmp    2407d79
 2408030:	ba 01 00 00 00       	mov    edx,0x1
 2408035:	b9 01 00 00 00       	mov    ecx,0x1
 240803a:	41 b8 01 00 00 00    	mov    r8d,0x1
 2408040:	4c 89 f7             	mov    rdi,r14
 2408043:	e8 08 60 f1 ff       	call   231e050
 2408048:	49 8b 06             	mov    rax,QWORD PTR [r14]
 240804b:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 240804f:	e9 96 fd ff ff       	jmp    2407dea
 2408054:	ba 10 00 00 00       	mov    edx,0x10
 2408059:	b9 01 00 00 00       	mov    ecx,0x1
 240805e:	41 b8 01 00 00 00    	mov    r8d,0x1
 2408064:	4c 89 f7             	mov    rdi,r14
 2408067:	e8 e4 5f f1 ff       	call   231e050
 240806c:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 2408070:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 2408074:	e9 8d fd ff ff       	jmp    2407e06
 2408079:	ba 01 00 00 00       	mov    edx,0x1
 240807e:	b9 01 00 00 00       	mov    ecx,0x1
 2408083:	41 b8 01 00 00 00    	mov    r8d,0x1
 2408089:	4c 89 f7             	mov    rdi,r14
 240808c:	49 89 f4             	mov    r12,rsi
 240808f:	48 89 c6             	mov    rsi,rax
 2408092:	e8 b9 5f f1 ff       	call   231e050
 2408097:	4c 89 e6             	mov    rsi,r12
 240809a:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 240809d:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 24080a1:	e9 09 fe ff ff       	jmp    2407eaf
 24080a6:	ba 10 00 00 00       	mov    edx,0x10
 24080ab:	b9 01 00 00 00       	mov    ecx,0x1
 24080b0:	41 b8 01 00 00 00    	mov    r8d,0x1
 24080b6:	4c 89 f7             	mov    rdi,r14
 24080b9:	49 89 f4             	mov    r12,rsi
 24080bc:	48 89 c6             	mov    rsi,rax
 24080bf:	e8 8c 5f f1 ff       	call   231e050
 24080c4:	4c 89 e6             	mov    rsi,r12
 24080c7:	49 8b 56 08          	mov    rdx,QWORD PTR [r14+0x8]
 24080cb:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 24080cf:	e9 f7 fd ff ff       	jmp    2407ecb
 24080d4:	ba 01 00 00 00       	mov    edx,0x1
 24080d9:	b9 01 00 00 00       	mov    ecx,0x1
 24080de:	41 b8 01 00 00 00    	mov    r8d,0x1
 24080e4:	4c 89 f7             	mov    rdi,r14
 24080e7:	e8 64 5f f1 ff       	call   231e050
 24080ec:	49 8b 06             	mov    rax,QWORD PTR [r14]
 24080ef:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 24080f3:	e9 12 fe ff ff       	jmp    2407f0a
 24080f8:	ba 05 00 00 00       	mov    edx,0x5
 24080fd:	b9 01 00 00 00       	mov    ecx,0x1
 2408102:	41 b8 01 00 00 00    	mov    r8d,0x1
 2408108:	4c 89 f7             	mov    rdi,r14
 240810b:	e8 40 5f f1 ff       	call   231e050
 2408110:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 2408114:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 2408118:	e9 09 fe ff ff       	jmp    2407f26
