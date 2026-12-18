
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000052f88e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4fb50>:
 52f88e0:	55                   	push   rbp
 52f88e1:	41 57                	push   r15
 52f88e3:	41 56                	push   r14
 52f88e5:	41 55                	push   r13
 52f88e7:	41 54                	push   r12
 52f88e9:	53                   	push   rbx
 52f88ea:	48 83 ec 38          	sub    rsp,0x38
 52f88ee:	4d 89 c7             	mov    r15,r8
 52f88f1:	49 89 f6             	mov    r14,rsi
 52f88f4:	48 89 fb             	mov    rbx,rdi
 52f88f7:	48 bd 00 00 00 00 00 	movabs rbp,0x8000000000000000
 52f88fe:	00 00 80
 52f8901:	48 83 f9 0a          	cmp    rcx,0xa
 52f8905:	75 21                	jne    52f8928 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4fb08>
 52f8907:	48 b8 5f 45 78 74 53 	movabs rax,0x757274537478455f
 52f890e:	74 72 75
 52f8911:	48 33 02             	xor    rax,QWORD PTR [rdx]
 52f8914:	0f b7 4a 08          	movzx  ecx,WORD PTR [rdx+0x8]
 52f8918:	48 81 f1 63 74 00 00 	xor    rcx,0x7463
 52f891f:	48 09 c1             	or     rcx,rax
 52f8922:	0f 84 06 01 00 00    	je     52f8a2e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4fa02>
 52f8928:	41 80 7e 0c 02       	cmp    BYTE PTR [r14+0xc],0x2
 52f892d:	75 44                	jne    52f8973 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4fabd>
 52f892f:	f2 41 0f 10 07       	movsd  xmm0,QWORD PTR [r15]
 52f8934:	4d 8b 26             	mov    r12,QWORD PTR [r14]
 52f8937:	4d 8b 2c 24          	mov    r13,QWORD PTR [r12]
 52f893b:	49 8b 74 24 10       	mov    rsi,QWORD PTR [r12+0x10]
 52f8940:	49 39 f5             	cmp    r13,rsi
 52f8943:	0f 84 11 01 00 00    	je     52f8a5a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4f9d6>
 52f8949:	49 39 f5             	cmp    r13,rsi
 52f894c:	0f 84 6b 01 00 00    	je     52f8abd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4f973>
 52f8952:	49 8b 44 24 08       	mov    rax,QWORD PTR [r12+0x8]
 52f8957:	c6 04 30 94          	mov    BYTE PTR [rax+rsi*1],0x94
 52f895b:	49 ff 44 24 10       	inc    QWORD PTR [r12+0x10]
 52f8960:	4c 89 f7             	mov    rdi,r14
 52f8963:	e8 58 f7 b3 ff       	call   4e380c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf10370>
 52f8968:	48 83 f8 02          	cmp    rax,0x2
 52f896c:	74 44                	je     52f89b2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4fa7e>
 52f896e:	e9 ae 00 00 00       	jmp    52f8a21 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4fa0f>
 52f8973:	4d 8b 26             	mov    r12,QWORD PTR [r14]
 52f8976:	4d 8b 2c 24          	mov    r13,QWORD PTR [r12]
 52f897a:	49 8b 74 24 10       	mov    rsi,QWORD PTR [r12+0x10]
 52f897f:	49 39 f5             	cmp    r13,rsi
 52f8982:	0f 84 66 01 00 00    	je     52f8aee <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4f942>
 52f8988:	49 39 f5             	cmp    r13,rsi
 52f898b:	0f 84 ce 01 00 00    	je     52f8b5f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4f8d1>
 52f8991:	49 8b 44 24 08       	mov    rax,QWORD PTR [r12+0x8]
 52f8996:	c6 04 30 94          	mov    BYTE PTR [rax+rsi*1],0x94
 52f899a:	49 ff 44 24 10       	inc    QWORD PTR [r12+0x10]
 52f899f:	f2 41 0f 10 07       	movsd  xmm0,QWORD PTR [r15]
 52f89a4:	4c 89 f7             	mov    rdi,r14
 52f89a7:	e8 14 f7 b3 ff       	call   4e380c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf10370>
 52f89ac:	48 83 f8 02          	cmp    rax,0x2
 52f89b0:	75 6f                	jne    52f8a21 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4fa0f>
 52f89b2:	f2 41 0f 10 47 08    	movsd  xmm0,QWORD PTR [r15+0x8]
 52f89b8:	4c 89 f7             	mov    rdi,r14
 52f89bb:	e8 00 f7 b3 ff       	call   4e380c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf10370>
 52f89c0:	48 83 f8 02          	cmp    rax,0x2
 52f89c4:	75 5b                	jne    52f8a21 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4fa0f>
 52f89c6:	f2 41 0f 10 47 10    	movsd  xmm0,QWORD PTR [r15+0x10]
 52f89cc:	4c 89 f7             	mov    rdi,r14
 52f89cf:	e8 ec f6 b3 ff       	call   4e380c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf10370>
 52f89d4:	48 83 f8 02          	cmp    rax,0x2
 52f89d8:	75 47                	jne    52f8a21 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4fa0f>
 52f89da:	f2 41 0f 10 47 18    	movsd  xmm0,QWORD PTR [r15+0x18]
 52f89e0:	4c 89 f7             	mov    rdi,r14
 52f89e3:	e8 d8 f6 b3 ff       	call   4e380c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf10370>
 52f89e8:	48 83 f8 02          	cmp    rax,0x2
 52f89ec:	75 33                	jne    52f8a21 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4fa0f>
 52f89ee:	48 89 6c 24 10       	mov    QWORD PTR [rsp+0x10],rbp
 52f89f3:	48 c7 44 24 18 01 00 	mov    QWORD PTR [rsp+0x18],0x1
 52f89fa:	00 00
 52f89fc:	48 c7 44 24 20 00 00 	mov    QWORD PTR [rsp+0x20],0x0
 52f8a03:	00 00
 52f8a05:	4c 89 74 24 28       	mov    QWORD PTR [rsp+0x28],r14
 52f8a0a:	c7 44 24 30 04 00 00 	mov    DWORD PTR [rsp+0x30],0x4
 52f8a11:	00
 52f8a12:	48 8d 74 24 10       	lea    rsi,[rsp+0x10]
 52f8a17:	48 89 df             	mov    rdi,rbx
 52f8a1a:	e8 31 c5 02 00       	call   5324f50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa234e0>
 52f8a1f:	eb 27                	jmp    52f8a48 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4f9e8>
 52f8a21:	48 89 2b             	mov    QWORD PTR [rbx],rbp
 52f8a24:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 52f8a28:	48 89 53 10          	mov    QWORD PTR [rbx+0x10],rdx
 52f8a2c:	eb 1a                	jmp    52f8a48 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4f9e8>
 52f8a2e:	48 83 c5 02          	add    rbp,0x2
 52f8a32:	48 89 2b             	mov    QWORD PTR [rbx],rbp
 52f8a35:	48 8d 05 b1 7b 62 fb 	lea    rax,[rip+0xfffffffffb627bb1]        # 9205ed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5427e43>
 52f8a3c:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 52f8a40:	48 c7 43 10 15 00 00 	mov    QWORD PTR [rbx+0x10],0x15
 52f8a47:	00
 52f8a48:	48 89 d8             	mov    rax,rbx
 52f8a4b:	48 83 c4 38          	add    rsp,0x38
 52f8a4f:	5b                   	pop    rbx
 52f8a50:	41 5c                	pop    r12
 52f8a52:	41 5d                	pop    r13
 52f8a54:	41 5e                	pop    r14
 52f8a56:	41 5f                	pop    r15
 52f8a58:	5d                   	pop    rbp
 52f8a59:	c3                   	ret
 52f8a5a:	f2 0f 11 44 24 08    	movsd  QWORD PTR [rsp+0x8],xmm0
 52f8a60:	48 8d 04 36          	lea    rax,[rsi+rsi*1]
 52f8a64:	48 83 f8 09          	cmp    rax,0x9
 52f8a68:	41 bd 08 00 00 00    	mov    r13d,0x8
 52f8a6e:	4c 0f 43 e8          	cmovae r13,rax
 52f8a72:	49 8b 54 24 08       	mov    rdx,QWORD PTR [r12+0x8]
 52f8a77:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 52f8a7c:	41 b8 01 00 00 00    	mov    r8d,0x1
 52f8a82:	41 b9 01 00 00 00    	mov    r9d,0x1
 52f8a88:	4c 89 e9             	mov    rcx,r13
 52f8a8b:	e8 c0 ab 66 00       	call   5963650 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4de0>
 52f8a90:	80 7c 24 10 00       	cmp    BYTE PTR [rsp+0x10],0x0
 52f8a95:	0f 85 8a 00 00 00    	jne    52f8b25 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4f90b>
 52f8a9b:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 52f8aa0:	49 89 44 24 08       	mov    QWORD PTR [r12+0x8],rax
 52f8aa5:	4d 89 2c 24          	mov    QWORD PTR [r12],r13
 52f8aa9:	49 8b 74 24 10       	mov    rsi,QWORD PTR [r12+0x10]
 52f8aae:	f2 0f 10 44 24 08    	movsd  xmm0,QWORD PTR [rsp+0x8]
 52f8ab4:	49 39 f5             	cmp    r13,rsi
 52f8ab7:	0f 85 95 fe ff ff    	jne    52f8952 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4fade>
 52f8abd:	ba 01 00 00 00       	mov    edx,0x1
 52f8ac2:	b9 01 00 00 00       	mov    ecx,0x1
 52f8ac7:	41 b8 01 00 00 00    	mov    r8d,0x1
 52f8acd:	4c 89 e7             	mov    rdi,r12
 52f8ad0:	4c 89 ee             	mov    rsi,r13
 52f8ad3:	f2 0f 11 44 24 08    	movsd  QWORD PTR [rsp+0x8],xmm0
 52f8ad9:	e8 32 af 66 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 52f8ade:	f2 0f 10 44 24 08    	movsd  xmm0,QWORD PTR [rsp+0x8]
 52f8ae4:	49 8b 74 24 10       	mov    rsi,QWORD PTR [r12+0x10]
 52f8ae9:	e9 64 fe ff ff       	jmp    52f8952 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4fade>
 52f8aee:	48 8d 04 36          	lea    rax,[rsi+rsi*1]
 52f8af2:	48 83 f8 09          	cmp    rax,0x9
 52f8af6:	41 bd 08 00 00 00    	mov    r13d,0x8
 52f8afc:	4c 0f 43 e8          	cmovae r13,rax
 52f8b00:	49 8b 54 24 08       	mov    rdx,QWORD PTR [r12+0x8]
 52f8b05:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 52f8b0a:	41 b8 01 00 00 00    	mov    r8d,0x1
 52f8b10:	41 b9 01 00 00 00    	mov    r9d,0x1
 52f8b16:	4c 89 e9             	mov    rcx,r13
 52f8b19:	e8 32 ab 66 00       	call   5963650 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4de0>
 52f8b1e:	80 7c 24 10 00       	cmp    BYTE PTR [rsp+0x10],0x0
 52f8b23:	74 1e                	je     52f8b43 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4f8ed>
 52f8b25:	48 89 2b             	mov    QWORD PTR [rbx],rbp
 52f8b28:	48 c7 43 08 00 00 00 	mov    QWORD PTR [rbx+0x8],0x0
 52f8b2f:	00
 52f8b30:	48 b8 03 00 00 00 26 	movabs rax,0x2600000003
 52f8b37:	00 00 00
 52f8b3a:	48 89 43 10          	mov    QWORD PTR [rbx+0x10],rax
 52f8b3e:	e9 05 ff ff ff       	jmp    52f8a48 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4f9e8>
 52f8b43:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 52f8b48:	49 89 44 24 08       	mov    QWORD PTR [r12+0x8],rax
 52f8b4d:	4d 89 2c 24          	mov    QWORD PTR [r12],r13
 52f8b51:	49 8b 74 24 10       	mov    rsi,QWORD PTR [r12+0x10]
 52f8b56:	49 39 f5             	cmp    r13,rsi
 52f8b59:	0f 85 32 fe ff ff    	jne    52f8991 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4fa9f>
 52f8b5f:	ba 01 00 00 00       	mov    edx,0x1
 52f8b64:	b9 01 00 00 00       	mov    ecx,0x1
 52f8b69:	41 b8 01 00 00 00    	mov    r8d,0x1
 52f8b6f:	4c 89 e7             	mov    rdi,r12
 52f8b72:	4c 89 ee             	mov    rsi,r13
 52f8b75:	e8 96 ae 66 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 52f8b7a:	49 8b 74 24 10       	mov    rsi,QWORD PTR [r12+0x10]
 52f8b7f:	e9 0d fe ff ff       	jmp    52f8991 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa4fa9f>
