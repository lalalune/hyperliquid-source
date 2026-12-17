
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000004d8ead0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9960>:
 4d8ead0:	55                   	push   rbp
 4d8ead1:	41 57                	push   r15
 4d8ead3:	41 56                	push   r14
 4d8ead5:	41 54                	push   r12
 4d8ead7:	53                   	push   rbx
 4d8ead8:	48 83 ec 20          	sub    rsp,0x20
 4d8eadc:	49 89 d6             	mov    r14,rdx
 4d8eadf:	49 89 f7             	mov    r15,rsi
 4d8eae2:	48 89 fb             	mov    rbx,rdi
 4d8eae5:	0f b6 06             	movzx  eax,BYTE PTR [rsi]
 4d8eae8:	48 8d 0d 31 63 b8 fb 	lea    rcx,[rip+0xfffffffffbb86331]        # 914e20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5433610>
 4d8eaef:	48 63 04 81          	movsxd rax,DWORD PTR [rcx+rax*4]
 4d8eaf3:	48 01 c8             	add    rax,rcx
 4d8eaf6:	ff e0                	jmp    rax
 4d8eaf8:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8eafd:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8eb01:	40 80 f5 01          	xor    bpl,0x1
 4d8eb05:	40 c0 e5 04          	shl    bpl,0x4
 4d8eb09:	40 80 cd 82          	or     bpl,0x82
 4d8eb0d:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8eb10:	0f 84 84 0c 00 00    	je     4d8f79a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8c96>
 4d8eb16:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8eb1a:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8eb1e:	48 ff c6             	inc    rsi
 4d8eb21:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8eb25:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8eb2a:	75 22                	jne    4d8eb4e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb98e2>
 4d8eb2c:	48 8d 35 11 b6 6c fb 	lea    rsi,[rip+0xfffffffffb6cb611]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8eb33:	ba 04 00 00 00       	mov    edx,0x4
 4d8eb38:	4c 89 f7             	mov    rdi,r14
 4d8eb3b:	e8 90 0a a4 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8eb40:	48 83 f8 02          	cmp    rax,0x2
 4d8eb44:	0f 85 16 0b 00 00    	jne    4d8f660 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd0>
 4d8eb4a:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8eb4e:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8eb51:	48 39 f0             	cmp    rax,rsi
 4d8eb54:	0f 84 6f 0f 00 00    	je     4d8fac9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8967>
 4d8eb5a:	49 83 c7 08          	add    r15,0x8
 4d8eb5e:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8eb62:	c6 04 31 a5          	mov    BYTE PTR [rcx+rsi*1],0xa5
 4d8eb66:	48 ff c6             	inc    rsi
 4d8eb69:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8eb6d:	48 29 f0             	sub    rax,rsi
 4d8eb70:	48 83 f8 04          	cmp    rax,0x4
 4d8eb74:	0f 86 73 0f 00 00    	jbe    4d8faed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8943>
 4d8eb7a:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4d8eb81:	00 00 80 
 4d8eb84:	c6 44 31 04 72       	mov    BYTE PTR [rcx+rsi*1+0x4],0x72
 4d8eb89:	c7 04 31 6f 72 64 65 	mov    DWORD PTR [rcx+rsi*1],0x6564726f
 4d8eb90:	48 83 c6 05          	add    rsi,0x5
 4d8eb94:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8eb98:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d8eb9d:	4c 89 f6             	mov    rsi,r14
 4d8eba0:	4c 89 fa             	mov    rdx,r15
 4d8eba3:	e8 78 04 08 00       	call   4e0f020 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf39410>
 4d8eba8:	4c 39 64 24 08       	cmp    QWORD PTR [rsp+0x8],r12
 4d8ebad:	0f 85 de 09 00 00    	jne    4d8f591 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e9f>
 4d8ebb3:	e9 a3 0a 00 00       	jmp    4d8f65b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd5>
 4d8ebb8:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8ebbd:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8ebc1:	40 80 f5 01          	xor    bpl,0x1
 4d8ebc5:	40 c0 e5 04          	shl    bpl,0x4
 4d8ebc9:	40 80 cd 81          	or     bpl,0x81
 4d8ebcd:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8ebd0:	0f 84 bc 0a 00 00    	je     4d8f692 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8d9e>
 4d8ebd6:	49 bf 04 00 00 00 00 	movabs r15,0x8000000000000004
 4d8ebdd:	00 00 80 
 4d8ebe0:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8ebe4:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8ebe8:	48 ff c6             	inc    rsi
 4d8ebeb:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8ebef:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8ebf4:	75 22                	jne    4d8ec18 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9818>
 4d8ebf6:	48 8d 35 47 b5 6c fb 	lea    rsi,[rip+0xfffffffffb6cb547]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8ebfd:	ba 04 00 00 00       	mov    edx,0x4
 4d8ec02:	4c 89 f7             	mov    rdi,r14
 4d8ec05:	e8 c6 09 a4 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8ec0a:	48 83 f8 02          	cmp    rax,0x2
 4d8ec0e:	0f 85 75 0a 00 00    	jne    4d8f689 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8da7>
 4d8ec14:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8ec18:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 4d8ec1b:	48 39 f1             	cmp    rcx,rsi
 4d8ec1e:	0f 84 5d 0c 00 00    	je     4d8f881 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8baf>
 4d8ec24:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8ec28:	c6 04 30 a7          	mov    BYTE PTR [rax+rsi*1],0xa7
 4d8ec2c:	48 ff c6             	inc    rsi
 4d8ec2f:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8ec33:	48 29 f1             	sub    rcx,rsi
 4d8ec36:	48 83 f9 06          	cmp    rcx,0x6
 4d8ec3a:	0f 86 65 0c 00 00    	jbe    4d8f8a5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8b8b>
 4d8ec40:	c7 44 30 03 61 75 6c 	mov    DWORD PTR [rax+rsi*1+0x3],0x746c7561
 4d8ec47:	74 
 4d8ec48:	c7 04 30 64 65 66 61 	mov    DWORD PTR [rax+rsi*1],0x61666564
 4d8ec4f:	48 83 c6 07          	add    rsi,0x7
 4d8ec53:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8ec57:	4c 89 3b             	mov    QWORD PTR [rbx],r15
 4d8ec5a:	e9 1a 0a 00 00       	jmp    4d8f679 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8db7>
 4d8ec5f:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8ec64:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8ec68:	40 80 f5 01          	xor    bpl,0x1
 4d8ec6c:	40 c0 e5 04          	shl    bpl,0x4
 4d8ec70:	40 80 cd 82          	or     bpl,0x82
 4d8ec74:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8ec77:	0f 84 36 0a 00 00    	je     4d8f6b3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8d7d>
 4d8ec7d:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4d8ec84:	00 00 80 
 4d8ec87:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8ec8b:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8ec8f:	48 ff c6             	inc    rsi
 4d8ec92:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8ec96:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8ec9b:	75 22                	jne    4d8ecbf <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9771>
 4d8ec9d:	48 8d 35 a0 b4 6c fb 	lea    rsi,[rip+0xfffffffffb6cb4a0]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8eca4:	ba 04 00 00 00       	mov    edx,0x4
 4d8eca9:	4c 89 f7             	mov    rdi,r14
 4d8ecac:	e8 1f 09 a4 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8ecb1:	48 83 f8 02          	cmp    rax,0x2
 4d8ecb5:	0f 85 f4 07 00 00    	jne    4d8f4af <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8f81>
 4d8ecbb:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8ecbf:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8ecc2:	48 39 f0             	cmp    rax,rsi
 4d8ecc5:	0f 84 ff 0b 00 00    	je     4d8f8ca <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8b66>
 4d8eccb:	49 ff c7             	inc    r15
 4d8ecce:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8ecd2:	c6 04 31 b2          	mov    BYTE PTR [rcx+rsi*1],0xb2
 4d8ecd6:	48 ff c6             	inc    rsi
 4d8ecd9:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8ecdd:	48 29 f0             	sub    rax,rsi
 4d8ece0:	48 83 f8 11          	cmp    rax,0x11
 4d8ece4:	0f 86 04 0c 00 00    	jbe    4d8f8ee <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8b42>
 4d8ecea:	0f 10 05 2e 84 b8 fb 	movups xmm0,XMMWORD PTR [rip+0xfffffffffbb8842e]        # 91711f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5431311>
 4d8ecf1:	0f 11 04 31          	movups XMMWORD PTR [rcx+rsi*1],xmm0
 4d8ecf5:	66 c7 44 31 10 61 6c 	mov    WORD PTR [rcx+rsi*1+0x10],0x6c61
 4d8ecfc:	48 83 c6 12          	add    rsi,0x12
 4d8ed00:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8ed04:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d8ed09:	4c 89 f6             	mov    rsi,r14
 4d8ed0c:	4c 89 fa             	mov    rdx,r15
 4d8ed0f:	e8 cc d1 07 00       	call   4e0bee0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3c550>
 4d8ed14:	4c 39 64 24 08       	cmp    QWORD PTR [rsp+0x8],r12
 4d8ed19:	0f 85 72 08 00 00    	jne    4d8f591 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e9f>
 4d8ed1f:	e9 37 09 00 00       	jmp    4d8f65b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd5>
 4d8ed24:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8ed29:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8ed2d:	40 80 f5 01          	xor    bpl,0x1
 4d8ed31:	40 c0 e5 04          	shl    bpl,0x4
 4d8ed35:	40 80 cd 82          	or     bpl,0x82
 4d8ed39:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8ed3c:	0f 84 92 09 00 00    	je     4d8f6d4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8d5c>
 4d8ed42:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8ed46:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8ed4a:	48 ff c6             	inc    rsi
 4d8ed4d:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8ed51:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8ed56:	75 22                	jne    4d8ed7a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb96b6>
 4d8ed58:	48 8d 35 e5 b3 6c fb 	lea    rsi,[rip+0xfffffffffb6cb3e5]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8ed5f:	ba 04 00 00 00       	mov    edx,0x4
 4d8ed64:	4c 89 f7             	mov    rdi,r14
 4d8ed67:	e8 64 08 a4 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8ed6c:	48 83 f8 02          	cmp    rax,0x2
 4d8ed70:	0f 85 ea 08 00 00    	jne    4d8f660 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd0>
 4d8ed76:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8ed7a:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 4d8ed7d:	48 39 f1             	cmp    rcx,rsi
 4d8ed80:	0f 84 8d 0b 00 00    	je     4d8f913 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8b1d>
 4d8ed86:	49 83 c7 08          	add    r15,0x8
 4d8ed8a:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8ed8e:	c6 04 30 a9          	mov    BYTE PTR [rax+rsi*1],0xa9
 4d8ed92:	48 ff c6             	inc    rsi
 4d8ed95:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8ed99:	48 29 f1             	sub    rcx,rsi
 4d8ed9c:	48 83 f9 08          	cmp    rcx,0x8
 4d8eda0:	0f 86 91 0b 00 00    	jbe    4d8f937 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8af9>
 4d8eda6:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4d8edad:	00 00 80 
 4d8edb0:	48 b9 74 77 61 70 4f 	movabs rcx,0x6564724f70617774
 4d8edb7:	72 64 65 
 4d8edba:	48 89 0c 30          	mov    QWORD PTR [rax+rsi*1],rcx
 4d8edbe:	c6 44 30 08 72       	mov    BYTE PTR [rax+rsi*1+0x8],0x72
 4d8edc3:	48 83 c6 09          	add    rsi,0x9
 4d8edc7:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8edcb:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d8edd0:	4c 89 f6             	mov    rsi,r14
 4d8edd3:	4c 89 fa             	mov    rdx,r15
 4d8edd6:	e8 95 ca 07 00       	call   4e0b870 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3cbc0>
 4d8eddb:	4c 39 64 24 08       	cmp    QWORD PTR [rsp+0x8],r12
 4d8ede0:	0f 85 ab 07 00 00    	jne    4d8f591 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e9f>
 4d8ede6:	e9 70 08 00 00       	jmp    4d8f65b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd5>
 4d8edeb:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8edf0:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8edf4:	40 80 f5 01          	xor    bpl,0x1
 4d8edf8:	40 c0 e5 04          	shl    bpl,0x4
 4d8edfc:	40 80 cd 82          	or     bpl,0x82
 4d8ee00:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8ee03:	0f 84 ec 08 00 00    	je     4d8f6f5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8d3b>
 4d8ee09:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4d8ee10:	00 00 80 
 4d8ee13:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8ee17:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8ee1b:	48 ff c6             	inc    rsi
 4d8ee1e:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8ee22:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8ee27:	75 22                	jne    4d8ee4b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb95e5>
 4d8ee29:	48 8d 35 14 b3 6c fb 	lea    rsi,[rip+0xfffffffffb6cb314]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8ee30:	ba 04 00 00 00       	mov    edx,0x4
 4d8ee35:	4c 89 f7             	mov    rdi,r14
 4d8ee38:	e8 93 07 a4 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8ee3d:	48 83 f8 02          	cmp    rax,0x2
 4d8ee41:	0f 85 68 06 00 00    	jne    4d8f4af <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8f81>
 4d8ee47:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8ee4b:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8ee4e:	48 39 f0             	cmp    rax,rsi
 4d8ee51:	0f 84 05 0b 00 00    	je     4d8f95c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8ad4>
 4d8ee57:	49 83 c7 08          	add    r15,0x8
 4d8ee5b:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8ee5f:	c6 04 31 a9          	mov    BYTE PTR [rcx+rsi*1],0xa9
 4d8ee63:	48 ff c6             	inc    rsi
 4d8ee66:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8ee6a:	48 29 f0             	sub    rax,rsi
 4d8ee6d:	48 83 f8 08          	cmp    rax,0x8
 4d8ee71:	0f 86 09 0b 00 00    	jbe    4d8f980 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8ab0>
 4d8ee77:	48 b8 73 65 74 47 6c 	movabs rax,0x61626f6c47746573
 4d8ee7e:	6f 62 61 
 4d8ee81:	48 89 04 31          	mov    QWORD PTR [rcx+rsi*1],rax
 4d8ee85:	c6 44 31 08 6c       	mov    BYTE PTR [rcx+rsi*1+0x8],0x6c
 4d8ee8a:	48 83 c6 09          	add    rsi,0x9
 4d8ee8e:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8ee92:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d8ee97:	4c 89 f6             	mov    rsi,r14
 4d8ee9a:	4c 89 fa             	mov    rdx,r15
 4d8ee9d:	e8 2e f4 07 00       	call   4e0e2d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3a160>
 4d8eea2:	4c 39 64 24 08       	cmp    QWORD PTR [rsp+0x8],r12
 4d8eea7:	0f 85 e4 06 00 00    	jne    4d8f591 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e9f>
 4d8eead:	e9 a9 07 00 00       	jmp    4d8f65b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd5>
 4d8eeb2:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8eeb7:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8eebb:	40 80 f5 01          	xor    bpl,0x1
 4d8eebf:	40 c0 e5 04          	shl    bpl,0x4
 4d8eec3:	40 80 cd 82          	or     bpl,0x82
 4d8eec7:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8eeca:	0f 84 46 08 00 00    	je     4d8f716 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8d1a>
 4d8eed0:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4d8eed7:	00 00 80 
 4d8eeda:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8eede:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8eee2:	48 ff c6             	inc    rsi
 4d8eee5:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8eee9:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8eeee:	75 22                	jne    4d8ef12 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb951e>
 4d8eef0:	48 8d 35 4d b2 6c fb 	lea    rsi,[rip+0xfffffffffb6cb24d]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8eef7:	ba 04 00 00 00       	mov    edx,0x4
 4d8eefc:	4c 89 f7             	mov    rdi,r14
 4d8eeff:	e8 cc 06 a4 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8ef04:	48 83 f8 02          	cmp    rax,0x2
 4d8ef08:	0f 85 a1 05 00 00    	jne    4d8f4af <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8f81>
 4d8ef0e:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8ef12:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8ef15:	48 39 f0             	cmp    rax,rsi
 4d8ef18:	0f 84 87 0a 00 00    	je     4d8f9a5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8a8b>
 4d8ef1e:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8ef22:	c6 04 31 a4          	mov    BYTE PTR [rcx+rsi*1],0xa4
 4d8ef26:	48 ff c6             	inc    rsi
 4d8ef29:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8ef2d:	48 29 f0             	sub    rax,rsi
 4d8ef30:	48 83 f8 03          	cmp    rax,0x3
 4d8ef34:	0f 86 8f 0a 00 00    	jbe    4d8f9c9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8a67>
 4d8ef3a:	c7 04 31 73 70 6f 74 	mov    DWORD PTR [rcx+rsi*1],0x746f7073
 4d8ef41:	48 83 c6 04          	add    rsi,0x4
 4d8ef45:	e9 f1 06 00 00       	jmp    4d8f63b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8df5>
 4d8ef4a:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8ef4f:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8ef53:	40 80 f5 01          	xor    bpl,0x1
 4d8ef57:	40 c0 e5 04          	shl    bpl,0x4
 4d8ef5b:	40 80 cd 82          	or     bpl,0x82
 4d8ef5f:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8ef62:	0f 84 cf 07 00 00    	je     4d8f737 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8cf9>
 4d8ef68:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8ef6c:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8ef70:	48 ff c6             	inc    rsi
 4d8ef73:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8ef77:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8ef7c:	75 22                	jne    4d8efa0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9490>
 4d8ef7e:	48 8d 35 bf b1 6c fb 	lea    rsi,[rip+0xfffffffffb6cb1bf]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8ef85:	ba 04 00 00 00       	mov    edx,0x4
 4d8ef8a:	4c 89 f7             	mov    rdi,r14
 4d8ef8d:	e8 3e 06 a4 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8ef92:	48 83 f8 02          	cmp    rax,0x2
 4d8ef96:	0f 85 c4 06 00 00    	jne    4d8f660 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd0>
 4d8ef9c:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8efa0:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 4d8efa3:	48 39 f1             	cmp    rcx,rsi
 4d8efa6:	0f 84 42 0a 00 00    	je     4d8f9ee <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8a42>
 4d8efac:	49 ff c7             	inc    r15
 4d8efaf:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8efb3:	c6 04 30 ab          	mov    BYTE PTR [rax+rsi*1],0xab
 4d8efb7:	48 ff c6             	inc    rsi
 4d8efba:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8efbe:	48 29 f1             	sub    rcx,rsi
 4d8efc1:	48 83 f9 0a          	cmp    rcx,0xa
 4d8efc5:	0f 86 47 0a 00 00    	jbe    4d8fa12 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8a1e>
 4d8efcb:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4d8efd2:	00 00 80 
 4d8efd5:	48 b9 63 72 65 61 74 	movabs rcx,0x6156657461657263
 4d8efdc:	65 56 61 
 4d8efdf:	48 89 0c 30          	mov    QWORD PTR [rax+rsi*1],rcx
 4d8efe3:	c7 44 30 07 61 75 6c 	mov    DWORD PTR [rax+rsi*1+0x7],0x746c7561
 4d8efea:	74 
 4d8efeb:	48 83 c6 0b          	add    rsi,0xb
 4d8efef:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8eff3:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d8eff8:	4c 89 f6             	mov    rsi,r14
 4d8effb:	4c 89 fa             	mov    rdx,r15
 4d8effe:	e8 6d 09 08 00       	call   4e0f970 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf38ac0>
 4d8f003:	4c 39 64 24 08       	cmp    QWORD PTR [rsp+0x8],r12
 4d8f008:	0f 85 83 05 00 00    	jne    4d8f591 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e9f>
 4d8f00e:	e9 48 06 00 00       	jmp    4d8f65b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd5>
 4d8f013:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8f018:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f01c:	40 80 f5 01          	xor    bpl,0x1
 4d8f020:	40 c0 e5 04          	shl    bpl,0x4
 4d8f024:	40 80 cd 82          	or     bpl,0x82
 4d8f028:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8f02b:	0f 84 27 07 00 00    	je     4d8f758 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8cd8>
 4d8f031:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4d8f038:	00 00 80 
 4d8f03b:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8f03f:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8f043:	48 ff c6             	inc    rsi
 4d8f046:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f04a:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8f04f:	75 22                	jne    4d8f073 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb93bd>
 4d8f051:	48 8d 35 ec b0 6c fb 	lea    rsi,[rip+0xfffffffffb6cb0ec]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8f058:	ba 04 00 00 00       	mov    edx,0x4
 4d8f05d:	4c 89 f7             	mov    rdi,r14
 4d8f060:	e8 6b 05 a4 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8f065:	48 83 f8 02          	cmp    rax,0x2
 4d8f069:	0f 85 40 04 00 00    	jne    4d8f4af <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8f81>
 4d8f06f:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f073:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8f076:	48 39 f0             	cmp    rax,rsi
 4d8f079:	0f 84 b8 09 00 00    	je     4d8fa37 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb89f9>
 4d8f07f:	49 83 c7 08          	add    r15,0x8
 4d8f083:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8f087:	c6 04 31 ab          	mov    BYTE PTR [rcx+rsi*1],0xab
 4d8f08b:	48 ff c6             	inc    rsi
 4d8f08e:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f092:	48 29 f0             	sub    rax,rsi
 4d8f095:	48 83 f8 0a          	cmp    rax,0xa
 4d8f099:	0f 86 bc 09 00 00    	jbe    4d8fa5b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb89d5>
 4d8f09f:	48 b8 6c 69 71 75 69 	movabs rax,0x746164697571696c
 4d8f0a6:	64 61 74 
 4d8f0a9:	48 89 04 31          	mov    QWORD PTR [rcx+rsi*1],rax
 4d8f0ad:	c7 44 31 07 74 69 6f 	mov    DWORD PTR [rcx+rsi*1+0x7],0x6e6f6974
 4d8f0b4:	6e 
 4d8f0b5:	48 83 c6 0b          	add    rsi,0xb
 4d8f0b9:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f0bd:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d8f0c2:	4c 89 f6             	mov    rsi,r14
 4d8f0c5:	4c 89 fa             	mov    rdx,r15
 4d8f0c8:	e8 e3 fd 07 00       	call   4e0eeb0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf39580>
 4d8f0cd:	4c 39 64 24 08       	cmp    QWORD PTR [rsp+0x8],r12
 4d8f0d2:	0f 85 b9 04 00 00    	jne    4d8f591 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e9f>
 4d8f0d8:	e9 7e 05 00 00       	jmp    4d8f65b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd5>
 4d8f0dd:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8f0e2:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f0e6:	40 80 f5 01          	xor    bpl,0x1
 4d8f0ea:	40 c0 e5 04          	shl    bpl,0x4
 4d8f0ee:	40 80 cd 82          	or     bpl,0x82
 4d8f0f2:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8f0f5:	0f 84 7e 06 00 00    	je     4d8f779 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8cb7>
 4d8f0fb:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4d8f102:	00 00 80 
 4d8f105:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8f109:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8f10d:	48 ff c6             	inc    rsi
 4d8f110:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f114:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8f119:	75 22                	jne    4d8f13d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb92f3>
 4d8f11b:	48 8d 35 22 b0 6c fb 	lea    rsi,[rip+0xfffffffffb6cb022]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8f122:	ba 04 00 00 00       	mov    edx,0x4
 4d8f127:	4c 89 f7             	mov    rdi,r14
 4d8f12a:	e8 a1 04 a4 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8f12f:	48 83 f8 02          	cmp    rax,0x2
 4d8f133:	0f 85 76 03 00 00    	jne    4d8f4af <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8f81>
 4d8f139:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f13d:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8f140:	48 39 f0             	cmp    rax,rsi
 4d8f143:	0f 84 37 09 00 00    	je     4d8fa80 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb89b0>
 4d8f149:	49 ff c7             	inc    r15
 4d8f14c:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8f150:	c6 04 31 b0          	mov    BYTE PTR [rcx+rsi*1],0xb0
 4d8f154:	48 ff c6             	inc    rsi
 4d8f157:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f15b:	48 29 f0             	sub    rax,rsi
 4d8f15e:	48 83 f8 0f          	cmp    rax,0xf
 4d8f162:	0f 86 3c 09 00 00    	jbe    4d8faa4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb898c>
 4d8f168:	0f 10 05 f1 17 6c fb 	movups xmm0,XMMWORD PTR [rip+0xfffffffffb6c17f1]        # 450960 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f7ad0>
 4d8f16f:	0f 11 04 31          	movups XMMWORD PTR [rcx+rsi*1],xmm0
 4d8f173:	48 83 c6 10          	add    rsi,0x10
 4d8f177:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f17b:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d8f180:	4c 89 f6             	mov    rsi,r14
 4d8f183:	4c 89 fa             	mov    rdx,r15
 4d8f186:	e8 f5 08 08 00       	call   4e0fa80 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf389b0>
 4d8f18b:	4c 39 64 24 08       	cmp    QWORD PTR [rsp+0x8],r12
 4d8f190:	0f 85 fb 03 00 00    	jne    4d8f591 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e9f>
 4d8f196:	e9 c0 04 00 00       	jmp    4d8f65b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd5>
 4d8f19b:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8f1a0:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f1a4:	40 80 f5 01          	xor    bpl,0x1
 4d8f1a8:	40 c0 e5 04          	shl    bpl,0x4
 4d8f1ac:	40 80 cd 82          	or     bpl,0x82
 4d8f1b0:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8f1b3:	0f 84 02 06 00 00    	je     4d8f7bb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8c75>
 4d8f1b9:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8f1bd:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8f1c1:	48 ff c6             	inc    rsi
 4d8f1c4:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f1c8:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8f1cd:	75 22                	jne    4d8f1f1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb923f>
 4d8f1cf:	48 8d 35 6e af 6c fb 	lea    rsi,[rip+0xfffffffffb6caf6e]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8f1d6:	ba 04 00 00 00       	mov    edx,0x4
 4d8f1db:	4c 89 f7             	mov    rdi,r14
 4d8f1de:	e8 ed 03 a4 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8f1e3:	48 83 f8 02          	cmp    rax,0x2
 4d8f1e7:	0f 85 73 04 00 00    	jne    4d8f660 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd0>
 4d8f1ed:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f1f1:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8f1f4:	48 39 f0             	cmp    rax,rsi
 4d8f1f7:	0f 84 15 09 00 00    	je     4d8fb12 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb891e>
 4d8f1fd:	49 83 c7 08          	add    r15,0x8
 4d8f201:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8f205:	c6 04 31 a6          	mov    BYTE PTR [rcx+rsi*1],0xa6
 4d8f209:	48 ff c6             	inc    rsi
 4d8f20c:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f210:	48 29 f0             	sub    rax,rsi
 4d8f213:	48 83 f8 05          	cmp    rax,0x5
 4d8f217:	0f 86 19 09 00 00    	jbe    4d8fb36 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb88fa>
 4d8f21d:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4d8f224:	00 00 80 
 4d8f227:	66 c7 44 31 04 65 6c 	mov    WORD PTR [rcx+rsi*1+0x4],0x6c65
 4d8f22e:	c7 04 31 63 61 6e 63 	mov    DWORD PTR [rcx+rsi*1],0x636e6163
 4d8f235:	48 83 c6 06          	add    rsi,0x6
 4d8f239:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f23d:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d8f242:	4c 89 f6             	mov    rsi,r14
 4d8f245:	4c 89 fa             	mov    rdx,r15
 4d8f248:	e8 83 e6 07 00       	call   4e0d8d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3ab60>
 4d8f24d:	4c 39 64 24 08       	cmp    QWORD PTR [rsp+0x8],r12
 4d8f252:	0f 85 39 03 00 00    	jne    4d8f591 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e9f>
 4d8f258:	e9 fe 03 00 00       	jmp    4d8f65b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd5>
 4d8f25d:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8f262:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f266:	40 80 f5 01          	xor    bpl,0x1
 4d8f26a:	40 c0 e5 04          	shl    bpl,0x4
 4d8f26e:	40 80 cd 82          	or     bpl,0x82
 4d8f272:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8f275:	0f 84 61 05 00 00    	je     4d8f7dc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8c54>
 4d8f27b:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8f27f:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8f283:	48 ff c6             	inc    rsi
 4d8f286:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f28a:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8f28f:	75 22                	jne    4d8f2b3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb917d>
 4d8f291:	48 8d 35 ac ae 6c fb 	lea    rsi,[rip+0xfffffffffb6caeac]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8f298:	ba 04 00 00 00       	mov    edx,0x4
 4d8f29d:	4c 89 f7             	mov    rdi,r14
 4d8f2a0:	e8 2b 03 a4 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8f2a5:	48 83 f8 02          	cmp    rax,0x2
 4d8f2a9:	0f 85 b1 03 00 00    	jne    4d8f660 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd0>
 4d8f2af:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f2b3:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 4d8f2b6:	48 39 f1             	cmp    rcx,rsi
 4d8f2b9:	0f 84 9c 08 00 00    	je     4d8fb5b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb88d5>
 4d8f2bf:	49 83 c7 08          	add    r15,0x8
 4d8f2c3:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8f2c7:	c6 04 30 aa          	mov    BYTE PTR [rax+rsi*1],0xaa
 4d8f2cb:	48 ff c6             	inc    rsi
 4d8f2ce:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f2d2:	48 29 f1             	sub    rcx,rsi
 4d8f2d5:	48 83 f9 09          	cmp    rcx,0x9
 4d8f2d9:	0f 86 a0 08 00 00    	jbe    4d8fb7f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb88b1>
 4d8f2df:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4d8f2e6:	00 00 80 
 4d8f2e9:	48 b9 74 77 61 70 43 	movabs rcx,0x636e614370617774
 4d8f2f0:	61 6e 63 
 4d8f2f3:	48 89 0c 30          	mov    QWORD PTR [rax+rsi*1],rcx
 4d8f2f7:	66 c7 44 30 08 65 6c 	mov    WORD PTR [rax+rsi*1+0x8],0x6c65
 4d8f2fe:	48 83 c6 0a          	add    rsi,0xa
 4d8f302:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f306:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d8f30b:	4c 89 f6             	mov    rsi,r14
 4d8f30e:	4c 89 fa             	mov    rdx,r15
 4d8f311:	e8 da e3 07 00       	call   4e0d6f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3ad40>
 4d8f316:	4c 39 64 24 08       	cmp    QWORD PTR [rsp+0x8],r12
 4d8f31b:	0f 85 70 02 00 00    	jne    4d8f591 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e9f>
 4d8f321:	e9 35 03 00 00       	jmp    4d8f65b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd5>
 4d8f326:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8f32b:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f32f:	40 80 f5 01          	xor    bpl,0x1
 4d8f333:	40 c0 e5 04          	shl    bpl,0x4
 4d8f337:	40 80 cd 82          	or     bpl,0x82
 4d8f33b:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8f33e:	0f 84 b9 04 00 00    	je     4d8f7fd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8c33>
 4d8f344:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8f348:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8f34c:	48 ff c6             	inc    rsi
 4d8f34f:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f353:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8f358:	75 22                	jne    4d8f37c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb90b4>
 4d8f35a:	48 8d 35 e3 ad 6c fb 	lea    rsi,[rip+0xfffffffffb6cade3]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8f361:	ba 04 00 00 00       	mov    edx,0x4
 4d8f366:	4c 89 f7             	mov    rdi,r14
 4d8f369:	e8 62 02 a4 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8f36e:	48 83 f8 02          	cmp    rax,0x2
 4d8f372:	0f 85 e8 02 00 00    	jne    4d8f660 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd0>
 4d8f378:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f37c:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8f37f:	48 39 f0             	cmp    rax,rsi
 4d8f382:	0f 84 1c 08 00 00    	je     4d8fba4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb888c>
 4d8f388:	49 83 c7 08          	add    r15,0x8
 4d8f38c:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8f390:	c6 04 31 a7          	mov    BYTE PTR [rcx+rsi*1],0xa7
 4d8f394:	48 ff c6             	inc    rsi
 4d8f397:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f39b:	48 29 f0             	sub    rax,rsi
 4d8f39e:	48 83 f8 06          	cmp    rax,0x6
 4d8f3a2:	0f 86 20 08 00 00    	jbe    4d8fbc8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8868>
 4d8f3a8:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4d8f3af:	00 00 80 
 4d8f3b2:	c7 44 31 03 61 79 65 	mov    DWORD PTR [rcx+rsi*1+0x3],0x64657961
 4d8f3b9:	64 
 4d8f3ba:	c7 04 31 64 65 6c 61 	mov    DWORD PTR [rcx+rsi*1],0x616c6564
 4d8f3c1:	48 83 c6 07          	add    rsi,0x7
 4d8f3c5:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f3c9:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d8f3ce:	4c 89 f6             	mov    rsi,r14
 4d8f3d1:	4c 89 fa             	mov    rdx,r15
 4d8f3d4:	e8 b7 d1 07 00       	call   4e0c590 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3bea0>
 4d8f3d9:	4c 39 64 24 08       	cmp    QWORD PTR [rsp+0x8],r12
 4d8f3de:	0f 85 ad 01 00 00    	jne    4d8f591 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e9f>
 4d8f3e4:	e9 72 02 00 00       	jmp    4d8f65b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd5>
 4d8f3e9:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8f3ee:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f3f2:	40 80 f5 01          	xor    bpl,0x1
 4d8f3f6:	40 c0 e5 04          	shl    bpl,0x4
 4d8f3fa:	40 80 cd 82          	or     bpl,0x82
 4d8f3fe:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8f401:	0f 84 17 04 00 00    	je     4d8f81e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8c12>
 4d8f407:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4d8f40e:	00 00 80 
 4d8f411:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8f415:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8f419:	48 ff c6             	inc    rsi
 4d8f41c:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f420:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8f425:	75 1e                	jne    4d8f445 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8feb>
 4d8f427:	48 8d 35 16 ad 6c fb 	lea    rsi,[rip+0xfffffffffb6cad16]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8f42e:	ba 04 00 00 00       	mov    edx,0x4
 4d8f433:	4c 89 f7             	mov    rdi,r14
 4d8f436:	e8 95 01 a4 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8f43b:	48 83 f8 02          	cmp    rax,0x2
 4d8f43f:	75 6e                	jne    4d8f4af <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8f81>
 4d8f441:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f445:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8f448:	48 39 f0             	cmp    rax,rsi
 4d8f44b:	0f 84 9c 07 00 00    	je     4d8fbed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8843>
 4d8f451:	49 83 c7 08          	add    r15,0x8
 4d8f455:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8f459:	c6 04 31 ac          	mov    BYTE PTR [rcx+rsi*1],0xac
 4d8f45d:	48 ff c6             	inc    rsi
 4d8f460:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f464:	48 29 f0             	sub    rax,rsi
 4d8f467:	48 83 f8 0b          	cmp    rax,0xb
 4d8f46b:	0f 86 a0 07 00 00    	jbe    4d8fc11 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb881f>
 4d8f471:	48 b8 74 72 61 69 6c 	movabs rax,0x676e696c69617274
 4d8f478:	69 6e 67 
 4d8f47b:	48 89 04 31          	mov    QWORD PTR [rcx+rsi*1],rax
 4d8f47f:	c7 44 31 08 53 74 6f 	mov    DWORD PTR [rcx+rsi*1+0x8],0x706f7453
 4d8f486:	70 
 4d8f487:	48 83 c6 0c          	add    rsi,0xc
 4d8f48b:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f48f:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d8f494:	4c 89 f6             	mov    rsi,r14
 4d8f497:	4c 89 fa             	mov    rdx,r15
 4d8f49a:	e8 c1 ff 07 00       	call   4e0f460 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf38fd0>
 4d8f49f:	4c 39 64 24 08       	cmp    QWORD PTR [rsp+0x8],r12
 4d8f4a4:	0f 85 e7 00 00 00    	jne    4d8f591 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e9f>
 4d8f4aa:	e9 ac 01 00 00       	jmp    4d8f65b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd5>
 4d8f4af:	49 83 c4 fc          	add    r12,0xfffffffffffffffc
 4d8f4b3:	4c 89 23             	mov    QWORD PTR [rbx],r12
 4d8f4b6:	e9 b6 01 00 00       	jmp    4d8f671 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dbf>
 4d8f4bb:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8f4c0:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f4c4:	40 80 f5 01          	xor    bpl,0x1
 4d8f4c8:	40 c0 e5 04          	shl    bpl,0x4
 4d8f4cc:	40 80 cd 82          	or     bpl,0x82
 4d8f4d0:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8f4d3:	0f 84 66 03 00 00    	je     4d8f83f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8bf1>
 4d8f4d9:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8f4dd:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8f4e1:	48 ff c6             	inc    rsi
 4d8f4e4:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f4e8:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8f4ed:	75 22                	jne    4d8f511 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8f1f>
 4d8f4ef:	48 8d 35 4e ac 6c fb 	lea    rsi,[rip+0xfffffffffb6cac4e]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8f4f6:	ba 04 00 00 00       	mov    edx,0x4
 4d8f4fb:	4c 89 f7             	mov    rdi,r14
 4d8f4fe:	e8 cd 00 a4 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8f503:	48 83 f8 02          	cmp    rax,0x2
 4d8f507:	0f 85 53 01 00 00    	jne    4d8f660 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd0>
 4d8f50d:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f511:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 4d8f514:	48 39 f1             	cmp    rcx,rsi
 4d8f517:	0f 84 19 07 00 00    	je     4d8fc36 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb87fa>
 4d8f51d:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8f521:	c6 04 30 ad          	mov    BYTE PTR [rax+rsi*1],0xad
 4d8f525:	48 ff c6             	inc    rsi
 4d8f528:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f52c:	48 29 f1             	sub    rcx,rsi
 4d8f52f:	48 83 f9 0c          	cmp    rcx,0xc
 4d8f533:	0f 86 21 07 00 00    	jbe    4d8fc5a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb87d6>
 4d8f539:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4d8f540:	00 00 80 
 4d8f543:	48 b9 61 74 6f 72 56 	movabs rcx,0x65746f56726f7461
 4d8f54a:	6f 74 65 
 4d8f54d:	48 89 4c 30 05       	mov    QWORD PTR [rax+rsi*1+0x5],rcx
 4d8f552:	48 b9 76 61 6c 69 64 	movabs rcx,0x6f746164696c6176
 4d8f559:	61 74 6f 
 4d8f55c:	48 89 0c 30          	mov    QWORD PTR [rax+rsi*1],rcx
 4d8f560:	48 83 c6 0d          	add    rsi,0xd
 4d8f564:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f568:	45 0f b6 47 01       	movzx  r8d,BYTE PTR [r15+0x1]
 4d8f56d:	48 8d 15 e4 ab 6c fb 	lea    rdx,[rip+0xfffffffffb6cabe4]        # 45a158 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2d8>
 4d8f574:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d8f579:	b9 04 00 00 00       	mov    ecx,0x4
 4d8f57e:	4c 89 f6             	mov    rsi,r14
 4d8f581:	e8 9a de 07 00       	call   4e0d420 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3b010>
 4d8f586:	4c 39 64 24 08       	cmp    QWORD PTR [rsp+0x8],r12
 4d8f58b:	0f 84 ca 00 00 00    	je     4d8f65b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd5>
 4d8f591:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 4d8f596:	48 89 43 10          	mov    QWORD PTR [rbx+0x10],rax
 4d8f59a:	0f 10 44 24 08       	movups xmm0,XMMWORD PTR [rsp+0x8]
 4d8f59f:	0f 11 03             	movups XMMWORD PTR [rbx],xmm0
 4d8f5a2:	e9 d2 00 00 00       	jmp    4d8f679 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8db7>
 4d8f5a7:	41 0f b6 6e 1b       	movzx  ebp,BYTE PTR [r14+0x1b]
 4d8f5ac:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f5b0:	40 80 f5 01          	xor    bpl,0x1
 4d8f5b4:	40 c0 e5 04          	shl    bpl,0x4
 4d8f5b8:	40 80 cd 82          	or     bpl,0x82
 4d8f5bc:	49 39 36             	cmp    QWORD PTR [r14],rsi
 4d8f5bf:	0f 84 9b 02 00 00    	je     4d8f860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8bd0>
 4d8f5c5:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8f5c9:	40 88 2c 30          	mov    BYTE PTR [rax+rsi*1],bpl
 4d8f5cd:	48 ff c6             	inc    rsi
 4d8f5d0:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f5d4:	41 80 7e 1b 01       	cmp    BYTE PTR [r14+0x1b],0x1
 4d8f5d9:	75 1e                	jne    4d8f5f9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e37>
 4d8f5db:	48 8d 35 62 ab 6c fb 	lea    rsi,[rip+0xfffffffffb6cab62]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 4d8f5e2:	ba 04 00 00 00       	mov    edx,0x4
 4d8f5e7:	4c 89 f7             	mov    rdi,r14
 4d8f5ea:	e8 e1 ff a3 00       	call   57cf5d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578e60>
 4d8f5ef:	48 83 f8 02          	cmp    rax,0x2
 4d8f5f3:	75 6b                	jne    4d8f660 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dd0>
 4d8f5f5:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f5f9:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 4d8f5fc:	48 39 f1             	cmp    rcx,rsi
 4d8f5ff:	0f 84 7a 06 00 00    	je     4d8fc7f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb87b1>
 4d8f605:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8f609:	c6 04 30 a5          	mov    BYTE PTR [rax+rsi*1],0xa5
 4d8f60d:	48 ff c6             	inc    rsi
 4d8f610:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f614:	48 29 f1             	sub    rcx,rsi
 4d8f617:	48 83 f9 04          	cmp    rcx,0x4
 4d8f61b:	0f 86 82 06 00 00    	jbe    4d8fca3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb878d>
 4d8f621:	49 bc 04 00 00 00 00 	movabs r12,0x8000000000000004
 4d8f628:	00 00 80 
 4d8f62b:	c6 44 30 04 6e       	mov    BYTE PTR [rax+rsi*1+0x4],0x6e
 4d8f630:	c7 04 30 74 6f 6b 65 	mov    DWORD PTR [rax+rsi*1],0x656b6f74
 4d8f637:	48 83 c6 05          	add    rsi,0x5
 4d8f63b:	49 89 76 10          	mov    QWORD PTR [r14+0x10],rsi
 4d8f63f:	49 8b 57 08          	mov    rdx,QWORD PTR [r15+0x8]
 4d8f643:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d8f648:	4c 89 f6             	mov    rsi,r14
 4d8f64b:	e8 70 d3 07 00       	call   4e0c9c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3ba70>
 4d8f650:	4c 39 64 24 08       	cmp    QWORD PTR [rsp+0x8],r12
 4d8f655:	0f 85 36 ff ff ff    	jne    4d8f591 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e9f>
 4d8f65b:	4c 89 23             	mov    QWORD PTR [rbx],r12
 4d8f65e:	eb 19                	jmp    4d8f679 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8db7>
 4d8f660:	48 b9 04 00 00 00 00 	movabs rcx,0x8000000000000004
 4d8f667:	00 00 80 
 4d8f66a:	48 83 c1 fc          	add    rcx,0xfffffffffffffffc
 4d8f66e:	48 89 0b             	mov    QWORD PTR [rbx],rcx
 4d8f671:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 4d8f675:	48 89 53 10          	mov    QWORD PTR [rbx+0x10],rdx
 4d8f679:	48 89 d8             	mov    rax,rbx
 4d8f67c:	48 83 c4 20          	add    rsp,0x20
 4d8f680:	5b                   	pop    rbx
 4d8f681:	41 5c                	pop    r12
 4d8f683:	41 5e                	pop    r14
 4d8f685:	41 5f                	pop    r15
 4d8f687:	5d                   	pop    rbp
 4d8f688:	c3                   	ret
 4d8f689:	49 83 c7 fc          	add    r15,0xfffffffffffffffc
 4d8f68d:	4c 89 3b             	mov    QWORD PTR [rbx],r15
 4d8f690:	eb df                	jmp    4d8f671 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8dbf>
 4d8f692:	ba 01 00 00 00       	mov    edx,0x1
 4d8f697:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f69c:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f6a2:	4c 89 f7             	mov    rdi,r14
 4d8f6a5:	e8 66 43 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f6aa:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f6ae:	e9 23 f5 ff ff       	jmp    4d8ebd6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb985a>
 4d8f6b3:	ba 01 00 00 00       	mov    edx,0x1
 4d8f6b8:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f6bd:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f6c3:	4c 89 f7             	mov    rdi,r14
 4d8f6c6:	e8 45 43 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f6cb:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f6cf:	e9 a9 f5 ff ff       	jmp    4d8ec7d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb97b3>
 4d8f6d4:	ba 01 00 00 00       	mov    edx,0x1
 4d8f6d9:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f6de:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f6e4:	4c 89 f7             	mov    rdi,r14
 4d8f6e7:	e8 24 43 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f6ec:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f6f0:	e9 4d f6 ff ff       	jmp    4d8ed42 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb96ee>
 4d8f6f5:	ba 01 00 00 00       	mov    edx,0x1
 4d8f6fa:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f6ff:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f705:	4c 89 f7             	mov    rdi,r14
 4d8f708:	e8 03 43 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f70d:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f711:	e9 f3 f6 ff ff       	jmp    4d8ee09 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9627>
 4d8f716:	ba 01 00 00 00       	mov    edx,0x1
 4d8f71b:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f720:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f726:	4c 89 f7             	mov    rdi,r14
 4d8f729:	e8 e2 42 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f72e:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f732:	e9 99 f7 ff ff       	jmp    4d8eed0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9560>
 4d8f737:	ba 01 00 00 00       	mov    edx,0x1
 4d8f73c:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f741:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f747:	4c 89 f7             	mov    rdi,r14
 4d8f74a:	e8 c1 42 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f74f:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f753:	e9 10 f8 ff ff       	jmp    4d8ef68 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb94c8>
 4d8f758:	ba 01 00 00 00       	mov    edx,0x1
 4d8f75d:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f762:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f768:	4c 89 f7             	mov    rdi,r14
 4d8f76b:	e8 a0 42 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f770:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f774:	e9 b8 f8 ff ff       	jmp    4d8f031 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb93ff>
 4d8f779:	ba 01 00 00 00       	mov    edx,0x1
 4d8f77e:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f783:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f789:	4c 89 f7             	mov    rdi,r14
 4d8f78c:	e8 7f 42 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f791:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f795:	e9 61 f9 ff ff       	jmp    4d8f0fb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9335>
 4d8f79a:	ba 01 00 00 00       	mov    edx,0x1
 4d8f79f:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f7a4:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f7aa:	4c 89 f7             	mov    rdi,r14
 4d8f7ad:	e8 5e 42 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f7b2:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f7b6:	e9 5b f3 ff ff       	jmp    4d8eb16 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb991a>
 4d8f7bb:	ba 01 00 00 00       	mov    edx,0x1
 4d8f7c0:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f7c5:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f7cb:	4c 89 f7             	mov    rdi,r14
 4d8f7ce:	e8 3d 42 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f7d3:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f7d7:	e9 dd f9 ff ff       	jmp    4d8f1b9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9277>
 4d8f7dc:	ba 01 00 00 00       	mov    edx,0x1
 4d8f7e1:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f7e6:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f7ec:	4c 89 f7             	mov    rdi,r14
 4d8f7ef:	e8 1c 42 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f7f4:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f7f8:	e9 7e fa ff ff       	jmp    4d8f27b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb91b5>
 4d8f7fd:	ba 01 00 00 00       	mov    edx,0x1
 4d8f802:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f807:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f80d:	4c 89 f7             	mov    rdi,r14
 4d8f810:	e8 fb 41 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f815:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f819:	e9 26 fb ff ff       	jmp    4d8f344 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb90ec>
 4d8f81e:	ba 01 00 00 00       	mov    edx,0x1
 4d8f823:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f828:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f82e:	4c 89 f7             	mov    rdi,r14
 4d8f831:	e8 da 41 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f836:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f83a:	e9 c8 fb ff ff       	jmp    4d8f407 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9029>
 4d8f83f:	ba 01 00 00 00       	mov    edx,0x1
 4d8f844:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f849:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f84f:	4c 89 f7             	mov    rdi,r14
 4d8f852:	e8 b9 41 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f857:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f85b:	e9 79 fc ff ff       	jmp    4d8f4d9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8f57>
 4d8f860:	ba 01 00 00 00       	mov    edx,0x1
 4d8f865:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f86a:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f870:	4c 89 f7             	mov    rdi,r14
 4d8f873:	e8 98 41 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f878:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f87c:	e9 44 fd ff ff       	jmp    4d8f5c5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e6b>
 4d8f881:	ba 01 00 00 00       	mov    edx,0x1
 4d8f886:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f88b:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f891:	4c 89 f7             	mov    rdi,r14
 4d8f894:	e8 77 41 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f899:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 4d8f89c:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f8a0:	e9 7f f3 ff ff       	jmp    4d8ec24 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb980c>
 4d8f8a5:	ba 07 00 00 00       	mov    edx,0x7
 4d8f8aa:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f8af:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f8b5:	4c 89 f7             	mov    rdi,r14
 4d8f8b8:	e8 53 41 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f8bd:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8f8c1:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f8c5:	e9 76 f3 ff ff       	jmp    4d8ec40 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb97f0>
 4d8f8ca:	ba 01 00 00 00       	mov    edx,0x1
 4d8f8cf:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f8d4:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f8da:	4c 89 f7             	mov    rdi,r14
 4d8f8dd:	e8 2e 41 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f8e2:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8f8e5:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f8e9:	e9 dd f3 ff ff       	jmp    4d8eccb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9765>
 4d8f8ee:	ba 12 00 00 00       	mov    edx,0x12
 4d8f8f3:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f8f8:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f8fe:	4c 89 f7             	mov    rdi,r14
 4d8f901:	e8 0a 41 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f906:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8f90a:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f90e:	e9 d7 f3 ff ff       	jmp    4d8ecea <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9746>
 4d8f913:	ba 01 00 00 00       	mov    edx,0x1
 4d8f918:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f91d:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f923:	4c 89 f7             	mov    rdi,r14
 4d8f926:	e8 e5 40 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f92b:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 4d8f92e:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f932:	e9 4f f4 ff ff       	jmp    4d8ed86 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb96aa>
 4d8f937:	ba 09 00 00 00       	mov    edx,0x9
 4d8f93c:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f941:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f947:	4c 89 f7             	mov    rdi,r14
 4d8f94a:	e8 c1 40 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f94f:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8f953:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f957:	e9 4a f4 ff ff       	jmp    4d8eda6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb968a>
 4d8f95c:	ba 01 00 00 00       	mov    edx,0x1
 4d8f961:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f966:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f96c:	4c 89 f7             	mov    rdi,r14
 4d8f96f:	e8 9c 40 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f974:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8f977:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f97b:	e9 d7 f4 ff ff       	jmp    4d8ee57 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb95d9>
 4d8f980:	ba 09 00 00 00       	mov    edx,0x9
 4d8f985:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f98a:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f990:	4c 89 f7             	mov    rdi,r14
 4d8f993:	e8 78 40 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f998:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8f99c:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f9a0:	e9 d2 f4 ff ff       	jmp    4d8ee77 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb95b9>
 4d8f9a5:	ba 01 00 00 00       	mov    edx,0x1
 4d8f9aa:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f9af:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f9b5:	4c 89 f7             	mov    rdi,r14
 4d8f9b8:	e8 53 40 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f9bd:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8f9c0:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f9c4:	e9 55 f5 ff ff       	jmp    4d8ef1e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9512>
 4d8f9c9:	ba 04 00 00 00       	mov    edx,0x4
 4d8f9ce:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f9d3:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f9d9:	4c 89 f7             	mov    rdi,r14
 4d8f9dc:	e8 2f 40 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8f9e1:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8f9e5:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8f9e9:	e9 4c f5 ff ff       	jmp    4d8ef3a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb94f6>
 4d8f9ee:	ba 01 00 00 00       	mov    edx,0x1
 4d8f9f3:	b9 01 00 00 00       	mov    ecx,0x1
 4d8f9f8:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8f9fe:	4c 89 f7             	mov    rdi,r14
 4d8fa01:	e8 0a 40 bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fa06:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 4d8fa09:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fa0d:	e9 9a f5 ff ff       	jmp    4d8efac <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9484>
 4d8fa12:	ba 0b 00 00 00       	mov    edx,0xb
 4d8fa17:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fa1c:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fa22:	4c 89 f7             	mov    rdi,r14
 4d8fa25:	e8 e6 3f bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fa2a:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8fa2e:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fa32:	e9 94 f5 ff ff       	jmp    4d8efcb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9465>
 4d8fa37:	ba 01 00 00 00       	mov    edx,0x1
 4d8fa3c:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fa41:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fa47:	4c 89 f7             	mov    rdi,r14
 4d8fa4a:	e8 c1 3f bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fa4f:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8fa52:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fa56:	e9 24 f6 ff ff       	jmp    4d8f07f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb93b1>
 4d8fa5b:	ba 0b 00 00 00       	mov    edx,0xb
 4d8fa60:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fa65:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fa6b:	4c 89 f7             	mov    rdi,r14
 4d8fa6e:	e8 9d 3f bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fa73:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8fa77:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fa7b:	e9 1f f6 ff ff       	jmp    4d8f09f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9391>
 4d8fa80:	ba 01 00 00 00       	mov    edx,0x1
 4d8fa85:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fa8a:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fa90:	4c 89 f7             	mov    rdi,r14
 4d8fa93:	e8 78 3f bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fa98:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8fa9b:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fa9f:	e9 a5 f6 ff ff       	jmp    4d8f149 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb92e7>
 4d8faa4:	ba 10 00 00 00       	mov    edx,0x10
 4d8faa9:	b9 01 00 00 00       	mov    ecx,0x1
 4d8faae:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fab4:	4c 89 f7             	mov    rdi,r14
 4d8fab7:	e8 54 3f bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fabc:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8fac0:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fac4:	e9 9f f6 ff ff       	jmp    4d8f168 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb92c8>
 4d8fac9:	ba 01 00 00 00       	mov    edx,0x1
 4d8face:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fad3:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fad9:	4c 89 f7             	mov    rdi,r14
 4d8fadc:	e8 2f 3f bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fae1:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8fae4:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fae8:	e9 6d f0 ff ff       	jmp    4d8eb5a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb98d6>
 4d8faed:	ba 05 00 00 00       	mov    edx,0x5
 4d8faf2:	b9 01 00 00 00       	mov    ecx,0x1
 4d8faf7:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fafd:	4c 89 f7             	mov    rdi,r14
 4d8fb00:	e8 0b 3f bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fb05:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8fb09:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fb0d:	e9 68 f0 ff ff       	jmp    4d8eb7a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb98b6>
 4d8fb12:	ba 01 00 00 00       	mov    edx,0x1
 4d8fb17:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fb1c:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fb22:	4c 89 f7             	mov    rdi,r14
 4d8fb25:	e8 e6 3e bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fb2a:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8fb2d:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fb31:	e9 c7 f6 ff ff       	jmp    4d8f1fd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9233>
 4d8fb36:	ba 06 00 00 00       	mov    edx,0x6
 4d8fb3b:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fb40:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fb46:	4c 89 f7             	mov    rdi,r14
 4d8fb49:	e8 c2 3e bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fb4e:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8fb52:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fb56:	e9 c2 f6 ff ff       	jmp    4d8f21d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9213>
 4d8fb5b:	ba 01 00 00 00       	mov    edx,0x1
 4d8fb60:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fb65:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fb6b:	4c 89 f7             	mov    rdi,r14
 4d8fb6e:	e8 9d 3e bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fb73:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 4d8fb76:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fb7a:	e9 40 f7 ff ff       	jmp    4d8f2bf <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9171>
 4d8fb7f:	ba 0a 00 00 00       	mov    edx,0xa
 4d8fb84:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fb89:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fb8f:	4c 89 f7             	mov    rdi,r14
 4d8fb92:	e8 79 3e bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fb97:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8fb9b:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fb9f:	e9 3b f7 ff ff       	jmp    4d8f2df <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9151>
 4d8fba4:	ba 01 00 00 00       	mov    edx,0x1
 4d8fba9:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fbae:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fbb4:	4c 89 f7             	mov    rdi,r14
 4d8fbb7:	e8 54 3e bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fbbc:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8fbbf:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fbc3:	e9 c0 f7 ff ff       	jmp    4d8f388 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb90a8>
 4d8fbc8:	ba 07 00 00 00       	mov    edx,0x7
 4d8fbcd:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fbd2:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fbd8:	4c 89 f7             	mov    rdi,r14
 4d8fbdb:	e8 30 3e bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fbe0:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8fbe4:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fbe8:	e9 bb f7 ff ff       	jmp    4d8f3a8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb9088>
 4d8fbed:	ba 01 00 00 00       	mov    edx,0x1
 4d8fbf2:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fbf7:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fbfd:	4c 89 f7             	mov    rdi,r14
 4d8fc00:	e8 0b 3e bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fc05:	49 8b 06             	mov    rax,QWORD PTR [r14]
 4d8fc08:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fc0c:	e9 40 f8 ff ff       	jmp    4d8f451 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8fdf>
 4d8fc11:	ba 0c 00 00 00       	mov    edx,0xc
 4d8fc16:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fc1b:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fc21:	4c 89 f7             	mov    rdi,r14
 4d8fc24:	e8 e7 3d bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fc29:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 4d8fc2d:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fc31:	e9 3b f8 ff ff       	jmp    4d8f471 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8fbf>
 4d8fc36:	ba 01 00 00 00       	mov    edx,0x1
 4d8fc3b:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fc40:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fc46:	4c 89 f7             	mov    rdi,r14
 4d8fc49:	e8 c2 3d bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fc4e:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 4d8fc51:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fc55:	e9 c3 f8 ff ff       	jmp    4d8f51d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8f13>
 4d8fc5a:	ba 0d 00 00 00       	mov    edx,0xd
 4d8fc5f:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fc64:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fc6a:	4c 89 f7             	mov    rdi,r14
 4d8fc6d:	e8 9e 3d bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fc72:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8fc76:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fc7a:	e9 ba f8 ff ff       	jmp    4d8f539 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8ef7>
 4d8fc7f:	ba 01 00 00 00       	mov    edx,0x1
 4d8fc84:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fc89:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fc8f:	4c 89 f7             	mov    rdi,r14
 4d8fc92:	e8 79 3d bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fc97:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 4d8fc9a:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fc9e:	e9 62 f9 ff ff       	jmp    4d8f605 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e2b>
 4d8fca3:	ba 05 00 00 00       	mov    edx,0x5
 4d8fca8:	b9 01 00 00 00       	mov    ecx,0x1
 4d8fcad:	41 b8 01 00 00 00    	mov    r8d,0x1
 4d8fcb3:	4c 89 f7             	mov    rdi,r14
 4d8fcb6:	e8 55 3d bd 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4d8fcbb:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 4d8fcbf:	49 8b 76 10          	mov    rsi,QWORD PTR [r14+0x10]
 4d8fcc3:	e9 59 f9 ff ff       	jmp    4d8f621 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb8e0f>
