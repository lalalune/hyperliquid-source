
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000169de60 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46aa5d0>:
 169de60:	55                   	push   rbp
 169de61:	41 57                	push   r15
 169de63:	41 56                	push   r14
 169de65:	41 55                	push   r13
 169de67:	41 54                	push   r12
 169de69:	53                   	push   rbx
 169de6a:	48 83 ec 38          	sub    rsp,0x38
 169de6e:	48 89 74 24 08       	mov    QWORD PTR [rsp+0x8],rsi
 169de73:	49 89 ff             	mov    r15,rdi
 169de76:	48 89 14 24          	mov    QWORD PTR [rsp],rdx
 169de7a:	89 d3                	mov    ebx,edx
 169de7c:	0f cb                	bswap  ebx
 169de7e:	48 8b 6f 10          	mov    rbp,QWORD PTR [rdi+0x10]
 169de82:	48 3b 2f             	cmp    rbp,QWORD PTR [rdi]
 169de85:	75 09                	jne    169de90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46aa5a0>
 169de87:	4c 89 ff             	mov    rdi,r15
 169de8a:	ff 15 d0 42 e4 04    	call   QWORD PTR [rip+0x4e442d0]        # 64e2160 <__register_atfork@plt+0xf05d0>
 169de90:	49 8b 47 08          	mov    rax,QWORD PTR [r15+0x8]
 169de94:	49 89 ed             	mov    r13,rbp
 169de97:	49 c1 e5 05          	shl    r13,0x5
 169de9b:	0f 57 c0             	xorps  xmm0,xmm0
 169de9e:	42 0f 11 44 28 0c    	movups XMMWORD PTR [rax+r13*1+0xc],xmm0
 169dea4:	42 0f 11 04 28       	movups XMMWORD PTR [rax+r13*1],xmm0
 169dea9:	42 89 5c 28 1c       	mov    DWORD PTR [rax+r13*1+0x1c],ebx
 169deae:	48 ff c5             	inc    rbp
 169deb1:	49 89 6f 10          	mov    QWORD PTR [r15+0x10],rbp
 169deb5:	48 8b 04 24          	mov    rax,QWORD PTR [rsp]
 169deb9:	4c 8d 70 1f          	lea    r14,[rax+0x1f]
 169debd:	49 c1 ee 05          	shr    r14,0x5
 169dec1:	0f 84 8d 00 00 00    	je     169df54 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46aa4dc>
 169dec7:	48 8b 1c 24          	mov    rbx,QWORD PTR [rsp]
 169decb:	83 e3 1f             	and    ebx,0x1f
 169dece:	b8 20 00 00 00       	mov    eax,0x20
 169ded3:	48 0f 44 d8          	cmove  rbx,rax
 169ded7:	49 83 c5 20          	add    r13,0x20
 169dedb:	45 31 e4             	xor    r12d,r12d
 169dede:	eb 2c                	jmp    169df0c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46aa524>
 169dee0:	49 8b 47 08          	mov    rax,QWORD PTR [r15+0x8]
 169dee4:	4c 01 e8             	add    rax,r13
 169dee7:	0f 28 44 24 10       	movaps xmm0,XMMWORD PTR [rsp+0x10]
 169deec:	0f 28 4c 24 20       	movaps xmm1,XMMWORD PTR [rsp+0x20]
 169def1:	41 0f 11 4c 04 10    	movups XMMWORD PTR [r12+rax*1+0x10],xmm1
 169def7:	41 0f 11 04 04       	movups XMMWORD PTR [r12+rax*1],xmm0
 169defc:	48 ff c5             	inc    rbp
 169deff:	49 89 6f 10          	mov    QWORD PTR [r15+0x10],rbp
 169df03:	49 83 c4 20          	add    r12,0x20
 169df07:	49 ff ce             	dec    r14
 169df0a:	74 48                	je     169df54 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46aa4dc>
 169df0c:	0f 57 c0             	xorps  xmm0,xmm0
 169df0f:	0f 29 44 24 20       	movaps XMMWORD PTR [rsp+0x20],xmm0
 169df14:	0f 29 44 24 10       	movaps XMMWORD PTR [rsp+0x10],xmm0
 169df19:	49 83 fe 01          	cmp    r14,0x1
 169df1d:	ba 20 00 00 00       	mov    edx,0x20
 169df22:	48 0f 44 d3          	cmove  rdx,rbx
 169df26:	4a 8d 34 22          	lea    rsi,[rdx+r12*1]
 169df2a:	48 3b 34 24          	cmp    rsi,QWORD PTR [rsp]
 169df2e:	77 33                	ja     169df63 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46aa4cd>
 169df30:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 169df35:	4a 8d 34 20          	lea    rsi,[rax+r12*1]
 169df39:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 169df3e:	ff 15 c4 15 e4 04    	call   QWORD PTR [rip+0x4e415c4]        # 64df508 <__register_atfork@plt+0xed978>
 169df44:	49 3b 2f             	cmp    rbp,QWORD PTR [r15]
 169df47:	75 97                	jne    169dee0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46aa550>
 169df49:	4c 89 ff             	mov    rdi,r15
 169df4c:	ff 15 0e 42 e4 04    	call   QWORD PTR [rip+0x4e4420e]        # 64e2160 <__register_atfork@plt+0xf05d0>
 169df52:	eb 8c                	jmp    169dee0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46aa550>
 169df54:	48 83 c4 38          	add    rsp,0x38
 169df58:	5b                   	pop    rbx
 169df59:	41 5c                	pop    r12
 169df5b:	41 5d                	pop    r13
 169df5d:	41 5e                	pop    r14
 169df5f:	41 5f                	pop    r15
 169df61:	5d                   	pop    rbp
 169df62:	c3                   	ret
 169df63:	48 8d 0d 96 ae d6 04 	lea    rcx,[rip+0x4d6ae96]        # 6408e00 <__register_atfork@plt+0x17270>
 169df6a:	4c 89 e7             	mov    rdi,r12
 169df6d:	48 8b 14 24          	mov    rdx,QWORD PTR [rsp]
 169df71:	ff 15 f9 15 e4 04    	call   QWORD PTR [rip+0x4e415f9]        # 64df570 <__register_atfork@plt+0xed9e0>
