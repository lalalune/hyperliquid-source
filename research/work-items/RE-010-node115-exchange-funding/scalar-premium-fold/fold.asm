
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000024e5d00 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3862730>:
 24e5d00:	55                   	push   rbp
 24e5d01:	41 57                	push   r15
 24e5d03:	41 56                	push   r14
 24e5d05:	41 55                	push   r13
 24e5d07:	41 54                	push   r12
 24e5d09:	53                   	push   rbx
 24e5d0a:	48 83 ec 58          	sub    rsp,0x58
 24e5d0e:	49 89 f6             	mov    r14,rsi
 24e5d11:	48 89 7c 24 48       	mov    QWORD PTR [rsp+0x48],rdi
 24e5d16:	48 39 ca             	cmp    rdx,rcx
 24e5d19:	0f 84 d3 01 00 00    	je     24e5ef2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x386253e>
 24e5d1f:	49 89 d4             	mov    r12,rdx
 24e5d22:	4d 8b 7e 18          	mov    r15,QWORD PTR [r14+0x18]
 24e5d26:	48 89 4c 24 50       	mov    QWORD PTR [rsp+0x50],rcx
 24e5d2b:	eb 38                	jmp    24e5d65 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x38626cb>
 24e5d2d:	0f 1f 00             	nop    DWORD PTR [rax]
 24e5d30:	49 8b 46 10          	mov    rax,QWORD PTR [r14+0x10]
 24e5d34:	48 89 44 24 40       	mov    QWORD PTR [rsp+0x40],rax
 24e5d39:	41 0f 10 06          	movups xmm0,XMMWORD PTR [r14]
 24e5d3d:	0f 29 44 24 30       	movaps XMMWORD PTR [rsp+0x30],xmm0
 24e5d42:	49 83 c4 08          	add    r12,0x8
 24e5d46:	48 8b 44 24 40       	mov    rax,QWORD PTR [rsp+0x40]
 24e5d4b:	49 89 46 10          	mov    QWORD PTR [r14+0x10],rax
 24e5d4f:	0f 28 44 24 30       	movaps xmm0,XMMWORD PTR [rsp+0x30]
 24e5d54:	41 0f 11 06          	movups XMMWORD PTR [r14],xmm0
 24e5d58:	4d 89 7e 18          	mov    QWORD PTR [r14+0x18],r15
 24e5d5c:	49 39 cc             	cmp    r12,rcx
 24e5d5f:	0f 84 8d 01 00 00    	je     24e5ef2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x386253e>
 24e5d65:	49 8b 1c 24          	mov    rbx,QWORD PTR [r12]
 24e5d69:	49 8b 2e             	mov    rbp,QWORD PTR [r14]
 24e5d6c:	4d 8b 56 08          	mov    r10,QWORD PTR [r14+0x8]
 24e5d70:	49 8b 17             	mov    rdx,QWORD PTR [r15]
 24e5d73:	48 8b 02             	mov    rax,QWORD PTR [rdx]
 24e5d76:	48 85 c0             	test   rax,rax
 24e5d79:	74 65                	je     24e5de0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3862650>
 24e5d7b:	4c 8b 4a 08          	mov    r9,QWORD PTR [rdx+0x8]
 24e5d7f:	0f b7 70 62          	movzx  esi,WORD PTR [rax+0x62]
 24e5d83:	89 f7                	mov    edi,esi
 24e5d85:	c1 e7 03             	shl    edi,0x3
 24e5d88:	48 c7 c2 ff ff ff ff 	mov    rdx,0xffffffffffffffff
 24e5d8f:	90                   	nop
 24e5d90:	48 85 ff             	test   rdi,rdi
 24e5d93:	74 3b                	je     24e5dd0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3862660>
 24e5d95:	48 3b 5c d0 10       	cmp    rbx,QWORD PTR [rax+rdx*8+0x10]
 24e5d9a:	41 0f 97 c0          	seta   r8b
 24e5d9e:	41 80 d8 00          	sbb    r8b,0x0
 24e5da2:	48 ff c2             	inc    rdx
 24e5da5:	48 83 c7 f8          	add    rdi,0xfffffffffffffff8
 24e5da9:	41 80 f8 01          	cmp    r8b,0x1
 24e5dad:	74 e1                	je     24e5d90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x38626a0>
 24e5daf:	41 0f b6 f0          	movzx  esi,r8b
 24e5db3:	85 f6                	test   esi,esi
 24e5db5:	0f 84 75 ff ff ff    	je     24e5d30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3862700>
 24e5dbb:	49 83 e9 01          	sub    r9,0x1
 24e5dbf:	73 18                	jae    24e5dd9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3862657>
 24e5dc1:	eb 1d                	jmp    24e5de0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3862650>
 24e5dc3:	66 66 66 66 2e 0f 1f 	data16 data16 data16 cs nop WORD PTR [rax+rax*1+0x0]
 24e5dca:	84 00 00 00 00 00
 24e5dd0:	48 89 f2             	mov    rdx,rsi
 24e5dd3:	49 83 e9 01          	sub    r9,0x1
 24e5dd7:	72 07                	jb     24e5de0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3862650>
 24e5dd9:	48 8b 44 d0 68       	mov    rax,QWORD PTR [rax+rdx*8+0x68]
 24e5dde:	eb 9f                	jmp    24e5d7f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x38626b1>
 24e5de0:	48 89 d8             	mov    rax,rbx
 24e5de3:	48 ba 4b 59 86 38 d6 	movabs rdx,0x346dc5d63886594b
 24e5dea:	c5 6d 34
 24e5ded:	48 f7 e2             	mul    rdx
 24e5df0:	49 8b 47 08          	mov    rax,QWORD PTR [r15+0x8]
 24e5df4:	48 c1 ea 0b          	shr    rdx,0xb
 24e5df8:	48 69 d2 10 27 00 00 	imul   rdx,rdx,0x2710
 24e5dff:	48 89 df             	mov    rdi,rbx
 24e5e02:	48 29 d7             	sub    rdi,rdx
 24e5e05:	48 8b 70 10          	mov    rsi,QWORD PTR [rax+0x10]
 24e5e09:	48 39 f7             	cmp    rdi,rsi
 24e5e0c:	4c 89 54 24 08       	mov    QWORD PTR [rsp+0x8],r10
 24e5e11:	0f 83 06 01 00 00    	jae    24e5f1d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3862513>
 24e5e17:	49 8b 4f 18          	mov    rcx,QWORD PTR [r15+0x18]
 24e5e1b:	48 8b 71 10          	mov    rsi,QWORD PTR [rcx+0x10]
 24e5e1f:	48 39 f7             	cmp    rdi,rsi
 24e5e22:	0f 83 04 01 00 00    	jae    24e5f2c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3862504>
 24e5e28:	4c 8d 04 ff          	lea    r8,[rdi+rdi*8]
 24e5e2c:	49 c1 e0 05          	shl    r8,0x5
 24e5e30:	4c 03 40 08          	add    r8,QWORD PTR [rax+0x8]
 24e5e34:	48 8b 41 08          	mov    rax,QWORD PTR [rcx+0x8]
 24e5e38:	48 8d 0c 7f          	lea    rcx,[rdi+rdi*2]
 24e5e3c:	48 c1 e1 05          	shl    rcx,0x5
 24e5e40:	4c 8b 2c 08          	mov    r13,QWORD PTR [rax+rcx*1]
 24e5e44:	49 8b 77 10          	mov    rsi,QWORD PTR [r15+0x10]
 24e5e48:	4d 8b 4f 20          	mov    r9,QWORD PTR [r15+0x20]
 24e5e4c:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 24e5e51:	48 89 da             	mov    rdx,rbx
 24e5e54:	4c 89 e9             	mov    rcx,r13
 24e5e57:	ff 15 13 01 00 04    	call   QWORD PTR [rip+0x4000113]        # 64e5f70 <__register_atfork@plt+0xf43e0>
 24e5e5d:	31 ed                	xor    ebp,ebp
 24e5e5f:	48 83 7c 24 18 00    	cmp    QWORD PTR [rsp+0x18],0x0
 24e5e65:	0f 94 44 24 07       	sete   BYTE PTR [rsp+0x7]
 24e5e6a:	74 14                	je     24e5e80 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x38625b0>
 24e5e6c:	f2 0f 10 44 24 10    	movsd  xmm0,QWORD PTR [rsp+0x10]
 24e5e72:	f2 0f 11 44 24 08    	movsd  QWORD PTR [rsp+0x8],xmm0
 24e5e78:	eb 0b                	jmp    24e5e85 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x38625ab>
 24e5e7a:	66 0f 1f 44 00 00    	nop    WORD PTR [rax+rax*1+0x0]
 24e5e80:	4c 89 6c 24 08       	mov    QWORD PTR [rsp+0x8],r13
 24e5e85:	41 0f 10 06          	movups xmm0,XMMWORD PTR [r14]
 24e5e89:	0f 29 44 24 10       	movaps XMMWORD PTR [rsp+0x10],xmm0
 24e5e8e:	4d 8b 6e 10          	mov    r13,QWORD PTR [r14+0x10]
 24e5e92:	4c 89 6c 24 20       	mov    QWORD PTR [rsp+0x20],r13
 24e5e97:	4c 3b 6c 24 10       	cmp    r13,QWORD PTR [rsp+0x10]
 24e5e9c:	75 0b                	jne    24e5ea9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3862587>
 24e5e9e:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 24e5ea3:	ff 15 7f ee ff 03    	call   QWORD PTR [rip+0x3ffee7f]        # 64e4d28 <__register_atfork@plt+0xf3198>
 24e5ea9:	0f b6 44 24 07       	movzx  eax,BYTE PTR [rsp+0x7]
 24e5eae:	40 88 c5             	mov    bpl,al
 24e5eb1:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 24e5eb6:	4a 8d 0c 6d 00 00 00 	lea    rcx,[r13*2+0x0]
 24e5ebd:	00
 24e5ebe:	4c 01 e9             	add    rcx,r13
 24e5ec1:	48 89 1c c8          	mov    QWORD PTR [rax+rcx*8],rbx
 24e5ec5:	48 89 6c c8 08       	mov    QWORD PTR [rax+rcx*8+0x8],rbp
 24e5eca:	f2 0f 10 44 24 08    	movsd  xmm0,QWORD PTR [rsp+0x8]
 24e5ed0:	f2 0f 11 44 c8 10    	movsd  QWORD PTR [rax+rcx*8+0x10],xmm0
 24e5ed6:	49 ff c5             	inc    r13
 24e5ed9:	4c 89 6c 24 40       	mov    QWORD PTR [rsp+0x40],r13
 24e5ede:	0f 28 44 24 10       	movaps xmm0,XMMWORD PTR [rsp+0x10]
 24e5ee3:	0f 29 44 24 30       	movaps XMMWORD PTR [rsp+0x30],xmm0
 24e5ee8:	48 8b 4c 24 50       	mov    rcx,QWORD PTR [rsp+0x50]
 24e5eed:	e9 50 fe ff ff       	jmp    24e5d42 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x38626ee>
 24e5ef2:	41 0f 10 06          	movups xmm0,XMMWORD PTR [r14]
 24e5ef6:	49 8b 4e 10          	mov    rcx,QWORD PTR [r14+0x10]
 24e5efa:	48 8b 44 24 48       	mov    rax,QWORD PTR [rsp+0x48]
 24e5eff:	48 89 48 10          	mov    QWORD PTR [rax+0x10],rcx
 24e5f03:	49 8b 4e 18          	mov    rcx,QWORD PTR [r14+0x18]
 24e5f07:	48 89 48 18          	mov    QWORD PTR [rax+0x18],rcx
 24e5f0b:	0f 11 00             	movups XMMWORD PTR [rax],xmm0
 24e5f0e:	48 83 c4 58          	add    rsp,0x58
 24e5f12:	5b                   	pop    rbx
 24e5f13:	41 5c                	pop    r12
 24e5f15:	41 5d                	pop    r13
 24e5f17:	41 5e                	pop    r14
 24e5f19:	41 5f                	pop    r15
 24e5f1b:	5d                   	pop    rbp
 24e5f1c:	c3                   	ret
 24e5f1d:	48 8d 15 04 16 f5 03 	lea    rdx,[rip+0x3f51604]        # 6437528 <__register_atfork@plt+0x45998>
 24e5f24:	ff 15 f6 96 ff 03    	call   QWORD PTR [rip+0x3ff96f6]        # 64df620 <__register_atfork@plt+0xeda90>
 24e5f2a:	eb 0d                	jmp    24e5f39 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x38624f7>
 24e5f2c:	48 8d 15 cd b4 f4 03 	lea    rdx,[rip+0x3f4b4cd]        # 6431400 <__register_atfork@plt+0x3f870>
 24e5f33:	ff 15 e7 96 ff 03    	call   QWORD PTR [rip+0x3ff96e7]        # 64df620 <__register_atfork@plt+0xeda90>
 24e5f39:	0f 0b                	ud2
 24e5f3b:	48 89 c3             	mov    rbx,rax
 24e5f3e:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 24e5f43:	48 85 c0             	test   rax,rax
 24e5f46:	74 37                	je     24e5f7f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x38624b1>
 24e5f48:	48 89 c5             	mov    rbp,rax
 24e5f4b:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 24e5f50:	48 89 44 24 08       	mov    QWORD PTR [rsp+0x8],rax
 24e5f55:	eb 0c                	jmp    24e5f63 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x38624cd>
 24e5f57:	eb 02                	jmp    24e5f5b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x38624d5>
 24e5f59:	eb 00                	jmp    24e5f5b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x38624d5>
 24e5f5b:	48 89 c3             	mov    rbx,rax
 24e5f5e:	48 85 ed             	test   rbp,rbp
 24e5f61:	74 1c                	je     24e5f7f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x38624b1>
 24e5f63:	48 c1 e5 03          	shl    rbp,0x3
 24e5f67:	48 8d 34 6d 00 00 00 	lea    rsi,[rbp*2+0x0]
 24e5f6e:	00
 24e5f6f:	48 01 ee             	add    rsi,rbp
 24e5f72:	48 8b 7c 24 08       	mov    rdi,QWORD PTR [rsp+0x8]
 24e5f77:	31 d2                	xor    edx,edx
 24e5f79:	ff 15 21 95 ff 03    	call   QWORD PTR [rip+0x3ff9521]        # 64df4a0 <__register_atfork@plt+0xed910>
 24e5f7f:	48 89 df             	mov    rdi,rbx
 24e5f82:	e8 c9 aa f0 03       	call   63f0a50 <_Unwind_Resume@plt>
