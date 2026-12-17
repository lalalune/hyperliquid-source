
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000005c47e7f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1005b1>:
 5c47e7f:	55                   	push   rbp
 5c47e80:	48 89 e5             	mov    rbp,rsp
 5c47e83:	41 57                	push   r15
 5c47e85:	41 56                	push   r14
 5c47e87:	53                   	push   rbx
 5c47e88:	48 83 ec 48          	sub    rsp,0x48
 5c47e8c:	48 89 fb             	mov    rbx,rdi
 5c47e8f:	48 83 3f 00          	cmp    QWORD PTR [rdi],0x0
 5c47e93:	74 5e                	je     5c47ef3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x10053d>
 5c47e95:	41 89 f6             	mov    r14d,esi
 5c47e98:	4c 8d 7d c8          	lea    r15,[rbp-0x38]
 5c47e9c:	4c 89 ff             	mov    rdi,r15
 5c47e9f:	48 89 de             	mov    rsi,rbx
 5c47ea2:	e8 69 22 00 00       	call   5c4a110 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfe320>
 5c47ea7:	49 83 3f 00          	cmp    QWORD PTR [r15],0x0
 5c47eab:	74 6b                	je     5c47f18 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x100518>
 5c47ead:	48 83 7b 20 00       	cmp    QWORD PTR [rbx+0x20],0x0
 5c47eb2:	0f 84 a8 00 00 00    	je     5c47f60 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1004d0>
 5c47eb8:	0f 10 03             	movups xmm0,XMMWORD PTR [rbx]
 5c47ebb:	0f 10 4b 10          	movups xmm1,XMMWORD PTR [rbx+0x10]
 5c47ebf:	0f 29 4d b0          	movaps XMMWORD PTR [rbp-0x50],xmm1
 5c47ec3:	0f 29 45 a0          	movaps XMMWORD PTR [rbp-0x60],xmm0
 5c47ec7:	0f 10 45 c8          	movups xmm0,XMMWORD PTR [rbp-0x38]
 5c47ecb:	0f 10 4d d8          	movups xmm1,XMMWORD PTR [rbp-0x28]
 5c47ecf:	0f 11 03             	movups XMMWORD PTR [rbx],xmm0
 5c47ed2:	0f 11 4b 10          	movups XMMWORD PTR [rbx+0x10],xmm1
 5c47ed6:	41 0f b6 f6          	movzx  esi,r14b
 5c47eda:	48 89 df             	mov    rdi,rbx
 5c47edd:	e8 a9 22 00 00       	call   5c4a18b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfe2a5>
 5c47ee2:	0f 28 45 a0          	movaps xmm0,XMMWORD PTR [rbp-0x60]
 5c47ee6:	0f 28 4d b0          	movaps xmm1,XMMWORD PTR [rbp-0x50]
 5c47eea:	0f 11 03             	movups XMMWORD PTR [rbx],xmm0
 5c47eed:	0f 11 4b 10          	movups XMMWORD PTR [rbx+0x10],xmm1
 5c47ef1:	eb 6f                	jmp    5c47f62 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1004ce>
 5c47ef3:	48 8b 7b 20          	mov    rdi,QWORD PTR [rbx+0x20]
 5c47ef7:	48 85 ff             	test   rdi,rdi
 5c47efa:	74 64                	je     5c47f60 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1004d0>
 5c47efc:	48 8d 35 32 cc cf fa 	lea    rsi,[rip+0xfffffffffacfcc32]        # 944b35 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x54038fb>
 5c47f03:	ba 01 00 00 00       	mov    edx,0x1
 5c47f08:	48 83 c4 48          	add    rsp,0x48
 5c47f0c:	5b                   	pop    rbx
 5c47f0d:	41 5e                	pop    r14
 5c47f0f:	41 5f                	pop    r15
 5c47f11:	5d                   	pop    rbp
 5c47f12:	ff 25 08 78 89 00    	jmp    QWORD PTR [rip+0x897808]        # 64df720 <__register_atfork@plt+0xedb90>
 5c47f18:	48 8b 7b 20          	mov    rdi,QWORD PTR [rbx+0x20]
 5c47f1c:	48 85 ff             	test   rdi,rdi
 5c47f1f:	74 30                	je     5c47f51 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1004df>
 5c47f21:	8a 45 d0             	mov    al,BYTE PTR [rbp-0x30]
 5c47f24:	48 8d 0d f1 cb cf fa 	lea    rcx,[rip+0xfffffffffacfcbf1]        # 944b1c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5403914>
 5c47f2b:	48 8d 35 ee a5 80 fa 	lea    rsi,[rip+0xfffffffffa80a5ee]        # 452520 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f5f10>
 5c47f32:	84 c0                	test   al,al
 5c47f34:	48 0f 45 f1          	cmovne rsi,rcx
 5c47f38:	0f b6 c0             	movzx  eax,al
 5c47f3b:	48 8d 14 c0          	lea    rdx,[rax+rax*8]
 5c47f3f:	48 83 c2 10          	add    rdx,0x10
 5c47f43:	ff 15 d7 77 89 00    	call   QWORD PTR [rip+0x8977d7]        # 64df720 <__register_atfork@plt+0xedb90>
 5c47f49:	89 c1                	mov    ecx,eax
 5c47f4b:	b0 01                	mov    al,0x1
 5c47f4d:	84 c9                	test   cl,cl
 5c47f4f:	75 11                	jne    5c47f62 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1004ce>
 5c47f51:	0f 10 45 c8          	movups xmm0,XMMWORD PTR [rbp-0x38]
 5c47f55:	0f 10 4d d8          	movups xmm1,XMMWORD PTR [rbp-0x28]
 5c47f59:	0f 11 4b 10          	movups XMMWORD PTR [rbx+0x10],xmm1
 5c47f5d:	0f 11 03             	movups XMMWORD PTR [rbx],xmm0
 5c47f60:	31 c0                	xor    eax,eax
 5c47f62:	48 83 c4 48          	add    rsp,0x48
 5c47f66:	5b                   	pop    rbx
 5c47f67:	41 5e                	pop    r14
 5c47f69:	41 5f                	pop    r15
 5c47f6b:	5d                   	pop    rbp
 5c47f6c:	c3                   	ret
 5c47f6d:	55                   	push   rbp
 5c47f6e:	48 89 e5             	mov    rbp,rsp
 5c47f71:	41 57                	push   r15
 5c47f73:	41 56                	push   r14
 5c47f75:	53                   	push   rbx
 5c47f76:	48 83 ec 48          	sub    rsp,0x48
 5c47f7a:	48 89 fb             	mov    rbx,rdi
 5c47f7d:	48 83 3f 00          	cmp    QWORD PTR [rdi],0x0
 5c47f81:	74 5e                	je     5c47fe1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x10044f>
 5c47f83:	41 89 f6             	mov    r14d,esi
 5c47f86:	4c 8d 7d c8          	lea    r15,[rbp-0x38]
 5c47f8a:	4c 89 ff             	mov    rdi,r15
 5c47f8d:	48 89 de             	mov    rsi,rbx
 5c47f90:	e8 7b 21 00 00       	call   5c4a110 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfe320>
 5c47f95:	49 83 3f 00          	cmp    QWORD PTR [r15],0x0
 5c47f99:	74 6b                	je     5c48006 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x10042a>
 5c47f9b:	48 83 7b 20 00       	cmp    QWORD PTR [rbx+0x20],0x0
 5c47fa0:	0f 84 a8 00 00 00    	je     5c4804e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1003e2>
 5c47fa6:	0f 10 03             	movups xmm0,XMMWORD PTR [rbx]
 5c47fa9:	0f 10 4b 10          	movups xmm1,XMMWORD PTR [rbx+0x10]
 5c47fad:	0f 29 4d b0          	movaps XMMWORD PTR [rbp-0x50],xmm1
 5c47fb1:	0f 29 45 a0          	movaps XMMWORD PTR [rbp-0x60],xmm0
 5c47fb5:	0f 10 45 c8          	movups xmm0,XMMWORD PTR [rbp-0x38]
 5c47fb9:	0f 10 4d d8          	movups xmm1,XMMWORD PTR [rbp-0x28]
 5c47fbd:	0f 11 03             	movups XMMWORD PTR [rbx],xmm0
 5c47fc0:	0f 11 4b 10          	movups XMMWORD PTR [rbx+0x10],xmm1
 5c47fc4:	41 0f b6 f6          	movzx  esi,r14b
 5c47fc8:	48 89 df             	mov    rdi,rbx
 5c47fcb:	e8 8f 2e 00 00       	call   5c4ae5f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfd5d1>
 5c47fd0:	0f 28 45 a0          	movaps xmm0,XMMWORD PTR [rbp-0x60]
 5c47fd4:	0f 28 4d b0          	movaps xmm1,XMMWORD PTR [rbp-0x50]
 5c47fd8:	0f 11 03             	movups XMMWORD PTR [rbx],xmm0
 5c47fdb:	0f 11 4b 10          	movups XMMWORD PTR [rbx+0x10],xmm1
 5c47fdf:	eb 6f                	jmp    5c48050 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1003e0>
 5c47fe1:	48 8b 7b 20          	mov    rdi,QWORD PTR [rbx+0x20]
 5c47fe5:	48 85 ff             	test   rdi,rdi
 5c47fe8:	74 64                	je     5c4804e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1003e2>
 5c47fea:	48 8d 35 44 cb cf fa 	lea    rsi,[rip+0xfffffffffacfcb44]        # 944b35 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x54038fb>
 5c47ff1:	ba 01 00 00 00       	mov    edx,0x1
 5c47ff6:	48 83 c4 48          	add    rsp,0x48
 5c47ffa:	5b                   	pop    rbx
 5c47ffb:	41 5e                	pop    r14
 5c47ffd:	41 5f                	pop    r15
 5c47fff:	5d                   	pop    rbp
 5c48000:	ff 25 1a 77 89 00    	jmp    QWORD PTR [rip+0x89771a]        # 64df720 <__register_atfork@plt+0xedb90>
 5c48006:	48 8b 7b 20          	mov    rdi,QWORD PTR [rbx+0x20]
 5c4800a:	48 85 ff             	test   rdi,rdi
 5c4800d:	74 30                	je     5c4803f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1003f1>
 5c4800f:	8a 45 d0             	mov    al,BYTE PTR [rbp-0x30]
 5c48012:	48 8d 0d 03 cb cf fa 	lea    rcx,[rip+0xfffffffffacfcb03]        # 944b1c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5403914>
 5c48019:	48 8d 35 00 a5 80 fa 	lea    rsi,[rip+0xfffffffffa80a500]        # 452520 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f5f10>
 5c48020:	84 c0                	test   al,al
 5c48022:	48 0f 45 f1          	cmovne rsi,rcx
 5c48026:	0f b6 c0             	movzx  eax,al
 5c48029:	48 8d 14 c0          	lea    rdx,[rax+rax*8]
 5c4802d:	48 83 c2 10          	add    rdx,0x10
 5c48031:	ff 15 e9 76 89 00    	call   QWORD PTR [rip+0x8976e9]        # 64df720 <__register_atfork@plt+0xedb90>
 5c48037:	89 c1                	mov    ecx,eax
 5c48039:	b0 01                	mov    al,0x1
 5c4803b:	84 c9                	test   cl,cl
 5c4803d:	75 11                	jne    5c48050 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1003e0>
 5c4803f:	0f 10 45 c8          	movups xmm0,XMMWORD PTR [rbp-0x38]
 5c48043:	0f 10 4d d8          	movups xmm1,XMMWORD PTR [rbp-0x28]
 5c48047:	0f 11 4b 10          	movups XMMWORD PTR [rbx+0x10],xmm1
 5c4804b:	0f 11 03             	movups XMMWORD PTR [rbx],xmm0
 5c4804e:	31 c0                	xor    eax,eax
 5c48050:	48 83 c4 48          	add    rsp,0x48
 5c48054:	5b                   	pop    rbx
 5c48055:	41 5e                	pop    r14
 5c48057:	41 5f                	pop    r15
 5c48059:	5d                   	pop    rbp
 5c4805a:	c3                   	ret
