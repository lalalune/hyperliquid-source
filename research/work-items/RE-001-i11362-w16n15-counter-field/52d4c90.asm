
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000052d4c90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa737a0>:
 52d4c90:	55                   	push   rbp
 52d4c91:	41 57                	push   r15
 52d4c93:	41 56                	push   r14
 52d4c95:	41 55                	push   r13
 52d4c97:	41 54                	push   r12
 52d4c99:	53                   	push   rbx
 52d4c9a:	48 81 ec 08 01 00 00 	sub    rsp,0x108
 52d4ca1:	49 89 f7             	mov    r15,rsi
 52d4ca4:	48 89 bc 24 c0 00 00 	mov    QWORD PTR [rsp+0xc0],rdi
 52d4cab:	00
 52d4cac:	4c 8b 72 08          	mov    r14,QWORD PTR [rdx+0x8]
 52d4cb0:	48 8b 5a 10          	mov    rbx,QWORD PTR [rdx+0x10]
 52d4cb4:	48 89 d8             	mov    rax,rbx
 52d4cb7:	48 c1 e8 20          	shr    rax,0x20
 52d4cbb:	75 2c                	jne    52d4ce9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73747>
 52d4cbd:	48 8d 7c 24 40       	lea    rdi,[rsp+0x40]
 52d4cc2:	4c 89 fe             	mov    rsi,r15
 52d4cc5:	89 da                	mov    edx,ebx
 52d4cc7:	e8 d4 9e 4f 00       	call   57ceba0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x579890>
 52d4ccc:	48 8b 44 24 40       	mov    rax,QWORD PTR [rsp+0x40]
 52d4cd1:	48 83 f8 02          	cmp    rax,0x2
 52d4cd5:	0f 85 9f 06 00 00    	jne    52d537a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa730b6>
 52d4cdb:	49 bc 00 00 00 00 00 	movabs r12,0x8000000000000000
 52d4ce2:	00 00 80
 52d4ce5:	31 c9                	xor    ecx,ecx
 52d4ce7:	eb 3b                	jmp    52d4d24 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa7370c>
 52d4ce9:	41 bc 80 00 00 00    	mov    r12d,0x80
 52d4cef:	bf 80 00 00 00       	mov    edi,0x80
 52d4cf4:	ff 15 86 a7 20 01    	call   QWORD PTR [rip+0x120a786]        # 64df480 <__register_atfork@plt+0xed8f0>
 52d4cfa:	48 85 c0             	test   rax,rax
 52d4cfd:	0f 84 1f 07 00 00    	je     52d5422 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa7300e>
 52d4d03:	41 0f b7 57 0a       	movzx  edx,WORD PTR [r15+0xa]
 52d4d08:	41 0f b6 4f 0c       	movzx  ecx,BYTE PTR [r15+0xc]
 52d4d0d:	c1 e1 10             	shl    ecx,0x10
 52d4d10:	09 d1                	or     ecx,edx
 52d4d12:	41 0f b7 57 08       	movzx  edx,WORD PTR [r15+0x8]
 52d4d17:	81 e1 01 01 ff 00    	and    ecx,0xff0101
 52d4d1d:	48 c1 e1 10          	shl    rcx,0x10
 52d4d21:	48 09 d1             	or     rcx,rdx
 52d4d24:	4c 89 64 24 70       	mov    QWORD PTR [rsp+0x70],r12
 52d4d29:	48 89 44 24 78       	mov    QWORD PTR [rsp+0x78],rax
 52d4d2e:	48 c7 84 24 80 00 00 	mov    QWORD PTR [rsp+0x80],0x0
 52d4d35:	00 00 00 00 00
 52d4d3a:	48 89 8c 24 88 00 00 	mov    QWORD PTR [rsp+0x88],rcx
 52d4d41:	00
 52d4d42:	c7 84 24 90 00 00 00 	mov    DWORD PTR [rsp+0x90],0x0
 52d4d49:	00 00 00 00
 52d4d4d:	4c 89 bc 24 98 00 00 	mov    QWORD PTR [rsp+0x98],r15
 52d4d54:	00
 52d4d55:	48 85 db             	test   rbx,rbx
 52d4d58:	0f 84 b1 05 00 00    	je     52d530f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73121>
 52d4d5e:	48 69 c3 e8 00 00 00 	imul   rax,rbx,0xe8
 52d4d65:	4c 01 f0             	add    rax,r14
 52d4d68:	48 89 84 24 00 01 00 	mov    QWORD PTR [rsp+0x100],rax
 52d4d6f:	00
 52d4d70:	48 bd 00 00 00 00 00 	movabs rbp,0x8000000000000000
 52d4d77:	00 00 80
 52d4d7a:	48 8d 45 04          	lea    rax,[rbp+0x4]
 52d4d7e:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
 52d4d83:	eb 4d                	jmp    52d4dd2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa7365e>
 52d4d85:	66 66 2e 0f 1f 84 00 	data16 cs nop WORD PTR [rax+rax*1+0x0]
 52d4d8c:	00 00 00 00
 52d4d90:	48 8b 44 24 30       	mov    rax,QWORD PTR [rsp+0x30]
 52d4d95:	48 89 84 24 b0 00 00 	mov    QWORD PTR [rsp+0xb0],rax
 52d4d9c:	00
 52d4d9d:	0f 28 44 24 20       	movaps xmm0,XMMWORD PTR [rsp+0x20]
 52d4da2:	0f 29 84 24 a0 00 00 	movaps XMMWORD PTR [rsp+0xa0],xmm0
 52d4da9:	00
 52d4daa:	48 8b 84 24 a0 00 00 	mov    rax,QWORD PTR [rsp+0xa0]
 52d4db1:	00
 52d4db2:	48 3b 44 24 18       	cmp    rax,QWORD PTR [rsp+0x18]
 52d4db7:	0f 85 02 06 00 00    	jne    52d53bf <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73071>
 52d4dbd:	49 81 c6 e8 00 00 00 	add    r14,0xe8
 52d4dc4:	4c 3b b4 24 00 01 00 	cmp    r14,QWORD PTR [rsp+0x100]
 52d4dcb:	00
 52d4dcc:	0f 84 3d 05 00 00    	je     52d530f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73121>
 52d4dd2:	4d 8d ae d0 00 00 00 	lea    r13,[r14+0xd0]
 52d4dd9:	48 8b 74 24 70       	mov    rsi,QWORD PTR [rsp+0x70]
 52d4dde:	48 39 ee             	cmp    rsi,rbp
 52d4de1:	75 1d                	jne    52d4e00 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73630>
 52d4de3:	4c 8b bc 24 98 00 00 	mov    r15,QWORD PTR [rsp+0x98]
 52d4dea:	00
 52d4deb:	41 80 7f 0c 02       	cmp    BYTE PTR [r15+0xc],0x2
 52d4df0:	75 2e                	jne    52d4e20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73610>
 52d4df2:	31 c0                	xor    eax,eax
 52d4df4:	eb 55                	jmp    52d4e4b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa735e5>
 52d4df6:	66 2e 0f 1f 84 00 00 	cs nop WORD PTR [rax+rax*1+0x0]
 52d4dfd:	00 00 00
 52d4e00:	80 bc 24 8c 00 00 00 	cmp    BYTE PTR [rsp+0x8c],0x2
 52d4e07:	02
 52d4e08:	0f 85 52 01 00 00    	jne    52d4f60 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa734d0>
 52d4e0e:	31 c0                	xor    eax,eax
 52d4e10:	e9 73 01 00 00       	jmp    52d4f88 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa734a8>
 52d4e15:	66 66 2e 0f 1f 84 00 	data16 cs nop WORD PTR [rax+rax*1+0x0]
 52d4e1c:	00 00 00 00
 52d4e20:	49 8b 1f             	mov    rbx,QWORD PTR [r15]
 52d4e23:	4c 8b 23             	mov    r12,QWORD PTR [rbx]
 52d4e26:	48 8b 73 10          	mov    rsi,QWORD PTR [rbx+0x10]
 52d4e2a:	49 39 f4             	cmp    r12,rsi
 52d4e2d:	0f 84 42 04 00 00    	je     52d5275 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa731bb>
 52d4e33:	49 39 f4             	cmp    r12,rsi
 52d4e36:	0f 84 88 04 00 00    	je     52d52c4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa7316c>
 52d4e3c:	48 8b 43 08          	mov    rax,QWORD PTR [rbx+0x8]
 52d4e40:	c6 04 30 92          	mov    BYTE PTR [rax+rsi*1],0x92
 52d4e44:	48 ff 43 10          	inc    QWORD PTR [rbx+0x10]
 52d4e48:	48 89 e8             	mov    rax,rbp
 52d4e4b:	48 89 44 24 40       	mov    QWORD PTR [rsp+0x40],rax
 52d4e50:	48 c7 44 24 48 01 00 	mov    QWORD PTR [rsp+0x48],0x1
 52d4e57:	00 00
 52d4e59:	48 c7 44 24 50 00 00 	mov    QWORD PTR [rsp+0x50],0x0
 52d4e60:	00 00
 52d4e62:	4c 89 7c 24 58       	mov    QWORD PTR [rsp+0x58],r15
 52d4e67:	c7 44 24 60 02 00 00 	mov    DWORD PTR [rsp+0x60],0x2
 52d4e6e:	00
 52d4e6f:	48 89 e7             	mov    rdi,rsp
 52d4e72:	48 8d 74 24 40       	lea    rsi,[rsp+0x40]
 52d4e77:	4c 89 ea             	mov    rdx,r13
 52d4e7a:	e8 01 b0 04 00       	call   531fe80 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa285b0>
 52d4e7f:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 52d4e84:	48 39 04 24          	cmp    QWORD PTR [rsp],rax
 52d4e88:	0f 85 92 02 00 00    	jne    52d5120 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73310>
 52d4e8e:	4c 8b 6c 24 40       	mov    r13,QWORD PTR [rsp+0x40]
 52d4e93:	48 8b 5c 24 58       	mov    rbx,QWORD PTR [rsp+0x58]
 52d4e98:	49 39 ed             	cmp    r13,rbp
 52d4e9b:	74 7e                	je     52d4f1b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73515>
 52d4e9d:	8b 54 24 60          	mov    edx,DWORD PTR [rsp+0x60]
 52d4ea1:	48 8d 7c 24 20       	lea    rdi,[rsp+0x20]
 52d4ea6:	48 89 de             	mov    rsi,rbx
 52d4ea9:	e8 f2 9c 4f 00       	call   57ceba0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x579890>
 52d4eae:	48 8b 44 24 20       	mov    rax,QWORD PTR [rsp+0x20]
 52d4eb3:	48 83 f8 02          	cmp    rax,0x2
 52d4eb7:	0f 85 a1 02 00 00    	jne    52d515e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa732d2>
 52d4ebd:	4c 8b 64 24 48       	mov    r12,QWORD PTR [rsp+0x48]
 52d4ec2:	4c 8b 7c 24 50       	mov    r15,QWORD PTR [rsp+0x50]
 52d4ec7:	4d 85 ff             	test   r15,r15
 52d4eca:	74 2d                	je     52d4ef9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73537>
 52d4ecc:	31 ed                	xor    ebp,ebp
 52d4ece:	66 90                	xchg   ax,ax
 52d4ed0:	41 0f b6 14 2c       	movzx  edx,BYTE PTR [r12+rbp*1]
 52d4ed5:	48 8d 7c 24 20       	lea    rdi,[rsp+0x20]
 52d4eda:	48 89 de             	mov    rsi,rbx
 52d4edd:	e8 ce b1 4f 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 52d4ee2:	48 8b 44 24 20       	mov    rax,QWORD PTR [rsp+0x20]
 52d4ee7:	48 83 f8 02          	cmp    rax,0x2
 52d4eeb:	0f 85 1b 03 00 00    	jne    52d520c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73224>
 52d4ef1:	48 ff c5             	inc    rbp
 52d4ef4:	49 39 ef             	cmp    r15,rbp
 52d4ef7:	75 d7                	jne    52d4ed0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73560>
 52d4ef9:	4d 85 ed             	test   r13,r13
 52d4efc:	74 0e                	je     52d4f0c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73524>
 52d4efe:	4c 89 e7             	mov    rdi,r12
 52d4f01:	4c 89 ee             	mov    rsi,r13
 52d4f04:	31 d2                	xor    edx,edx
 52d4f06:	ff 15 94 a5 20 01    	call   QWORD PTR [rip+0x120a594]        # 64df4a0 <__register_atfork@plt+0xed910>
 52d4f0c:	48 bd 00 00 00 00 00 	movabs rbp,0x8000000000000000
 52d4f13:	00 00 80
 52d4f16:	48 89 6c 24 40       	mov    QWORD PTR [rsp+0x40],rbp
 52d4f1b:	48 89 e7             	mov    rdi,rsp
 52d4f1e:	4c 89 f6             	mov    rsi,r14
 52d4f21:	48 89 da             	mov    rdx,rbx
 52d4f24:	e8 27 09 ac ff       	call   4d95850 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2be0>
 52d4f29:	49 89 ed             	mov    r13,rbp
 52d4f2c:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 52d4f31:	48 39 04 24          	cmp    QWORD PTR [rsp],rax
 52d4f35:	0f 85 ee 02 00 00    	jne    52d5229 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73207>
 52d4f3b:	48 8d bc 24 a0 00 00 	lea    rdi,[rsp+0xa0]
 52d4f42:	00
 52d4f43:	48 8d 74 24 40       	lea    rsi,[rsp+0x40]
 52d4f48:	e8 03 00 05 00       	call   5324f50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa234e0>
 52d4f4d:	e9 58 fe ff ff       	jmp    52d4daa <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73686>
 52d4f52:	66 66 66 66 66 2e 0f 	data16 data16 data16 data16 cs nop WORD PTR [rax+rax*1+0x0]
 52d4f59:	1f 84 00 00 00 00 00
 52d4f60:	48 8b 84 24 80 00 00 	mov    rax,QWORD PTR [rsp+0x80]
 52d4f67:	00
 52d4f68:	48 39 c6             	cmp    rsi,rax
 52d4f6b:	0f 84 77 03 00 00    	je     52d52e8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73148>
 52d4f71:	48 8b 4c 24 78       	mov    rcx,QWORD PTR [rsp+0x78]
 52d4f76:	c6 04 01 92          	mov    BYTE PTR [rcx+rax*1],0x92
 52d4f7a:	48 ff c0             	inc    rax
 52d4f7d:	48 89 84 24 80 00 00 	mov    QWORD PTR [rsp+0x80],rax
 52d4f84:	00
 52d4f85:	48 89 e8             	mov    rax,rbp
 52d4f88:	48 89 84 24 c8 00 00 	mov    QWORD PTR [rsp+0xc8],rax
 52d4f8f:	00
 52d4f90:	48 c7 84 24 d0 00 00 	mov    QWORD PTR [rsp+0xd0],0x1
 52d4f97:	00 01 00 00 00
 52d4f9c:	48 c7 84 24 d8 00 00 	mov    QWORD PTR [rsp+0xd8],0x0
 52d4fa3:	00 00 00 00 00
 52d4fa8:	48 8d 44 24 70       	lea    rax,[rsp+0x70]
 52d4fad:	48 89 84 24 e0 00 00 	mov    QWORD PTR [rsp+0xe0],rax
 52d4fb4:	00
 52d4fb5:	c7 84 24 e8 00 00 00 	mov    DWORD PTR [rsp+0xe8],0x2
 52d4fbc:	02 00 00 00
 52d4fc0:	48 89 e7             	mov    rdi,rsp
 52d4fc3:	48 8d b4 24 c8 00 00 	lea    rsi,[rsp+0xc8]
 52d4fca:	00
 52d4fcb:	4c 89 ea             	mov    rdx,r13
 52d4fce:	e8 3d b9 04 00       	call   5320910 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa27b20>
 52d4fd3:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 52d4fd8:	48 39 04 24          	cmp    QWORD PTR [rsp],rax
 52d4fdc:	0f 85 ee 00 00 00    	jne    52d50d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73360>
 52d4fe2:	4c 8b ac 24 c8 00 00 	mov    r13,QWORD PTR [rsp+0xc8]
 52d4fe9:	00
 52d4fea:	48 8b 9c 24 e0 00 00 	mov    rbx,QWORD PTR [rsp+0xe0]
 52d4ff1:	00
 52d4ff2:	49 39 ed             	cmp    r13,rbp
 52d4ff5:	0f 84 99 00 00 00    	je     52d5094 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa7339c>
 52d4ffb:	8b 94 24 e8 00 00 00 	mov    edx,DWORD PTR [rsp+0xe8]
 52d5002:	48 8d bc 24 f0 00 00 	lea    rdi,[rsp+0xf0]
 52d5009:	00
 52d500a:	48 89 de             	mov    rsi,rbx
 52d500d:	e8 6e 9e 4f 00       	call   57cee80 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5795b0>
 52d5012:	48 8b 84 24 f0 00 00 	mov    rax,QWORD PTR [rsp+0xf0]
 52d5019:	00
 52d501a:	48 83 f8 02          	cmp    rax,0x2
 52d501e:	0f 85 30 01 00 00    	jne    52d5154 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa732dc>
 52d5024:	4c 8b a4 24 d0 00 00 	mov    r12,QWORD PTR [rsp+0xd0]
 52d502b:	00
 52d502c:	4c 8b bc 24 d8 00 00 	mov    r15,QWORD PTR [rsp+0xd8]
 52d5033:	00
 52d5034:	4d 85 ff             	test   r15,r15
 52d5037:	74 36                	je     52d506f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa733c1>
 52d5039:	31 ed                	xor    ebp,ebp
 52d503b:	0f 1f 44 00 00       	nop    DWORD PTR [rax+rax*1+0x0]
 52d5040:	41 0f b6 14 2c       	movzx  edx,BYTE PTR [r12+rbp*1]
 52d5045:	48 8d bc 24 f0 00 00 	lea    rdi,[rsp+0xf0]
 52d504c:	00
 52d504d:	48 89 de             	mov    rsi,rbx
 52d5050:	e8 cb ac 4f 00       	call   57cfd20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578710>
 52d5055:	48 8b 84 24 f0 00 00 	mov    rax,QWORD PTR [rsp+0xf0]
 52d505c:	00
 52d505d:	48 83 f8 02          	cmp    rax,0x2
 52d5061:	0f 85 01 01 00 00    	jne    52d5168 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa732c8>
 52d5067:	48 ff c5             	inc    rbp
 52d506a:	49 39 ef             	cmp    r15,rbp
 52d506d:	75 d1                	jne    52d5040 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa733f0>
 52d506f:	4d 85 ed             	test   r13,r13
 52d5072:	74 0e                	je     52d5082 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa733ae>
 52d5074:	4c 89 e7             	mov    rdi,r12
 52d5077:	4c 89 ee             	mov    rsi,r13
 52d507a:	31 d2                	xor    edx,edx
 52d507c:	ff 15 1e a4 20 01    	call   QWORD PTR [rip+0x120a41e]        # 64df4a0 <__register_atfork@plt+0xed910>
 52d5082:	48 bd 00 00 00 00 00 	movabs rbp,0x8000000000000000
 52d5089:	00 00 80
 52d508c:	48 89 ac 24 c8 00 00 	mov    QWORD PTR [rsp+0xc8],rbp
 52d5093:	00
 52d5094:	48 89 e7             	mov    rdi,rsp
 52d5097:	4c 89 f6             	mov    rsi,r14
 52d509a:	48 89 da             	mov    rdx,rbx
 52d509d:	e8 6e 0c ac ff       	call   4d95d10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2720>
 52d50a2:	49 89 ed             	mov    r13,rbp
 52d50a5:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 52d50aa:	48 39 04 24          	cmp    QWORD PTR [rsp],rax
 52d50ae:	0f 85 d4 00 00 00    	jne    52d5188 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa732a8>
 52d50b4:	48 8d 7c 24 20       	lea    rdi,[rsp+0x20]
 52d50b9:	48 8d b4 24 c8 00 00 	lea    rsi,[rsp+0xc8]
 52d50c0:	00
 52d50c1:	e8 7a 00 05 00       	call   5325140 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa232f0>
 52d50c6:	eb 34                	jmp    52d50fc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73334>
 52d50c8:	0f 1f 84 00 00 00 00 	nop    DWORD PTR [rax+rax*1+0x0]
 52d50cf:	00
 52d50d0:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 52d50d5:	48 89 44 24 30       	mov    QWORD PTR [rsp+0x30],rax
 52d50da:	0f 10 04 24          	movups xmm0,XMMWORD PTR [rsp]
 52d50de:	0f 29 44 24 20       	movaps XMMWORD PTR [rsp+0x20],xmm0
 52d50e3:	4c 8b ac 24 c8 00 00 	mov    r13,QWORD PTR [rsp+0xc8]
 52d50ea:	00
 52d50eb:	4a 8d 04 6d 00 00 00 	lea    rax,[r13*2+0x0]
 52d50f2:	00
 52d50f3:	48 85 c0             	test   rax,rax
 52d50f6:	0f 85 ba 00 00 00    	jne    52d51b6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa7327a>
 52d50fc:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 52d5101:	48 39 44 24 20       	cmp    QWORD PTR [rsp+0x20],rax
 52d5106:	0f 85 84 fc ff ff    	jne    52d4d90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa736a0>
 52d510c:	e9 c8 00 00 00       	jmp    52d51d9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73257>
 52d5111:	66 66 66 66 66 66 2e 	data16 data16 data16 data16 data16 cs nop WORD PTR [rax+rax*1+0x0]
 52d5118:	0f 1f 84 00 00 00 00
 52d511f:	00
 52d5120:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 52d5125:	48 89 84 24 b0 00 00 	mov    QWORD PTR [rsp+0xb0],rax
 52d512c:	00
 52d512d:	0f 10 04 24          	movups xmm0,XMMWORD PTR [rsp]
 52d5131:	0f 29 84 24 a0 00 00 	movaps XMMWORD PTR [rsp+0xa0],xmm0
 52d5138:	00
 52d5139:	4c 8b 6c 24 40       	mov    r13,QWORD PTR [rsp+0x40]
 52d513e:	4a 8d 04 6d 00 00 00 	lea    rax,[r13*2+0x0]
 52d5145:	00
 52d5146:	48 85 c0             	test   rax,rax
 52d5149:	0f 84 5b fc ff ff    	je     52d4daa <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73686>
 52d514f:	e9 0c 01 00 00       	jmp    52d5260 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa731d0>
 52d5154:	48 8b 8c 24 f8 00 00 	mov    rcx,QWORD PTR [rsp+0xf8]
 52d515b:	00
 52d515c:	eb 1c                	jmp    52d517a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa732b6>
 52d515e:	48 8b 4c 24 28       	mov    rcx,QWORD PTR [rsp+0x28]
 52d5163:	e9 b3 00 00 00       	jmp    52d521b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73215>
 52d5168:	48 8b 8c 24 f8 00 00 	mov    rcx,QWORD PTR [rsp+0xf8]
 52d516f:	00
 52d5170:	48 bd 00 00 00 00 00 	movabs rbp,0x8000000000000000
 52d5177:	00 00 80
 52d517a:	48 89 2c 24          	mov    QWORD PTR [rsp],rbp
 52d517e:	48 89 44 24 08       	mov    QWORD PTR [rsp+0x8],rax
 52d5183:	48 89 4c 24 10       	mov    QWORD PTR [rsp+0x10],rcx
 52d5188:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 52d518d:	48 89 44 24 30       	mov    QWORD PTR [rsp+0x30],rax
 52d5192:	48 8b 04 24          	mov    rax,QWORD PTR [rsp]
 52d5196:	48 89 44 24 20       	mov    QWORD PTR [rsp+0x20],rax
 52d519b:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 52d51a0:	48 89 44 24 28       	mov    QWORD PTR [rsp+0x28],rax
 52d51a5:	4a 8d 04 6d 00 00 00 	lea    rax,[r13*2+0x0]
 52d51ac:	00
 52d51ad:	48 85 c0             	test   rax,rax
 52d51b0:	0f 84 46 ff ff ff    	je     52d50fc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73334>
 52d51b6:	48 8b bc 24 d0 00 00 	mov    rdi,QWORD PTR [rsp+0xd0]
 52d51bd:	00
 52d51be:	4c 89 ee             	mov    rsi,r13
 52d51c1:	31 d2                	xor    edx,edx
 52d51c3:	ff 15 d7 a2 20 01    	call   QWORD PTR [rip+0x120a2d7]        # 64df4a0 <__register_atfork@plt+0xed910>
 52d51c9:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 52d51ce:	48 39 44 24 20       	cmp    QWORD PTR [rsp+0x20],rax
 52d51d3:	0f 85 b7 fb ff ff    	jne    52d4d90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa736a0>
 52d51d9:	8b 84 24 90 00 00 00 	mov    eax,DWORD PTR [rsp+0x90]
 52d51e0:	83 f8 ff             	cmp    eax,0xffffffff
 52d51e3:	0f 84 2a 02 00 00    	je     52d5413 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa7301d>
 52d51e9:	ff c0                	inc    eax
 52d51eb:	89 84 24 90 00 00 00 	mov    DWORD PTR [rsp+0x90],eax
 52d51f2:	49 81 c6 e8 00 00 00 	add    r14,0xe8
 52d51f9:	4c 3b b4 24 00 01 00 	cmp    r14,QWORD PTR [rsp+0x100]
 52d5200:	00
 52d5201:	0f 85 cb fb ff ff    	jne    52d4dd2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa7365e>
 52d5207:	e9 03 01 00 00       	jmp    52d530f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73121>
 52d520c:	48 8b 4c 24 28       	mov    rcx,QWORD PTR [rsp+0x28]
 52d5211:	48 bd 00 00 00 00 00 	movabs rbp,0x8000000000000000
 52d5218:	00 00 80
 52d521b:	48 89 2c 24          	mov    QWORD PTR [rsp],rbp
 52d521f:	48 89 44 24 08       	mov    QWORD PTR [rsp+0x8],rax
 52d5224:	48 89 4c 24 10       	mov    QWORD PTR [rsp+0x10],rcx
 52d5229:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 52d522e:	48 89 84 24 b0 00 00 	mov    QWORD PTR [rsp+0xb0],rax
 52d5235:	00
 52d5236:	48 8b 04 24          	mov    rax,QWORD PTR [rsp]
 52d523a:	48 89 84 24 a0 00 00 	mov    QWORD PTR [rsp+0xa0],rax
 52d5241:	00
 52d5242:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 52d5247:	48 89 84 24 a8 00 00 	mov    QWORD PTR [rsp+0xa8],rax
 52d524e:	00
 52d524f:	4a 8d 04 6d 00 00 00 	lea    rax,[r13*2+0x0]
 52d5256:	00
 52d5257:	48 85 c0             	test   rax,rax
 52d525a:	0f 84 4a fb ff ff    	je     52d4daa <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73686>
 52d5260:	48 8b 7c 24 48       	mov    rdi,QWORD PTR [rsp+0x48]
 52d5265:	4c 89 ee             	mov    rsi,r13
 52d5268:	31 d2                	xor    edx,edx
 52d526a:	ff 15 30 a2 20 01    	call   QWORD PTR [rip+0x120a230]        # 64df4a0 <__register_atfork@plt+0xed910>
 52d5270:	e9 35 fb ff ff       	jmp    52d4daa <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73686>
 52d5275:	4c 8d 24 36          	lea    r12,[rsi+rsi*1]
 52d5279:	49 83 fc 09          	cmp    r12,0x9
 52d527d:	b8 08 00 00 00       	mov    eax,0x8
 52d5282:	4c 0f 42 e0          	cmovb  r12,rax
 52d5286:	48 8b 53 08          	mov    rdx,QWORD PTR [rbx+0x8]
 52d528a:	41 b8 01 00 00 00    	mov    r8d,0x1
 52d5290:	41 b9 01 00 00 00    	mov    r9d,0x1
 52d5296:	48 89 e7             	mov    rdi,rsp
 52d5299:	4c 89 e1             	mov    rcx,r12
 52d529c:	e8 af e3 68 00       	call   5963650 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4de0>
 52d52a1:	80 3c 24 00          	cmp    BYTE PTR [rsp],0x0
 52d52a5:	0f 85 f3 00 00 00    	jne    52d539e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73092>
 52d52ab:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 52d52b0:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 52d52b4:	4c 89 23             	mov    QWORD PTR [rbx],r12
 52d52b7:	48 8b 73 10          	mov    rsi,QWORD PTR [rbx+0x10]
 52d52bb:	49 39 f4             	cmp    r12,rsi
 52d52be:	0f 85 78 fb ff ff    	jne    52d4e3c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa735f4>
 52d52c4:	ba 01 00 00 00       	mov    edx,0x1
 52d52c9:	b9 01 00 00 00       	mov    ecx,0x1
 52d52ce:	41 b8 01 00 00 00    	mov    r8d,0x1
 52d52d4:	48 89 df             	mov    rdi,rbx
 52d52d7:	4c 89 e6             	mov    rsi,r12
 52d52da:	e8 31 e7 68 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 52d52df:	48 8b 73 10          	mov    rsi,QWORD PTR [rbx+0x10]
 52d52e3:	e9 54 fb ff ff       	jmp    52d4e3c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa735f4>
 52d52e8:	ba 01 00 00 00       	mov    edx,0x1
 52d52ed:	b9 01 00 00 00       	mov    ecx,0x1
 52d52f2:	41 b8 01 00 00 00    	mov    r8d,0x1
 52d52f8:	48 8d 7c 24 70       	lea    rdi,[rsp+0x70]
 52d52fd:	e8 0e e7 68 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 52d5302:	48 8b 84 24 80 00 00 	mov    rax,QWORD PTR [rsp+0x80]
 52d5309:	00
 52d530a:	e9 62 fc ff ff       	jmp    52d4f71 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa734bf>
 52d530f:	48 8b 44 24 70       	mov    rax,QWORD PTR [rsp+0x70]
 52d5314:	48 8b 4c 24 78       	mov    rcx,QWORD PTR [rsp+0x78]
 52d5319:	48 8b 94 24 80 00 00 	mov    rdx,QWORD PTR [rsp+0x80]
 52d5320:	00
 52d5321:	48 8b b4 24 88 00 00 	mov    rsi,QWORD PTR [rsp+0x88]
 52d5328:	00
 52d5329:	8b bc 24 90 00 00 00 	mov    edi,DWORD PTR [rsp+0x90]
 52d5330:	89 7c 24 60          	mov    DWORD PTR [rsp+0x60],edi
 52d5334:	8b bc 24 94 00 00 00 	mov    edi,DWORD PTR [rsp+0x94]
 52d533b:	89 7c 24 64          	mov    DWORD PTR [rsp+0x64],edi
 52d533f:	48 8b bc 24 98 00 00 	mov    rdi,QWORD PTR [rsp+0x98]
 52d5346:	00
 52d5347:	48 89 7c 24 68       	mov    QWORD PTR [rsp+0x68],rdi
 52d534c:	48 89 54 24 50       	mov    QWORD PTR [rsp+0x50],rdx
 52d5351:	48 89 74 24 58       	mov    QWORD PTR [rsp+0x58],rsi
 52d5356:	48 89 44 24 40       	mov    QWORD PTR [rsp+0x40],rax
 52d535b:	48 89 4c 24 48       	mov    QWORD PTR [rsp+0x48],rcx
 52d5360:	48 8d 74 24 40       	lea    rsi,[rsp+0x40]
 52d5365:	48 8b 9c 24 c0 00 00 	mov    rbx,QWORD PTR [rsp+0xc0]
 52d536c:	00
 52d536d:	48 89 df             	mov    rdi,rbx
 52d5370:	e8 1b 1b 03 00       	call   5306e90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa415a0>
 52d5375:	e9 84 00 00 00       	jmp    52d53fe <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73032>
 52d537a:	48 8b 4c 24 48       	mov    rcx,QWORD PTR [rsp+0x48]
 52d537f:	48 ba 00 00 00 00 00 	movabs rdx,0x8000000000000000
 52d5386:	00 00 80
 52d5389:	48 8b 9c 24 c0 00 00 	mov    rbx,QWORD PTR [rsp+0xc0]
 52d5390:	00
 52d5391:	48 89 13             	mov    QWORD PTR [rbx],rdx
 52d5394:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 52d5398:	48 89 4b 10          	mov    QWORD PTR [rbx+0x10],rcx
 52d539c:	eb 60                	jmp    52d53fe <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73032>
 52d539e:	48 c7 84 24 a8 00 00 	mov    QWORD PTR [rsp+0xa8],0x0
 52d53a5:	00 00 00 00 00
 52d53aa:	48 b8 03 00 00 00 26 	movabs rax,0x2600000003
 52d53b1:	00 00 00
 52d53b4:	48 89 84 24 b0 00 00 	mov    QWORD PTR [rsp+0xb0],rax
 52d53bb:	00
 52d53bc:	48 89 e8             	mov    rax,rbp
 52d53bf:	48 8b 8c 24 a8 00 00 	mov    rcx,QWORD PTR [rsp+0xa8]
 52d53c6:	00
 52d53c7:	48 8b 9c 24 c0 00 00 	mov    rbx,QWORD PTR [rsp+0xc0]
 52d53ce:	00
 52d53cf:	48 89 4b 08          	mov    QWORD PTR [rbx+0x8],rcx
 52d53d3:	48 8b 8c 24 b0 00 00 	mov    rcx,QWORD PTR [rsp+0xb0]
 52d53da:	00
 52d53db:	48 89 4b 10          	mov    QWORD PTR [rbx+0x10],rcx
 52d53df:	48 89 03             	mov    QWORD PTR [rbx],rax
 52d53e2:	48 8b 74 24 70       	mov    rsi,QWORD PTR [rsp+0x70]
 52d53e7:	48 39 ee             	cmp    rsi,rbp
 52d53ea:	74 12                	je     52d53fe <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73032>
 52d53ec:	48 85 f6             	test   rsi,rsi
 52d53ef:	74 0d                	je     52d53fe <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa73032>
 52d53f1:	48 8b 7c 24 78       	mov    rdi,QWORD PTR [rsp+0x78]
 52d53f6:	31 d2                	xor    edx,edx
 52d53f8:	ff 15 a2 a0 20 01    	call   QWORD PTR [rip+0x120a0a2]        # 64df4a0 <__register_atfork@plt+0xed910>
 52d53fe:	48 89 d8             	mov    rax,rbx
 52d5401:	48 81 c4 08 01 00 00 	add    rsp,0x108
 52d5408:	5b                   	pop    rbx
 52d5409:	41 5c                	pop    r12
 52d540b:	41 5d                	pop    r13
 52d540d:	41 5e                	pop    r14
 52d540f:	41 5f                	pop    r15
 52d5411:	5d                   	pop    rbp
 52d5412:	c3                   	ret
 52d5413:	48 8d 3d ae f2 1c 01 	lea    rdi,[rip+0x11cf2ae]        # 64a46c8 <__register_atfork@plt+0xb2b38>
 52d541a:	ff 15 00 a1 20 01    	call   QWORD PTR [rip+0x120a100]        # 64df520 <__register_atfork@plt+0xed990>
 52d5420:	0f 0b                	ud2
 52d5422:	bf 01 00 00 00       	mov    edi,0x1
 52d5427:	be 80 00 00 00       	mov    esi,0x80
 52d542c:	ff 15 66 a0 20 01    	call   QWORD PTR [rip+0x120a066]        # 64df498 <__register_atfork@plt+0xed908>
 52d5432:	eb 00                	jmp    52d5434 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa72ffc>
 52d5434:	48 89 c3             	mov    rbx,rax
 52d5437:	eb 41                	jmp    52d547a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa72fb6>
 52d5439:	48 89 c3             	mov    rbx,rax
 52d543c:	eb 0d                	jmp    52d544b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa72fe5>
 52d543e:	48 89 c3             	mov    rbx,rax
 52d5441:	eb 1f                	jmp    52d5462 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa72fce>
 52d5443:	48 89 c3             	mov    rbx,rax
 52d5446:	4c 8b 6c 24 40       	mov    r13,QWORD PTR [rsp+0x40]
 52d544b:	4d 85 ed             	test   r13,r13
 52d544e:	7e 2a                	jle    52d547a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa72fb6>
 52d5450:	48 8b 7c 24 48       	mov    rdi,QWORD PTR [rsp+0x48]
 52d5455:	eb 18                	jmp    52d546f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa72fc1>
 52d5457:	48 89 c3             	mov    rbx,rax
 52d545a:	4c 8b ac 24 c8 00 00 	mov    r13,QWORD PTR [rsp+0xc8]
 52d5461:	00
 52d5462:	4d 85 ed             	test   r13,r13
 52d5465:	7e 13                	jle    52d547a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa72fb6>
 52d5467:	48 8b bc 24 d0 00 00 	mov    rdi,QWORD PTR [rsp+0xd0]
 52d546e:	00
 52d546f:	4c 89 ee             	mov    rsi,r13
 52d5472:	31 d2                	xor    edx,edx
 52d5474:	ff 15 26 a0 20 01    	call   QWORD PTR [rip+0x120a026]        # 64df4a0 <__register_atfork@plt+0xed910>
 52d547a:	48 8b 74 24 70       	mov    rsi,QWORD PTR [rsp+0x70]
 52d547f:	48 85 f6             	test   rsi,rsi
 52d5482:	7e 0d                	jle    52d5491 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa72f9f>
 52d5484:	48 8b 7c 24 78       	mov    rdi,QWORD PTR [rsp+0x78]
 52d5489:	31 d2                	xor    edx,edx
 52d548b:	ff 15 0f a0 20 01    	call   QWORD PTR [rip+0x120a00f]        # 64df4a0 <__register_atfork@plt+0xed910>
 52d5491:	48 89 df             	mov    rdi,rbx
 52d5494:	e8 b7 b5 11 01       	call   63f0a50 <_Unwind_Resume@plt>
