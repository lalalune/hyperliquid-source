
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000003d68b90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fdf8a0>:
 3d68b90:	55                   	push   rbp
 3d68b91:	41 57                	push   r15
 3d68b93:	41 56                	push   r14
 3d68b95:	41 55                	push   r13
 3d68b97:	41 54                	push   r12
 3d68b99:	53                   	push   rbx
 3d68b9a:	48 83 ec 68          	sub    rsp,0x68
 3d68b9e:	49 89 f7             	mov    r15,rsi
 3d68ba1:	48 8b 6f 10          	mov    rbp,QWORD PTR [rdi+0x10]
 3d68ba5:	48 89 ee             	mov    rsi,rbp
 3d68ba8:	48 c1 e6 04          	shl    rsi,0x4
 3d68bac:	48 89 e8             	mov    rax,rbp
 3d68baf:	48 c1 e8 3c          	shr    rax,0x3c
 3d68bb3:	0f 95 c0             	setne  al
 3d68bb6:	48 b9 f8 ff ff ff ff 	movabs rcx,0x7ffffffffffffff8
 3d68bbd:	ff ff 7f
 3d68bc0:	48 39 ce             	cmp    rsi,rcx
 3d68bc3:	0f 97 c1             	seta   cl
 3d68bc6:	08 c1                	or     cl,al
 3d68bc8:	74 08                	je     3d68bd2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fdf85e>
 3d68bca:	31 ff                	xor    edi,edi
 3d68bcc:	ff 15 c6 68 77 02    	call   QWORD PTR [rip+0x27768c6]        # 64df498 <__register_atfork@plt+0xed908>
 3d68bd2:	48 85 f6             	test   rsi,rsi
 3d68bd5:	74 20                	je     3d68bf7 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fdf839>
 3d68bd7:	48 89 fb             	mov    rbx,rdi
 3d68bda:	49 89 f6             	mov    r14,rsi
 3d68bdd:	48 89 f7             	mov    rdi,rsi
 3d68be0:	ff 15 9a 68 77 02    	call   QWORD PTR [rip+0x277689a]        # 64df480 <__register_atfork@plt+0xed8f0>
 3d68be6:	48 85 c0             	test   rax,rax
 3d68be9:	0f 84 1b 01 00 00    	je     3d68d0a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fdf726>
 3d68bef:	48 89 e9             	mov    rcx,rbp
 3d68bf2:	48 89 df             	mov    rdi,rbx
 3d68bf5:	eb 07                	jmp    3d68bfe <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fdf832>
 3d68bf7:	b8 08 00 00 00       	mov    eax,0x8
 3d68bfc:	31 c9                	xor    ecx,ecx
 3d68bfe:	48 89 4c 24 08       	mov    QWORD PTR [rsp+0x8],rcx
 3d68c03:	48 89 44 24 10       	mov    QWORD PTR [rsp+0x10],rax
 3d68c08:	48 c7 44 24 18 00 00 	mov    QWORD PTR [rsp+0x18],0x0
 3d68c0f:	00 00
 3d68c11:	48 85 ed             	test   rbp,rbp
 3d68c14:	74 7e                	je     3d68c94 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fdf79c>
 3d68c16:	4c 89 7c 24 28       	mov    QWORD PTR [rsp+0x28],r15
 3d68c1b:	4c 8b 6f 08          	mov    r13,QWORD PTR [rdi+0x8]
 3d68c1f:	48 89 6c 24 20       	mov    QWORD PTR [rsp+0x20],rbp
 3d68c24:	48 8d 2c ad 00 00 00 	lea    rbp,[rbp*4+0x0]
 3d68c2b:	00
 3d68c2c:	45 31 e4             	xor    r12d,r12d
 3d68c2f:	48 8b 1d 0a c1 77 02 	mov    rbx,QWORD PTR [rip+0x277c10a]        # 64e4d40 <__register_atfork@plt+0xf31b0>
 3d68c36:	4c 8d 3d db 15 71 02 	lea    r15,[rip+0x27115db]        # 647a218 <__register_atfork@plt+0x88688>
 3d68c3d:	45 31 f6             	xor    r14d,r14d
 3d68c40:	eb 31                	jmp    3d68c73 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fdf7bd>
 3d68c42:	66 66 66 66 66 2e 0f 	data16 data16 data16 data16 cs nop WORD PTR [rax+rax*1+0x0]
 3d68c49:	1f 84 00 00 00 00 00
 3d68c50:	4b 8d 04 2e          	lea    rax,[r14+r13*1]
 3d68c54:	48 8b 4c 24 10       	mov    rcx,QWORD PTR [rsp+0x10]
 3d68c59:	4a 89 04 b1          	mov    QWORD PTR [rcx+r14*4],rax
 3d68c5d:	4e 89 7c b1 08       	mov    QWORD PTR [rcx+r14*4+0x8],r15
 3d68c62:	49 ff c4             	inc    r12
 3d68c65:	4c 89 64 24 18       	mov    QWORD PTR [rsp+0x18],r12
 3d68c6a:	49 83 c6 04          	add    r14,0x4
 3d68c6e:	4c 39 f5             	cmp    rbp,r14
 3d68c71:	74 10                	je     3d68c83 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fdf7ad>
 3d68c73:	4c 3b 64 24 08       	cmp    r12,QWORD PTR [rsp+0x8]
 3d68c78:	75 d6                	jne    3d68c50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fdf7e0>
 3d68c7a:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 3d68c7f:	ff d3                	call   rbx
 3d68c81:	eb cd                	jmp    3d68c50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fdf7e0>
 3d68c83:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 3d68c88:	4c 8b 7c 24 28       	mov    r15,QWORD PTR [rsp+0x28]
 3d68c8d:	48 8b 6c 24 20       	mov    rbp,QWORD PTR [rsp+0x20]
 3d68c92:	eb 03                	jmp    3d68c97 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fdf799>
 3d68c94:	45 31 e4             	xor    r12d,r12d
 3d68c97:	48 89 6c 24 30       	mov    QWORD PTR [rsp+0x30],rbp
 3d68c9c:	48 8d 4c 24 30       	lea    rcx,[rsp+0x30]
 3d68ca1:	48 89 4c 24 38       	mov    QWORD PTR [rsp+0x38],rcx
 3d68ca6:	48 8d 0d 73 12 71 02 	lea    rcx,[rip+0x2711273]        # 6479f20 <__register_atfork@plt+0x88390>
 3d68cad:	48 89 4c 24 40       	mov    QWORD PTR [rsp+0x40],rcx
 3d68cb2:	48 89 44 24 48       	mov    QWORD PTR [rsp+0x48],rax
 3d68cb7:	4c 89 64 24 50       	mov    QWORD PTR [rsp+0x50],r12
 3d68cbc:	48 8d 44 24 38       	lea    rax,[rsp+0x38]
 3d68cc1:	48 89 44 24 58       	mov    QWORD PTR [rsp+0x58],rax
 3d68cc6:	48 c7 44 24 60 01 00 	mov    QWORD PTR [rsp+0x60],0x1
 3d68ccd:	00 00
 3d68ccf:	48 8d 74 24 48       	lea    rsi,[rsp+0x48]
 3d68cd4:	4c 89 ff             	mov    rdi,r15
 3d68cd7:	e8 a4 55 44 00       	call   41ae280 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1b9a1b0>
 3d68cdc:	48 8b 74 24 08       	mov    rsi,QWORD PTR [rsp+0x8]
 3d68ce1:	48 85 f6             	test   rsi,rsi
 3d68ce4:	74 15                	je     3d68cfb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fdf735>
 3d68ce6:	48 8b 7c 24 10       	mov    rdi,QWORD PTR [rsp+0x10]
 3d68ceb:	48 c1 e6 04          	shl    rsi,0x4
 3d68cef:	31 d2                	xor    edx,edx
 3d68cf1:	89 c3                	mov    ebx,eax
 3d68cf3:	ff 15 a7 67 77 02    	call   QWORD PTR [rip+0x27767a7]        # 64df4a0 <__register_atfork@plt+0xed910>
 3d68cf9:	89 d8                	mov    eax,ebx
 3d68cfb:	48 83 c4 68          	add    rsp,0x68
 3d68cff:	5b                   	pop    rbx
 3d68d00:	41 5c                	pop    r12
 3d68d02:	41 5d                	pop    r13
 3d68d04:	41 5e                	pop    r14
 3d68d06:	41 5f                	pop    r15
 3d68d08:	5d                   	pop    rbp
 3d68d09:	c3                   	ret
 3d68d0a:	bf 08 00 00 00       	mov    edi,0x8
 3d68d0f:	4c 89 f6             	mov    rsi,r14
 3d68d12:	ff 15 80 67 77 02    	call   QWORD PTR [rip+0x2776780]        # 64df498 <__register_atfork@plt+0xed908>
 3d68d18:	eb 00                	jmp    3d68d1a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fdf716>
 3d68d1a:	48 89 c3             	mov    rbx,rax
 3d68d1d:	48 8b 74 24 08       	mov    rsi,QWORD PTR [rsp+0x8]
 3d68d22:	48 85 f6             	test   rsi,rsi
 3d68d25:	74 11                	je     3d68d38 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fdf6f8>
 3d68d27:	48 8b 7c 24 10       	mov    rdi,QWORD PTR [rsp+0x10]
 3d68d2c:	48 c1 e6 04          	shl    rsi,0x4
 3d68d30:	31 d2                	xor    edx,edx
 3d68d32:	ff 15 68 67 77 02    	call   QWORD PTR [rip+0x2776768]        # 64df4a0 <__register_atfork@plt+0xed910>
 3d68d38:	48 89 df             	mov    rdi,rbx
 3d68d3b:	e8 10 7d 68 02       	call   63f0a50 <_Unwind_Resume@plt>
