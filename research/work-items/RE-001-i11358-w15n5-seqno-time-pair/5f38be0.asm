
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000005f38be0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f07b0>:
 5f38be0:	f3 0f 1e fa          	endbr64
 5f38be4:	41 55                	push   r13
 5f38be6:	41 54                	push   r12
 5f38be8:	49 89 fc             	mov    r12,rdi
 5f38beb:	55                   	push   rbp
 5f38bec:	48 89 f5             	mov    rbp,rsi
 5f38bef:	53                   	push   rbx
 5f38bf0:	48 89 d3             	mov    rbx,rdx
 5f38bf3:	48 83 ec 38          	sub    rsp,0x38
 5f38bf7:	48 8b 3a             	mov    rdi,QWORD PTR [rdx]
 5f38bfa:	4c 8b 6a 08          	mov    r13,QWORD PTR [rdx+0x8]
 5f38bfe:	48 89 f2             	mov    rdx,rsi
 5f38c01:	64 48 8b 04 25 28 00 	mov    rax,QWORD PTR fs:0x28
 5f38c08:	00 00
 5f38c0a:	48 89 44 24 28       	mov    QWORD PTR [rsp+0x28],rax
 5f38c0f:	31 c0                	xor    eax,eax
 5f38c11:	49 01 fd             	add    r13,rdi
 5f38c14:	4c 89 ee             	mov    rsi,r13
 5f38c17:	e8 24 49 28 00       	call   61bd540 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x475110>
 5f38c1c:	48 85 c0             	test   rax,rax
 5f38c1f:	0f 84 b3 00 00 00    	je     5f38cd8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f08a8>
 5f38c25:	48 89 c7             	mov    rdi,rax
 5f38c28:	48 89 03             	mov    QWORD PTR [rbx],rax
 5f38c2b:	4c 89 e8             	mov    rax,r13
 5f38c2e:	48 8d 55 08          	lea    rdx,[rbp+0x8]
 5f38c32:	48 29 f8             	sub    rax,rdi
 5f38c35:	4c 89 ee             	mov    rsi,r13
 5f38c38:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 5f38c3c:	e8 ff 48 28 00       	call   61bd540 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x475110>
 5f38c41:	48 85 c0             	test   rax,rax
 5f38c44:	74 4a                	je     5f38c90 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f0860>
 5f38c46:	48 89 03             	mov    QWORD PTR [rbx],rax
 5f38c49:	49 29 c5             	sub    r13,rax
 5f38c4c:	31 c0                	xor    eax,eax
 5f38c4e:	4c 89 6b 08          	mov    QWORD PTR [rbx+0x8],r13
 5f38c52:	41 c7 04 24 00 00 00 	mov    DWORD PTR [r12],0x0
 5f38c59:	00
 5f38c5a:	66 41 89 44 24 04    	mov    WORD PTR [r12+0x4],ax
 5f38c60:	49 c7 44 24 08 00 00 	mov    QWORD PTR [r12+0x8],0x0
 5f38c67:	00 00
 5f38c69:	48 8b 44 24 28       	mov    rax,QWORD PTR [rsp+0x28]
 5f38c6e:	64 48 2b 04 25 28 00 	sub    rax,QWORD PTR fs:0x28
 5f38c75:	00 00
 5f38c77:	0f 85 86 00 00 00    	jne    5f38d03 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f08d3>
 5f38c7d:	48 83 c4 38          	add    rsp,0x38
 5f38c81:	4c 89 e0             	mov    rax,r12
 5f38c84:	5b                   	pop    rbx
 5f38c85:	5d                   	pop    rbp
 5f38c86:	41 5c                	pop    r12
 5f38c88:	41 5d                	pop    r13
 5f38c8a:	c3                   	ret
 5f38c8b:	0f 1f 44 00 00       	nop    DWORD PTR [rax+rax*1+0x0]
 5f38c90:	48 c7 44 24 18 00 00 	mov    QWORD PTR [rsp+0x18],0x0
 5f38c97:	00 00
 5f38c99:	48 8d 05 5d ea 4f fa 	lea    rax,[rip+0xfffffffffa4fea5d]        # 4376fd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5910d33>
 5f38ca0:	48 89 44 24 10       	mov    QWORD PTR [rsp+0x10],rax
 5f38ca5:	48 8d 05 86 26 51 fa 	lea    rax,[rip+0xfffffffffa512686]        # 44b332 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58fd0fe>
 5f38cac:	48 89 04 24          	mov    QWORD PTR [rsp],rax
 5f38cb0:	48 c7 44 24 08 0c 00 	mov    QWORD PTR [rsp+0x8],0xc
 5f38cb7:	00 00
 5f38cb9:	48 89 e1             	mov    rcx,rsp
 5f38cbc:	45 31 c9             	xor    r9d,r9d
 5f38cbf:	4c 8d 44 24 10       	lea    r8,[rsp+0x10]
 5f38cc4:	31 d2                	xor    edx,edx
 5f38cc6:	be 02 00 00 00       	mov    esi,0x2
 5f38ccb:	4c 89 e7             	mov    rdi,r12
 5f38cce:	e8 9d 69 29 00       	call   61cf670 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x487240>
 5f38cd3:	eb 94                	jmp    5f38c69 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f0839>
 5f38cd5:	0f 1f 00             	nop    DWORD PTR [rax]
 5f38cd8:	48 c7 44 24 18 00 00 	mov    QWORD PTR [rsp+0x18],0x0
 5f38cdf:	00 00
 5f38ce1:	48 8d 05 15 ea 4f fa 	lea    rax,[rip+0xfffffffffa4fea15]        # 4376fd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5910d33>
 5f38ce8:	48 89 44 24 10       	mov    QWORD PTR [rsp+0x10],rax
 5f38ced:	48 8d 05 88 8d 50 fa 	lea    rax,[rip+0xfffffffffa508d88]        # 441a7c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x59069b4>
 5f38cf4:	48 89 04 24          	mov    QWORD PTR [rsp],rax
 5f38cf8:	48 c7 44 24 08 17 00 	mov    QWORD PTR [rsp+0x8],0x17
 5f38cff:	00 00
 5f38d01:	eb b6                	jmp    5f38cb9 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x1f0889>
 5f38d03:	e8 68 80 4b 00       	call   63f0d70 <__stack_chk_fail@plt>
