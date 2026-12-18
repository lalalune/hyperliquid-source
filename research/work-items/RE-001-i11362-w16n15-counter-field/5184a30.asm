
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000005184a30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc3a00>:
 5184a30:	55                   	push   rbp
 5184a31:	41 57                	push   r15
 5184a33:	41 56                	push   r14
 5184a35:	41 55                	push   r13
 5184a37:	41 54                	push   r12
 5184a39:	53                   	push   rbx
 5184a3a:	48 83 ec 38          	sub    rsp,0x38
 5184a3e:	49 89 d6             	mov    r14,rdx
 5184a41:	49 89 f7             	mov    r15,rsi
 5184a44:	48 89 fb             	mov    rbx,rdi
 5184a47:	49 bd 00 00 00 00 00 	movabs r13,0x8000000000000000
 5184a4e:	00 00 80
 5184a51:	4c 8b 26             	mov    r12,QWORD PTR [rsi]
 5184a54:	b8 1a 40 f6 00       	mov    eax,0xf6401a
 5184a59:	33 46 08             	xor    eax,DWORD PTR [rsi+0x8]
 5184a5c:	0b 46 0c             	or     eax,DWORD PTR [rsi+0xc]
 5184a5f:	0f 94 44 24 0f       	sete   BYTE PTR [rsp+0xf]
 5184a64:	8b 6e 10             	mov    ebp,DWORD PTR [rsi+0x10]
 5184a67:	31 d2                	xor    edx,edx
 5184a69:	09 e8                	or     eax,ebp
 5184a6b:	0f 95 c2             	setne  dl
 5184a6e:	49 83 fc 01          	cmp    r12,0x1
 5184a72:	83 da ff             	sbb    edx,0xffffffff
 5184a75:	41 80 7e 0b 00       	cmp    BYTE PTR [r14+0xb],0x0
 5184a7a:	74 2d                	je     5184aa9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc3987>
 5184a7c:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 5184a81:	4c 89 f6             	mov    rsi,r14
 5184a84:	e8 77 96 64 00       	call   57ce100 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x57a330>
 5184a89:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 5184a8e:	48 83 f8 02          	cmp    rax,0x2
 5184a92:	74 2d                	je     5184ac1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc396f>
 5184a94:	48 8b 4c 24 18       	mov    rcx,QWORD PTR [rsp+0x18]
 5184a99:	4c 89 2b             	mov    QWORD PTR [rbx],r13
 5184a9c:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 5184aa0:	48 89 4b 10          	mov    QWORD PTR [rbx+0x10],rcx
 5184aa4:	e9 fd 00 00 00       	jmp    5184ba6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc388a>
 5184aa9:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 5184aae:	4c 89 f6             	mov    rsi,r14
 5184ab1:	e8 ea a0 64 00       	call   57ceba0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x579890>
 5184ab6:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 5184abb:	48 83 f8 02          	cmp    rax,0x2
 5184abf:	75 d3                	jne    5184a94 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc399c>
 5184ac1:	4d 85 e4             	test   r12,r12
 5184ac4:	74 40                	je     5184b06 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc392a>
 5184ac6:	41 80 7e 0b 01       	cmp    BYTE PTR [r14+0xb],0x1
 5184acb:	75 1e                	jne    5184aeb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc3945>
 5184acd:	48 8d 35 6b 9a 79 fb 	lea    rsi,[rip+0xfffffffffb799a6b]        # 91e53f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5429ef1>
 5184ad4:	ba 01 00 00 00       	mov    edx,0x1
 5184ad9:	4c 89 f7             	mov    rdi,r14
 5184adc:	e8 7f ad 64 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 5184ae1:	48 83 f8 02          	cmp    rax,0x2
 5184ae5:	0f 85 85 00 00 00    	jne    5184b70 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc38c0>
 5184aeb:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 5184af0:	4c 89 f6             	mov    rsi,r14
 5184af3:	4c 89 e2             	mov    rdx,r12
 5184af6:	e8 b5 b5 64 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 5184afb:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 5184b00:	48 83 f8 02          	cmp    rax,0x2
 5184b04:	75 65                	jne    5184b6b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc38c5>
 5184b06:	85 ed                	test   ebp,ebp
 5184b08:	0f 94 c0             	sete   al
 5184b0b:	84 44 24 0f          	test   BYTE PTR [rsp+0xf],al
 5184b0f:	75 51                	jne    5184b62 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc38ce>
 5184b11:	41 80 7e 0b 01       	cmp    BYTE PTR [r14+0xb],0x1
 5184b16:	75 1a                	jne    5184b32 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc38fe>
 5184b18:	48 8d 35 49 9a 79 fb 	lea    rsi,[rip+0xfffffffffb799a49]        # 91e568 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5429ec8>
 5184b1f:	ba 01 00 00 00       	mov    edx,0x1
 5184b24:	4c 89 f7             	mov    rdi,r14
 5184b27:	e8 34 ad 64 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 5184b2c:	48 83 f8 02          	cmp    rax,0x2
 5184b30:	75 4b                	jne    5184b7d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc38b3>
 5184b32:	49 83 c7 08          	add    r15,0x8
 5184b36:	4c 89 7c 24 28       	mov    QWORD PTR [rsp+0x28],r15
 5184b3b:	48 8d 44 24 28       	lea    rax,[rsp+0x28]
 5184b40:	48 89 44 24 30       	mov    QWORD PTR [rsp+0x30],rax
 5184b45:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 5184b4a:	48 8d 54 24 30       	lea    rdx,[rsp+0x30]
 5184b4f:	4c 89 f6             	mov    rsi,r14
 5184b52:	e8 b9 29 18 00       	call   5307510 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa40f20>
 5184b57:	49 8d 45 04          	lea    rax,[r13+0x4]
 5184b5b:	48 39 44 24 10       	cmp    QWORD PTR [rsp+0x10],rax
 5184b60:	75 2a                	jne    5184b8c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc38a4>
 5184b62:	49 83 c5 04          	add    r13,0x4
 5184b66:	4c 89 2b             	mov    QWORD PTR [rbx],r13
 5184b69:	eb 3b                	jmp    5184ba6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc388a>
 5184b6b:	48 8b 54 24 18       	mov    rdx,QWORD PTR [rsp+0x18]
 5184b70:	4c 89 2b             	mov    QWORD PTR [rbx],r13
 5184b73:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 5184b77:	48 89 53 10          	mov    QWORD PTR [rbx+0x10],rdx
 5184b7b:	eb 29                	jmp    5184ba6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc388a>
 5184b7d:	4c 89 6c 24 10       	mov    QWORD PTR [rsp+0x10],r13
 5184b82:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
 5184b87:	48 89 54 24 20       	mov    QWORD PTR [rsp+0x20],rdx
 5184b8c:	48 8b 44 24 20       	mov    rax,QWORD PTR [rsp+0x20]
 5184b91:	48 89 43 10          	mov    QWORD PTR [rbx+0x10],rax
 5184b95:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 5184b9a:	48 89 03             	mov    QWORD PTR [rbx],rax
 5184b9d:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 5184ba2:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 5184ba6:	48 89 d8             	mov    rax,rbx
 5184ba9:	48 83 c4 38          	add    rsp,0x38
 5184bad:	5b                   	pop    rbx
 5184bae:	41 5c                	pop    r12
 5184bb0:	41 5d                	pop    r13
 5184bb2:	41 5e                	pop    r14
 5184bb4:	41 5f                	pop    r15
 5184bb6:	5d                   	pop    rbp
 5184bb7:	c3                   	ret
