
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000004e0dbf0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3a840>:
 4e0dbf0:	41 57                	push   r15
 4e0dbf2:	41 56                	push   r14
 4e0dbf4:	53                   	push   rbx
 4e0dbf5:	48 89 cb             	mov    rbx,rcx
 4e0dbf8:	49 89 f6             	mov    r14,rsi
 4e0dbfb:	80 7e 0b 00          	cmp    BYTE PTR [rsi+0xb],0x0
 4e0dbff:	74 1f                	je     4e0dc20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3a810>
 4e0dc01:	48 89 d0             	mov    rax,rdx
 4e0dc04:	ba 01 00 00 00       	mov    edx,0x1
 4e0dc09:	49 89 ff             	mov    r15,rdi
 4e0dc0c:	4c 89 f7             	mov    rdi,r14
 4e0dc0f:	48 89 c6             	mov    rsi,rax
 4e0dc12:	e8 49 1c 9c 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 4e0dc17:	4c 89 ff             	mov    rdi,r15
 4e0dc1a:	48 83 f8 02          	cmp    rax,0x2
 4e0dc1e:	75 10                	jne    4e0dc30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3a800>
 4e0dc20:	48 89 de             	mov    rsi,rbx
 4e0dc23:	4c 89 f2             	mov    rdx,r14
 4e0dc26:	5b                   	pop    rbx
 4e0dc27:	41 5e                	pop    r14
 4e0dc29:	41 5f                	pop    r15
 4e0dc2b:	e9 00 6e 37 00       	jmp    5184a30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc3a00>
 4e0dc30:	48 b9 00 00 00 00 00 	movabs rcx,0x8000000000000000
 4e0dc37:	00 00 80
 4e0dc3a:	48 89 0f             	mov    QWORD PTR [rdi],rcx
 4e0dc3d:	48 89 47 08          	mov    QWORD PTR [rdi+0x8],rax
 4e0dc41:	48 89 57 10          	mov    QWORD PTR [rdi+0x10],rdx
 4e0dc45:	5b                   	pop    rbx
 4e0dc46:	41 5e                	pop    r14
 4e0dc48:	41 5f                	pop    r15
 4e0dc4a:	c3                   	ret
