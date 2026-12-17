
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000004e0eeb0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf39580>:
 4e0eeb0:	80 7e 1b 01          	cmp    BYTE PTR [rsi+0x1b],0x1
 4e0eeb4:	0f 85 76 ce 49 00    	jne    52abd30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa9c700>
 4e0eeba:	41 57                	push   r15
 4e0eebc:	41 56                	push   r14
 4e0eebe:	53                   	push   rbx
 4e0eebf:	48 8b 0e             	mov    rcx,QWORD PTR [rsi]
 4e0eec2:	48 8b 46 10          	mov    rax,QWORD PTR [rsi+0x10]
 4e0eec6:	48 39 c1             	cmp    rcx,rax
 4e0eec9:	74 33                	je     4e0eefe <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf39532>
 4e0eecb:	4c 8b 46 08          	mov    r8,QWORD PTR [rsi+0x8]
 4e0eecf:	41 c6 04 00 a4       	mov    BYTE PTR [r8+rax*1],0xa4
 4e0eed4:	48 ff c0             	inc    rax
 4e0eed7:	48 89 46 10          	mov    QWORD PTR [rsi+0x10],rax
 4e0eedb:	48 29 c1             	sub    rcx,rax
 4e0eede:	48 83 f9 03          	cmp    rcx,0x3
 4e0eee2:	76 50                	jbe    4e0ef34 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf394fc>
 4e0eee4:	41 c7 04 00 64 61 74 	mov    DWORD PTR [r8+rax*1],0x61746164
 4e0eeeb:	61 
 4e0eeec:	48 83 c0 04          	add    rax,0x4
 4e0eef0:	48 89 46 10          	mov    QWORD PTR [rsi+0x10],rax
 4e0eef4:	5b                   	pop    rbx
 4e0eef5:	41 5e                	pop    r14
 4e0eef7:	41 5f                	pop    r15
 4e0eef9:	e9 32 ce 49 00       	jmp    52abd30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xa9c700>
 4e0eefe:	48 89 d3             	mov    rbx,rdx
 4e0ef01:	ba 01 00 00 00       	mov    edx,0x1
 4e0ef06:	b9 01 00 00 00       	mov    ecx,0x1
 4e0ef0b:	41 b8 01 00 00 00    	mov    r8d,0x1
 4e0ef11:	49 89 fe             	mov    r14,rdi
 4e0ef14:	48 89 f7             	mov    rdi,rsi
 4e0ef17:	49 89 f7             	mov    r15,rsi
 4e0ef1a:	48 89 c6             	mov    rsi,rax
 4e0ef1d:	e8 ee 4a b5 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4e0ef22:	4c 89 f7             	mov    rdi,r14
 4e0ef25:	4c 89 fe             	mov    rsi,r15
 4e0ef28:	48 89 da             	mov    rdx,rbx
 4e0ef2b:	49 8b 0f             	mov    rcx,QWORD PTR [r15]
 4e0ef2e:	49 8b 47 10          	mov    rax,QWORD PTR [r15+0x10]
 4e0ef32:	eb 97                	jmp    4e0eecb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf39565>
 4e0ef34:	48 89 d3             	mov    rbx,rdx
 4e0ef37:	ba 04 00 00 00       	mov    edx,0x4
 4e0ef3c:	b9 01 00 00 00       	mov    ecx,0x1
 4e0ef41:	41 b8 01 00 00 00    	mov    r8d,0x1
 4e0ef47:	49 89 fe             	mov    r14,rdi
 4e0ef4a:	48 89 f7             	mov    rdi,rsi
 4e0ef4d:	49 89 f7             	mov    r15,rsi
 4e0ef50:	48 89 c6             	mov    rsi,rax
 4e0ef53:	e8 b8 4a b5 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4e0ef58:	4c 89 f7             	mov    rdi,r14
 4e0ef5b:	4c 89 fe             	mov    rsi,r15
 4e0ef5e:	48 89 da             	mov    rdx,rbx
 4e0ef61:	4d 8b 47 08          	mov    r8,QWORD PTR [r15+0x8]
 4e0ef65:	49 8b 47 10          	mov    rax,QWORD PTR [r15+0x10]
 4e0ef69:	e9 76 ff ff ff       	jmp    4e0eee4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3954c>
