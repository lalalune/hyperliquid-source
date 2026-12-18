
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000025da9d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x376da60>:
 25da9d0:	55                   	push   rbp
 25da9d1:	53                   	push   rbx
 25da9d2:	50                   	push   rax
 25da9d3:	48 89 f3             	mov    rbx,rsi
 25da9d6:	48 8b 76 10          	mov    rsi,QWORD PTR [rsi+0x10]
 25da9da:	48 39 33             	cmp    QWORD PTR [rbx],rsi
 25da9dd:	0f 84 84 00 00 00    	je     25daa67 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x376d9c9>
 25da9e3:	48 8b 43 08          	mov    rax,QWORD PTR [rbx+0x8]
 25da9e7:	c6 04 30 22          	mov    BYTE PTR [rax+rsi*1],0x22
 25da9eb:	48 ff c6             	inc    rsi
 25da9ee:	48 89 73 10          	mov    QWORD PTR [rbx+0x10],rsi
 25da9f2:	40 0f b6 c7          	movzx  eax,dil
 25da9f6:	48 8d 0d 4f 56 01 fe 	lea    rcx,[rip+0xfffffffffe01564f]        # 5f004c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x57583e4>
 25da9fd:	48 63 04 81          	movsxd rax,DWORD PTR [rcx+rax*4]
 25daa01:	48 01 c8             	add    rax,rcx
 25daa04:	ff e0                	jmp    rax
 25daa06:	48 8d 35 51 6a 01 fe 	lea    rsi,[rip+0xfffffffffe016a51]        # 5f145e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5756fd2>
 25daa0d:	eb 2c                	jmp    25daa3b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x376d9f5>
 25daa0f:	48 8d 35 5f 6a 01 fe 	lea    rsi,[rip+0xfffffffffe016a5f]        # 5f1475 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5756fbb>
 25daa16:	ba 11 00 00 00       	mov    edx,0x11
 25daa1b:	eb 23                	jmp    25daa40 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x376d9f0>
 25daa1d:	48 8d 35 40 6a 01 fe 	lea    rsi,[rip+0xfffffffffe016a40]        # 5f1464 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5756fcc>
 25daa24:	eb 15                	jmp    25daa3b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x376d9f5>
 25daa26:	48 8d 35 3a 6a 01 fe 	lea    rsi,[rip+0xfffffffffe016a3a]        # 5f1467 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5756fc9>
 25daa2d:	ba 0e 00 00 00       	mov    edx,0xe
 25daa32:	eb 0c                	jmp    25daa40 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x376d9f0>
 25daa34:	48 8d 35 26 6a 01 fe 	lea    rsi,[rip+0xfffffffffe016a26]        # 5f1461 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5756fcf>
 25daa3b:	ba 03 00 00 00       	mov    edx,0x3
 25daa40:	48 89 df             	mov    rdi,rbx
 25daa43:	e8 e8 48 fe ff       	call   25bf330 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3789100>
 25daa48:	48 8b 73 10          	mov    rsi,QWORD PTR [rbx+0x10]
 25daa4c:	48 39 33             	cmp    QWORD PTR [rbx],rsi
 25daa4f:	74 3b                	je     25daa8c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x376d9a4>
 25daa51:	48 8b 43 08          	mov    rax,QWORD PTR [rbx+0x8]
 25daa55:	c6 04 30 22          	mov    BYTE PTR [rax+rsi*1],0x22
 25daa59:	48 ff c6             	inc    rsi
 25daa5c:	48 89 73 10          	mov    QWORD PTR [rbx+0x10],rsi
 25daa60:	48 83 c4 08          	add    rsp,0x8
 25daa64:	5b                   	pop    rbx
 25daa65:	5d                   	pop    rbp
 25daa66:	c3                   	ret
 25daa67:	ba 01 00 00 00       	mov    edx,0x1
 25daa6c:	b9 01 00 00 00       	mov    ecx,0x1
 25daa71:	41 b8 01 00 00 00    	mov    r8d,0x1
 25daa77:	89 fd                	mov    ebp,edi
 25daa79:	48 89 df             	mov    rdi,rbx
 25daa7c:	e8 cf 35 d4 ff       	call   231e050 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3a2a3e0>
 25daa81:	89 ef                	mov    edi,ebp
 25daa83:	48 8b 73 10          	mov    rsi,QWORD PTR [rbx+0x10]
 25daa87:	e9 57 ff ff ff       	jmp    25da9e3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x376da4d>
 25daa8c:	ba 01 00 00 00       	mov    edx,0x1
 25daa91:	b9 01 00 00 00       	mov    ecx,0x1
 25daa96:	41 b8 01 00 00 00    	mov    r8d,0x1
 25daa9c:	48 89 df             	mov    rdi,rbx
 25daa9f:	e8 ac 35 d4 ff       	call   231e050 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3a2a3e0>
 25daaa4:	48 8b 73 10          	mov    rsi,QWORD PTR [rbx+0x10]
 25daaa8:	eb a7                	jmp    25daa51 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x376d9df>
