
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000061bd540 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x475110>:
 61bd540:	f3 0f 1e fa          	endbr64
 61bd544:	48 89 f8             	mov    rax,rdi
 61bd547:	48 39 f7             	cmp    rdi,rsi
 61bd54a:	73 3c                	jae    61bd588 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x475158>
 61bd54c:	31 c9                	xor    ecx,ecx
 61bd54e:	45 31 c0             	xor    r8d,r8d
 61bd551:	eb 1b                	jmp    61bd56e <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x47513e>
 61bd553:	0f 1f 44 00 00       	nop    DWORD PTR [rax+rax*1+0x0]
 61bd558:	83 e7 7f             	and    edi,0x7f
 61bd55b:	48 d3 e7             	shl    rdi,cl
 61bd55e:	83 c1 07             	add    ecx,0x7
 61bd561:	49 09 f8             	or     r8,rdi
 61bd564:	83 f9 3f             	cmp    ecx,0x3f
 61bd567:	77 1f                	ja     61bd588 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x475158>
 61bd569:	48 39 f0             	cmp    rax,rsi
 61bd56c:	73 1a                	jae    61bd588 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x475158>
 61bd56e:	0f b6 38             	movzx  edi,BYTE PTR [rax]
 61bd571:	48 83 c0 01          	add    rax,0x1
 61bd575:	40 84 ff             	test   dil,dil
 61bd578:	78 de                	js     61bd558 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x475128>
 61bd57a:	48 d3 e7             	shl    rdi,cl
 61bd57d:	4c 09 c7             	or     rdi,r8
 61bd580:	48 89 3a             	mov    QWORD PTR [rdx],rdi
 61bd583:	c3                   	ret
 61bd584:	0f 1f 40 00          	nop    DWORD PTR [rax+0x0]
 61bd588:	31 c0                	xor    eax,eax
 61bd58a:	c3                   	ret
