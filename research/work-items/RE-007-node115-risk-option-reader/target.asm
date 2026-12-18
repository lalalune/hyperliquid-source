
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000003eed650 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1e5ade0>:
 3eed650:	41 56                	push   r14
 3eed652:	53                   	push   rbx
 3eed653:	48 83 ec 18          	sub    rsp,0x18
 3eed657:	49 89 f6             	mov    r14,rsi
 3eed65a:	48 89 fb             	mov    rbx,rdi
 3eed65d:	48 89 e7             	mov    rdi,rsp
 3eed660:	e8 cb f4 05 00       	call   3f4cb30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1dfb900>
 3eed665:	80 3c 24 01          	cmp    BYTE PTR [rsp],0x1
 3eed669:	75 18                	jne    3eed683 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1e5adad>
 3eed66b:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 3eed670:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 3eed674:	48 c7 03 02 00 00 00 	mov    QWORD PTR [rbx],0x2
 3eed67b:	48 83 c4 18          	add    rsp,0x18
 3eed67f:	5b                   	pop    rbx
 3eed680:	41 5e                	pop    r14
 3eed682:	c3                   	ret
 3eed683:	80 7c 24 01 00       	cmp    BYTE PTR [rsp+0x1],0x0
 3eed688:	74 2b                	je     3eed6b5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1e5ad7b>
 3eed68a:	49 8b 36             	mov    rsi,QWORD PTR [r14]
 3eed68d:	48 89 e7             	mov    rdi,rsp
 3eed690:	e8 7b 7d 23 00       	call   4125410 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1c23020>
 3eed695:	83 3c 24 01          	cmp    DWORD PTR [rsp],0x1
 3eed699:	74 d0                	je     3eed66b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1e5adc5>
 3eed69b:	f2 0f 10 44 24 08    	movsd  xmm0,QWORD PTR [rsp+0x8]
 3eed6a1:	48 c7 03 01 00 00 00 	mov    QWORD PTR [rbx],0x1
 3eed6a8:	f2 0f 11 43 08       	movsd  QWORD PTR [rbx+0x8],xmm0
 3eed6ad:	48 83 c4 18          	add    rsp,0x18
 3eed6b1:	5b                   	pop    rbx
 3eed6b2:	41 5e                	pop    r14
 3eed6b4:	c3                   	ret
 3eed6b5:	48 c7 03 00 00 00 00 	mov    QWORD PTR [rbx],0x0
 3eed6bc:	48 83 c4 18          	add    rsp,0x18
 3eed6c0:	5b                   	pop    rbx
 3eed6c1:	41 5e                	pop    r14
 3eed6c3:	c3                   	ret
