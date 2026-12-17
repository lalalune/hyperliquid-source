
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002941740 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3406cf0>:
 2941740:	41 57                	push   r15
 2941742:	41 56                	push   r14
 2941744:	41 55                	push   r13
 2941746:	41 54                	push   r12
 2941748:	53                   	push   rbx
 2941749:	48 39 ce             	cmp    rsi,rcx
 294174c:	75 5b                	jne    29417a9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3406c87>
 294174e:	49 89 f7             	mov    r15,rsi
 2941751:	b3 01                	mov    bl,0x1
 2941753:	48 85 f6             	test   rsi,rsi
 2941756:	74 53                	je     29417ab <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3406c85>
 2941758:	49 89 d6             	mov    r14,rdx
 294175b:	49 89 fc             	mov    r12,rdi
 294175e:	49 83 c6 18          	add    r14,0x18
 2941762:	49 83 c4 18          	add    r12,0x18
 2941766:	4c 8b 2d 8b e2 b9 03 	mov    r13,QWORD PTR [rip+0x3b9e28b]        # 64df9f8 <__register_atfork@plt+0xede68>
 294176d:	0f 1f 00             	nop    DWORD PTR [rax]
 2941770:	49 8b 54 24 f8       	mov    rdx,QWORD PTR [r12-0x8]
 2941775:	49 3b 56 f8          	cmp    rdx,QWORD PTR [r14-0x8]
 2941779:	75 2e                	jne    29417a9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3406c87>
 294177b:	49 8b 76 f0          	mov    rsi,QWORD PTR [r14-0x10]
 294177f:	49 8b 7c 24 f0       	mov    rdi,QWORD PTR [r12-0x10]
 2941784:	41 ff d5             	call   r13
 2941787:	85 c0                	test   eax,eax
 2941789:	75 1e                	jne    29417a9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3406c87>
 294178b:	4c 89 e7             	mov    rdi,r12
 294178e:	4c 89 f6             	mov    rsi,r14
 2941791:	e8 ba 9a 4f 00       	call   2e3b250 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f0d1e0>
 2941796:	84 c0                	test   al,al
 2941798:	74 0f                	je     29417a9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3406c87>
 294179a:	49 83 c6 38          	add    r14,0x38
 294179e:	49 83 c4 38          	add    r12,0x38
 29417a2:	49 ff cf             	dec    r15
 29417a5:	75 c9                	jne    2941770 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3406cc0>
 29417a7:	eb 02                	jmp    29417ab <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3406c85>
 29417a9:	31 db                	xor    ebx,ebx
 29417ab:	89 d8                	mov    eax,ebx
 29417ad:	5b                   	pop    rbx
 29417ae:	41 5c                	pop    r12
 29417b0:	41 5d                	pop    r13
 29417b2:	41 5e                	pop    r14
 29417b4:	41 5f                	pop    r15
 29417b6:	c3                   	ret
