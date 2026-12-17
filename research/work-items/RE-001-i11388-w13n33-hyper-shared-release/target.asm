
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002e8a280 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ebe1b0>:
 2e8a280:	41 56                	push   r14
 2e8a282:	53                   	push   rbx
 2e8a283:	50                   	push   rax
 2e8a284:	48 8b 1f             	mov    rbx,QWORD PTR [rdi]
 2e8a287:	48 83 7b 30 00       	cmp    QWORD PTR [rbx+0x30],0x0
 2e8a28c:	74 09                	je     2e8a297 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ebe199>
 2e8a28e:	48 8d 7b 38          	lea    rdi,[rbx+0x38]
 2e8a292:	e8 69 09 00 00       	call   2e8ac00 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ebd830>
 2e8a297:	48 83 fb ff          	cmp    rbx,0xffffffffffffffff
 2e8a29b:	74 1e                	je     2e8a2bb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ebe175>
 2e8a29d:	f0 48 ff 4b 08       	lock dec QWORD PTR [rbx+0x8]
 2e8a2a2:	75 17                	jne    2e8a2bb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ebe175>
 2e8a2a4:	be a0 00 00 00       	mov    esi,0xa0
 2e8a2a9:	48 89 df             	mov    rdi,rbx
 2e8a2ac:	31 d2                	xor    edx,edx
 2e8a2ae:	48 83 c4 08          	add    rsp,0x8
 2e8a2b2:	5b                   	pop    rbx
 2e8a2b3:	41 5e                	pop    r14
 2e8a2b5:	ff 25 e5 51 65 03    	jmp    QWORD PTR [rip+0x36551e5]        # 64df4a0 <__register_atfork@plt+0xed910>
 2e8a2bb:	48 83 c4 08          	add    rsp,0x8
 2e8a2bf:	5b                   	pop    rbx
 2e8a2c0:	41 5e                	pop    r14
 2e8a2c2:	c3                   	ret
 2e8a2c3:	49 89 c6             	mov    r14,rax
 2e8a2c6:	48 83 fb ff          	cmp    rbx,0xffffffffffffffff
 2e8a2ca:	74 17                	je     2e8a2e3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ebe14d>
 2e8a2cc:	f0 48 ff 4b 08       	lock dec QWORD PTR [rbx+0x8]
 2e8a2d1:	75 10                	jne    2e8a2e3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ebe14d>
 2e8a2d3:	be a0 00 00 00       	mov    esi,0xa0
 2e8a2d8:	48 89 df             	mov    rdi,rbx
 2e8a2db:	31 d2                	xor    edx,edx
 2e8a2dd:	ff 15 bd 51 65 03    	call   QWORD PTR [rip+0x36551bd]        # 64df4a0 <__register_atfork@plt+0xed910>
 2e8a2e3:	4c 89 f7             	mov    rdi,r14
 2e8a2e6:	e8 65 67 56 03       	call   63f0a50 <_Unwind_Resume@plt>
