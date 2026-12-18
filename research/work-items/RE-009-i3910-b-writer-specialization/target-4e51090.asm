
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000004e51090 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef73a0>:
 4e51090:	55                   	push   %rbp
 4e51091:	41 57                	push   %r15
 4e51093:	41 56                	push   %r14
 4e51095:	41 55                	push   %r13
 4e51097:	41 54                	push   %r12
 4e51099:	53                   	push   %rbx
 4e5109a:	50                   	push   %rax
 4e5109b:	4c 8b 27             	mov    (%rdi),%r12
 4e5109e:	4c 89 e0             	mov    %r12,%rax
 4e510a1:	48 f7 d8             	neg    %rax
 4e510a4:	71 3c                	jno    4e510e2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef734e>
 4e510a6:	4c 8b 77 08          	mov    0x8(%rdi),%r14
 4e510aa:	4c 89 f7             	mov    %r14,%rdi
 4e510ad:	e8 4e b2 9d 00       	call   582c300 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x51c130>
 4e510b2:	49 8b 36             	mov    (%r14),%rsi
 4e510b5:	48 85 f6             	test   %rsi,%rsi
 4e510b8:	74 0c                	je     4e510c6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef736a>
 4e510ba:	49 8b 7e 08          	mov    0x8(%r14),%rdi
 4e510be:	31 d2                	xor    %edx,%edx
 4e510c0:	ff 15 da e3 68 01    	call   *0x168e3da(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 4e510c6:	41 83 be b0 00 00 00 	cmpl   $0x0,0xb0(%r14)
 4e510cd:	00 
 4e510ce:	74 0b                	je     4e510db <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef7355>
 4e510d0:	41 c7 86 b0 00 00 00 	movl   $0x0,0xb0(%r14)
 4e510d7:	00 00 00 00 
 4e510db:	be 98 07 00 00       	mov    $0x798,%esi
 4e510e0:	eb 32                	jmp    4e51114 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef731c>
 4e510e2:	4c 8b 77 08          	mov    0x8(%rdi),%r14
 4e510e6:	4c 8b 6f 10          	mov    0x10(%rdi),%r13
 4e510ea:	49 ff c5             	inc    %r13
 4e510ed:	4c 89 f7             	mov    %r14,%rdi
 4e510f0:	49 83 fd 01          	cmp    $0x1,%r13
 4e510f4:	74 11                	je     4e51107 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef7329>
 4e510f6:	4c 8d 7f 18          	lea    0x18(%rdi),%r15
 4e510fa:	49 ff cd             	dec    %r13
 4e510fd:	e8 be 58 cd 00       	call   5b269c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x221a70>
 4e51102:	4c 89 ff             	mov    %r15,%rdi
 4e51105:	eb e9                	jmp    4e510f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef7340>
 4e51107:	4d 85 e4             	test   %r12,%r12
 4e5110a:	74 21                	je     4e5112d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef7303>
 4e5110c:	49 c1 e4 03          	shl    $0x3,%r12
 4e51110:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
 4e51114:	4c 89 f7             	mov    %r14,%rdi
 4e51117:	31 d2                	xor    %edx,%edx
 4e51119:	48 83 c4 08          	add    $0x8,%rsp
 4e5111d:	5b                   	pop    %rbx
 4e5111e:	41 5c                	pop    %r12
 4e51120:	41 5d                	pop    %r13
 4e51122:	41 5e                	pop    %r14
 4e51124:	41 5f                	pop    %r15
 4e51126:	5d                   	pop    %rbp
 4e51127:	ff 25 73 e3 68 01    	jmp    *0x168e373(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 4e5112d:	48 83 c4 08          	add    $0x8,%rsp
 4e51131:	5b                   	pop    %rbx
 4e51132:	41 5c                	pop    %r12
 4e51134:	41 5d                	pop    %r13
 4e51136:	41 5e                	pop    %r14
 4e51138:	41 5f                	pop    %r15
 4e5113a:	5d                   	pop    %rbp
 4e5113b:	c3                   	ret
 4e5113c:	48 89 c3             	mov    %rax,%rbx
 4e5113f:	49 8b 36             	mov    (%r14),%rsi
 4e51142:	48 85 f6             	test   %rsi,%rsi
 4e51145:	74 0c                	je     4e51153 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef72dd>
 4e51147:	49 8b 7e 08          	mov    0x8(%r14),%rdi
 4e5114b:	31 d2                	xor    %edx,%edx
 4e5114d:	ff 15 4d e3 68 01    	call   *0x168e34d(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 4e51153:	41 83 be b0 00 00 00 	cmpl   $0x0,0xb0(%r14)
 4e5115a:	00 
 4e5115b:	74 0b                	je     4e51168 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef72c8>
 4e5115d:	41 c7 86 b0 00 00 00 	movl   $0x0,0xb0(%r14)
 4e51164:	00 00 00 00 
 4e51168:	be 98 07 00 00       	mov    $0x798,%esi
 4e5116d:	eb 34                	jmp    4e511a3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef728d>
 4e5116f:	48 89 c3             	mov    %rax,%rbx
 4e51172:	66 66 66 66 66 2e 0f 	data16 data16 data16 data16 cs nopw 0x0(%rax,%rax,1)
 4e51179:	1f 84 00 00 00 00 00 
 4e51180:	49 ff cd             	dec    %r13
 4e51183:	74 11                	je     4e51196 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef729a>
 4e51185:	49 8d 6f 18          	lea    0x18(%r15),%rbp
 4e51189:	4c 89 ff             	mov    %r15,%rdi
 4e5118c:	e8 2f 58 cd 00       	call   5b269c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x221a70>
 4e51191:	49 89 ef             	mov    %rbp,%r15
 4e51194:	eb ea                	jmp    4e51180 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef72b0>
 4e51196:	4d 85 e4             	test   %r12,%r12
 4e51199:	74 13                	je     4e511ae <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xef7282>
 4e5119b:	49 c1 e4 03          	shl    $0x3,%r12
 4e5119f:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
 4e511a3:	4c 89 f7             	mov    %r14,%rdi
 4e511a6:	31 d2                	xor    %edx,%edx
 4e511a8:	ff 15 f2 e2 68 01    	call   *0x168e2f2(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 4e511ae:	48 89 df             	mov    %rbx,%rdi
 4e511b1:	e8 9a f8 59 01       	call   63f0a50 <_Unwind_Resume@plt>
 4e511b6:	ff 15 04 e3 68 01    	call   *0x168e304(%rip)        # 64df4c0 <__register_atfork@plt+0xed930>
