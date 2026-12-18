
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000582c300 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x51c130>:
 582c300:	55                   	push   %rbp
 582c301:	41 57                	push   %r15
 582c303:	41 56                	push   %r14
 582c305:	41 55                	push   %r13
 582c307:	41 54                	push   %r12
 582c309:	53                   	push   %rbx
 582c30a:	48 83 ec 18          	sub    $0x18,%rsp
 582c30e:	80 7f 18 00          	cmpb   $0x0,0x18(%rdi)
 582c312:	0f 85 9a 00 00 00    	jne    582c3b2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x51c07e>
 582c318:	48 89 fb             	mov    %rdi,%rbx
 582c31b:	48 89 7c 24 08       	mov    %rdi,0x8(%rsp)
 582c320:	4c 8b 7f 10          	mov    0x10(%rdi),%r15
 582c324:	4d 85 ff             	test   %r15,%r15
 582c327:	0f 84 85 00 00 00    	je     582c3b2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x51c07e>
 582c32d:	4c 8d 6b 20          	lea    0x20(%rbx),%r13
 582c331:	45 31 e4             	xor    %r12d,%r12d
 582c334:	48 8b 2d d5 31 cb 00 	mov    0xcb31d5(%rip),%rbp        # 64df510 <__register_atfork@plt+0xed980>
 582c33b:	0f 1f 44 00 00       	nopl   0x0(%rax,%rax,1)
 582c340:	4d 89 fe             	mov    %r15,%r14
 582c343:	c6 43 18 01          	movb   $0x1,0x18(%rbx)
 582c347:	4c 89 fa             	mov    %r15,%rdx
 582c34a:	4c 29 e2             	sub    %r12,%rdx
 582c34d:	72 72                	jb     582c3c1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x51c06f>
 582c34f:	48 8b 73 08          	mov    0x8(%rbx),%rsi
 582c353:	4c 01 e6             	add    %r12,%rsi
 582c356:	4c 89 ef             	mov    %r13,%rdi
 582c359:	ff d5                	call   *%rbp
 582c35b:	c6 43 18 00          	movb   $0x0,0x18(%rbx)
 582c35f:	4d 39 e6             	cmp    %r12,%r14
 582c362:	74 23                	je     582c387 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x51c0a9>
 582c364:	4c 8b 7b 10          	mov    0x10(%rbx),%r15
 582c368:	4d 89 f4             	mov    %r14,%r12
 582c36b:	4d 39 fe             	cmp    %r15,%r14
 582c36e:	72 d0                	jb     582c340 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x51c0f0>
 582c370:	76 1e                	jbe    582c390 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x51c0a0>
 582c372:	48 8d 0d e7 75 c9 00 	lea    0xc975e7(%rip),%rcx        # 64c3960 <__register_atfork@plt+0xd1dd0>
 582c379:	31 ff                	xor    %edi,%edi
 582c37b:	4c 89 f6             	mov    %r14,%rsi
 582c37e:	4c 89 fa             	mov    %r15,%rdx
 582c381:	ff 15 e9 31 cb 00    	call   *0xcb31e9(%rip)        # 64df570 <__register_atfork@plt+0xed9e0>
 582c387:	4c 8b 7b 10          	mov    0x10(%rbx),%r15
 582c38b:	4d 39 fe             	cmp    %r15,%r14
 582c38e:	77 e2                	ja     582c372 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x51c0be>
 582c390:	48 c7 43 10 00 00 00 	movq   $0x0,0x10(%rbx)
 582c397:	00 
 582c398:	74 18                	je     582c3b2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x51c07e>
 582c39a:	48 8b 7b 08          	mov    0x8(%rbx),%rdi
 582c39e:	4a 8d 34 37          	lea    (%rdi,%r14,1),%rsi
 582c3a2:	4d 29 f7             	sub    %r14,%r15
 582c3a5:	4c 89 fa             	mov    %r15,%rdx
 582c3a8:	ff 15 ba 31 cb 00    	call   *0xcb31ba(%rip)        # 64df568 <__register_atfork@plt+0xed9d8>
 582c3ae:	4c 89 7b 10          	mov    %r15,0x10(%rbx)
 582c3b2:	48 83 c4 18          	add    $0x18,%rsp
 582c3b6:	5b                   	pop    %rbx
 582c3b7:	41 5c                	pop    %r12
 582c3b9:	41 5d                	pop    %r13
 582c3bb:	41 5e                	pop    %r14
 582c3bd:	41 5f                	pop    %r15
 582c3bf:	5d                   	pop    %rbp
 582c3c0:	c3                   	ret
 582c3c1:	4c 89 64 24 10       	mov    %r12,0x10(%rsp)
 582c3c6:	48 8d 0d 03 71 c9 00 	lea    0xc97103(%rip),%rcx        # 64c34d0 <__register_atfork@plt+0xd1940>
 582c3cd:	4c 89 e7             	mov    %r12,%rdi
 582c3d0:	4c 89 f6             	mov    %r14,%rsi
 582c3d3:	4c 89 f2             	mov    %r14,%rdx
 582c3d6:	ff 15 94 31 cb 00    	call   *0xcb3194(%rip)        # 64df570 <__register_atfork@plt+0xed9e0>
 582c3dc:	0f 0b                	ud2
 582c3de:	48 89 c3             	mov    %rax,%rbx
 582c3e1:	4c 89 64 24 10       	mov    %r12,0x10(%rsp)
 582c3e6:	eb 03                	jmp    582c3eb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x51c045>
 582c3e8:	48 89 c3             	mov    %rax,%rbx
 582c3eb:	48 8d 7c 24 08       	lea    0x8(%rsp),%rdi
 582c3f0:	ff 15 82 31 cb 00    	call   *0xcb3182(%rip)        # 64df578 <__register_atfork@plt+0xed9e8>
 582c3f6:	48 89 df             	mov    %rbx,%rdi
 582c3f9:	e8 52 46 bc 00       	call   63f0a50 <_Unwind_Resume@plt>
 582c3fe:	ff 15 bc 30 cb 00    	call   *0xcb30bc(%rip)        # 64df4c0 <__register_atfork@plt+0xed930>
