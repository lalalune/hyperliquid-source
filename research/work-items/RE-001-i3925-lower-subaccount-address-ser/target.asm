
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000274c270 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc1c0>:
 274c270:	55                   	push   %rbp
 274c271:	41 57                	push   %r15
 274c273:	41 56                	push   %r14
 274c275:	41 55                	push   %r13
 274c277:	41 54                	push   %r12
 274c279:	53                   	push   %rbx
 274c27a:	48 83 ec 18          	sub    $0x18,%rsp
 274c27e:	49 89 d7             	mov    %rdx,%r15
 274c281:	49 89 f6             	mov    %rsi,%r14
 274c284:	48 89 fb             	mov    %rdi,%rbx
 274c287:	48 bd 00 00 00 00 00 	movabs $0x8000000000000000,%rbp
 274c28e:	00 00 80 
 274c291:	80 7a 0b 00          	cmpb   $0x0,0xb(%rdx)
 274c295:	74 2f                	je     274c2c6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc16a>
 274c297:	48 89 e7             	mov    %rsp,%rdi
 274c29a:	4c 89 fe             	mov    %r15,%rsi
 274c29d:	ba 03 00 00 00       	mov    $0x3,%edx
 274c2a2:	e8 c9 b3 e9 ff       	call   25e7670 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3760dc0>
 274c2a7:	48 8b 04 24          	mov    (%rsp),%rax
 274c2ab:	48 83 f8 02          	cmp    $0x2,%rax
 274c2af:	74 2f                	je     274c2e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc150>
 274c2b1:	48 8b 4c 24 08       	mov    0x8(%rsp),%rcx
 274c2b6:	48 89 2b             	mov    %rbp,(%rbx)
 274c2b9:	48 89 43 08          	mov    %rax,0x8(%rbx)
 274c2bd:	48 89 4b 10          	mov    %rcx,0x10(%rbx)
 274c2c1:	e9 23 01 00 00       	jmp    274c3e9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc047>
 274c2c6:	48 89 e7             	mov    %rsp,%rdi
 274c2c9:	4c 89 fe             	mov    %r15,%rsi
 274c2cc:	ba 03 00 00 00       	mov    $0x3,%edx
 274c2d1:	e8 6a b6 e9 ff       	call   25e7940 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3760af0>
 274c2d6:	48 8b 04 24          	mov    (%rsp),%rax
 274c2da:	48 83 f8 02          	cmp    $0x2,%rax
 274c2de:	75 d1                	jne    274c2b1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc17f>
 274c2e0:	4d 8b 66 08          	mov    0x8(%r14),%r12
 274c2e4:	4d 8b 6e 10          	mov    0x10(%r14),%r13
 274c2e8:	41 80 7f 0b 01       	cmpb   $0x1,0xb(%r15)
 274c2ed:	75 1e                	jne    274c30d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc123>
 274c2ef:	48 8d 35 d8 a3 ea fd 	lea    -0x2155c28(%rip),%rsi        # 5f66ce <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5751d62>
 274c2f6:	ba 01 00 00 00       	mov    $0x1,%edx
 274c2fb:	4c 89 ff             	mov    %r15,%rdi
 274c2fe:	e8 4d c4 e9 ff       	call   25e8750 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x375fce0>
 274c303:	48 83 f8 02          	cmp    $0x2,%rax
 274c307:	0f 85 a8 00 00 00    	jne    274c3b5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc07b>
 274c30d:	4c 89 ff             	mov    %r15,%rdi
 274c310:	4c 89 e6             	mov    %r12,%rsi
 274c313:	4c 89 ea             	mov    %r13,%rdx
 274c316:	e8 35 c4 e9 ff       	call   25e8750 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x375fce0>
 274c31b:	48 83 f8 02          	cmp    $0x2,%rax
 274c31f:	0f 85 90 00 00 00    	jne    274c3b5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc07b>
 274c325:	41 80 7f 0b 01       	cmpb   $0x1,0xb(%r15)
 274c32a:	75 1a                	jne    274c346 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc0ea>
 274c32c:	48 8d 35 47 a5 ea fd 	lea    -0x2155ab9(%rip),%rsi        # 5f687a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5751bb6>
 274c333:	ba 01 00 00 00       	mov    $0x1,%edx
 274c338:	4c 89 ff             	mov    %r15,%rdi
 274c33b:	e8 10 c4 e9 ff       	call   25e8750 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x375fce0>
 274c340:	48 83 f8 02          	cmp    $0x2,%rax
 274c344:	75 7c                	jne    274c3c2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc06e>
 274c346:	4d 8d 46 18          	lea    0x18(%r14),%r8
 274c34a:	48 8d 15 b0 0e ea fd 	lea    -0x215f150(%rip),%rdx        # 5ed201 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x575b22f>
 274c351:	48 89 e7             	mov    %rsp,%rdi
 274c354:	b9 07 00 00 00       	mov    $0x7,%ecx
 274c359:	4c 89 fe             	mov    %r15,%rsi
 274c35c:	e8 0f b8 b2 ff       	call   2277b70 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3ad08c0>
 274c361:	4c 8d 65 04          	lea    0x4(%rbp),%r12
 274c365:	4c 39 24 24          	cmp    %r12,(%rsp)
 274c369:	75 65                	jne    274c3d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc060>
 274c36b:	41 80 7f 0b 01       	cmpb   $0x1,0xb(%r15)
 274c370:	75 1a                	jne    274c38c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc0a4>
 274c372:	48 8d 35 9a a9 ea fd 	lea    -0x2155666(%rip),%rsi        # 5f6d13 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x575171d>
 274c379:	ba 01 00 00 00       	mov    $0x1,%edx
 274c37e:	4c 89 ff             	mov    %r15,%rdi
 274c381:	e8 ca c3 e9 ff       	call   25e8750 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x375fce0>
 274c386:	48 83 f8 02          	cmp    $0x2,%rax
 274c38a:	75 36                	jne    274c3c2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc06e>
 274c38c:	49 83 c6 2c          	add    $0x2c,%r14
 274c390:	48 8d 15 6a 0e ea fd 	lea    -0x215f196(%rip),%rdx        # 5ed201 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x575b22f>
 274c397:	48 89 e7             	mov    %rsp,%rdi
 274c39a:	b9 07 00 00 00       	mov    $0x7,%ecx
 274c39f:	4c 89 fe             	mov    %r15,%rsi
 274c3a2:	4d 89 f0             	mov    %r14,%r8
 274c3a5:	e8 c6 b7 b2 ff       	call   2277b70 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3ad08c0>
 274c3aa:	4c 39 24 24          	cmp    %r12,(%rsp)
 274c3ae:	75 20                	jne    274c3d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc060>
 274c3b0:	4c 89 23             	mov    %r12,(%rbx)
 274c3b3:	eb 34                	jmp    274c3e9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc047>
 274c3b5:	48 89 2b             	mov    %rbp,(%rbx)
 274c3b8:	48 89 43 08          	mov    %rax,0x8(%rbx)
 274c3bc:	48 89 53 10          	mov    %rdx,0x10(%rbx)
 274c3c0:	eb 27                	jmp    274c3e9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x35fc047>
 274c3c2:	48 89 2c 24          	mov    %rbp,(%rsp)
 274c3c6:	48 89 44 24 08       	mov    %rax,0x8(%rsp)
 274c3cb:	48 89 54 24 10       	mov    %rdx,0x10(%rsp)
 274c3d0:	48 8b 44 24 10       	mov    0x10(%rsp),%rax
 274c3d5:	48 89 43 10          	mov    %rax,0x10(%rbx)
 274c3d9:	48 8b 04 24          	mov    (%rsp),%rax
 274c3dd:	48 89 03             	mov    %rax,(%rbx)
 274c3e0:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 274c3e5:	48 89 43 08          	mov    %rax,0x8(%rbx)
 274c3e9:	48 89 d8             	mov    %rbx,%rax
 274c3ec:	48 83 c4 18          	add    $0x18,%rsp
 274c3f0:	5b                   	pop    %rbx
 274c3f1:	41 5c                	pop    %r12
 274c3f3:	41 5d                	pop    %r13
 274c3f5:	41 5e                	pop    %r14
 274c3f7:	41 5f                	pop    %r15
 274c3f9:	5d                   	pop    %rbp
 274c3fa:	c3                   	ret
