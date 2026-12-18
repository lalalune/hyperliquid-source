
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000005a7e360 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ca0d0>:
 5a7e360:	41 57                	push   %r15
 5a7e362:	41 56                	push   %r14
 5a7e364:	53                   	push   %rbx
 5a7e365:	48 81 ec 70 01 00 00 	sub    $0x170,%rsp
 5a7e36c:	4c 8b b7 b0 00 00 00 	mov    0xb0(%rdi),%r14
 5a7e373:	f0 49 ff 06          	lock incq (%r14)
 5a7e377:	0f 8e 58 01 00 00    	jle    5a7e4d5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2c9f5b>
 5a7e37d:	48 89 fb             	mov    %rdi,%rbx
 5a7e380:	4c 89 74 24 20       	mov    %r14,0x20(%rsp)
 5a7e385:	4c 8b bf c0 00 00 00 	mov    0xc0(%rdi),%r15
 5a7e38c:	f0 49 ff 07          	lock incq (%r15)
 5a7e390:	0f 8e 3f 01 00 00    	jle    5a7e4d5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2c9f5b>
 5a7e396:	4c 89 7c 24 28       	mov    %r15,0x28(%rsp)
 5a7e39b:	48 83 7b 20 00       	cmpq   $0x0,0x20(%rbx)
 5a7e3a0:	74 1d                	je     5a7e3bf <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ca071>
 5a7e3a2:	48 8b 73 10          	mov    0x10(%rbx),%rsi
 5a7e3a6:	48 85 f6             	test   %rsi,%rsi
 5a7e3a9:	0f 84 19 01 00 00    	je     5a7e4c8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2c9f68>
 5a7e3af:	48 8b 53 18          	mov    0x18(%rbx),%rdx
 5a7e3b3:	48 8d 7c 24 08       	lea    0x8(%rsp),%rdi
 5a7e3b8:	e8 13 d1 79 ff       	call   521b4d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xb2cf60>
 5a7e3bd:	eb 12                	jmp    5a7e3d1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ca05f>
 5a7e3bf:	48 c7 44 24 08 00 00 	movq   $0x0,0x8(%rsp)
 5a7e3c6:	00 00 
 5a7e3c8:	48 c7 44 24 18 00 00 	movq   $0x0,0x18(%rsp)
 5a7e3cf:	00 00 
 5a7e3d1:	48 81 c3 60 01 00 00 	add    $0x160,%rbx
 5a7e3d8:	48 8b 44 24 18       	mov    0x18(%rsp),%rax
 5a7e3dd:	48 89 84 24 80 00 00 	mov    %rax,0x80(%rsp)
 5a7e3e4:	00 
 5a7e3e5:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 5a7e3ea:	48 89 44 24 70       	mov    %rax,0x70(%rsp)
 5a7e3ef:	48 8b 44 24 10       	mov    0x10(%rsp),%rax
 5a7e3f4:	48 89 44 24 78       	mov    %rax,0x78(%rsp)
 5a7e3f9:	4c 89 b4 24 38 01 00 	mov    %r14,0x138(%rsp)
 5a7e400:	00 
 5a7e401:	4c 89 bc 24 40 01 00 	mov    %r15,0x140(%rsp)
 5a7e408:	00 
 5a7e409:	0f 10 03             	movups (%rbx),%xmm0
 5a7e40c:	0f 11 84 24 48 01 00 	movups %xmm0,0x148(%rsp)
 5a7e413:	00 
 5a7e414:	8b 43 10             	mov    0x10(%rbx),%eax
 5a7e417:	89 84 24 58 01 00 00 	mov    %eax,0x158(%rsp)
 5a7e41e:	c6 84 24 69 01 00 00 	movb   $0x0,0x169(%rsp)
 5a7e425:	00 
 5a7e426:	bf 40 01 00 00       	mov    $0x140,%edi
 5a7e42b:	ff 15 4f 10 a6 00    	call   *0xa6104f(%rip)        # 64df480 <__register_atfork@plt+0xed8f0>
 5a7e431:	48 85 c0             	test   %rax,%rax
 5a7e434:	74 4d                	je     5a7e483 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2c9fad>
 5a7e436:	49 89 c6             	mov    %rax,%r14
 5a7e439:	48 8d 74 24 30       	lea    0x30(%rsp),%rsi
 5a7e43e:	ba 40 01 00 00       	mov    $0x140,%edx
 5a7e443:	48 89 c7             	mov    %rax,%rdi
 5a7e446:	ff 15 bc 10 a6 00    	call   *0xa610bc(%rip)        # 64df508 <__register_atfork@plt+0xed978>
 5a7e44c:	8b 05 86 1f a7 00    	mov    0xa71f86(%rip),%eax        # 64f03d8 <__register_atfork@plt+0xfe848>
 5a7e452:	85 c0                	test   %eax,%eax
 5a7e454:	75 3f                	jne    5a7e495 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2c9f9b>
 5a7e456:	48 8d 3d 2e d3 eb fa 	lea    -0x5142cd2(%rip),%rdi        # 93b78b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x540cca5>
 5a7e45d:	4c 8d 05 3c ab a3 00 	lea    0xa3ab3c(%rip),%r8        # 64b8fa0 <__register_atfork@plt+0xc7410>
 5a7e464:	be 0f 00 00 00       	mov    $0xf,%esi
 5a7e469:	ba 01 00 00 00       	mov    $0x1,%edx
 5a7e46e:	4c 89 f1             	mov    %r14,%rcx
 5a7e471:	e8 ba 82 b5 fb       	call   15d6730 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4771d00>
 5a7e476:	48 81 c4 70 01 00 00 	add    $0x170,%rsp
 5a7e47d:	5b                   	pop    %rbx
 5a7e47e:	41 5e                	pop    %r14
 5a7e480:	41 5f                	pop    %r15
 5a7e482:	c3                   	ret
 5a7e483:	bf 08 00 00 00       	mov    $0x8,%edi
 5a7e488:	be 40 01 00 00       	mov    $0x140,%esi
 5a7e48d:	ff 15 fd 0f a6 00    	call   *0xa60ffd(%rip)        # 64df490 <__register_atfork@plt+0xed900>
 5a7e493:	eb 40                	jmp    5a7e4d5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2c9f5b>
 5a7e495:	c6 44 24 07 01       	movb   $0x1,0x7(%rsp)
 5a7e49a:	48 8d 44 24 07       	lea    0x7(%rsp),%rax
 5a7e49f:	48 89 44 24 08       	mov    %rax,0x8(%rsp)
 5a7e4a4:	48 8d 3d 2d 1f a7 00 	lea    0xa71f2d(%rip),%rdi        # 64f03d8 <__register_atfork@plt+0xfe848>
 5a7e4ab:	48 8d 0d 4e 2d 98 00 	lea    0x982d4e(%rip),%rcx        # 6401200 <__register_atfork@plt+0xf670>
 5a7e4b2:	4c 8d 05 c7 2f 98 00 	lea    0x982fc7(%rip),%r8        # 6401480 <__register_atfork@plt+0xf8f0>
 5a7e4b9:	48 8d 54 24 08       	lea    0x8(%rsp),%rdx
 5a7e4be:	31 f6                	xor    %esi,%esi
 5a7e4c0:	ff 15 2a 15 a6 00    	call   *0xa6152a(%rip)        # 64df9f0 <__register_atfork@plt+0xede60>
 5a7e4c6:	eb 8e                	jmp    5a7e456 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2c9fda>
 5a7e4c8:	48 8d 3d e9 59 a2 00 	lea    0xa259e9(%rip),%rdi        # 64a3eb8 <__register_atfork@plt+0xb2328>
 5a7e4cf:	ff 15 5b 13 a6 00    	call   *0xa6135b(%rip)        # 64df830 <__register_atfork@plt+0xedca0>
 5a7e4d5:	0f 0b                	ud2
 5a7e4d7:	48 89 c3             	mov    %rax,%rbx
 5a7e4da:	48 8d 35 bf aa a3 00 	lea    0xa3aabf(%rip),%rsi        # 64b8fa0 <__register_atfork@plt+0xc7410>
 5a7e4e1:	4c 89 f7             	mov    %r14,%rdi
 5a7e4e4:	e8 e7 c7 b5 fb       	call   15dacd0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x476d760>
 5a7e4e9:	eb 40                	jmp    5a7e52b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2c9f05>
 5a7e4eb:	ff 15 cf 0f a6 00    	call   *0xa60fcf(%rip)        # 64df4c0 <__register_atfork@plt+0xed930>
 5a7e4f1:	48 89 c3             	mov    %rax,%rbx
 5a7e4f4:	f0 49 ff 0f          	lock decq (%r15)
 5a7e4f8:	75 0b                	jne    5a7e505 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2c9f2b>
 5a7e4fa:	48 8d 7c 24 28       	lea    0x28(%rsp),%rdi
 5a7e4ff:	ff 15 1b 8a a6 00    	call   *0xa68a1b(%rip)        # 64e6f20 <__register_atfork@plt+0xf5390>
 5a7e505:	f0 49 ff 0e          	lock decq (%r14)
 5a7e509:	75 20                	jne    5a7e52b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2c9f05>
 5a7e50b:	48 8d 7c 24 20       	lea    0x20(%rsp),%rdi
 5a7e510:	ff 15 aa 8d a6 00    	call   *0xa68daa(%rip)        # 64e72c0 <__register_atfork@plt+0xf5730>
 5a7e516:	eb 13                	jmp    5a7e52b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2c9f05>
 5a7e518:	ff 15 a2 0f a6 00    	call   *0xa60fa2(%rip)        # 64df4c0 <__register_atfork@plt+0xed930>
 5a7e51e:	48 89 c3             	mov    %rax,%rbx
 5a7e521:	48 8d 7c 24 30       	lea    0x30(%rsp),%rdi
 5a7e526:	e8 45 d9 fb ff       	call   5a3be70 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x30c5c0>
 5a7e52b:	48 89 df             	mov    %rbx,%rdi
 5a7e52e:	e8 1d 25 97 00       	call   63f0a50 <_Unwind_Resume@plt>
 5a7e533:	ff 15 87 0f a6 00    	call   *0xa60f87(%rip)        # 64df4c0 <__register_atfork@plt+0xed930>
