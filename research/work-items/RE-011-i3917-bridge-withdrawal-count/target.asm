
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000043523d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f6060>:
 43523d0:	55                   	push   %rbp
 43523d1:	41 57                	push   %r15
 43523d3:	41 56                	push   %r14
 43523d5:	41 55                	push   %r13
 43523d7:	41 54                	push   %r12
 43523d9:	53                   	push   %rbx
 43523da:	48 81 ec c8 00 00 00 	sub    $0xc8,%rsp
 43523e1:	48 bd 00 00 00 00 00 	movabs $0x8000000000000000,%rbp
 43523e8:	00 00 80 
 43523eb:	0f 10 47 40          	movups 0x40(%rdi),%xmm0
 43523ef:	0f 29 84 24 90 00 00 	movaps %xmm0,0x90(%rsp)
 43523f6:	00 
 43523f7:	f3 0f 6f 07          	movdqu (%rdi),%xmm0
 43523fb:	f3 0f 6f 4f 10       	movdqu 0x10(%rdi),%xmm1
 4352400:	f3 0f 6f 57 20       	movdqu 0x20(%rdi),%xmm2
 4352405:	0f 10 5f 30          	movups 0x30(%rdi),%xmm3
 4352409:	0f 29 9c 24 80 00 00 	movaps %xmm3,0x80(%rsp)
 4352410:	00 
 4352411:	66 0f 7f 54 24 70    	movdqa %xmm2,0x70(%rsp)
 4352417:	66 0f 7f 4c 24 60    	movdqa %xmm1,0x60(%rsp)
 435241d:	66 0f 7f 44 24 50    	movdqa %xmm0,0x50(%rsp)
 4352423:	45 31 f6             	xor    %r14d,%r14d
 4352426:	49 89 e7             	mov    %rsp,%r15
 4352429:	48 83 7c 24 50 02    	cmpq   $0x2,0x50(%rsp)
 435242f:	75 5f                	jne    4352490 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5fa0>
 4352431:	66 66 66 66 66 66 2e 	data16 data16 data16 data16 data16 cs nopw 0x0(%rax,%rax,1)
 4352438:	0f 1f 84 00 00 00 00 
 435243f:	00 
 4352440:	48 8b 44 24 58       	mov    0x58(%rsp),%rax
 4352445:	48 8b 4c 24 60       	mov    0x60(%rsp),%rcx
 435244a:	48 39 c8             	cmp    %rcx,%rax
 435244d:	75 28                	jne    4352477 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5fb9>
 435244f:	48 8d 54 24 58       	lea    0x58(%rsp),%rdx
 4352454:	f3 0f 6f 42 10       	movdqu 0x10(%rdx),%xmm0
 4352459:	f3 0f 7f 02          	movdqu %xmm0,(%rdx)
 435245d:	48 89 44 24 68       	mov    %rax,0x68(%rsp)
 4352462:	48 89 4c 24 70       	mov    %rcx,0x70(%rsp)
 4352467:	48 8b 44 24 58       	mov    0x58(%rsp),%rax
 435246c:	48 3b 44 24 60       	cmp    0x60(%rsp),%rax
 4352471:	0f 84 99 03 00 00    	je     4352810 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5c20>
 4352477:	48 8d 48 68          	lea    0x68(%rax),%rcx
 435247b:	48 89 4c 24 58       	mov    %rcx,0x58(%rsp)
 4352480:	48 8d 50 20          	lea    0x20(%rax),%rdx
 4352484:	48 85 c0             	test   %rax,%rax
 4352487:	75 1a                	jne    43524a3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5f8d>
 4352489:	e9 91 03 00 00       	jmp    435281f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5c11>
 435248e:	66 90                	xchg   %ax,%ax
 4352490:	48 8d 7c 24 50       	lea    0x50(%rsp),%rdi
 4352495:	e8 66 2e 47 ff       	call   37c5300 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2583130>
 435249a:	48 85 c0             	test   %rax,%rax
 435249d:	0f 84 7c 03 00 00    	je     435281f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5c11>
 43524a3:	48 85 d2             	test   %rdx,%rdx
 43524a6:	0f 84 73 03 00 00    	je     435281f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5c11>
 43524ac:	48 89 d0             	mov    %rdx,%rax
 43524af:	48 83 c0 08          	add    $0x8,%rax
 43524b3:	80 3a 00             	cmpb   $0x0,(%rdx)
 43524b6:	bb 00 00 00 00       	mov    $0x0,%ebx
 43524bb:	48 0f 44 d8          	cmove  %rax,%rbx
 43524bf:	48 8b 42 28          	mov    0x28(%rdx),%rax
 43524c3:	48 39 e8             	cmp    %rbp,%rax
 43524c6:	4c 89 74 24 48       	mov    %r14,0x48(%rsp)
 43524cb:	75 33                	jne    4352500 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5f30>
 43524cd:	48 8b 42 30          	mov    0x30(%rdx),%rax
 43524d1:	31 f6                	xor    %esi,%esi
 43524d3:	49 89 c6             	mov    %rax,%r14
 43524d6:	48 85 c0             	test   %rax,%rax
 43524d9:	40 0f 95 c7          	setne  %dil
 43524dd:	74 04                	je     43524e3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5f4d>
 43524df:	4c 8b 72 40          	mov    0x40(%rdx),%r14
 43524e3:	48 8b 4a 38          	mov    0x38(%rdx),%rcx
 43524e7:	40 88 fe             	mov    %dil,%sil
 43524ea:	31 d2                	xor    %edx,%edx
 43524ec:	48 89 f7             	mov    %rsi,%rdi
 43524ef:	e9 96 00 00 00       	jmp    435258a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5ea6>
 43524f4:	66 66 66 2e 0f 1f 84 	data16 data16 cs nopw 0x0(%rax,%rax,1)
 43524fb:	00 00 00 00 00 
 4352500:	48 8b 4a 40          	mov    0x40(%rdx),%rcx
 4352504:	48 85 c9             	test   %rcx,%rcx
 4352507:	74 37                	je     4352540 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5ef0>
 4352509:	48 8b 7a 38          	mov    0x38(%rdx),%rdi
 435250d:	48 39 c7             	cmp    %rax,%rdi
 4352510:	be 00 00 00 00       	mov    $0x0,%esi
 4352515:	48 0f 43 f0          	cmovae %rax,%rsi
 4352519:	48 29 f7             	sub    %rsi,%rdi
 435251c:	49 89 c0             	mov    %rax,%r8
 435251f:	49 29 f8             	sub    %rdi,%r8
 4352522:	48 89 ce             	mov    %rcx,%rsi
 4352525:	4c 29 c6             	sub    %r8,%rsi
 4352528:	77 1c                	ja     4352546 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5eea>
 435252a:	48 01 f9             	add    %rdi,%rcx
 435252d:	48 89 c8             	mov    %rcx,%rax
 4352530:	eb 12                	jmp    4352544 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5eec>
 4352532:	66 66 66 66 66 2e 0f 	data16 data16 data16 data16 cs nopw 0x0(%rax,%rax,1)
 4352539:	1f 84 00 00 00 00 00 
 4352540:	31 ff                	xor    %edi,%edi
 4352542:	31 c0                	xor    %eax,%eax
 4352544:	31 f6                	xor    %esi,%esi
 4352546:	48 8b 4a 30          	mov    0x30(%rdx),%rcx
 435254a:	48 c1 e7 05          	shl    $0x5,%rdi
 435254e:	4c 8d 04 7f          	lea    (%rdi,%rdi,2),%r8
 4352552:	4a 8d 14 01          	lea    (%rcx,%r8,1),%rdx
 4352556:	48 c1 e0 05          	shl    $0x5,%rax
 435255a:	4c 8d 34 40          	lea    (%rax,%rax,2),%r14
 435255e:	4a 8d 04 31          	lea    (%rcx,%r14,1),%rax
 4352562:	48 8d 3c 76          	lea    (%rsi,%rsi,2),%rdi
 4352566:	48 c1 e7 05          	shl    $0x5,%rdi
 435256a:	48 01 cf             	add    %rcx,%rdi
 435256d:	4d 29 c6             	sub    %r8,%r14
 4352570:	49 c1 ee 05          	shr    $0x5,%r14
 4352574:	49 b8 ab aa aa aa aa 	movabs $0xaaaaaaaaaaaaaaab,%r8
 435257b:	aa aa aa 
 435257e:	4d 0f af f0          	imul   %r8,%r14
 4352582:	49 01 f6             	add    %rsi,%r14
 4352585:	be 02 00 00 00       	mov    $0x2,%esi
 435258a:	4c 8b ac 24 98 00 00 	mov    0x98(%rsp),%r13
 4352591:	00 
 4352592:	48 89 34 24          	mov    %rsi,(%rsp)
 4352596:	48 89 54 24 08       	mov    %rdx,0x8(%rsp)
 435259b:	48 89 44 24 10       	mov    %rax,0x10(%rsp)
 43525a0:	48 89 4c 24 18       	mov    %rcx,0x18(%rsp)
 43525a5:	48 89 7c 24 20       	mov    %rdi,0x20(%rsp)
 43525aa:	48 c7 44 24 28 00 00 	movq   $0x0,0x28(%rsp)
 43525b1:	00 00 
 43525b3:	48 89 44 24 30       	mov    %rax,0x30(%rsp)
 43525b8:	48 89 4c 24 38       	mov    %rcx,0x38(%rsp)
 43525bd:	4c 89 74 24 40       	mov    %r14,0x40(%rsp)
 43525c2:	45 31 e4             	xor    %r12d,%r12d
 43525c5:	48 85 db             	test   %rbx,%rbx
 43525c8:	75 23                	jne    43525ed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5e43>
 43525ca:	e9 5e 01 00 00       	jmp    435272d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5d03>
 43525cf:	90                   	nop
 43525d0:	48 89 d7             	mov    %rdx,%rdi
 43525d3:	4c 89 ee             	mov    %r13,%rsi
 43525d6:	e8 f5 fb 1f 00       	call   45521d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17f6260>
 43525db:	48 85 c0             	test   %rax,%rax
 43525de:	0f 94 c0             	sete   %al
 43525e1:	0f b6 c0             	movzbl %al,%eax
 43525e4:	49 01 c4             	add    %rax,%r12
 43525e7:	0f 82 47 02 00 00    	jb     4352834 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5bfc>
 43525ed:	83 3c 24 02          	cmpl   $0x2,(%rsp)
 43525f1:	75 5d                	jne    4352650 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5de0>
 43525f3:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 43525f8:	48 8b 4c 24 10       	mov    0x10(%rsp),%rcx
 43525fd:	48 39 c8             	cmp    %rcx,%rax
 4352600:	75 28                	jne    435262a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5e06>
 4352602:	48 8d 54 24 08       	lea    0x8(%rsp),%rdx
 4352607:	f3 0f 6f 42 10       	movdqu 0x10(%rdx),%xmm0
 435260c:	f3 0f 7f 02          	movdqu %xmm0,(%rdx)
 4352610:	48 89 44 24 18       	mov    %rax,0x18(%rsp)
 4352615:	48 89 4c 24 20       	mov    %rcx,0x20(%rsp)
 435261a:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 435261f:	48 3b 44 24 10       	cmp    0x10(%rsp),%rax
 4352624:	0f 84 ce 00 00 00    	je     43526f8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5d38>
 435262a:	48 8d 48 60          	lea    0x60(%rax),%rcx
 435262e:	48 89 4c 24 08       	mov    %rcx,0x8(%rsp)
 4352633:	48 8d 50 20          	lea    0x20(%rax),%rdx
 4352637:	48 85 c0             	test   %rax,%rax
 435263a:	75 25                	jne    4352661 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5dcf>
 435263c:	e9 9f 01 00 00       	jmp    43527e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5c50>
 4352641:	66 66 66 66 66 66 2e 	data16 data16 data16 data16 data16 cs nopw 0x0(%rax,%rax,1)
 4352648:	0f 1f 84 00 00 00 00 
 435264f:	00 
 4352650:	4c 89 ff             	mov    %r15,%rdi
 4352653:	e8 38 a9 47 ff       	call   37ccf90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x257b4a0>
 4352658:	48 85 c0             	test   %rax,%rax
 435265b:	0f 84 7f 01 00 00    	je     43527e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5c50>
 4352661:	48 8b 0b             	mov    (%rbx),%rcx
 4352664:	48 3b 08             	cmp    (%rax),%rcx
 4352667:	75 2b                	jne    4352694 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5d9c>
 4352669:	f3 0f 6f 43 08       	movdqu 0x8(%rbx),%xmm0
 435266e:	f3 0f 6f 48 08       	movdqu 0x8(%rax),%xmm1
 4352673:	66 0f 74 c8          	pcmpeqb %xmm0,%xmm1
 4352677:	66 0f 6e 43 18       	movd   0x18(%rbx),%xmm0
 435267c:	66 0f 6e 50 18       	movd   0x18(%rax),%xmm2
 4352681:	66 0f 74 d0          	pcmpeqb %xmm0,%xmm2
 4352685:	66 0f db d1          	pand   %xmm1,%xmm2
 4352689:	66 0f d7 c2          	pmovmskb %xmm2,%eax
 435268d:	3d ff ff 00 00       	cmp    $0xffff,%eax
 4352692:	74 41                	je     43526d5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5d5b>
 4352694:	48 39 2a             	cmp    %rbp,(%rdx)
 4352697:	0f 85 33 ff ff ff    	jne    43525d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5e60>
 435269d:	48 8b 72 08          	mov    0x8(%rdx),%rsi
 43526a1:	48 85 f6             	test   %rsi,%rsi
 43526a4:	74 3f                	je     43526e5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5d4b>
 43526a6:	48 8b 52 10          	mov    0x10(%rdx),%rdx
 43526aa:	48 8d bc 24 a8 00 00 	lea    0xa8(%rsp),%rdi
 43526b1:	00 
 43526b2:	4c 89 e9             	mov    %r13,%rcx
 43526b5:	e8 86 b2 26 ff       	call   35bd940 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x278aaf0>
 43526ba:	0f b6 84 24 a8 00 00 	movzbl 0xa8(%rsp),%eax
 43526c1:	00 
 43526c2:	34 01                	xor    $0x1,%al
 43526c4:	0f b6 c0             	movzbl %al,%eax
 43526c7:	49 01 c4             	add    %rax,%r12
 43526ca:	0f 83 1d ff ff ff    	jae    43525ed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5e43>
 43526d0:	e9 5f 01 00 00       	jmp    4352834 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5bfc>
 43526d5:	31 c0                	xor    %eax,%eax
 43526d7:	49 01 c4             	add    %rax,%r12
 43526da:	0f 83 0d ff ff ff    	jae    43525ed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5e43>
 43526e0:	e9 4f 01 00 00       	jmp    4352834 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5bfc>
 43526e5:	31 c0                	xor    %eax,%eax
 43526e7:	0f b6 c0             	movzbl %al,%eax
 43526ea:	49 01 c4             	add    %rax,%r12
 43526ed:	0f 83 fa fe ff ff    	jae    43525ed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5e43>
 43526f3:	e9 3c 01 00 00       	jmp    4352834 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5bfc>
 43526f8:	31 c0                	xor    %eax,%eax
 43526fa:	48 8d 50 20          	lea    0x20(%rax),%rdx
 43526fe:	48 85 c0             	test   %rax,%rax
 4352701:	0f 85 5a ff ff ff    	jne    4352661 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5dcf>
 4352707:	e9 d4 00 00 00       	jmp    43527e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5c50>
 435270c:	0f 1f 40 00          	nopl   0x0(%rax)
 4352710:	48 89 d7             	mov    %rdx,%rdi
 4352713:	4c 89 ee             	mov    %r13,%rsi
 4352716:	e8 b5 fa 1f 00       	call   45521d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17f6260>
 435271b:	48 85 c0             	test   %rax,%rax
 435271e:	0f 94 c0             	sete   %al
 4352721:	0f b6 c0             	movzbl %al,%eax
 4352724:	49 01 c4             	add    %rax,%r12
 4352727:	0f 82 07 01 00 00    	jb     4352834 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5bfc>
 435272d:	83 3c 24 02          	cmpl   $0x2,(%rsp)
 4352731:	75 4d                	jne    4352780 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5cb0>
 4352733:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 4352738:	48 8b 4c 24 10       	mov    0x10(%rsp),%rcx
 435273d:	48 39 c8             	cmp    %rcx,%rax
 4352740:	75 24                	jne    4352766 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5cca>
 4352742:	48 8d 54 24 08       	lea    0x8(%rsp),%rdx
 4352747:	f3 0f 6f 42 10       	movdqu 0x10(%rdx),%xmm0
 435274c:	f3 0f 7f 02          	movdqu %xmm0,(%rdx)
 4352750:	48 89 44 24 18       	mov    %rax,0x18(%rsp)
 4352755:	48 89 4c 24 20       	mov    %rcx,0x20(%rsp)
 435275a:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 435275f:	48 3b 44 24 10       	cmp    0x10(%rsp),%rax
 4352764:	74 63                	je     43527c9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5c67>
 4352766:	48 8d 48 60          	lea    0x60(%rax),%rcx
 435276a:	48 89 4c 24 08       	mov    %rcx,0x8(%rsp)
 435276f:	48 8d 50 20          	lea    0x20(%rax),%rdx
 4352773:	48 85 c0             	test   %rax,%rax
 4352776:	75 15                	jne    435278d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5ca3>
 4352778:	eb 66                	jmp    43527e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5c50>
 435277a:	66 0f 1f 44 00 00    	nopw   0x0(%rax,%rax,1)
 4352780:	4c 89 ff             	mov    %r15,%rdi
 4352783:	e8 08 a8 47 ff       	call   37ccf90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x257b4a0>
 4352788:	48 85 c0             	test   %rax,%rax
 435278b:	74 53                	je     43527e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5c50>
 435278d:	48 39 2a             	cmp    %rbp,(%rdx)
 4352790:	0f 85 7a ff ff ff    	jne    4352710 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5d20>
 4352796:	48 8b 72 08          	mov    0x8(%rdx),%rsi
 435279a:	48 85 f6             	test   %rsi,%rsi
 435279d:	74 23                	je     43527c2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5c6e>
 435279f:	48 8b 52 10          	mov    0x10(%rdx),%rdx
 43527a3:	48 8d bc 24 a8 00 00 	lea    0xa8(%rsp),%rdi
 43527aa:	00 
 43527ab:	4c 89 e9             	mov    %r13,%rcx
 43527ae:	e8 8d b1 26 ff       	call   35bd940 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x278aaf0>
 43527b3:	0f b6 84 24 a8 00 00 	movzbl 0xa8(%rsp),%eax
 43527ba:	00 
 43527bb:	34 01                	xor    $0x1,%al
 43527bd:	e9 5f ff ff ff       	jmp    4352721 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5d0f>
 43527c2:	31 c0                	xor    %eax,%eax
 43527c4:	e9 58 ff ff ff       	jmp    4352721 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5d0f>
 43527c9:	31 c0                	xor    %eax,%eax
 43527cb:	48 8d 50 20          	lea    0x20(%rax),%rdx
 43527cf:	48 85 c0             	test   %rax,%rax
 43527d2:	75 b9                	jne    435278d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5ca3>
 43527d4:	66 66 66 2e 0f 1f 84 	data16 data16 cs nopw 0x0(%rax,%rax,1)
 43527db:	00 00 00 00 00 
 43527e0:	4d 39 e6             	cmp    %r12,%r14
 43527e3:	72 5c                	jb     4352841 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5bef>
 43527e5:	4c 8b 74 24 48       	mov    0x48(%rsp),%r14
 43527ea:	4d 01 e6             	add    %r12,%r14
 43527ed:	4c 89 f0             	mov    %r14,%rax
 43527f0:	48 c7 c1 ff ff ff ff 	mov    $0xffffffffffffffff,%rcx
 43527f7:	48 0f 42 c1          	cmovb  %rcx,%rax
 43527fb:	4c 0f 42 f0          	cmovb  %rax,%r14
 43527ff:	48 83 7c 24 50 02    	cmpq   $0x2,0x50(%rsp)
 4352805:	0f 85 85 fc ff ff    	jne    4352490 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5fa0>
 435280b:	e9 30 fc ff ff       	jmp    4352440 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5ff0>
 4352810:	31 c0                	xor    %eax,%eax
 4352812:	48 8d 50 20          	lea    0x20(%rax),%rdx
 4352816:	48 85 c0             	test   %rax,%rax
 4352819:	0f 85 84 fc ff ff    	jne    43524a3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x19f5f8d>
 435281f:	4c 89 f0             	mov    %r14,%rax
 4352822:	48 81 c4 c8 00 00 00 	add    $0xc8,%rsp
 4352829:	5b                   	pop    %rbx
 435282a:	41 5c                	pop    %r12
 435282c:	41 5d                	pop    %r13
 435282e:	41 5e                	pop    %r14
 4352830:	41 5f                	pop    %r15
 4352832:	5d                   	pop    %rbp
 4352833:	c3                   	ret
 4352834:	48 8d 3d 0d 4f 13 02 	lea    0x2134f0d(%rip),%rdi        # 6487748 <__register_atfork@plt+0x95bb8>
 435283b:	ff 15 df cc 18 02    	call   *0x218ccdf(%rip)        # 64df520 <__register_atfork@plt+0xed990>
 4352841:	48 8d 3d b8 51 13 02 	lea    0x21351b8(%rip),%rdi        # 6487a00 <__register_atfork@plt+0x95e70>
 4352848:	ff 15 fa cf 18 02    	call   *0x218cffa(%rip)        # 64df848 <__register_atfork@plt+0xedcb8>
