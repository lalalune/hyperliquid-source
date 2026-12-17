
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000046af5c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698e70>:
 46af5c0:	41 57                	push   %r15
 46af5c2:	41 56                	push   %r14
 46af5c4:	41 55                	push   %r13
 46af5c6:	41 54                	push   %r12
 46af5c8:	53                   	push   %rbx
 46af5c9:	48 83 ec 20          	sub    $0x20,%rsp
 46af5cd:	49 89 d6             	mov    %rdx,%r14
 46af5d0:	49 89 f7             	mov    %rsi,%r15
 46af5d3:	48 89 fb             	mov    %rdi,%rbx
 46af5d6:	49 bd 00 00 00 00 00 	movabs $0x8000000000000000,%r13
 46af5dd:	00 00 80
 46af5e0:	80 7a 0b 00          	cmpb   $0x0,0xb(%rdx)
 46af5e4:	74 32                	je     46af618 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698e18>
 46af5e6:	48 8d 7c 24 08       	lea    0x8(%rsp),%rdi
 46af5eb:	4c 89 f6             	mov    %r14,%rsi
 46af5ee:	ba 05 00 00 00       	mov    $0x5,%edx
 46af5f3:	e8 d8 00 6a ff       	call   3d4f6d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1ff8d60>
 46af5f8:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 46af5fd:	48 83 f8 02          	cmp    $0x2,%rax
 46af601:	74 32                	je     46af635 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698dfb>
 46af603:	48 8b 4c 24 10       	mov    0x10(%rsp),%rcx
 46af608:	4c 89 2b             	mov    %r13,(%rbx)
 46af60b:	48 89 43 08          	mov    %rax,0x8(%rbx)
 46af60f:	48 89 4b 10          	mov    %rcx,0x10(%rbx)
 46af613:	e9 76 01 00 00       	jmp    46af78e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698ca2>
 46af618:	48 8d 7c 24 08       	lea    0x8(%rsp),%rdi
 46af61d:	4c 89 f6             	mov    %r14,%rsi
 46af620:	ba 05 00 00 00       	mov    $0x5,%edx
 46af625:	e8 46 0c 6a ff       	call   3d50270 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1ff81c0>
 46af62a:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 46af62f:	48 83 f8 02          	cmp    $0x2,%rax
 46af633:	75 ce                	jne    46af603 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698e2d>
 46af635:	41 80 7e 0b 01       	cmpb   $0x1,0xb(%r14)
 46af63a:	75 1e                	jne    46af65a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698dd6>
 46af63c:	48 8d 35 7d a8 da fb 	lea    -0x4255783(%rip),%rsi        # 459ec0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee570>
 46af643:	ba 04 00 00 00       	mov    $0x4,%edx
 46af648:	4c 89 f7             	mov    %r14,%rdi
 46af64b:	e8 c0 6a b1 ff       	call   41c6110 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1b82320>
 46af650:	48 83 f8 02          	cmp    $0x2,%rax
 46af654:	0f 85 29 01 00 00    	jne    46af783 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698cad>
 46af65a:	49 8b 77 08          	mov    0x8(%r15),%rsi
 46af65e:	49 8b 57 10          	mov    0x10(%r15),%rdx
 46af662:	4c 89 f7             	mov    %r14,%rdi
 46af665:	e8 a6 6a b1 ff       	call   41c6110 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1b82320>
 46af66a:	48 83 f8 02          	cmp    $0x2,%rax
 46af66e:	0f 85 0f 01 00 00    	jne    46af783 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698cad>
 46af674:	45 0f b6 67 35       	movzbl 0x35(%r15),%r12d
 46af679:	41 80 7e 0b 01       	cmpb   $0x1,0xb(%r14)
 46af67e:	75 1e                	jne    46af69e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698d92>
 46af680:	48 8d 35 70 ad 12 fc 	lea    -0x3ed5290(%rip),%rsi        # 7da3f7 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x556e039>
 46af687:	ba 0a 00 00 00       	mov    $0xa,%edx
 46af68c:	4c 89 f7             	mov    %r14,%rdi
 46af68f:	e8 7c 6a b1 ff       	call   41c6110 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1b82320>
 46af694:	48 83 f8 02          	cmp    $0x2,%rax
 46af698:	0f 85 e5 00 00 00    	jne    46af783 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698cad>
 46af69e:	48 8d 7c 24 08       	lea    0x8(%rsp),%rdi
 46af6a3:	4c 89 f6             	mov    %r14,%rsi
 46af6a6:	4c 89 e2             	mov    %r12,%rdx
 46af6a9:	e8 32 21 6a ff       	call   3d517e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1ff6c50>
 46af6ae:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 46af6b3:	48 83 f8 02          	cmp    $0x2,%rax
 46af6b7:	0f 85 c1 00 00 00    	jne    46af77e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698cb2>
 46af6bd:	41 80 7e 0b 01       	cmpb   $0x1,0xb(%r14)
 46af6c2:	75 1e                	jne    46af6e2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698d4e>
 46af6c4:	48 8d 35 1d a5 da fb 	lea    -0x4255ae3(%rip),%rsi        # 459be8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee848>
 46af6cb:	ba 08 00 00 00       	mov    $0x8,%edx
 46af6d0:	4c 89 f7             	mov    %r14,%rdi
 46af6d3:	e8 38 6a b1 ff       	call   41c6110 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1b82320>
 46af6d8:	48 83 f8 02          	cmp    $0x2,%rax
 46af6dc:	0f 85 a1 00 00 00    	jne    46af783 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698cad>
 46af6e2:	49 8b 77 20          	mov    0x20(%r15),%rsi
 46af6e6:	49 8b 57 28          	mov    0x28(%r15),%rdx
 46af6ea:	4c 89 f7             	mov    %r14,%rdi
 46af6ed:	e8 1e 6a b1 ff       	call   41c6110 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1b82320>
 46af6f2:	48 83 f8 02          	cmp    $0x2,%rax
 46af6f6:	0f 85 87 00 00 00    	jne    46af783 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698cad>
 46af6fc:	41 80 7e 0b 01       	cmpb   $0x1,0xb(%r14)
 46af701:	75 1a                	jne    46af71d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698d13>
 46af703:	48 8d 35 f7 ac 12 fc 	lea    -0x3ed5309(%rip),%rsi        # 7da401 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x556e02f>
 46af70a:	ba 0d 00 00 00       	mov    $0xd,%edx
 46af70f:	4c 89 f7             	mov    %r14,%rdi
 46af712:	e8 f9 69 b1 ff       	call   41c6110 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1b82320>
 46af717:	48 83 f8 02          	cmp    $0x2,%rax
 46af71b:	75 66                	jne    46af783 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698cad>
 46af71d:	41 8b 57 30          	mov    0x30(%r15),%edx
 46af721:	48 8d 7c 24 08       	lea    0x8(%rsp),%rdi
 46af726:	4c 89 f6             	mov    %r14,%rsi
 46af729:	e8 b2 20 6a ff       	call   3d517e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1ff6c50>
 46af72e:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 46af733:	48 83 f8 02          	cmp    $0x2,%rax
 46af737:	75 45                	jne    46af77e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698cb2>
 46af739:	41 80 7e 0b 01       	cmpb   $0x1,0xb(%r14)
 46af73e:	75 1a                	jne    46af75a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698cd6>
 46af740:	48 8d 35 13 ad 12 fc 	lea    -0x3ed52ed(%rip),%rsi        # 7da45a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x556dfd6>
 46af747:	ba 0a 00 00 00       	mov    $0xa,%edx
 46af74c:	4c 89 f7             	mov    %r14,%rdi
 46af74f:	e8 bc 69 b1 ff       	call   41c6110 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1b82320>
 46af754:	48 83 f8 02          	cmp    $0x2,%rax
 46af758:	75 45                	jne    46af79f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698c91>
 46af75a:	49 83 c7 34          	add    $0x34,%r15
 46af75e:	48 8d 7c 24 08       	lea    0x8(%rsp),%rdi
 46af763:	4c 89 fe             	mov    %r15,%rsi
 46af766:	4c 89 f2             	mov    %r14,%rdx
 46af769:	e8 d2 1c 59 ff       	call   3c41440 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2106ff0>
 46af76e:	49 83 c5 04          	add    $0x4,%r13
 46af772:	4c 39 6c 24 08       	cmp    %r13,0x8(%rsp)
 46af777:	75 35                	jne    46af7ae <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698c82>
 46af779:	4c 89 2b             	mov    %r13,(%rbx)
 46af77c:	eb 10                	jmp    46af78e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698ca2>
 46af77e:	48 8b 54 24 10       	mov    0x10(%rsp),%rdx
 46af783:	4c 89 2b             	mov    %r13,(%rbx)
 46af786:	48 89 43 08          	mov    %rax,0x8(%rbx)
 46af78a:	48 89 53 10          	mov    %rdx,0x10(%rbx)
 46af78e:	48 89 d8             	mov    %rbx,%rax
 46af791:	48 83 c4 20          	add    $0x20,%rsp
 46af795:	5b                   	pop    %rbx
 46af796:	41 5c                	pop    %r12
 46af798:	41 5d                	pop    %r13
 46af79a:	41 5e                	pop    %r14
 46af79c:	41 5f                	pop    %r15
 46af79e:	c3                   	ret
 46af79f:	4c 89 6c 24 08       	mov    %r13,0x8(%rsp)
 46af7a4:	48 89 44 24 10       	mov    %rax,0x10(%rsp)
 46af7a9:	48 89 54 24 18       	mov    %rdx,0x18(%rsp)
 46af7ae:	48 8b 44 24 18       	mov    0x18(%rsp),%rax
 46af7b3:	48 89 43 10          	mov    %rax,0x10(%rbx)
 46af7b7:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 46af7bc:	48 89 03             	mov    %rax,(%rbx)
 46af7bf:	48 8b 44 24 10       	mov    0x10(%rsp),%rax
 46af7c4:	48 89 43 08          	mov    %rax,0x8(%rbx)
 46af7c8:	eb c4                	jmp    46af78e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1698ca2>
