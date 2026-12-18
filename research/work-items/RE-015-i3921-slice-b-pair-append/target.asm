
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002b7f4e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x31c8f50>:
 2b7f4e0:	41 57                	push   %r15
 2b7f4e2:	41 56                	push   %r14
 2b7f4e4:	41 54                	push   %r12
 2b7f4e6:	53                   	push   %rbx
 2b7f4e7:	50                   	push   %rax
 2b7f4e8:	49 89 f6             	mov    %rsi,%r14
 2b7f4eb:	48 89 fb             	mov    %rdi,%rbx
 2b7f4ee:	48 8b 07             	mov    (%rdi),%rax
 2b7f4f1:	48 b9 02 00 00 00 00 	movabs $0x8000000000000002,%rcx
 2b7f4f8:	00 00 80 
 2b7f4fb:	48 39 c8             	cmp    %rcx,%rax
 2b7f4fe:	77 3a                	ja     2b7f53a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x31c8ef6>
 2b7f500:	48 8d 73 08          	lea    0x8(%rbx),%rsi
 2b7f504:	4d 8b 7e 08          	mov    0x8(%r14),%r15
 2b7f508:	49 8b 4e 10          	mov    0x10(%r14),%rcx
 2b7f50c:	49 69 d7 c8 02 00 00 	imul   $0x2c8,%r15,%rdx
 2b7f513:	48 c7 04 11 07 00 00 	movq   $0x7,(%rcx,%rdx,1)
 2b7f51a:	00 
 2b7f51b:	48 89 44 11 08       	mov    %rax,0x8(%rcx,%rdx,1)
 2b7f520:	48 8d 3c 11          	lea    (%rcx,%rdx,1),%rdi
 2b7f524:	48 83 c7 10          	add    $0x10,%rdi
 2b7f528:	ba 90 00 00 00       	mov    $0x90,%edx
 2b7f52d:	ff 15 d5 ff 95 03    	call   *0x395ffd5(%rip)        # 64df508 <__register_atfork@plt+0xed978>
 2b7f533:	49 ff c7             	inc    %r15
 2b7f536:	4d 89 7e 08          	mov    %r15,0x8(%r14)
 2b7f53a:	48 8b 83 98 00 00 00 	mov    0x98(%rbx),%rax
 2b7f541:	4d 8b 3e             	mov    (%r14),%r15
 2b7f544:	4d 8b 66 08          	mov    0x8(%r14),%r12
 2b7f548:	48 b9 fd ff ff ff ff 	movabs $0x7ffffffffffffffd,%rcx
 2b7f54f:	ff ff 7f 
 2b7f552:	48 01 c1             	add    %rax,%rcx
 2b7f555:	48 83 f9 02          	cmp    $0x2,%rcx
 2b7f559:	72 38                	jb     2b7f593 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x31c8e9d>
 2b7f55b:	48 81 c3 a0 00 00 00 	add    $0xa0,%rbx
 2b7f562:	49 8b 4e 10          	mov    0x10(%r14),%rcx
 2b7f566:	49 69 d4 c8 02 00 00 	imul   $0x2c8,%r12,%rdx
 2b7f56d:	48 c7 04 11 07 00 00 	movq   $0x7,(%rcx,%rdx,1)
 2b7f574:	00 
 2b7f575:	48 89 44 11 08       	mov    %rax,0x8(%rcx,%rdx,1)
 2b7f57a:	48 8d 3c 11          	lea    (%rcx,%rdx,1),%rdi
 2b7f57e:	48 83 c7 10          	add    $0x10,%rdi
 2b7f582:	ba 90 00 00 00       	mov    $0x90,%edx
 2b7f587:	48 89 de             	mov    %rbx,%rsi
 2b7f58a:	ff 15 78 ff 95 03    	call   *0x395ff78(%rip)        # 64df508 <__register_atfork@plt+0xed978>
 2b7f590:	49 ff c4             	inc    %r12
 2b7f593:	4d 89 27             	mov    %r12,(%r15)
 2b7f596:	48 83 c4 08          	add    $0x8,%rsp
 2b7f59a:	5b                   	pop    %rbx
 2b7f59b:	41 5c                	pop    %r12
 2b7f59d:	41 5e                	pop    %r14
 2b7f59f:	41 5f                	pop    %r15
 2b7f5a1:	c3                   	ret
