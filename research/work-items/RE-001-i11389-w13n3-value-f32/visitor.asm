
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000589f6d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4a8d60>:
 589f6d0:	53                   	push   %rbx
 589f6d1:	48 83 ec 50          	sub    $0x50,%rsp
 589f6d5:	48 89 fb             	mov    %rdi,%rbx
 589f6d8:	f3 0f 5a c0          	cvtss2sd %xmm0,%xmm0
 589f6dc:	f2 0f 11 44 24 40    	movsd  %xmm0,0x40(%rsp)
 589f6e2:	c6 44 24 38 03       	movb   $0x3,0x38(%rsp)
 589f6e7:	48 8d 44 24 07       	lea    0x7(%rsp),%rax
 589f6ec:	48 89 44 24 08       	mov    %rax,0x8(%rsp)
 589f6f1:	48 8d 05 38 27 c1 00 	lea    0xc12738(%rip),%rax        # 64b1e30 <__register_atfork@plt+0xc02a0>
 589f6f8:	48 89 44 24 10       	mov    %rax,0x10(%rsp)
 589f6fd:	48 8d 44 24 38       	lea    0x38(%rsp),%rax
 589f702:	48 89 44 24 18       	mov    %rax,0x18(%rsp)
 589f707:	48 8b 05 c2 07 c4 00 	mov    0xc407c2(%rip),%rax        # 64dfed0 <__register_atfork@plt+0xee340>
 589f70e:	48 89 44 24 20       	mov    %rax,0x20(%rsp)
 589f713:	48 8d 44 24 08       	lea    0x8(%rsp),%rax
 589f718:	48 89 44 24 28       	mov    %rax,0x28(%rsp)
 589f71d:	48 8d 05 4c 78 f0 ff 	lea    -0xf87b4(%rip),%rax        # 57a6f70 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5a14c0>
 589f724:	48 89 44 24 30       	mov    %rax,0x30(%rsp)
 589f729:	48 8d 35 4a f9 ba fa 	lea    -0x54506b6(%rip),%rsi        # 44f07a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f93b6>
 589f730:	48 8d 54 24 18       	lea    0x18(%rsp),%rdx
 589f735:	e8 56 2b ff fe       	call   4892290 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14b61a0>
 589f73a:	48 c7 43 28 04 00 00 	movq   $0x4,0x28(%rbx)
 589f741:	00
 589f742:	48 89 d8             	mov    %rbx,%rax
 589f745:	48 83 c4 50          	add    $0x50,%rsp
 589f749:	5b                   	pop    %rbx
 589f74a:	c3                   	ret
