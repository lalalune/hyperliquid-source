
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000589fa50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4a89e0>:
 589fa50:	53                   	push   %rbx
 589fa51:	48 83 ec 50          	sub    $0x50,%rsp
 589fa55:	48 89 fb             	mov    %rdi,%rbx
 589fa58:	f2 0f 11 44 24 40    	movsd  %xmm0,0x40(%rsp)
 589fa5e:	c6 44 24 38 03       	movb   $0x3,0x38(%rsp)
 589fa63:	48 8d 44 24 07       	lea    0x7(%rsp),%rax
 589fa68:	48 89 44 24 08       	mov    %rax,0x8(%rsp)
 589fa6d:	48 8d 05 bc 23 c1 00 	lea    0xc123bc(%rip),%rax        # 64b1e30 <__register_atfork@plt+0xc02a0>
 589fa74:	48 89 44 24 10       	mov    %rax,0x10(%rsp)
 589fa79:	48 8d 44 24 38       	lea    0x38(%rsp),%rax
 589fa7e:	48 89 44 24 18       	mov    %rax,0x18(%rsp)
 589fa83:	48 8b 05 46 04 c4 00 	mov    0xc40446(%rip),%rax        # 64dfed0 <__register_atfork@plt+0xee340>
 589fa8a:	48 89 44 24 20       	mov    %rax,0x20(%rsp)
 589fa8f:	48 8d 44 24 08       	lea    0x8(%rsp),%rax
 589fa94:	48 89 44 24 28       	mov    %rax,0x28(%rsp)
 589fa99:	48 8d 05 d0 74 f0 ff 	lea    -0xf8b30(%rip),%rax        # 57a6f70 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5a14c0>
 589faa0:	48 89 44 24 30       	mov    %rax,0x30(%rsp)
 589faa5:	48 8d 35 ce f5 ba fa 	lea    -0x5450a32(%rip),%rsi        # 44f07a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f93b6>
 589faac:	48 8d 54 24 18       	lea    0x18(%rsp),%rdx
 589fab1:	e8 da 27 ff fe       	call   4892290 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14b61a0>
 589fab6:	48 c7 43 28 04 00 00 	movq   $0x4,0x28(%rbx)
 589fabd:	00
 589fabe:	48 89 d8             	mov    %rbx,%rax
 589fac1:	48 83 c4 50          	add    $0x50,%rsp
 589fac5:	5b                   	pop    %rbx
 589fac6:	c3                   	ret
