
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002e84d00 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec3730>:
 2e84d00:	50                   	push   %rax
 2e84d01:	0f b6 47 29          	movzbl 0x29(%rdi),%eax
 2e84d05:	85 c0                	test   %eax,%eax
 2e84d07:	74 10                	je     2e84d19 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec3717>
 2e84d09:	83 f8 01             	cmp    $0x1,%eax
 2e84d0c:	74 16                	je     2e84d24 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec370c>
 2e84d0e:	81 7a 18 00 ca 9a 3b 	cmpl   $0x3b9aca00,0x18(%rdx)
 2e84d15:	75 0d                	jne    2e84d24 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec370c>
 2e84d17:	eb 0d                	jmp    2e84d26 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec370a>
 2e84d19:	40 84 f6             	test   %sil,%sil
 2e84d1c:	74 08                	je     2e84d26 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec370a>
 2e84d1e:	80 7f 28 00          	cmpb   $0x0,0x28(%rdi)
 2e84d22:	75 02                	jne    2e84d26 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec370a>
 2e84d24:	58                   	pop    %rax
 2e84d25:	c3                   	ret
 2e84d26:	c6 47 29 01          	movb   $0x1,0x29(%rdi)
 2e84d2a:	48 89 d0             	mov    %rdx,%rax
 2e84d2d:	8b 52 38             	mov    0x38(%rdx),%edx
 2e84d30:	81 fa 00 ca 9a 3b    	cmp    $0x3b9aca00,%edx
 2e84d36:	74 51                	je     2e84d89 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec36a7>
 2e84d38:	48 8b 0f             	mov    (%rdi),%rcx
 2e84d3b:	48 8b 70 30          	mov    0x30(%rax),%rsi
 2e84d3f:	48 01 ce             	add    %rcx,%rsi
 2e84d42:	0f 90 c0             	seto   %al
 2e84d45:	48 85 c9             	test   %rcx,%rcx
 2e84d48:	0f 98 c1             	sets   %cl
 2e84d4b:	30 c1                	xor    %al,%cl
 2e84d4d:	75 21                	jne    2e84d70 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec36c0>
 2e84d4f:	03 57 08             	add    0x8(%rdi),%edx
 2e84d52:	81 fa 00 ca 9a 3b    	cmp    $0x3b9aca00,%edx
 2e84d58:	72 0b                	jb     2e84d65 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec36cb>
 2e84d5a:	48 ff c6             	inc    %rsi
 2e84d5d:	70 11                	jo     2e84d70 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec36c0>
 2e84d5f:	81 c2 00 36 65 c4    	add    $0xc4653600,%edx
 2e84d65:	48 8b 7f 20          	mov    0x20(%rdi),%rdi
 2e84d69:	58                   	pop    %rax
 2e84d6a:	ff 25 d0 ba 65 03    	jmp    *0x365bad0(%rip)        # 64e0840 <__register_atfork@plt+0xeecb0>
 2e84d70:	48 8d 3d 4a 55 ac fd 	lea    -0x253aab6(%rip),%rdi        # 94a2c1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x53fe16f>
 2e84d77:	48 8d 15 12 f3 63 03 	lea    0x363f312(%rip),%rdx        # 64c4090 <__register_atfork@plt+0xd2500>
 2e84d7e:	be 28 00 00 00       	mov    $0x28,%esi
 2e84d83:	ff 15 e7 a9 65 03    	call   *0x365a9e7(%rip)        # 64df770 <__register_atfork@plt+0xedbe0>
 2e84d89:	48 8d 3d 3d c3 79 fd 	lea    -0x2863cc3(%rip),%rdi        # 6210cd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5727363>
 2e84d90:	48 8d 15 b1 5f 5d 03 	lea    0x35d5fb1(%rip),%rdx        # 645ad48 <__register_atfork@plt+0x691b8>
 2e84d97:	be 1f 00 00 00       	mov    $0x1f,%esi
 2e84d9c:	ff 15 ce a9 65 03    	call   *0x365a9ce(%rip)        # 64df770 <__register_atfork@plt+0xedbe0>
