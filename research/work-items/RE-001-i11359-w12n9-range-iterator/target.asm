
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000004e18c50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f7e0>:
 4e18c50:	50                   	push   %rax
 4e18c51:	48 8b 07             	mov    (%rdi),%rax
 4e18c54:	48 85 c0             	test   %rax,%rax
 4e18c57:	0f 84 fe 00 00 00    	je     4e18d5b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f6d5>
 4e18c5d:	83 f8 01             	cmp    $0x1,%eax
 4e18c60:	75 3b                	jne    4e18c9d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f793>
 4e18c62:	48 8d 4f 08          	lea    0x8(%rdi),%rcx
 4e18c66:	48 8b 47 08          	mov    0x8(%rdi),%rax
 4e18c6a:	48 8b 57 10          	mov    0x10(%rdi),%rdx
 4e18c6e:	48 39 d0             	cmp    %rdx,%rax
 4e18c71:	75 1d                	jne    4e18c90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f7a0>
 4e18c73:	0f 10 47 18          	movups 0x18(%rdi),%xmm0
 4e18c77:	0f 11 01             	movups %xmm0,(%rcx)
 4e18c7a:	48 89 47 18          	mov    %rax,0x18(%rdi)
 4e18c7e:	48 89 57 20          	mov    %rdx,0x20(%rdi)
 4e18c82:	48 8b 47 08          	mov    0x8(%rdi),%rax
 4e18c86:	48 3b 47 10          	cmp    0x10(%rdi),%rax
 4e18c8a:	0f 84 cf 00 00 00    	je     4e18d5f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f6d1>
 4e18c90:	48 8d 50 18          	lea    0x18(%rax),%rdx
 4e18c94:	48 89 11             	mov    %rdx,(%rcx)
 4e18c97:	48 8d 50 08          	lea    0x8(%rax),%rdx
 4e18c9b:	59                   	pop    %rcx
 4e18c9c:	c3                   	ret
 4e18c9d:	48 8b 57 08          	mov    0x8(%rdi),%rdx
 4e18ca1:	48 8b 4f 20          	mov    0x20(%rdi),%rcx
 4e18ca5:	48 85 d2             	test   %rdx,%rdx
 4e18ca8:	0f 84 a4 00 00 00    	je     4e18d52 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f6de>
 4e18cae:	48 8b 47 18          	mov    0x18(%rdi),%rax
 4e18cb2:	48 39 ca             	cmp    %rcx,%rdx
 4e18cb5:	75 0a                	jne    4e18cc1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f76f>
 4e18cb7:	48 3b 47 30          	cmp    0x30(%rdi),%rax
 4e18cbb:	0f 84 9a 00 00 00    	je     4e18d5b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f6d5>
 4e18cc1:	48 8b 77 10          	mov    0x10(%rdi),%rsi
 4e18cc5:	0f b7 8a 12 01 00 00 	movzwl 0x112(%rdx),%ecx
 4e18ccc:	48 39 c8             	cmp    %rcx,%rax
 4e18ccf:	73 0f                	jae    4e18ce0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f750>
 4e18cd1:	48 89 d1             	mov    %rdx,%rcx
 4e18cd4:	eb 30                	jmp    4e18d06 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f72a>
 4e18cd6:	66 2e 0f 1f 84 00 00 	cs nopw 0x0(%rax,%rax,1)
 4e18cdd:	00 00 00
 4e18ce0:	48 8b 8a b0 00 00 00 	mov    0xb0(%rdx),%rcx
 4e18ce7:	48 85 c9             	test   %rcx,%rcx
 4e18cea:	0f 84 f0 00 00 00    	je     4e18de0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f650>
 4e18cf0:	48 ff c6             	inc    %rsi
 4e18cf3:	0f b7 82 10 01 00 00 	movzwl 0x110(%rdx),%eax
 4e18cfa:	48 89 ca             	mov    %rcx,%rdx
 4e18cfd:	66 3b 81 12 01 00 00 	cmp    0x112(%rcx),%ax
 4e18d04:	73 da                	jae    4e18ce0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f750>
 4e18d06:	48 89 c2             	mov    %rax,%rdx
 4e18d09:	48 c1 e2 04          	shl    $0x4,%rdx
 4e18d0d:	48 85 f6             	test   %rsi,%rsi
 4e18d10:	74 55                	je     4e18d67 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f6c9>
 4e18d12:	4c 8d 04 c1          	lea    (%rcx,%rax,8),%r8
 4e18d16:	49 81 c0 20 01 00 00 	add    $0x120,%r8
 4e18d1d:	49 89 f2             	mov    %rsi,%r10
 4e18d20:	49 83 e2 07          	and    $0x7,%r10
 4e18d24:	74 4a                	je     4e18d70 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f6c0>
 4e18d26:	45 31 db             	xor    %r11d,%r11d
 4e18d29:	0f 1f 80 00 00 00 00 	nopl   0x0(%rax)
 4e18d30:	4d 8b 08             	mov    (%r8),%r9
 4e18d33:	4d 8d 81 18 01 00 00 	lea    0x118(%r9),%r8
 4e18d3a:	49 ff c3             	inc    %r11
 4e18d3d:	4d 39 da             	cmp    %r11,%r10
 4e18d40:	75 ee                	jne    4e18d30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f700>
 4e18d42:	49 89 f2             	mov    %rsi,%r10
 4e18d45:	4d 29 da             	sub    %r11,%r10
 4e18d48:	48 83 fe 08          	cmp    $0x8,%rsi
 4e18d4c:	73 2b                	jae    4e18d79 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f6b7>
 4e18d4e:	31 f6                	xor    %esi,%esi
 4e18d50:	eb 6f                	jmp    4e18dc1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f66f>
 4e18d52:	48 85 c9             	test   %rcx,%rcx
 4e18d55:	0f 85 94 00 00 00    	jne    4e18def <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f641>
 4e18d5b:	31 c0                	xor    %eax,%eax
 4e18d5d:	59                   	pop    %rcx
 4e18d5e:	c3                   	ret
 4e18d5f:	31 c0                	xor    %eax,%eax
 4e18d61:	48 8d 50 08          	lea    0x8(%rax),%rdx
 4e18d65:	59                   	pop    %rcx
 4e18d66:	c3                   	ret
 4e18d67:	48 8d 70 01          	lea    0x1(%rax),%rsi
 4e18d6b:	49 89 c9             	mov    %rcx,%r9
 4e18d6e:	eb 51                	jmp    4e18dc1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f66f>
 4e18d70:	49 89 f2             	mov    %rsi,%r10
 4e18d73:	48 83 fe 08          	cmp    $0x8,%rsi
 4e18d77:	72 d5                	jb     4e18d4e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f6e2>
 4e18d79:	31 f6                	xor    %esi,%esi
 4e18d7b:	0f 1f 44 00 00       	nopl   0x0(%rax,%rax,1)
 4e18d80:	4d 8b 00             	mov    (%r8),%r8
 4e18d83:	4d 8b 80 18 01 00 00 	mov    0x118(%r8),%r8
 4e18d8a:	4d 8b 80 18 01 00 00 	mov    0x118(%r8),%r8
 4e18d91:	4d 8b 80 18 01 00 00 	mov    0x118(%r8),%r8
 4e18d98:	4d 8b 80 18 01 00 00 	mov    0x118(%r8),%r8
 4e18d9f:	4d 8b 80 18 01 00 00 	mov    0x118(%r8),%r8
 4e18da6:	4d 8b 80 18 01 00 00 	mov    0x118(%r8),%r8
 4e18dad:	4d 8b 88 18 01 00 00 	mov    0x118(%r8),%r9
 4e18db4:	4d 8d 81 18 01 00 00 	lea    0x118(%r9),%r8
 4e18dbb:	49 83 c2 f8          	add    $0xfffffffffffffff8,%r10
 4e18dbf:	75 bf                	jne    4e18d80 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf2f6b0>
 4e18dc1:	48 8d 04 c1          	lea    (%rcx,%rax,8),%rax
 4e18dc5:	48 05 b8 00 00 00    	add    $0xb8,%rax
 4e18dcb:	48 01 ca             	add    %rcx,%rdx
 4e18dce:	4c 89 4f 08          	mov    %r9,0x8(%rdi)
 4e18dd2:	48 c7 47 10 00 00 00 	movq   $0x0,0x10(%rdi)
 4e18dd9:	00
 4e18dda:	48 89 77 18          	mov    %rsi,0x18(%rdi)
 4e18dde:	59                   	pop    %rcx
 4e18ddf:	c3                   	ret
 4e18de0:	48 8d 3d 79 a9 68 01 	lea    0x168a979(%rip),%rdi        # 64a3760 <__register_atfork@plt+0xb1bd0>
 4e18de7:	ff 15 43 6a 6c 01    	call   *0x16c6a43(%rip)        # 64df830 <__register_atfork@plt+0xedca0>
 4e18ded:	0f 0b                	ud2
 4e18def:	48 8d 3d 52 a9 68 01 	lea    0x168a952(%rip),%rdi        # 64a3748 <__register_atfork@plt+0xb1bb8>
 4e18df6:	ff 15 34 6a 6c 01    	call   *0x16c6a34(%rip)        # 64df830 <__register_atfork@plt+0xedca0>
 4e18dfc:	0f 0b                	ud2
