
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000004c23c30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1124800>:
 4c23c30:	53                   	push   %rbx
 4c23c31:	44 0f b6 c2          	movzbl %dl,%r8d
 4c23c35:	41 8d 80 40 ff ff ff 	lea    -0xc0(%r8),%eax
 4c23c3c:	83 f8 20             	cmp    $0x20,%eax
 4c23c3f:	0f 87 06 02 00 00    	ja     4c23e4b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x11245e5>
 4c23c45:	4c 8d 05 18 96 ce fb 	lea    -0x43169e8(%rip),%r8        # 90d264 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x543b1cc>
 4c23c4c:	49 63 04 80          	movslq (%r8,%rax,4),%rax
 4c23c50:	4c 01 c0             	add    %r8,%rax
 4c23c53:	ff e0                	jmp    *%rax
 4c23c55:	48 8b 46 10          	mov    0x10(%rsi),%rax
 4c23c59:	48 8b 4e 18          	mov    0x18(%rsi),%rcx
 4c23c5d:	48 83 f9 04          	cmp    $0x4,%rcx
 4c23c61:	0f 82 14 01 00 00    	jb     4c23d7b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x11246b5>
 4c23c67:	48 83 c1 fc          	add    $0xfffffffffffffffc,%rcx
 4c23c6b:	8b 10                	mov    (%rax),%edx
 4c23c6d:	48 83 c0 04          	add    $0x4,%rax
 4c23c71:	0f ca                	bswap  %edx
 4c23c73:	48 89 46 10          	mov    %rax,0x10(%rsi)
 4c23c77:	48 89 4e 18          	mov    %rcx,0x18(%rsi)
 4c23c7b:	66 0f 6e c2          	movd   %edx,%xmm0
 4c23c7f:	48 89 fb             	mov    %rdi,%rbx
 4c23c82:	e8 49 ba c7 00       	call   589f6d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4a8d60>
 4c23c87:	48 89 d8             	mov    %rbx,%rax
 4c23c8a:	5b                   	pop    %rbx
 4c23c8b:	c3                   	ret
 4c23c8c:	48 8b 4e 10          	mov    0x10(%rsi),%rcx
 4c23c90:	48 8b 56 18          	mov    0x18(%rsi),%rdx
 4c23c94:	48 83 fa 08          	cmp    $0x8,%rdx
 4c23c98:	0f 82 56 01 00 00    	jb     4c23df4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x112463c>
 4c23c9e:	48 83 c2 f8          	add    $0xfffffffffffffff8,%rdx
 4c23ca2:	48 8b 01             	mov    (%rcx),%rax
 4c23ca5:	48 83 c1 08          	add    $0x8,%rcx
 4c23ca9:	48 0f c8             	bswap  %rax
 4c23cac:	48 89 4e 10          	mov    %rcx,0x10(%rsi)
 4c23cb0:	48 89 56 18          	mov    %rdx,0x18(%rsi)
 4c23cb4:	48 89 fb             	mov    %rdi,%rbx
 4c23cb7:	48 89 c6             	mov    %rax,%rsi
 4c23cba:	e8 31 01 c8 00       	call   58a3df0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4a4640>
 4c23cbf:	48 89 d8             	mov    %rbx,%rax
 4c23cc2:	5b                   	pop    %rbx
 4c23cc3:	c3                   	ret
 4c23cc4:	48 8b 4e 10          	mov    0x10(%rsi),%rcx
 4c23cc8:	48 8b 56 18          	mov    0x18(%rsi),%rdx
 4c23ccc:	48 83 fa 04          	cmp    $0x4,%rdx
 4c23cd0:	0f 82 1e 01 00 00    	jb     4c23df4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x112463c>
 4c23cd6:	48 83 c2 fc          	add    $0xfffffffffffffffc,%rdx
 4c23cda:	8b 01                	mov    (%rcx),%eax
 4c23cdc:	48 83 c1 04          	add    $0x4,%rcx
 4c23ce0:	0f c8                	bswap  %eax
 4c23ce2:	48 89 4e 10          	mov    %rcx,0x10(%rsi)
 4c23ce6:	48 89 56 18          	mov    %rdx,0x18(%rsi)
 4c23cea:	48 89 fb             	mov    %rdi,%rbx
 4c23ced:	89 c6                	mov    %eax,%esi
 4c23cef:	e8 dc eb c7 00       	call   58a28d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4a5b60>
 4c23cf4:	48 89 d8             	mov    %rbx,%rax
 4c23cf7:	5b                   	pop    %rbx
 4c23cf8:	c3                   	ret
 4c23cf9:	48 8b 4e 10          	mov    0x10(%rsi),%rcx
 4c23cfd:	48 8b 56 18          	mov    0x18(%rsi),%rdx
 4c23d01:	48 83 fa 08          	cmp    $0x8,%rdx
 4c23d05:	0f 82 e9 00 00 00    	jb     4c23df4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x112463c>
 4c23d0b:	48 83 c2 f8          	add    $0xfffffffffffffff8,%rdx
 4c23d0f:	48 8b 01             	mov    (%rcx),%rax
 4c23d12:	48 83 c1 08          	add    $0x8,%rcx
 4c23d16:	48 0f c8             	bswap  %rax
 4c23d19:	48 89 4e 10          	mov    %rcx,0x10(%rsi)
 4c23d1d:	48 89 56 18          	mov    %rdx,0x18(%rsi)
 4c23d21:	48 89 fb             	mov    %rdi,%rbx
 4c23d24:	48 89 c6             	mov    %rax,%rsi
 4c23d27:	e8 34 c8 c9 00       	call   58c0560 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x487ed0>
 4c23d2c:	48 89 d8             	mov    %rbx,%rax
 4c23d2f:	5b                   	pop    %rbx
 4c23d30:	c3                   	ret
 4c23d31:	48 8b 4e 10          	mov    0x10(%rsi),%rcx
 4c23d35:	48 8b 56 18          	mov    0x18(%rsi),%rdx
 4c23d39:	48 83 fa 02          	cmp    $0x2,%rdx
 4c23d3d:	0f 82 b1 00 00 00    	jb     4c23df4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x112463c>
 4c23d43:	48 83 c2 fe          	add    $0xfffffffffffffffe,%rdx
 4c23d47:	0f b7 01             	movzwl (%rcx),%eax
 4c23d4a:	48 83 c1 02          	add    $0x2,%rcx
 4c23d4e:	66 c1 c0 08          	rol    $0x8,%ax
 4c23d52:	48 89 4e 10          	mov    %rcx,0x10(%rsi)
 4c23d56:	48 89 56 18          	mov    %rdx,0x18(%rsi)
 4c23d5a:	48 89 fb             	mov    %rdi,%rbx
 4c23d5d:	89 c6                	mov    %eax,%esi
 4c23d5f:	e8 6c a0 c9 00       	call   58bddd0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x48a660>
 4c23d64:	48 89 d8             	mov    %rbx,%rax
 4c23d67:	5b                   	pop    %rbx
 4c23d68:	c3                   	ret
 4c23d69:	48 8b 46 10          	mov    0x10(%rsi),%rax
 4c23d6d:	48 8b 4e 18          	mov    0x18(%rsi),%rcx
 4c23d71:	48 83 f9 08          	cmp    $0x8,%rcx
 4c23d75:	0f 83 22 01 00 00    	jae    4c23e9d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1124593>
 4c23d7b:	48 01 c8             	add    %rcx,%rax
 4c23d7e:	48 89 46 10          	mov    %rax,0x10(%rsi)
 4c23d82:	eb 77                	jmp    4c23dfb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1124635>
 4c23d84:	48 8b 4e 10          	mov    0x10(%rsi),%rcx
 4c23d88:	48 8b 56 18          	mov    0x18(%rsi),%rdx
 4c23d8c:	48 83 fa 04          	cmp    $0x4,%rdx
 4c23d90:	72 62                	jb     4c23df4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x112463c>
 4c23d92:	48 83 c2 fc          	add    $0xfffffffffffffffc,%rdx
 4c23d96:	8b 01                	mov    (%rcx),%eax
 4c23d98:	48 83 c1 04          	add    $0x4,%rcx
 4c23d9c:	0f c8                	bswap  %eax
 4c23d9e:	48 89 4e 10          	mov    %rcx,0x10(%rsi)
 4c23da2:	48 89 56 18          	mov    %rdx,0x18(%rsi)
 4c23da6:	48 89 fb             	mov    %rdi,%rbx
 4c23da9:	89 c6                	mov    %eax,%esi
 4c23dab:	e8 a0 a6 c9 00       	call   58be450 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x489fe0>
 4c23db0:	48 89 d8             	mov    %rbx,%rax
 4c23db3:	5b                   	pop    %rbx
 4c23db4:	c3                   	ret
 4c23db5:	48 8b 4e 18          	mov    0x18(%rsi),%rcx
 4c23db9:	48 85 c9             	test   %rcx,%rcx
 4c23dbc:	74 45                	je     4c23e03 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x112462d>
 4c23dbe:	48 8b 56 10          	mov    0x10(%rsi),%rdx
 4c23dc2:	48 ff c9             	dec    %rcx
 4c23dc5:	0f b6 02             	movzbl (%rdx),%eax
 4c23dc8:	48 ff c2             	inc    %rdx
 4c23dcb:	48 89 56 10          	mov    %rdx,0x10(%rsi)
 4c23dcf:	48 89 4e 18          	mov    %rcx,0x18(%rsi)
 4c23dd3:	48 89 fb             	mov    %rdi,%rbx
 4c23dd6:	89 c6                	mov    %eax,%esi
 4c23dd8:	e8 63 f0 c6 00       	call   5892e40 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4b55f0>
 4c23ddd:	48 89 d8             	mov    %rbx,%rax
 4c23de0:	5b                   	pop    %rbx
 4c23de1:	c3                   	ret
 4c23de2:	48 8b 4e 10          	mov    0x10(%rsi),%rcx
 4c23de6:	48 8b 56 18          	mov    0x18(%rsi),%rdx
 4c23dea:	48 83 fa 02          	cmp    $0x2,%rdx
 4c23dee:	0f 83 d1 00 00 00    	jae    4c23ec5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x112456b>
 4c23df4:	48 01 d1             	add    %rdx,%rcx
 4c23df7:	48 89 4e 10          	mov    %rcx,0x10(%rsi)
 4c23dfb:	48 c7 46 18 00 00 00 	movq   $0x0,0x18(%rsi)
 4c23e02:	00
 4c23e03:	c6 07 01             	movb   $0x1,(%rdi)
 4c23e06:	48 8d 05 0b 39 87 01 	lea    0x187390b(%rip),%rax        # 6497718 <__register_atfork@plt+0xa5b88>
 4c23e0d:	48 89 47 08          	mov    %rax,0x8(%rdi)
 4c23e11:	48 c7 47 28 04 00 00 	movq   $0x4,0x28(%rdi)
 4c23e18:	00
 4c23e19:	48 89 f8             	mov    %rdi,%rax
 4c23e1c:	5b                   	pop    %rbx
 4c23e1d:	c3                   	ret
 4c23e1e:	48 8b 4e 18          	mov    0x18(%rsi),%rcx
 4c23e22:	48 85 c9             	test   %rcx,%rcx
 4c23e25:	74 dc                	je     4c23e03 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x112462d>
 4c23e27:	48 8b 56 10          	mov    0x10(%rsi),%rdx
 4c23e2b:	48 ff c9             	dec    %rcx
 4c23e2e:	0f b6 02             	movzbl (%rdx),%eax
 4c23e31:	48 ff c2             	inc    %rdx
 4c23e34:	48 89 56 10          	mov    %rdx,0x10(%rsi)
 4c23e38:	48 89 4e 18          	mov    %rcx,0x18(%rsi)
 4c23e3c:	48 89 fb             	mov    %rdi,%rbx
 4c23e3f:	89 c6                	mov    %eax,%esi
 4c23e41:	e8 aa b2 c6 00       	call   588f0f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4b9340>
 4c23e46:	48 89 d8             	mov    %rbx,%rax
 4c23e49:	5b                   	pop    %rbx
 4c23e4a:	c3                   	ret
 4c23e4b:	45 85 c0             	test   %r8d,%r8d
 4c23e4e:	0f 84 97 00 00 00    	je     4c23eeb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1124545>
 4c23e54:	c6 07 02             	movb   $0x2,(%rdi)
 4c23e57:	88 57 01             	mov    %dl,0x1(%rdi)
 4c23e5a:	88 4f 02             	mov    %cl,0x2(%rdi)
 4c23e5d:	48 c7 47 28 04 00 00 	movq   $0x4,0x28(%rdi)
 4c23e64:	00
 4c23e65:	48 89 f8             	mov    %rdi,%rax
 4c23e68:	5b                   	pop    %rbx
 4c23e69:	c3                   	ret
 4c23e6a:	31 c0                	xor    %eax,%eax
 4c23e6c:	eb 12                	jmp    4c23e80 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x11245b0>
 4c23e6e:	0f b6 f1             	movzbl %cl,%esi
 4c23e71:	48 89 fb             	mov    %rdi,%rbx
 4c23e74:	e8 77 b2 c6 00       	call   588f0f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4b9340>
 4c23e79:	48 89 d8             	mov    %rbx,%rax
 4c23e7c:	5b                   	pop    %rbx
 4c23e7d:	c3                   	ret
 4c23e7e:	b0 01                	mov    $0x1,%al
 4c23e80:	0f b6 f0             	movzbl %al,%esi
 4c23e83:	48 89 fb             	mov    %rdi,%rbx
 4c23e86:	e8 85 6e c4 00       	call   586ad10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4dd720>
 4c23e8b:	48 89 d8             	mov    %rbx,%rax
 4c23e8e:	5b                   	pop    %rbx
 4c23e8f:	c3                   	ret
 4c23e90:	48 89 fb             	mov    %rdi,%rbx
 4c23e93:	e8 38 91 c4 00       	call   586cfd0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4db460>
 4c23e98:	48 89 d8             	mov    %rbx,%rax
 4c23e9b:	5b                   	pop    %rbx
 4c23e9c:	c3                   	ret
 4c23e9d:	48 83 c1 f8          	add    $0xfffffffffffffff8,%rcx
 4c23ea1:	48 8b 10             	mov    (%rax),%rdx
 4c23ea4:	48 0f ca             	bswap  %rdx
 4c23ea7:	48 83 c0 08          	add    $0x8,%rax
 4c23eab:	48 89 46 10          	mov    %rax,0x10(%rsi)
 4c23eaf:	48 89 4e 18          	mov    %rcx,0x18(%rsi)
 4c23eb3:	66 48 0f 6e c2       	movq   %rdx,%xmm0
 4c23eb8:	48 89 fb             	mov    %rdi,%rbx
 4c23ebb:	e8 90 bb c7 00       	call   589fa50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4a89e0>
 4c23ec0:	48 89 d8             	mov    %rbx,%rax
 4c23ec3:	5b                   	pop    %rbx
 4c23ec4:	c3                   	ret
 4c23ec5:	48 83 c2 fe          	add    $0xfffffffffffffffe,%rdx
 4c23ec9:	0f b7 01             	movzwl (%rcx),%eax
 4c23ecc:	48 83 c1 02          	add    $0x2,%rcx
 4c23ed0:	66 c1 c0 08          	rol    $0x8,%ax
 4c23ed4:	48 89 4e 10          	mov    %rcx,0x10(%rsi)
 4c23ed8:	48 89 56 18          	mov    %rdx,0x18(%rsi)
 4c23edc:	48 89 fb             	mov    %rdi,%rbx
 4c23edf:	89 c6                	mov    %eax,%esi
 4c23ee1:	e8 5a dd c7 00       	call   58a1c40 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4a67f0>
 4c23ee6:	48 89 d8             	mov    %rbx,%rax
 4c23ee9:	5b                   	pop    %rbx
 4c23eea:	c3                   	ret
 4c23eeb:	0f b6 f1             	movzbl %cl,%esi
 4c23eee:	48 89 fb             	mov    %rdi,%rbx
 4c23ef1:	e8 4a ef c6 00       	call   5892e40 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4b55f0>
 4c23ef6:	48 89 d8             	mov    %rbx,%rax
 4c23ef9:	5b                   	pop    %rbx
 4c23efa:	c3                   	ret
