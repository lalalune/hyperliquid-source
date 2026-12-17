
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002699d20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x36ae710>:
 2699d20:	41 57                	push   %r15
 2699d22:	41 56                	push   %r14
 2699d24:	53                   	push   %rbx
 2699d25:	48 81 ec 90 00 00 00 	sub    $0x90,%rsp
 2699d2c:	49 89 d7             	mov    %rdx,%r15
 2699d2f:	48 89 fb             	mov    %rdi,%rbx
 2699d32:	48 8b 06             	mov    (%rsi),%rax
 2699d35:	48 89 04 24          	mov    %rax,(%rsp)
 2699d39:	8b 46 18             	mov    0x18(%rsi),%eax
 2699d3c:	89 44 24 30          	mov    %eax,0x30(%rsp)
 2699d40:	0f 10 46 08          	movups 0x8(%rsi),%xmm0
 2699d44:	0f 29 44 24 20       	movaps %xmm0,0x20(%rsp)
 2699d49:	8b 46 2c             	mov    0x2c(%rsi),%eax
 2699d4c:	89 44 24 50          	mov    %eax,0x50(%rsp)
 2699d50:	0f 10 46 1c          	movups 0x1c(%rsi),%xmm0
 2699d54:	0f 29 44 24 40       	movaps %xmm0,0x40(%rsp)
 2699d59:	48 89 e0             	mov    %rsp,%rax
 2699d5c:	48 89 44 24 60       	mov    %rax,0x60(%rsp)
 2699d61:	48 8b 05 58 c4 e4 03 	mov    0x3e4c458(%rip),%rax        # 64e61c0 <__register_atfork@plt+0xf4630>
 2699d68:	48 89 44 24 68       	mov    %rax,0x68(%rsp)
 2699d6d:	48 8d 44 24 20       	lea    0x20(%rsp),%rax
 2699d72:	48 89 44 24 70       	mov    %rax,0x70(%rsp)
 2699d77:	48 8b 05 4a c4 e4 03 	mov    0x3e4c44a(%rip),%rax        # 64e61c8 <__register_atfork@plt+0xf4638>
 2699d7e:	48 89 44 24 78       	mov    %rax,0x78(%rsp)
 2699d83:	48 8d 4c 24 40       	lea    0x40(%rsp),%rcx
 2699d88:	48 89 8c 24 80 00 00 	mov    %rcx,0x80(%rsp)
 2699d8f:	00
 2699d90:	48 89 84 24 88 00 00 	mov    %rax,0x88(%rsp)
 2699d97:	00
 2699d98:	48 8d 35 c1 d3 da fd 	lea    -0x2252c3f(%rip),%rsi        # 447160 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x59012d0>
 2699d9f:	48 8d 7c 24 08       	lea    0x8(%rsp),%rdi
 2699da4:	48 8d 54 24 60       	lea    0x60(%rsp),%rdx
 2699da9:	ff 15 39 59 e4 03    	call   *0x3e45939(%rip)        # 64df6e8 <__register_atfork@plt+0xedb58>
 2699daf:	4c 8b 74 24 10       	mov    0x10(%rsp),%r14
 2699db4:	48 8b 54 24 18       	mov    0x18(%rsp),%rdx
 2699db9:	4c 89 ff             	mov    %r15,%rdi
 2699dbc:	4c 89 f6             	mov    %r14,%rsi
 2699dbf:	e8 2c ee f4 ff       	call   25e8bf0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x375f840>
 2699dc4:	48 b9 00 00 00 00 00 	movabs $0x8000000000000000,%rcx
 2699dcb:	00 00 80
 2699dce:	48 83 f8 02          	cmp    $0x2,%rax
 2699dd2:	75 13                	jne    2699de7 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x36ae649>
 2699dd4:	48 83 c9 04          	or     $0x4,%rcx
 2699dd8:	48 89 0b             	mov    %rcx,(%rbx)
 2699ddb:	48 8b 74 24 08       	mov    0x8(%rsp),%rsi
 2699de0:	48 85 f6             	test   %rsi,%rsi
 2699de3:	75 17                	jne    2699dfc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x36ae634>
 2699de5:	eb 20                	jmp    2699e07 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x36ae629>
 2699de7:	48 89 43 08          	mov    %rax,0x8(%rbx)
 2699deb:	48 89 53 10          	mov    %rdx,0x10(%rbx)
 2699def:	48 89 0b             	mov    %rcx,(%rbx)
 2699df2:	48 8b 74 24 08       	mov    0x8(%rsp),%rsi
 2699df7:	48 85 f6             	test   %rsi,%rsi
 2699dfa:	74 0b                	je     2699e07 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x36ae629>
 2699dfc:	4c 89 f7             	mov    %r14,%rdi
 2699dff:	31 d2                	xor    %edx,%edx
 2699e01:	ff 15 99 56 e4 03    	call   *0x3e45699(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 2699e07:	48 89 d8             	mov    %rbx,%rax
 2699e0a:	48 81 c4 90 00 00 00 	add    $0x90,%rsp
 2699e11:	5b                   	pop    %rbx
 2699e12:	41 5e                	pop    %r14
 2699e14:	41 5f                	pop    %r15
 2699e16:	c3                   	ret
 2699e17:	48 89 c3             	mov    %rax,%rbx
 2699e1a:	48 8b 74 24 08       	mov    0x8(%rsp),%rsi
 2699e1f:	48 85 f6             	test   %rsi,%rsi
 2699e22:	74 0b                	je     2699e2f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x36ae601>
 2699e24:	4c 89 f7             	mov    %r14,%rdi
 2699e27:	31 d2                	xor    %edx,%edx
 2699e29:	ff 15 71 56 e4 03    	call   *0x3e45671(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 2699e2f:	48 89 df             	mov    %rbx,%rdi
 2699e32:	e8 19 6c d5 03       	call   63f0a50 <_Unwind_Resume@plt>
