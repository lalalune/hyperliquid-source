
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000484ca30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fba00>:
 484ca30:	55                   	push   %rbp
 484ca31:	41 57                	push   %r15
 484ca33:	41 56                	push   %r14
 484ca35:	41 55                	push   %r13
 484ca37:	41 54                	push   %r12
 484ca39:	53                   	push   %rbx
 484ca3a:	48 83 ec 78          	sub    $0x78,%rsp
 484ca3e:	48 89 fb             	mov    %rdi,%rbx
 484ca41:	4c 8b 2e             	mov    (%rsi),%r13
 484ca44:	4d 85 ed             	test   %r13,%r13
 484ca47:	74 09                	je     484ca52 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb9de>
 484ca49:	4c 8b 66 08          	mov    0x8(%rsi),%r12
 484ca4d:	4d 39 e5             	cmp    %r12,%r13
 484ca50:	75 35                	jne    484ca87 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb9a9>
 484ca52:	48 8d 7b 08          	lea    0x8(%rbx),%rdi
 484ca56:	48 8d 15 6b d8 c4 01 	lea    0x1c4d86b(%rip),%rdx        # 649a2c8 <__register_atfork@plt+0xa8738>
 484ca5d:	48 8d 0d 94 ae c4 01 	lea    0x1c4ae94(%rip),%rcx        # 64978f8 <__register_atfork@plt+0xa5d68>
 484ca64:	31 f6                	xor    %esi,%esi
 484ca66:	e8 b5 62 f8 ff       	call   47d2d20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1575710>
 484ca6b:	48 b8 00 00 00 00 00 	movabs $0x8000000000000000,%rax
 484ca72:	00 00 80
 484ca75:	48 89 03             	mov    %rax,(%rbx)
 484ca78:	48 83 c4 78          	add    $0x78,%rsp
 484ca7c:	5b                   	pop    %rbx
 484ca7d:	41 5c                	pop    %r12
 484ca7f:	41 5d                	pop    %r13
 484ca81:	41 5e                	pop    %r14
 484ca83:	41 5f                	pop    %r15
 484ca85:	5d                   	pop    %rbp
 484ca86:	c3                   	ret
 484ca87:	4c 8b 7e 10          	mov    0x10(%rsi),%r15
 484ca8b:	49 83 ff ff          	cmp    $0xffffffffffffffff,%r15
 484ca8f:	0f 84 db 01 00 00    	je     484cc70 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb7c0>
 484ca95:	41 0f b6 75 00       	movzbl 0x0(%r13),%esi
 484ca9a:	48 89 e7             	mov    %rsp,%rdi
 484ca9d:	e8 ee 54 04 01       	call   5891f90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4b64a0>
 484caa2:	0f b6 04 24          	movzbl (%rsp),%eax
 484caa6:	3c 09                	cmp    $0x9,%al
 484caa8:	0f 85 b8 00 00 00    	jne    484cb66 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb8ca>
 484caae:	4c 8b 74 24 08       	mov    0x8(%rsp),%r14
 484cab3:	4c 89 f0             	mov    %r14,%rax
 484cab6:	48 f7 d8             	neg    %rax
 484cab9:	70 97                	jo     484ca52 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb9de>
 484cabb:	49 8d 45 01          	lea    0x1(%r13),%rax
 484cabf:	48 8b 4c 24 10       	mov    0x10(%rsp),%rcx
 484cac4:	48 89 4c 24 28       	mov    %rcx,0x28(%rsp)
 484cac9:	4c 39 e0             	cmp    %r12,%rax
 484cacc:	0f 84 bc 00 00 00    	je     484cb8e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb8a2>
 484cad2:	49 83 ff fe          	cmp    $0xfffffffffffffffe,%r15
 484cad6:	0f 84 a1 01 00 00    	je     484cc7d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb7b3>
 484cadc:	48 8b 6c 24 18       	mov    0x18(%rsp),%rbp
 484cae1:	0f b6 30             	movzbl (%rax),%esi
 484cae4:	48 89 e7             	mov    %rsp,%rdi
 484cae7:	e8 44 05 09 01       	call   58dd030 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46b400>
 484caec:	0f b6 04 24          	movzbl (%rsp),%eax
 484caf0:	3c 09                	cmp    $0x9,%al
 484caf2:	0f 85 b6 00 00 00    	jne    484cbae <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb882>
 484caf8:	49 83 c5 02          	add    $0x2,%r13
 484cafc:	4d 39 e5             	cmp    %r12,%r13
 484caff:	0f 84 14 01 00 00    	je     484cc19 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb817>
 484cb05:	49 83 ff fd          	cmp    $0xfffffffffffffffd,%r15
 484cb09:	0f 84 7d 01 00 00    	je     484cc8c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb7a4>
 484cb0f:	0f 10 44 24 08       	movups 0x8(%rsp),%xmm0
 484cb14:	0f 29 44 24 50       	movaps %xmm0,0x50(%rsp)
 484cb19:	41 0f b6 75 00       	movzbl 0x0(%r13),%esi
 484cb1e:	48 89 e7             	mov    %rsp,%rdi
 484cb21:	e8 4a cb 04 01       	call   5899670 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4aedc0>
 484cb26:	8b 0c 24             	mov    (%rsp),%ecx
 484cb29:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 484cb2e:	48 8b 54 24 20       	mov    0x20(%rsp),%rdx
 484cb33:	0f 10 44 24 10       	movups 0x10(%rsp),%xmm0
 484cb38:	0f 29 44 24 30       	movaps %xmm0,0x30(%rsp)
 484cb3d:	48 89 54 24 40       	mov    %rdx,0x40(%rsp)
 484cb42:	83 f9 01             	cmp    $0x1,%ecx
 484cb45:	0f 85 88 00 00 00    	jne    484cbd3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb85d>
 484cb4b:	48 8b 4c 24 40       	mov    0x40(%rsp),%rcx
 484cb50:	48 89 4b 20          	mov    %rcx,0x20(%rbx)
 484cb54:	0f 28 44 24 30       	movaps 0x30(%rsp),%xmm0
 484cb59:	0f 11 43 10          	movups %xmm0,0x10(%rbx)
 484cb5d:	48 89 43 08          	mov    %rax,0x8(%rbx)
 484cb61:	e9 df 00 00 00       	jmp    484cc45 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb7eb>
 484cb66:	8b 4c 24 01          	mov    0x1(%rsp),%ecx
 484cb6a:	8b 54 24 04          	mov    0x4(%rsp),%edx
 484cb6e:	89 53 0c             	mov    %edx,0xc(%rbx)
 484cb71:	89 4b 09             	mov    %ecx,0x9(%rbx)
 484cb74:	0f 10 44 24 08       	movups 0x8(%rsp),%xmm0
 484cb79:	48 8b 4c 24 18       	mov    0x18(%rsp),%rcx
 484cb7e:	48 89 4b 20          	mov    %rcx,0x20(%rbx)
 484cb82:	88 43 08             	mov    %al,0x8(%rbx)
 484cb85:	0f 11 43 10          	movups %xmm0,0x10(%rbx)
 484cb89:	e9 dd fe ff ff       	jmp    484ca6b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb9c5>
 484cb8e:	48 8d 15 33 d7 c4 01 	lea    0x1c4d733(%rip),%rdx        # 649a2c8 <__register_atfork@plt+0xa8738>
 484cb95:	48 8d 0d 5c ad c4 01 	lea    0x1c4ad5c(%rip),%rcx        # 64978f8 <__register_atfork@plt+0xa5d68>
 484cb9c:	48 89 e7             	mov    %rsp,%rdi
 484cb9f:	be 01 00 00 00       	mov    $0x1,%esi
 484cba4:	e8 77 61 f8 ff       	call   47d2d20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1575710>
 484cba9:	e9 86 00 00 00       	jmp    484cc34 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb7fc>
 484cbae:	8b 4c 24 01          	mov    0x1(%rsp),%ecx
 484cbb2:	8b 54 24 04          	mov    0x4(%rsp),%edx
 484cbb6:	89 53 0c             	mov    %edx,0xc(%rbx)
 484cbb9:	89 4b 09             	mov    %ecx,0x9(%rbx)
 484cbbc:	48 8b 4c 24 08       	mov    0x8(%rsp),%rcx
 484cbc1:	0f 10 44 24 10       	movups 0x10(%rsp),%xmm0
 484cbc6:	88 43 08             	mov    %al,0x8(%rbx)
 484cbc9:	48 89 4b 10          	mov    %rcx,0x10(%rbx)
 484cbcd:	0f 11 43 18          	movups %xmm0,0x18(%rbx)
 484cbd1:	eb 72                	jmp    484cc45 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb7eb>
 484cbd3:	48 b9 00 00 00 00 00 	movabs $0x8000000000000000,%rcx
 484cbda:	00 00 80
 484cbdd:	48 ff c1             	inc    %rcx
 484cbe0:	48 39 c8             	cmp    %rcx,%rax
 484cbe3:	74 34                	je     484cc19 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb817>
 484cbe5:	48 8b 4c 24 40       	mov    0x40(%rsp),%rcx
 484cbea:	48 89 4b 30          	mov    %rcx,0x30(%rbx)
 484cbee:	0f 28 44 24 30       	movaps 0x30(%rsp),%xmm0
 484cbf3:	0f 11 43 20          	movups %xmm0,0x20(%rbx)
 484cbf7:	4c 89 33             	mov    %r14,(%rbx)
 484cbfa:	48 8b 4c 24 28       	mov    0x28(%rsp),%rcx
 484cbff:	48 89 4b 08          	mov    %rcx,0x8(%rbx)
 484cc03:	48 89 6b 10          	mov    %rbp,0x10(%rbx)
 484cc07:	48 89 43 18          	mov    %rax,0x18(%rbx)
 484cc0b:	0f 28 44 24 50       	movaps 0x50(%rsp),%xmm0
 484cc10:	0f 11 43 38          	movups %xmm0,0x38(%rbx)
 484cc14:	e9 5f fe ff ff       	jmp    484ca78 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb9b8>
 484cc19:	48 8d 15 a8 d6 c4 01 	lea    0x1c4d6a8(%rip),%rdx        # 649a2c8 <__register_atfork@plt+0xa8738>
 484cc20:	48 8d 0d d1 ac c4 01 	lea    0x1c4acd1(%rip),%rcx        # 64978f8 <__register_atfork@plt+0xa5d68>
 484cc27:	48 89 e7             	mov    %rsp,%rdi
 484cc2a:	be 02 00 00 00       	mov    $0x2,%esi
 484cc2f:	e8 ec 60 f8 ff       	call   47d2d20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1575710>
 484cc34:	0f 10 04 24          	movups (%rsp),%xmm0
 484cc38:	0f 10 4c 24 10       	movups 0x10(%rsp),%xmm1
 484cc3d:	0f 11 4b 18          	movups %xmm1,0x18(%rbx)
 484cc41:	0f 11 43 08          	movups %xmm0,0x8(%rbx)
 484cc45:	48 b8 00 00 00 00 00 	movabs $0x8000000000000000,%rax
 484cc4c:	00 00 80
 484cc4f:	48 89 03             	mov    %rax,(%rbx)
 484cc52:	4d 85 f6             	test   %r14,%r14
 484cc55:	0f 84 1d fe ff ff    	je     484ca78 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb9b8>
 484cc5b:	48 8b 7c 24 28       	mov    0x28(%rsp),%rdi
 484cc60:	4c 89 f6             	mov    %r14,%rsi
 484cc63:	31 d2                	xor    %edx,%edx
 484cc65:	ff 15 35 28 c9 01    	call   *0x1c92835(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 484cc6b:	e9 08 fe ff ff       	jmp    484ca78 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb9b8>
 484cc70:	48 8d 3d 81 02 c5 01 	lea    0x1c50281(%rip),%rdi        # 649cef8 <__register_atfork@plt+0xab368>
 484cc77:	ff 15 a3 28 c9 01    	call   *0x1c928a3(%rip)        # 64df520 <__register_atfork@plt+0xed990>
 484cc7d:	48 8d 3d 74 02 c5 01 	lea    0x1c50274(%rip),%rdi        # 649cef8 <__register_atfork@plt+0xab368>
 484cc84:	ff 15 96 28 c9 01    	call   *0x1c92896(%rip)        # 64df520 <__register_atfork@plt+0xed990>
 484cc8a:	eb 0d                	jmp    484cc99 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb797>
 484cc8c:	48 8d 3d 65 02 c5 01 	lea    0x1c50265(%rip),%rdi        # 649cef8 <__register_atfork@plt+0xab368>
 484cc93:	ff 15 87 28 c9 01    	call   *0x1c92887(%rip)        # 64df520 <__register_atfork@plt+0xed990>
 484cc99:	0f 0b                	ud2
 484cc9b:	eb 00                	jmp    484cc9d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb793>
 484cc9d:	48 89 c3             	mov    %rax,%rbx
 484cca0:	4d 85 f6             	test   %r14,%r14
 484cca3:	74 10                	je     484ccb5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14fb77b>
 484cca5:	48 8b 7c 24 28       	mov    0x28(%rsp),%rdi
 484ccaa:	4c 89 f6             	mov    %r14,%rsi
 484ccad:	31 d2                	xor    %edx,%edx
 484ccaf:	ff 15 eb 27 c9 01    	call   *0x1c927eb(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 484ccb5:	48 89 df             	mov    %rbx,%rdi
 484ccb8:	e8 93 3d ba 01       	call   63f0a50 <_Unwind_Resume@plt>
