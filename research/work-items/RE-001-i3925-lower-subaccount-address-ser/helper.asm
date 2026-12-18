
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002277b70 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3ad08c0>:
 2277b70:	41 57                	push   %r15
 2277b72:	41 56                	push   %r14
 2277b74:	53                   	push   %rbx
 2277b75:	48 83 ec 30          	sub    $0x30,%rsp
 2277b79:	49 89 f6             	mov    %rsi,%r14
 2277b7c:	48 89 fb             	mov    %rdi,%rbx
 2277b7f:	49 bf 00 00 00 00 00 	movabs $0x8000000000000000,%r15
 2277b86:	00 00 80 
 2277b89:	48 83 f9 0a          	cmp    $0xa,%rcx
 2277b8d:	75 1d                	jne    2277bac <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3ad0884>
 2277b8f:	48 b8 5f 45 78 74 53 	movabs $0x757274537478455f,%rax
 2277b96:	74 72 75 
 2277b99:	48 33 02             	xor    (%rdx),%rax
 2277b9c:	0f b7 4a 08          	movzwl 0x8(%rdx),%ecx
 2277ba0:	48 81 f1 63 74 00 00 	xor    $0x7463,%rcx
 2277ba7:	48 09 c1             	or     %rax,%rcx
 2277baa:	74 59                	je     2277c05 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3ad082b>
 2277bac:	0f 57 c0             	xorps  %xmm0,%xmm0
 2277baf:	0f 11 44 24 1a       	movups %xmm0,0x1a(%rsp)
 2277bb4:	0f 29 44 24 10       	movaps %xmm0,0x10(%rsp)
 2277bb9:	0f 29 04 24          	movaps %xmm0,(%rsp)
 2277bbd:	48 89 e7             	mov    %rsp,%rdi
 2277bc0:	be 2a 00 00 00       	mov    $0x2a,%esi
 2277bc5:	b9 14 00 00 00       	mov    $0x14,%ecx
 2277bca:	4c 89 c2             	mov    %r8,%rdx
 2277bcd:	45 31 c0             	xor    %r8d,%r8d
 2277bd0:	ff 15 32 d1 26 04    	call   *0x426d132(%rip)        # 64e4d08 <__register_atfork@plt+0xf3178>
 2277bd6:	4c 89 f7             	mov    %r14,%rdi
 2277bd9:	48 89 c6             	mov    %rax,%rsi
 2277bdc:	e8 6f 0b 37 00       	call   25e8750 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x375fce0>
 2277be1:	48 83 f8 02          	cmp    $0x2,%rax
 2277be5:	75 06                	jne    2277bed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3ad0843>
 2277be7:	49 83 c7 04          	add    $0x4,%r15
 2277beb:	eb 08                	jmp    2277bf5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3ad083b>
 2277bed:	48 89 43 08          	mov    %rax,0x8(%rbx)
 2277bf1:	48 89 53 10          	mov    %rdx,0x10(%rbx)
 2277bf5:	4c 89 3b             	mov    %r15,(%rbx)
 2277bf8:	48 89 d8             	mov    %rbx,%rax
 2277bfb:	48 83 c4 30          	add    $0x30,%rsp
 2277bff:	5b                   	pop    %rbx
 2277c00:	41 5e                	pop    %r14
 2277c02:	41 5f                	pop    %r15
 2277c04:	c3                   	ret
 2277c05:	0f 57 c0             	xorps  %xmm0,%xmm0
 2277c08:	0f 11 44 24 1a       	movups %xmm0,0x1a(%rsp)
 2277c0d:	0f 29 44 24 10       	movaps %xmm0,0x10(%rsp)
 2277c12:	0f 29 04 24          	movaps %xmm0,(%rsp)
 2277c16:	48 89 e7             	mov    %rsp,%rdi
 2277c19:	be 2a 00 00 00       	mov    $0x2a,%esi
 2277c1e:	b9 14 00 00 00       	mov    $0x14,%ecx
 2277c23:	4c 89 c2             	mov    %r8,%rdx
 2277c26:	45 31 c0             	xor    %r8d,%r8d
 2277c29:	ff 15 d9 d0 26 04    	call   *0x426d0d9(%rip)        # 64e4d08 <__register_atfork@plt+0xf3178>
 2277c2f:	49 83 c7 02          	add    $0x2,%r15
 2277c33:	4c 89 3b             	mov    %r15,(%rbx)
 2277c36:	48 8d 05 ff bf 37 fe 	lea    -0x1c84001(%rip),%rax        # 5f3c3c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x57547f4>
 2277c3d:	48 89 43 08          	mov    %rax,0x8(%rbx)
 2277c41:	48 c7 43 10 0e 00 00 	movq   $0xe,0x10(%rbx)
 2277c48:	00 
 2277c49:	eb ad                	jmp    2277bf8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3ad0838>
