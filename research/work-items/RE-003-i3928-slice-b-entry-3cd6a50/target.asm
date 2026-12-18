
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000003cd6a50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20719e0>:
 3cd6a50:	55                   	push   %rbp
 3cd6a51:	41 57                	push   %r15
 3cd6a53:	41 56                	push   %r14
 3cd6a55:	41 55                	push   %r13
 3cd6a57:	41 54                	push   %r12
 3cd6a59:	53                   	push   %rbx
 3cd6a5a:	48 81 ec a8 00 00 00 	sub    $0xa8,%rsp
 3cd6a61:	89 cd                	mov    %ecx,%ebp
 3cd6a63:	49 89 d6             	mov    %rdx,%r14
 3cd6a66:	49 89 f7             	mov    %rsi,%r15
 3cd6a69:	48 89 fb             	mov    %rdi,%rbx
 3cd6a6c:	48 89 94 24 98 00 00 	mov    %rdx,0x98(%rsp)
 3cd6a73:	00 
 3cd6a74:	40 88 ac 24 a0 00 00 	mov    %bpl,0xa0(%rsp)
 3cd6a7b:	00 
 3cd6a7c:	4c 8b 26             	mov    (%rsi),%r12
 3cd6a7f:	48 8b 46 18          	mov    0x18(%rsi),%rax
 3cd6a83:	4c 89 e1             	mov    %r12,%rcx
 3cd6a86:	48 f7 d9             	neg    %rcx
 3cd6a89:	0f 90 c1             	seto   %cl
 3cd6a8c:	48 83 f8 20          	cmp    $0x20,%rax
 3cd6a90:	0f 92 c2             	setb   %dl
 3cd6a93:	20 ca                	and    %cl,%dl
 3cd6a95:	80 fa 01             	cmp    $0x1,%dl
 3cd6a98:	0f 85 f6 00 00 00    	jne    3cd6b94 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x207189c>
 3cd6a9e:	49 8b 4f 08          	mov    0x8(%r15),%rcx
 3cd6aa2:	49 8b 57 10          	mov    0x10(%r15),%rdx
 3cd6aa6:	49 c7 47 08 00 00 00 	movq   $0x0,0x8(%r15)
 3cd6aad:	00 
 3cd6aae:	49 c7 47 18 00 00 00 	movq   $0x0,0x18(%r15)
 3cd6ab5:	00 
 3cd6ab6:	48 85 c9             	test   %rcx,%rcx
 3cd6ab9:	74 33                	je     3cd6aee <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2071942>
 3cd6abb:	48 c7 44 24 58 00 00 	movq   $0x0,0x58(%rsp)
 3cd6ac2:	00 00 
 3cd6ac4:	48 89 4c 24 60       	mov    %rcx,0x60(%rsp)
 3cd6ac9:	48 89 54 24 68       	mov    %rdx,0x68(%rsp)
 3cd6ace:	48 c7 44 24 78 00 00 	movq   $0x0,0x78(%rsp)
 3cd6ad5:	00 00 
 3cd6ad7:	48 89 8c 24 80 00 00 	mov    %rcx,0x80(%rsp)
 3cd6ade:	00 
 3cd6adf:	48 89 94 24 88 00 00 	mov    %rdx,0x88(%rsp)
 3cd6ae6:	00 
 3cd6ae7:	b9 01 00 00 00       	mov    $0x1,%ecx
 3cd6aec:	eb 04                	jmp    3cd6af2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x207193e>
 3cd6aee:	31 c9                	xor    %ecx,%ecx
 3cd6af0:	31 c0                	xor    %eax,%eax
 3cd6af2:	48 89 4c 24 50       	mov    %rcx,0x50(%rsp)
 3cd6af7:	48 89 4c 24 70       	mov    %rcx,0x70(%rsp)
 3cd6afc:	48 89 84 24 90 00 00 	mov    %rax,0x90(%rsp)
 3cd6b03:	00 
 3cd6b04:	48 89 e7             	mov    %rsp,%rdi
 3cd6b07:	48 8d 74 24 50       	lea    0x50(%rsp),%rsi
 3cd6b0c:	e8 0f f4 0e 00       	call   3dc5f20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f82510>
 3cd6b11:	4c 8b 6c 24 08       	mov    0x8(%rsp),%r13
 3cd6b16:	48 8b 44 24 10       	mov    0x10(%rsp),%rax
 3cd6b1b:	48 89 44 24 48       	mov    %rax,0x48(%rsp)
 3cd6b20:	49 8b 4f 08          	mov    0x8(%r15),%rcx
 3cd6b24:	48 85 c9             	test   %rcx,%rcx
 3cd6b27:	74 35                	je     3cd6b5e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20718d2>
 3cd6b29:	49 8b 57 10          	mov    0x10(%r15),%rdx
 3cd6b2d:	49 8b 47 18          	mov    0x18(%r15),%rax
 3cd6b31:	48 c7 44 24 08 00 00 	movq   $0x0,0x8(%rsp)
 3cd6b38:	00 00 
 3cd6b3a:	48 89 4c 24 10       	mov    %rcx,0x10(%rsp)
 3cd6b3f:	48 89 54 24 18       	mov    %rdx,0x18(%rsp)
 3cd6b44:	48 c7 44 24 28 00 00 	movq   $0x0,0x28(%rsp)
 3cd6b4b:	00 00 
 3cd6b4d:	48 89 4c 24 30       	mov    %rcx,0x30(%rsp)
 3cd6b52:	48 89 54 24 38       	mov    %rdx,0x38(%rsp)
 3cd6b57:	b9 01 00 00 00       	mov    $0x1,%ecx
 3cd6b5c:	eb 04                	jmp    3cd6b62 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20718ce>
 3cd6b5e:	31 c9                	xor    %ecx,%ecx
 3cd6b60:	31 c0                	xor    %eax,%eax
 3cd6b62:	4c 8b 24 24          	mov    (%rsp),%r12
 3cd6b66:	48 89 0c 24          	mov    %rcx,(%rsp)
 3cd6b6a:	48 89 4c 24 20       	mov    %rcx,0x20(%rsp)
 3cd6b6f:	48 89 44 24 40       	mov    %rax,0x40(%rsp)
 3cd6b74:	48 89 e7             	mov    %rsp,%rdi
 3cd6b77:	e8 84 4f c6 ff       	call   393bb00 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x240c930>
 3cd6b7c:	4d 89 27             	mov    %r12,(%r15)
 3cd6b7f:	4d 89 6f 08          	mov    %r13,0x8(%r15)
 3cd6b83:	49 c7 47 10 00 00 00 	movq   $0x0,0x10(%r15)
 3cd6b8a:	00 
 3cd6b8b:	48 8b 44 24 48       	mov    0x48(%rsp),%rax
 3cd6b90:	49 89 47 18          	mov    %rax,0x18(%r15)
 3cd6b94:	49 bd 00 00 00 00 00 	movabs $0x8000000000000000,%r13
 3cd6b9b:	00 00 80 
 3cd6b9e:	4d 39 ec             	cmp    %r13,%r12
 3cd6ba1:	0f 84 36 01 00 00    	je     3cd6cdd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2071753>
 3cd6ba7:	48 8d b4 24 98 00 00 	lea    0x98(%rsp),%rsi
 3cd6bae:	00 
 3cd6baf:	4c 89 ff             	mov    %r15,%rdi
 3cd6bb2:	e8 19 15 88 00       	call   45580d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17f0360>
 3cd6bb7:	48 85 c0             	test   %rax,%rax
 3cd6bba:	0f 84 8c 00 00 00    	je     3cd6c4c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20717e4>
 3cd6bc0:	49 83 7f 18 3f       	cmpq   $0x3f,0x18(%r15)
 3cd6bc5:	0f 86 81 00 00 00    	jbe    3cd6c4c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20717e4>
 3cd6bcb:	41 0f 10 07          	movups (%r15),%xmm0
 3cd6bcf:	41 0f 10 4f 10       	movups 0x10(%r15),%xmm1
 3cd6bd4:	0f 29 4c 24 10       	movaps %xmm1,0x10(%rsp)
 3cd6bd9:	0f 29 04 24          	movaps %xmm0,(%rsp)
 3cd6bdd:	49 c7 07 00 00 00 00 	movq   $0x0,(%r15)
 3cd6be4:	4d 8d 67 08          	lea    0x8(%r15),%r12
 3cd6be8:	49 c7 47 08 08 00 00 	movq   $0x8,0x8(%r15)
 3cd6bef:	00 
 3cd6bf0:	0f 57 c0             	xorps  %xmm0,%xmm0
 3cd6bf3:	41 0f 11 47 10       	movups %xmm0,0x10(%r15)
 3cd6bf8:	48 8d 7c 24 50       	lea    0x50(%rsp),%rdi
 3cd6bfd:	48 89 e6             	mov    %rsp,%rsi
 3cd6c00:	e8 5b 8d bb ff       	call   388f960 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x24b8ad0>
 3cd6c05:	4d 39 2f             	cmp    %r13,(%r15)
 3cd6c08:	75 68                	jne    3cd6c72 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20717be>
 3cd6c0a:	49 8b 0c 24          	mov    (%r12),%rcx
 3cd6c0e:	48 85 c9             	test   %rcx,%rcx
 3cd6c11:	0f 84 95 00 00 00    	je     3cd6cac <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2071784>
 3cd6c17:	49 8b 57 10          	mov    0x10(%r15),%rdx
 3cd6c1b:	49 8b 47 18          	mov    0x18(%r15),%rax
 3cd6c1f:	48 c7 44 24 08 00 00 	movq   $0x0,0x8(%rsp)
 3cd6c26:	00 00 
 3cd6c28:	48 89 4c 24 10       	mov    %rcx,0x10(%rsp)
 3cd6c2d:	48 89 54 24 18       	mov    %rdx,0x18(%rsp)
 3cd6c32:	48 c7 44 24 28 00 00 	movq   $0x0,0x28(%rsp)
 3cd6c39:	00 00 
 3cd6c3b:	48 89 4c 24 30       	mov    %rcx,0x30(%rsp)
 3cd6c40:	48 89 54 24 38       	mov    %rdx,0x38(%rsp)
 3cd6c45:	b9 01 00 00 00       	mov    $0x1,%ecx
 3cd6c4a:	eb 64                	jmp    3cd6cb0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2071780>
 3cd6c4c:	4d 39 2f             	cmp    %r13,(%r15)
 3cd6c4f:	0f 84 88 00 00 00    	je     3cd6cdd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2071753>
 3cd6c55:	48 83 f8 01          	cmp    $0x1,%rax
 3cd6c59:	75 3d                	jne    3cd6c98 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2071798>
 3cd6c5b:	48 89 13             	mov    %rdx,(%rbx)
 3cd6c5e:	4c 89 7b 08          	mov    %r15,0x8(%rbx)
 3cd6c62:	4c 89 73 10          	mov    %r14,0x10(%rbx)
 3cd6c66:	40 88 6b 18          	mov    %bpl,0x18(%rbx)
 3cd6c6a:	40 b5 02             	mov    $0x2,%bpl
 3cd6c6d:	e9 1e 01 00 00       	jmp    3cd6d90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20716a0>
 3cd6c72:	4c 89 ff             	mov    %r15,%rdi
 3cd6c75:	e8 e6 89 8b 00       	call   458f660 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8dd0>
 3cd6c7a:	49 8b 07             	mov    (%r15),%rax
 3cd6c7d:	48 85 c0             	test   %rax,%rax
 3cd6c80:	74 44                	je     3cd6cc6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x207176a>
 3cd6c82:	49 8b 3c 24          	mov    (%r12),%rdi
 3cd6c86:	48 c1 e0 03          	shl    $0x3,%rax
 3cd6c8a:	48 8d 34 80          	lea    (%rax,%rax,4),%rsi
 3cd6c8e:	31 d2                	xor    %edx,%edx
 3cd6c90:	ff 15 0a 88 80 02    	call   *0x280880a(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 3cd6c96:	eb 2e                	jmp    3cd6cc6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x207176a>
 3cd6c98:	48 c7 03 00 00 00 00 	movq   $0x0,(%rbx)
 3cd6c9f:	4c 89 7b 08          	mov    %r15,0x8(%rbx)
 3cd6ca3:	48 89 53 10          	mov    %rdx,0x10(%rbx)
 3cd6ca7:	e9 c6 00 00 00       	jmp    3cd6d72 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20716be>
 3cd6cac:	31 c9                	xor    %ecx,%ecx
 3cd6cae:	31 c0                	xor    %eax,%eax
 3cd6cb0:	48 89 0c 24          	mov    %rcx,(%rsp)
 3cd6cb4:	48 89 4c 24 20       	mov    %rcx,0x20(%rsp)
 3cd6cb9:	48 89 44 24 40       	mov    %rax,0x40(%rsp)
 3cd6cbe:	48 89 e7             	mov    %rsp,%rdi
 3cd6cc1:	e8 3a 4e c6 ff       	call   393bb00 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x240c930>
 3cd6cc6:	4d 89 2f             	mov    %r13,(%r15)
 3cd6cc9:	48 8b 44 24 60       	mov    0x60(%rsp),%rax
 3cd6cce:	49 89 44 24 10       	mov    %rax,0x10(%r12)
 3cd6cd3:	0f 10 44 24 50       	movups 0x50(%rsp),%xmm0
 3cd6cd8:	41 0f 11 04 24       	movups %xmm0,(%r12)
 3cd6cdd:	49 8d 47 08          	lea    0x8(%r15),%rax
 3cd6ce1:	49 8b 4f 08          	mov    0x8(%r15),%rcx
 3cd6ce5:	48 85 c9             	test   %rcx,%rcx
 3cd6ce8:	0f 84 89 00 00 00    	je     3cd6d77 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20716b9>
 3cd6cee:	49 8b 57 10          	mov    0x10(%r15),%rdx
 3cd6cf2:	0f b7 b9 c2 01 00 00 	movzwl 0x1c2(%rcx),%edi
 3cd6cf9:	41 89 f8             	mov    %edi,%r8d
 3cd6cfc:	41 c1 e0 04          	shl    $0x4,%r8d
 3cd6d00:	48 c7 c6 ff ff ff ff 	mov    $0xffffffffffffffff,%rsi
 3cd6d07:	49 89 c9             	mov    %rcx,%r9
 3cd6d0a:	eb 1c                	jmp    3cd6d28 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2071708>
 3cd6d0c:	0f 1f 40 00          	nopl   0x0(%rax)
 3cd6d10:	41 89 ea             	mov    %ebp,%r10d
 3cd6d13:	45 2a 51 08          	sub    0x8(%r9),%r10b
 3cd6d17:	49 83 c1 10          	add    $0x10,%r9
 3cd6d1b:	48 ff c6             	inc    %rsi
 3cd6d1e:	49 83 c0 f0          	add    $0xfffffffffffffff0,%r8
 3cd6d22:	41 80 fa 01          	cmp    $0x1,%r10b
 3cd6d26:	75 18                	jne    3cd6d40 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20716f0>
 3cd6d28:	4d 85 c0             	test   %r8,%r8
 3cd6d2b:	74 23                	je     3cd6d50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20716e0>
 3cd6d2d:	4d 3b 31             	cmp    (%r9),%r14
 3cd6d30:	74 de                	je     3cd6d10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2071720>
 3cd6d32:	41 0f 97 c2          	seta   %r10b
 3cd6d36:	41 80 da 00          	sbb    $0x0,%r10b
 3cd6d3a:	eb db                	jmp    3cd6d17 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2071719>
 3cd6d3c:	0f 1f 40 00          	nopl   0x0(%rax)
 3cd6d40:	41 0f b6 fa          	movzbl %r10b,%edi
 3cd6d44:	85 ff                	test   %edi,%edi
 3cd6d46:	74 1b                	je     3cd6d63 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20716cd>
 3cd6d48:	eb 09                	jmp    3cd6d53 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20716dd>
 3cd6d4a:	66 0f 1f 44 00 00    	nopw   0x0(%rax,%rax,1)
 3cd6d50:	48 89 fe             	mov    %rdi,%rsi
 3cd6d53:	48 83 ea 01          	sub    $0x1,%rdx
 3cd6d57:	72 20                	jb     3cd6d79 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20716b7>
 3cd6d59:	48 8b 8c f1 c8 01 00 	mov    0x1c8(%rcx,%rsi,8),%rcx
 3cd6d60:	00 
 3cd6d61:	eb 8f                	jmp    3cd6cf2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x207173e>
 3cd6d63:	48 89 0b             	mov    %rcx,(%rbx)
 3cd6d66:	48 89 53 08          	mov    %rdx,0x8(%rbx)
 3cd6d6a:	48 89 73 10          	mov    %rsi,0x10(%rbx)
 3cd6d6e:	48 89 43 18          	mov    %rax,0x18(%rbx)
 3cd6d72:	40 b5 03             	mov    $0x3,%bpl
 3cd6d75:	eb 19                	jmp    3cd6d90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20716a0>
 3cd6d77:	31 c9                	xor    %ecx,%ecx
 3cd6d79:	48 89 0b             	mov    %rcx,(%rbx)
 3cd6d7c:	48 c7 43 08 00 00 00 	movq   $0x0,0x8(%rbx)
 3cd6d83:	00 
 3cd6d84:	48 89 73 10          	mov    %rsi,0x10(%rbx)
 3cd6d88:	48 89 43 18          	mov    %rax,0x18(%rbx)
 3cd6d8c:	4c 89 73 20          	mov    %r14,0x20(%rbx)
 3cd6d90:	40 88 6b 28          	mov    %bpl,0x28(%rbx)
 3cd6d94:	48 89 d8             	mov    %rbx,%rax
 3cd6d97:	48 81 c4 a8 00 00 00 	add    $0xa8,%rsp
 3cd6d9e:	5b                   	pop    %rbx
 3cd6d9f:	41 5c                	pop    %r12
 3cd6da1:	41 5d                	pop    %r13
 3cd6da3:	41 5e                	pop    %r14
 3cd6da5:	41 5f                	pop    %r15
 3cd6da7:	5d                   	pop    %rbp
 3cd6da8:	c3                   	ret
 3cd6da9:	48 89 c3             	mov    %rax,%rbx
 3cd6dac:	eb 1f                	jmp    3cd6dcd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2071663>
 3cd6dae:	48 89 c3             	mov    %rax,%rbx
 3cd6db1:	49 8b 07             	mov    (%r15),%rax
 3cd6db4:	48 85 c0             	test   %rax,%rax
 3cd6db7:	74 14                	je     3cd6dcd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2071663>
 3cd6db9:	49 8b 3c 24          	mov    (%r12),%rdi
 3cd6dbd:	48 c1 e0 03          	shl    $0x3,%rax
 3cd6dc1:	48 8d 34 80          	lea    (%rax,%rax,4),%rsi
 3cd6dc5:	31 d2                	xor    %edx,%edx
 3cd6dc7:	ff 15 d3 86 80 02    	call   *0x28086d3(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 3cd6dcd:	4d 89 2f             	mov    %r13,(%r15)
 3cd6dd0:	48 8b 44 24 60       	mov    0x60(%rsp),%rax
 3cd6dd5:	49 89 44 24 10       	mov    %rax,0x10(%r12)
 3cd6dda:	0f 10 44 24 50       	movups 0x50(%rsp),%xmm0
 3cd6ddf:	41 0f 11 04 24       	movups %xmm0,(%r12)
 3cd6de4:	48 89 df             	mov    %rbx,%rdi
 3cd6de7:	e8 64 9c 71 02       	call   63f0a50 <_Unwind_Resume@plt>
 3cd6dec:	48 89 c3             	mov    %rax,%rbx
 3cd6def:	4d 89 27             	mov    %r12,(%r15)
 3cd6df2:	4d 89 6f 08          	mov    %r13,0x8(%r15)
 3cd6df6:	49 c7 47 10 00 00 00 	movq   $0x0,0x10(%r15)
 3cd6dfd:	00 
 3cd6dfe:	48 8b 44 24 48       	mov    0x48(%rsp),%rax
 3cd6e03:	49 89 47 18          	mov    %rax,0x18(%r15)
 3cd6e07:	48 89 df             	mov    %rbx,%rdi
 3cd6e0a:	e8 41 9c 71 02       	call   63f0a50 <_Unwind_Resume@plt>

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000458f660 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8dd0>:
 458f660:	4c 8b 47 18          	mov    0x18(%rdi),%r8
 458f664:	4d 85 c0             	test   %r8,%r8
 458f667:	0f 84 bb 01 00 00    	je     458f828 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8c08>
 458f66d:	55                   	push   %rbp
 458f66e:	41 57                	push   %r15
 458f670:	41 56                	push   %r14
 458f672:	41 55                	push   %r13
 458f674:	41 54                	push   %r12
 458f676:	53                   	push   %rbx
 458f677:	48 83 ec 28          	sub    $0x28,%rsp
 458f67b:	48 8b 47 10          	mov    0x10(%rdi),%rax
 458f67f:	48 8b 0f             	mov    (%rdi),%rcx
 458f682:	48 8b 57 08          	mov    0x8(%rdi),%rdx
 458f686:	48 89 14 24          	mov    %rdx,(%rsp)
 458f68a:	31 d2                	xor    %edx,%edx
 458f68c:	48 39 c8             	cmp    %rcx,%rax
 458f68f:	48 89 ce             	mov    %rcx,%rsi
 458f692:	48 0f 42 f2          	cmovb  %rdx,%rsi
 458f696:	48 29 f0             	sub    %rsi,%rax
 458f699:	48 89 cf             	mov    %rcx,%rdi
 458f69c:	48 29 c7             	sub    %rax,%rdi
 458f69f:	4e 8d 0c 00          	lea    (%rax,%r8,1),%r9
 458f6a3:	4c 89 44 24 10       	mov    %r8,0x10(%rsp)
 458f6a8:	4c 89 c6             	mov    %r8,%rsi
 458f6ab:	48 89 7c 24 08       	mov    %rdi,0x8(%rsp)
 458f6b0:	48 29 fe             	sub    %rdi,%rsi
 458f6b3:	48 0f 42 f2          	cmovb  %rdx,%rsi
 458f6b7:	48 89 74 24 20       	mov    %rsi,0x20(%rsp)
 458f6bc:	4c 0f 47 c9          	cmova  %rcx,%r9
 458f6c0:	49 29 c1             	sub    %rax,%r9
 458f6c3:	4c 89 4c 24 18       	mov    %r9,0x18(%rsp)
 458f6c8:	0f 85 5b 01 00 00    	jne    458f829 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8c07>
 458f6ce:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 458f6d3:	48 39 44 24 10       	cmp    %rax,0x10(%rsp)
 458f6d8:	0f 86 3c 01 00 00    	jbe    458f81a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8c16>
 458f6de:	49 bf 00 00 00 00 00 	movabs $0x8000000000000000,%r15
 458f6e5:	00 00 80 
 458f6e8:	45 31 e4             	xor    %r12d,%r12d
 458f6eb:	4c 8b 35 ae fd f4 01 	mov    0x1f4fdae(%rip),%r14        # 64df4a0 <__register_atfork@plt+0xed910>
 458f6f2:	eb 1a                	jmp    458f70e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8d22>
 458f6f4:	66 66 66 2e 0f 1f 84 	data16 data16 cs nopw 0x0(%rax,%rax,1)
 458f6fb:	00 00 00 00 00 
 458f700:	49 ff c4             	inc    %r12
 458f703:	4c 3b 64 24 20       	cmp    0x20(%rsp),%r12
 458f708:	0f 84 0c 01 00 00    	je     458f81a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8c16>
 458f70e:	4f 8d 2c a4          	lea    (%r12,%r12,4),%r13
 458f712:	48 8b 04 24          	mov    (%rsp),%rax
 458f716:	4a 8b 5c e8 20       	mov    0x20(%rax,%r13,8),%rbx
 458f71b:	48 85 db             	test   %rbx,%rbx
 458f71e:	0f 84 cc 00 00 00    	je     458f7f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8c40>
 458f724:	48 8b 04 24          	mov    (%rsp),%rax
 458f728:	4a 8b 6c e8 18       	mov    0x18(%rax,%r13,8),%rbp
 458f72d:	48 81 c5 e0 01 00 00 	add    $0x1e0,%rbp
 458f734:	eb 1a                	jmp    458f750 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8ce0>
 458f736:	66 2e 0f 1f 84 00 00 	cs nopw 0x0(%rax,%rax,1)
 458f73d:	00 00 00 
 458f740:	48 81 c5 88 02 00 00 	add    $0x288,%rbp
 458f747:	48 ff cb             	dec    %rbx
 458f74a:	0f 84 a0 00 00 00    	je     458f7f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8c40>
 458f750:	48 8b b5 d8 fe ff ff 	mov    -0x128(%rbp),%rsi
 458f757:	4c 39 fe             	cmp    %r15,%rsi
 458f75a:	74 15                	je     458f771 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8cbf>
 458f75c:	48 85 f6             	test   %rsi,%rsi
 458f75f:	74 10                	je     458f771 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8cbf>
 458f761:	48 8b bd e0 fe ff ff 	mov    -0x120(%rbp),%rdi
 458f768:	48 c1 e6 05          	shl    $0x5,%rsi
 458f76c:	31 d2                	xor    %edx,%edx
 458f76e:	41 ff d6             	call   *%r14
 458f771:	83 bd 50 fe ff ff 02 	cmpl   $0x2,-0x1b0(%rbp)
 458f778:	74 26                	je     458f7a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8c90>
 458f77a:	48 8b b5 78 fe ff ff 	mov    -0x188(%rbp),%rsi
 458f781:	4c 39 fe             	cmp    %r15,%rsi
 458f784:	74 1a                	je     458f7a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8c90>
 458f786:	48 85 f6             	test   %rsi,%rsi
 458f789:	74 15                	je     458f7a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8c90>
 458f78b:	48 8b bd 80 fe ff ff 	mov    -0x180(%rbp),%rdi
 458f792:	48 c1 e6 05          	shl    $0x5,%rsi
 458f796:	31 d2                	xor    %edx,%edx
 458f798:	41 ff d6             	call   *%r14
 458f79b:	0f 1f 44 00 00       	nopl   0x0(%rax,%rax,1)
 458f7a0:	48 8b 75 f8          	mov    -0x8(%rbp),%rsi
 458f7a4:	4c 39 fe             	cmp    %r15,%rsi
 458f7a7:	74 12                	je     458f7bb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8c75>
 458f7a9:	48 85 f6             	test   %rsi,%rsi
 458f7ac:	74 0d                	je     458f7bb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8c75>
 458f7ae:	48 8b 7d 00          	mov    0x0(%rbp),%rdi
 458f7b2:	48 c1 e6 05          	shl    $0x5,%rsi
 458f7b6:	31 d2                	xor    %edx,%edx
 458f7b8:	41 ff d6             	call   *%r14
 458f7bb:	83 bd 70 ff ff ff 02 	cmpl   $0x2,-0x90(%rbp)
 458f7c2:	0f 84 78 ff ff ff    	je     458f740 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8cf0>
 458f7c8:	48 8b 75 98          	mov    -0x68(%rbp),%rsi
 458f7cc:	4c 39 fe             	cmp    %r15,%rsi
 458f7cf:	0f 84 6b ff ff ff    	je     458f740 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8cf0>
 458f7d5:	48 85 f6             	test   %rsi,%rsi
 458f7d8:	0f 84 62 ff ff ff    	je     458f740 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8cf0>
 458f7de:	48 8b 7d a0          	mov    -0x60(%rbp),%rdi
 458f7e2:	48 c1 e6 05          	shl    $0x5,%rsi
 458f7e6:	31 d2                	xor    %edx,%edx
 458f7e8:	41 ff d6             	call   *%r14
 458f7eb:	e9 50 ff ff ff       	jmp    458f740 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8cf0>
 458f7f0:	48 8b 04 24          	mov    (%rsp),%rax
 458f7f4:	4a 8d 04 e8          	lea    (%rax,%r13,8),%rax
 458f7f8:	48 8b 48 10          	mov    0x10(%rax),%rcx
 458f7fc:	48 85 c9             	test   %rcx,%rcx
 458f7ff:	0f 84 fb fe ff ff    	je     458f700 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8d30>
 458f805:	48 8b 78 18          	mov    0x18(%rax),%rdi
 458f809:	48 69 f1 88 02 00 00 	imul   $0x288,%rcx,%rsi
 458f810:	31 d2                	xor    %edx,%edx
 458f812:	41 ff d6             	call   *%r14
 458f815:	e9 e6 fe ff ff       	jmp    458f700 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8d30>
 458f81a:	48 83 c4 28          	add    $0x28,%rsp
 458f81e:	5b                   	pop    %rbx
 458f81f:	41 5c                	pop    %r12
 458f821:	41 5d                	pop    %r13
 458f823:	41 5e                	pop    %r14
 458f825:	41 5f                	pop    %r15
 458f827:	5d                   	pop    %rbp
 458f828:	c3                   	ret
 458f829:	48 8d 04 80          	lea    (%rax,%rax,4),%rax
 458f82d:	48 8b 0c 24          	mov    (%rsp),%rcx
 458f831:	48 8d 2c c1          	lea    (%rcx,%rax,8),%rbp
 458f835:	49 bc 00 00 00 00 00 	movabs $0x8000000000000000,%r12
 458f83c:	00 00 80 
 458f83f:	45 31 ff             	xor    %r15d,%r15d
 458f842:	4c 8b 35 57 fc f4 01 	mov    0x1f4fc57(%rip),%r14        # 64df4a0 <__register_atfork@plt+0xed910>
 458f849:	eb 13                	jmp    458f85e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8bd2>
 458f84b:	0f 1f 44 00 00       	nopl   0x0(%rax,%rax,1)
 458f850:	49 ff c7             	inc    %r15
 458f853:	4c 3b 7c 24 18       	cmp    0x18(%rsp),%r15
 458f858:	0f 84 70 fe ff ff    	je     458f6ce <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8d62>
 458f85e:	4b 8d 04 bf          	lea    (%r15,%r15,4),%rax
 458f862:	48 8b 5c c5 20       	mov    0x20(%rbp,%rax,8),%rbx
 458f867:	48 85 db             	test   %rbx,%rbx
 458f86a:	0f 84 e0 00 00 00    	je     458f950 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8ae0>
 458f870:	4b 8d 04 bf          	lea    (%r15,%r15,4),%rax
 458f874:	4c 8b 6c c5 18       	mov    0x18(%rbp,%rax,8),%r13
 458f879:	49 81 c5 e0 01 00 00 	add    $0x1e0,%r13
 458f880:	eb 1e                	jmp    458f8a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8b90>
 458f882:	66 66 66 66 66 2e 0f 	data16 data16 data16 data16 cs nopw 0x0(%rax,%rax,1)
 458f889:	1f 84 00 00 00 00 00 
 458f890:	49 81 c5 88 02 00 00 	add    $0x288,%r13
 458f897:	48 ff cb             	dec    %rbx
 458f89a:	0f 84 b0 00 00 00    	je     458f950 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8ae0>
 458f8a0:	49 8b b5 d8 fe ff ff 	mov    -0x128(%r13),%rsi
 458f8a7:	4c 39 e6             	cmp    %r12,%rsi
 458f8aa:	74 15                	je     458f8c1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8b6f>
 458f8ac:	48 85 f6             	test   %rsi,%rsi
 458f8af:	74 10                	je     458f8c1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8b6f>
 458f8b1:	49 8b bd e0 fe ff ff 	mov    -0x120(%r13),%rdi
 458f8b8:	48 c1 e6 05          	shl    $0x5,%rsi
 458f8bc:	31 d2                	xor    %edx,%edx
 458f8be:	41 ff d6             	call   *%r14
 458f8c1:	41 83 bd 50 fe ff ff 	cmpl   $0x2,-0x1b0(%r13)
 458f8c8:	02 
 458f8c9:	74 25                	je     458f8f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8b40>
 458f8cb:	49 8b b5 78 fe ff ff 	mov    -0x188(%r13),%rsi
 458f8d2:	4c 39 e6             	cmp    %r12,%rsi
 458f8d5:	74 19                	je     458f8f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8b40>
 458f8d7:	48 85 f6             	test   %rsi,%rsi
 458f8da:	74 14                	je     458f8f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8b40>
 458f8dc:	49 8b bd 80 fe ff ff 	mov    -0x180(%r13),%rdi
 458f8e3:	48 c1 e6 05          	shl    $0x5,%rsi
 458f8e7:	31 d2                	xor    %edx,%edx
 458f8e9:	41 ff d6             	call   *%r14
 458f8ec:	0f 1f 40 00          	nopl   0x0(%rax)
 458f8f0:	49 8b 75 f8          	mov    -0x8(%r13),%rsi
 458f8f4:	4c 39 e6             	cmp    %r12,%rsi
 458f8f7:	74 12                	je     458f90b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8b25>
 458f8f9:	48 85 f6             	test   %rsi,%rsi
 458f8fc:	74 0d                	je     458f90b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8b25>
 458f8fe:	49 8b 7d 00          	mov    0x0(%r13),%rdi
 458f902:	48 c1 e6 05          	shl    $0x5,%rsi
 458f906:	31 d2                	xor    %edx,%edx
 458f908:	41 ff d6             	call   *%r14
 458f90b:	41 83 bd 70 ff ff ff 	cmpl   $0x2,-0x90(%r13)
 458f912:	02 
 458f913:	0f 84 77 ff ff ff    	je     458f890 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8ba0>
 458f919:	49 8b 75 98          	mov    -0x68(%r13),%rsi
 458f91d:	4c 39 e6             	cmp    %r12,%rsi
 458f920:	0f 84 6a ff ff ff    	je     458f890 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8ba0>
 458f926:	48 85 f6             	test   %rsi,%rsi
 458f929:	0f 84 61 ff ff ff    	je     458f890 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8ba0>
 458f92f:	49 8b 7d a0          	mov    -0x60(%r13),%rdi
 458f933:	48 c1 e6 05          	shl    $0x5,%rsi
 458f937:	31 d2                	xor    %edx,%edx
 458f939:	41 ff d6             	call   *%r14
 458f93c:	e9 4f ff ff ff       	jmp    458f890 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8ba0>
 458f941:	66 66 66 66 66 66 2e 	data16 data16 data16 data16 data16 cs nopw 0x0(%rax,%rax,1)
 458f948:	0f 1f 84 00 00 00 00 
 458f94f:	00 
 458f950:	4b 8d 04 bf          	lea    (%r15,%r15,4),%rax
 458f954:	48 8d 04 c5 00 00 00 	lea    0x0(,%rax,8),%rax
 458f95b:	00 
 458f95c:	48 01 e8             	add    %rbp,%rax
 458f95f:	48 8b 48 10          	mov    0x10(%rax),%rcx
 458f963:	48 85 c9             	test   %rcx,%rcx
 458f966:	0f 84 e4 fe ff ff    	je     458f850 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8be0>
 458f96c:	48 8b 78 18          	mov    0x18(%rax),%rdi
 458f970:	48 69 f1 88 02 00 00 	imul   $0x288,%rcx,%rsi
 458f977:	31 d2                	xor    %edx,%edx
 458f979:	41 ff d6             	call   *%r14
 458f97c:	e9 cf fe ff ff       	jmp    458f850 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17b8be0>
