
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000054e5da0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x862690>:
 54e5da0:	55                   	push   %rbp
 54e5da1:	41 57                	push   %r15
 54e5da3:	41 56                	push   %r14
 54e5da5:	53                   	push   %rbx
 54e5da6:	48 83 ec 28          	sub    $0x28,%rsp
 54e5daa:	4d 89 c6             	mov    %r8,%r14
 54e5dad:	48 89 cb             	mov    %rcx,%rbx
 54e5db0:	49 89 ff             	mov    %rdi,%r15
 54e5db3:	66 0f 57 db          	xorpd  %xmm3,%xmm3
 54e5db7:	66 0f 2e c3          	ucomisd %xmm3,%xmm0
 54e5dbb:	77 16                	ja     54e5dd3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x86265d>
 54e5dbd:	66 48 0f 7e c8       	movq   %xmm1,%rax
 54e5dc2:	48 85 c0             	test   %rax,%rax
 54e5dc5:	0f 99 c0             	setns  %al
 54e5dc8:	0f 94 c1             	sete   %cl
 54e5dcb:	84 c1                	test   %al,%cl
 54e5dcd:	74 1d                	je     54e5dec <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x862644>
 54e5dcf:	66 0f 6f c1          	movdqa %xmm1,%xmm0
 54e5dd3:	48 8b 43 10          	mov    0x10(%rbx),%rax
 54e5dd7:	48 89 44 24 20       	mov    %rax,0x20(%rsp)
 54e5ddc:	0f 10 0b             	movups (%rbx),%xmm1
 54e5ddf:	0f 29 4c 24 10       	movaps %xmm1,0x10(%rsp)
 54e5de4:	31 ed                	xor    %ebp,%ebp
 54e5de6:	66 0f 28 c8          	movapd %xmm0,%xmm1
 54e5dea:	eb 34                	jmp    54e5e20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x862610>
 54e5dec:	48 81 c6 90 00 00 00 	add    $0x90,%rsi
 54e5df3:	40 b5 01             	mov    $0x1,%bpl
 54e5df6:	48 8d 7c 24 10       	lea    0x10(%rsp),%rdi
 54e5dfb:	48 89 f0             	mov    %rsi,%rax
 54e5dfe:	48 89 d6             	mov    %rdx,%rsi
 54e5e01:	48 89 c2             	mov    %rax,%rdx
 54e5e04:	f2 0f 11 14 24       	movsd  %xmm2,(%rsp)
 54e5e09:	66 0f d6 4c 24 08    	movq   %xmm1,0x8(%rsp)
 54e5e0f:	ff 15 3b f2 ff 00    	call   *0xfff23b(%rip)        # 64e5050 <__register_atfork@plt+0xf34c0>
 54e5e15:	f2 0f 10 4c 24 08    	movsd  0x8(%rsp),%xmm1
 54e5e1b:	f3 0f 7e 14 24       	movq   (%rsp),%xmm2
 54e5e20:	66 48 0f 7e d0       	movq   %xmm2,%rax
 54e5e25:	48 85 c0             	test   %rax,%rax
 54e5e28:	0f 99 c0             	setns  %al
 54e5e2b:	0f 94 c1             	sete   %cl
 54e5e2e:	84 c1                	test   %al,%cl
 54e5e30:	74 09                	je     54e5e3b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x8625f5>
 54e5e32:	66 0f 6f c2          	movdqa %xmm2,%xmm0
 54e5e36:	e9 a7 00 00 00       	jmp    54e5ee2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x86254e>
 54e5e3b:	49 8b 56 10          	mov    0x10(%r14),%rdx
 54e5e3f:	48 83 fa 04          	cmp    $0x4,%rdx
 54e5e43:	75 0c                	jne    54e5e51 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x8625df>
 54e5e45:	49 8b 46 08          	mov    0x8(%r14),%rax
 54e5e49:	81 38 48 59 50 45    	cmpl   $0x45505948,(%rax)
 54e5e4f:	74 e1                	je     54e5e32 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x8625fe>
 54e5e51:	48 39 54 24 20       	cmp    %rdx,0x20(%rsp)
 54e5e56:	75 29                	jne    54e5e81 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x8625af>
 54e5e58:	49 8b 76 08          	mov    0x8(%r14),%rsi
 54e5e5c:	48 8b 7c 24 18       	mov    0x18(%rsp),%rdi
 54e5e61:	66 0f d6 14 24       	movq   %xmm2,(%rsp)
 54e5e66:	f2 0f 11 4c 24 08    	movsd  %xmm1,0x8(%rsp)
 54e5e6c:	ff 15 86 9b ff 00    	call   *0xff9b86(%rip)        # 64df9f8 <__register_atfork@plt+0xede68>
 54e5e72:	f2 0f 10 4c 24 08    	movsd  0x8(%rsp),%xmm1
 54e5e78:	f3 0f 7e 14 24       	movq   (%rsp),%xmm2
 54e5e7d:	85 c0                	test   %eax,%eax
 54e5e7f:	74 59                	je     54e5eda <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x862556>
 54e5e81:	66 48 0f 7e c8       	movq   %xmm1,%rax
 54e5e86:	48 85 c0             	test   %rax,%rax
 54e5e89:	0f 99 c0             	setns  %al
 54e5e8c:	0f 94 c1             	sete   %cl
 54e5e8f:	66 0f 57 c0          	xorpd  %xmm0,%xmm0
 54e5e93:	84 c1                	test   %al,%cl
 54e5e95:	74 4b                	je     54e5ee2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x86254e>
 54e5e97:	48 8b 74 24 10       	mov    0x10(%rsp),%rsi
 54e5e9c:	48 85 f6             	test   %rsi,%rsi
 54e5e9f:	74 17                	je     54e5eb8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x862578>
 54e5ea1:	48 8b 7c 24 18       	mov    0x18(%rsp),%rdi
 54e5ea6:	31 d2                	xor    %edx,%edx
 54e5ea8:	66 0f d6 14 24       	movq   %xmm2,(%rsp)
 54e5ead:	ff 15 ed 95 ff 00    	call   *0xff95ed(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 54e5eb3:	f3 0f 7e 14 24       	movq   (%rsp),%xmm2
 54e5eb8:	66 41 0f d6 57 18    	movq   %xmm2,0x18(%r15)
 54e5ebe:	66 41 0f 10 06       	movupd (%r14),%xmm0
 54e5ec3:	66 41 0f 11 07       	movupd %xmm0,(%r15)
 54e5ec8:	49 8b 46 10          	mov    0x10(%r14),%rax
 54e5ecc:	49 89 47 10          	mov    %rax,0x10(%r15)
 54e5ed0:	49 c7 47 20 00 00 00 	movq   $0x0,0x20(%r15)
 54e5ed7:	00 
 54e5ed8:	eb 3c                	jmp    54e5f16 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x86251a>
 54e5eda:	f2 0f 58 ca          	addsd  %xmm2,%xmm1
 54e5ede:	66 0f 57 c0          	xorpd  %xmm0,%xmm0
 54e5ee2:	f2 41 0f 11 4f 18    	movsd  %xmm1,0x18(%r15)
 54e5ee8:	66 0f 28 4c 24 10    	movapd 0x10(%rsp),%xmm1
 54e5eee:	66 41 0f 11 0f       	movupd %xmm1,(%r15)
 54e5ef3:	48 8b 44 24 20       	mov    0x20(%rsp),%rax
 54e5ef8:	49 89 47 10          	mov    %rax,0x10(%r15)
 54e5efc:	f2 41 0f 11 47 20    	movsd  %xmm0,0x20(%r15)
 54e5f02:	49 8b 36             	mov    (%r14),%rsi
 54e5f05:	48 85 f6             	test   %rsi,%rsi
 54e5f08:	74 0c                	je     54e5f16 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x86251a>
 54e5f0a:	49 8b 7e 08          	mov    0x8(%r14),%rdi
 54e5f0e:	31 d2                	xor    %edx,%edx
 54e5f10:	ff 15 8a 95 ff 00    	call   *0xff958a(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 54e5f16:	40 84 ed             	test   %bpl,%bpl
 54e5f19:	74 1e                	je     54e5f39 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x8624f7>
 54e5f1b:	48 8b 33             	mov    (%rbx),%rsi
 54e5f1e:	48 85 f6             	test   %rsi,%rsi
 54e5f21:	74 16                	je     54e5f39 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x8624f7>
 54e5f23:	48 8b 7b 08          	mov    0x8(%rbx),%rdi
 54e5f27:	31 d2                	xor    %edx,%edx
 54e5f29:	48 83 c4 28          	add    $0x28,%rsp
 54e5f2d:	5b                   	pop    %rbx
 54e5f2e:	41 5e                	pop    %r14
 54e5f30:	41 5f                	pop    %r15
 54e5f32:	5d                   	pop    %rbp
 54e5f33:	ff 25 67 95 ff 00    	jmp    *0xff9567(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 54e5f39:	48 83 c4 28          	add    $0x28,%rsp
 54e5f3d:	5b                   	pop    %rbx
 54e5f3e:	41 5e                	pop    %r14
 54e5f40:	41 5f                	pop    %r15
 54e5f42:	5d                   	pop    %rbp
 54e5f43:	c3                   	ret
 54e5f44:	49 89 c7             	mov    %rax,%r15
 54e5f47:	49 8b 36             	mov    (%r14),%rsi
 54e5f4a:	48 85 f6             	test   %rsi,%rsi
 54e5f4d:	75 10                	jne    54e5f5f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x8624d1>
 54e5f4f:	48 8b 33             	mov    (%rbx),%rsi
 54e5f52:	48 85 f6             	test   %rsi,%rsi
 54e5f55:	75 1c                	jne    54e5f73 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x8624bd>
 54e5f57:	4c 89 ff             	mov    %r15,%rdi
 54e5f5a:	e8 f1 aa f0 00       	call   63f0a50 <_Unwind_Resume@plt>
 54e5f5f:	49 8b 7e 08          	mov    0x8(%r14),%rdi
 54e5f63:	31 d2                	xor    %edx,%edx
 54e5f65:	ff 15 35 95 ff 00    	call   *0xff9535(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 54e5f6b:	48 8b 33             	mov    (%rbx),%rsi
 54e5f6e:	48 85 f6             	test   %rsi,%rsi
 54e5f71:	74 e4                	je     54e5f57 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x8624d9>
 54e5f73:	48 8b 7b 08          	mov    0x8(%rbx),%rdi
 54e5f77:	31 d2                	xor    %edx,%edx
 54e5f79:	ff 15 21 95 ff 00    	call   *0xff9521(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 54e5f7f:	4c 89 ff             	mov    %r15,%rdi
 54e5f82:	e8 c9 aa f0 00       	call   63f0a50 <_Unwind_Resume@plt>
