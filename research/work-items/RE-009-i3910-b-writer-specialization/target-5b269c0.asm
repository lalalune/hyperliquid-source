
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000005b269c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x221a70>:
 5b269c0:	55                   	push   %rbp
 5b269c1:	41 57                	push   %r15
 5b269c3:	41 56                	push   %r14
 5b269c5:	41 55                	push   %r13
 5b269c7:	41 54                	push   %r12
 5b269c9:	53                   	push   %rbx
 5b269ca:	50                   	push   %rax
 5b269cb:	48 b8 00 00 00 00 00 	movabs $0x8000000000000000,%rax
 5b269d2:	00 00 80 
 5b269d5:	4c 8b 27             	mov    (%rdi),%r12
 5b269d8:	48 8d 48 01          	lea    0x1(%rax),%rcx
 5b269dc:	49 39 cc             	cmp    %rcx,%r12
 5b269df:	75 0f                	jne    5b269f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x221a40>
 5b269e1:	48 83 c4 08          	add    $0x8,%rsp
 5b269e5:	5b                   	pop    %rbx
 5b269e6:	41 5c                	pop    %r12
 5b269e8:	41 5d                	pop    %r13
 5b269ea:	41 5e                	pop    %r14
 5b269ec:	41 5f                	pop    %r15
 5b269ee:	5d                   	pop    %rbp
 5b269ef:	c3                   	ret
 5b269f0:	49 39 c4             	cmp    %rax,%r12
 5b269f3:	75 3c                	jne    5b26a31 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2219ff>
 5b269f5:	4c 8b 77 08          	mov    0x8(%rdi),%r14
 5b269f9:	4c 89 f7             	mov    %r14,%rdi
 5b269fc:	e8 ff 58 d0 ff       	call   582c300 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x51c130>
 5b26a01:	49 8b 36             	mov    (%r14),%rsi
 5b26a04:	48 85 f6             	test   %rsi,%rsi
 5b26a07:	74 0c                	je     5b26a15 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x221a1b>
 5b26a09:	49 8b 7e 08          	mov    0x8(%r14),%rdi
 5b26a0d:	31 d2                	xor    %edx,%edx
 5b26a0f:	ff 15 8b 8a 9b 00    	call   *0x9b8a8b(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 5b26a15:	41 83 be b0 00 00 00 	cmpl   $0x0,0xb0(%r14)
 5b26a1c:	00 
 5b26a1d:	74 0b                	je     5b26a2a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x221a06>
 5b26a1f:	41 c7 86 b0 00 00 00 	movl   $0x0,0xb0(%r14)
 5b26a26:	00 00 00 00 
 5b26a2a:	be 98 07 00 00       	mov    $0x798,%esi
 5b26a2f:	eb 33                	jmp    5b26a64 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2219cc>
 5b26a31:	4c 8b 77 08          	mov    0x8(%rdi),%r14
 5b26a35:	4c 8b 6f 10          	mov    0x10(%rdi),%r13
 5b26a39:	49 ff c5             	inc    %r13
 5b26a3c:	4c 89 f7             	mov    %r14,%rdi
 5b26a3f:	90                   	nop
 5b26a40:	49 83 fd 01          	cmp    $0x1,%r13
 5b26a44:	74 11                	je     5b26a57 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2219d9>
 5b26a46:	4c 8d 7f 18          	lea    0x18(%rdi),%r15
 5b26a4a:	49 ff cd             	dec    %r13
 5b26a4d:	e8 6e ff ff ff       	call   5b269c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x221a70>
 5b26a52:	4c 89 ff             	mov    %r15,%rdi
 5b26a55:	eb e9                	jmp    5b26a40 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2219f0>
 5b26a57:	4d 85 e4             	test   %r12,%r12
 5b26a5a:	74 85                	je     5b269e1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x221a4f>
 5b26a5c:	49 c1 e4 03          	shl    $0x3,%r12
 5b26a60:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
 5b26a64:	4c 89 f7             	mov    %r14,%rdi
 5b26a67:	31 d2                	xor    %edx,%edx
 5b26a69:	48 83 c4 08          	add    $0x8,%rsp
 5b26a6d:	5b                   	pop    %rbx
 5b26a6e:	41 5c                	pop    %r12
 5b26a70:	41 5d                	pop    %r13
 5b26a72:	41 5e                	pop    %r14
 5b26a74:	41 5f                	pop    %r15
 5b26a76:	5d                   	pop    %rbp
 5b26a77:	ff 25 23 8a 9b 00    	jmp    *0x9b8a23(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 5b26a7d:	48 89 c3             	mov    %rax,%rbx
 5b26a80:	49 8b 36             	mov    (%r14),%rsi
 5b26a83:	48 85 f6             	test   %rsi,%rsi
 5b26a86:	74 0c                	je     5b26a94 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x22199c>
 5b26a88:	49 8b 7e 08          	mov    0x8(%r14),%rdi
 5b26a8c:	31 d2                	xor    %edx,%edx
 5b26a8e:	ff 15 0c 8a 9b 00    	call   *0x9b8a0c(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 5b26a94:	41 83 be b0 00 00 00 	cmpl   $0x0,0xb0(%r14)
 5b26a9b:	00 
 5b26a9c:	74 0b                	je     5b26aa9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x221987>
 5b26a9e:	41 c7 86 b0 00 00 00 	movl   $0x0,0xb0(%r14)
 5b26aa5:	00 00 00 00 
 5b26aa9:	be 98 07 00 00       	mov    $0x798,%esi
 5b26aae:	eb 33                	jmp    5b26ae3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x22194d>
 5b26ab0:	48 89 c3             	mov    %rax,%rbx
 5b26ab3:	66 66 66 66 2e 0f 1f 	data16 data16 data16 cs nopw 0x0(%rax,%rax,1)
 5b26aba:	84 00 00 00 00 00 
 5b26ac0:	49 ff cd             	dec    %r13
 5b26ac3:	74 11                	je     5b26ad6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x22195a>
 5b26ac5:	49 8d 6f 18          	lea    0x18(%r15),%rbp
 5b26ac9:	4c 89 ff             	mov    %r15,%rdi
 5b26acc:	e8 ef fe ff ff       	call   5b269c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x221a70>
 5b26ad1:	49 89 ef             	mov    %rbp,%r15
 5b26ad4:	eb ea                	jmp    5b26ac0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x221970>
 5b26ad6:	4d 85 e4             	test   %r12,%r12
 5b26ad9:	74 13                	je     5b26aee <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x221942>
 5b26adb:	49 c1 e4 03          	shl    $0x3,%r12
 5b26adf:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
 5b26ae3:	4c 89 f7             	mov    %r14,%rdi
 5b26ae6:	31 d2                	xor    %edx,%edx
 5b26ae8:	ff 15 b2 89 9b 00    	call   *0x9b89b2(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 5b26aee:	48 89 df             	mov    %rbx,%rdi
 5b26af1:	e8 5a 9f 8c 00       	call   63f0a50 <_Unwind_Resume@plt>
 5b26af6:	ff 15 c4 89 9b 00    	call   *0x9b89c4(%rip)        # 64df4c0 <__register_atfork@plt+0xed930>
