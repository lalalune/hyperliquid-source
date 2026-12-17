
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000220a740 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3dcf0>:
 220a740:	55                   	push   %rbp
 220a741:	41 57                	push   %r15
 220a743:	41 56                	push   %r14
 220a745:	41 55                	push   %r13
 220a747:	41 54                	push   %r12
 220a749:	53                   	push   %rbx
 220a74a:	48 81 ec e8 00 00 00 	sub    $0xe8,%rsp
 220a751:	48 89 d0             	mov    %rdx,%rax
 220a754:	49 89 f6             	mov    %rsi,%r14
 220a757:	49 89 ff             	mov    %rdi,%r15
 220a75a:	48 8b 0a             	mov    (%rdx),%rcx
 220a75d:	48 8b 72 08          	mov    0x8(%rdx),%rsi
 220a761:	31 ff                	xor    %edi,%edi
 220a763:	48 89 ca             	mov    %rcx,%rdx
 220a766:	48 85 c9             	test   %rcx,%rcx
 220a769:	40 0f 95 c7          	setne  %dil
 220a76d:	74 04                	je     220a773 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3dcbd>
 220a76f:	48 8b 50 10          	mov    0x10(%rax),%rdx
 220a773:	48 bd 00 00 00 00 00 	movabs $0x8000000000000000,%rbp
 220a77a:	00 00 80
 220a77d:	48 89 d0             	mov    %rdx,%rax
 220a780:	48 c1 e8 20          	shr    $0x20,%rax
 220a784:	48 89 bc 24 90 00 00 	mov    %rdi,0x90(%rsp)
 220a78b:	00
 220a78c:	48 c7 84 24 98 00 00 	movq   $0x0,0x98(%rsp)
 220a793:	00 00 00 00 00
 220a798:	48 89 8c 24 a0 00 00 	mov    %rcx,0xa0(%rsp)
 220a79f:	00
 220a7a0:	48 89 b4 24 a8 00 00 	mov    %rsi,0xa8(%rsp)
 220a7a7:	00
 220a7a8:	48 89 bc 24 b0 00 00 	mov    %rdi,0xb0(%rsp)
 220a7af:	00
 220a7b0:	48 c7 84 24 b8 00 00 	movq   $0x0,0xb8(%rsp)
 220a7b7:	00 00 00 00 00
 220a7bc:	48 89 8c 24 c0 00 00 	mov    %rcx,0xc0(%rsp)
 220a7c3:	00
 220a7c4:	48 89 b4 24 c8 00 00 	mov    %rsi,0xc8(%rsp)
 220a7cb:	00
 220a7cc:	48 89 94 24 d0 00 00 	mov    %rdx,0xd0(%rsp)
 220a7d3:	00
 220a7d4:	75 28                	jne    220a7fe <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3dc32>
 220a7d6:	48 8d 7c 24 40       	lea    0x40(%rsp),%rdi
 220a7db:	4c 89 f6             	mov    %r14,%rsi
 220a7de:	e8 5d d1 3d 00       	call   25e7940 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3760af0>
 220a7e3:	48 8b 44 24 40       	mov    0x40(%rsp),%rax
 220a7e8:	48 83 f8 02          	cmp    $0x2,%rax
 220a7ec:	0f 85 81 01 00 00    	jne    220a973 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3dabd>
 220a7f2:	4c 89 7c 24 08       	mov    %r15,0x8(%rsp)
 220a7f7:	31 c9                	xor    %ecx,%ecx
 220a7f9:	48 89 eb             	mov    %rbp,%rbx
 220a7fc:	eb 3f                	jmp    220a83d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3dbf3>
 220a7fe:	bb 80 00 00 00       	mov    $0x80,%ebx
 220a803:	bf 80 00 00 00       	mov    $0x80,%edi
 220a808:	ff 15 72 4c 2d 04    	call   *0x42d4c72(%rip)        # 64df480 <__register_atfork@plt+0xed8f0>
 220a80e:	48 85 c0             	test   %rax,%rax
 220a811:	0f 84 90 01 00 00    	je     220a9a7 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3da89>
 220a817:	4c 89 7c 24 08       	mov    %r15,0x8(%rsp)
 220a81c:	41 0f b7 56 0a       	movzwl 0xa(%r14),%edx
 220a821:	41 0f b6 4e 0c       	movzbl 0xc(%r14),%ecx
 220a826:	c1 e1 10             	shl    $0x10,%ecx
 220a829:	09 d1                	or     %edx,%ecx
 220a82b:	41 0f b7 56 08       	movzwl 0x8(%r14),%edx
 220a830:	81 e1 01 01 ff 00    	and    $0xff0101,%ecx
 220a836:	48 c1 e1 10          	shl    $0x10,%rcx
 220a83a:	48 09 d1             	or     %rdx,%rcx
 220a83d:	48 89 5c 24 10       	mov    %rbx,0x10(%rsp)
 220a842:	48 89 44 24 18       	mov    %rax,0x18(%rsp)
 220a847:	48 c7 44 24 20 00 00 	movq   $0x0,0x20(%rsp)
 220a84e:	00 00
 220a850:	48 89 4c 24 28       	mov    %rcx,0x28(%rsp)
 220a855:	c7 44 24 30 00 00 00 	movl   $0x0,0x30(%rsp)
 220a85c:	00
 220a85d:	4c 89 74 24 38       	mov    %r14,0x38(%rsp)
 220a862:	48 c7 84 24 d8 00 00 	movq   $0x0,0xd8(%rsp)
 220a869:	00 00 00 00 00
 220a86e:	4c 8d b4 24 90 00 00 	lea    0x90(%rsp),%r14
 220a875:	00
 220a876:	4c 8d 7c 24 70       	lea    0x70(%rsp),%r15
 220a87b:	48 8d 5d 04          	lea    0x4(%rbp),%rbx
 220a87f:	4c 8d 64 24 40       	lea    0x40(%rsp),%r12
 220a884:	4c 8d 6c 24 10       	lea    0x10(%rsp),%r13
 220a889:	eb 1f                	jmp    220a8aa <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3db86>
 220a88b:	0f 1f 44 00 00       	nopl   0x0(%rax,%rax,1)
 220a890:	48 8b 54 24 38       	mov    0x38(%rsp),%rdx
 220a895:	4c 89 ff             	mov    %r15,%rdi
 220a898:	48 89 c6             	mov    %rax,%rsi
 220a89b:	e8 00 f2 48 00       	call   2699aa0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x36ae990>
 220a8a0:	48 8b 44 24 70       	mov    0x70(%rsp),%rax
 220a8a5:	48 39 d8             	cmp    %rbx,%rax
 220a8a8:	75 67                	jne    220a911 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3db1f>
 220a8aa:	4c 89 f7             	mov    %r14,%rdi
 220a8ad:	e8 7e 22 18 00       	call   238cb30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39bb900>
 220a8b2:	48 85 c0             	test   %rax,%rax
 220a8b5:	0f 84 86 00 00 00    	je     220a941 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3daef>
 220a8bb:	48 39 6c 24 10       	cmp    %rbp,0x10(%rsp)
 220a8c0:	74 ce                	je     220a890 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3dba0>
 220a8c2:	4c 89 e7             	mov    %r12,%rdi
 220a8c5:	48 89 c6             	mov    %rax,%rsi
 220a8c8:	4c 89 ea             	mov    %r13,%rdx
 220a8cb:	e8 50 f4 48 00       	call   2699d20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x36ae710>
 220a8d0:	48 39 5c 24 40       	cmp    %rbx,0x40(%rsp)
 220a8d5:	75 19                	jne    220a8f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3db40>
 220a8d7:	8b 44 24 30          	mov    0x30(%rsp),%eax
 220a8db:	83 f8 ff             	cmp    $0xffffffff,%eax
 220a8de:	0f 84 b4 00 00 00    	je     220a998 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3da98>
 220a8e4:	ff c0                	inc    %eax
 220a8e6:	89 44 24 30          	mov    %eax,0x30(%rsp)
 220a8ea:	eb be                	jmp    220a8aa <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3db86>
 220a8ec:	0f 1f 40 00          	nopl   0x0(%rax)
 220a8f0:	48 8b 44 24 50       	mov    0x50(%rsp),%rax
 220a8f5:	48 89 84 24 80 00 00 	mov    %rax,0x80(%rsp)
 220a8fc:	00
 220a8fd:	0f 10 44 24 40       	movups 0x40(%rsp),%xmm0
 220a902:	0f 29 44 24 70       	movaps %xmm0,0x70(%rsp)
 220a907:	48 8b 44 24 70       	mov    0x70(%rsp),%rax
 220a90c:	48 39 d8             	cmp    %rbx,%rax
 220a90f:	74 99                	je     220a8aa <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3db86>
 220a911:	0f 10 44 24 78       	movups 0x78(%rsp),%xmm0
 220a916:	4c 8b 7c 24 08       	mov    0x8(%rsp),%r15
 220a91b:	41 0f 11 47 08       	movups %xmm0,0x8(%r15)
 220a920:	48 8b 74 24 10       	mov    0x10(%rsp),%rsi
 220a925:	49 89 07             	mov    %rax,(%r15)
 220a928:	48 39 ee             	cmp    %rbp,%rsi
 220a92b:	74 56                	je     220a983 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3daad>
 220a92d:	48 85 f6             	test   %rsi,%rsi
 220a930:	74 51                	je     220a983 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3daad>
 220a932:	48 8b 7c 24 18       	mov    0x18(%rsp),%rdi
 220a937:	31 d2                	xor    %edx,%edx
 220a939:	ff 15 61 4b 2d 04    	call   *0x42d4b61(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 220a93f:	eb 42                	jmp    220a983 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3daad>
 220a941:	0f 10 44 24 10       	movups 0x10(%rsp),%xmm0
 220a946:	0f 10 4c 24 20       	movups 0x20(%rsp),%xmm1
 220a94b:	0f 10 54 24 30       	movups 0x30(%rsp),%xmm2
 220a950:	0f 29 54 24 60       	movaps %xmm2,0x60(%rsp)
 220a955:	0f 29 4c 24 50       	movaps %xmm1,0x50(%rsp)
 220a95a:	0f 29 44 24 40       	movaps %xmm0,0x40(%rsp)
 220a95f:	48 8d 74 24 40       	lea    0x40(%rsp),%rsi
 220a964:	4c 8b 7c 24 08       	mov    0x8(%rsp),%r15
 220a969:	4c 89 ff             	mov    %r15,%rdi
 220a96c:	e8 6f 39 07 00       	call   227e2e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3aca150>
 220a971:	eb 10                	jmp    220a983 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3daad>
 220a973:	48 8b 4c 24 48       	mov    0x48(%rsp),%rcx
 220a978:	49 89 2f             	mov    %rbp,(%r15)
 220a97b:	49 89 47 08          	mov    %rax,0x8(%r15)
 220a97f:	49 89 4f 10          	mov    %rcx,0x10(%r15)
 220a983:	4c 89 f8             	mov    %r15,%rax
 220a986:	48 81 c4 e8 00 00 00 	add    $0xe8,%rsp
 220a98d:	5b                   	pop    %rbx
 220a98e:	41 5c                	pop    %r12
 220a990:	41 5d                	pop    %r13
 220a992:	41 5e                	pop    %r14
 220a994:	41 5f                	pop    %r15
 220a996:	5d                   	pop    %rbp
 220a997:	c3                   	ret
 220a998:	48 8d 3d 41 18 22 04 	lea    0x4221841(%rip),%rdi        # 642c1e0 <__register_atfork@plt+0x3a650>
 220a99f:	ff 15 7b 4b 2d 04    	call   *0x42d4b7b(%rip)        # 64df520 <__register_atfork@plt+0xed990>
 220a9a5:	0f 0b                	ud2
 220a9a7:	bf 01 00 00 00       	mov    $0x1,%edi
 220a9ac:	be 80 00 00 00       	mov    $0x80,%esi
 220a9b1:	ff 15 e1 4a 2d 04    	call   *0x42d4ae1(%rip)        # 64df498 <__register_atfork@plt+0xed908>
 220a9b7:	eb 00                	jmp    220a9b9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3da77>
 220a9b9:	48 89 c3             	mov    %rax,%rbx
 220a9bc:	48 8b 74 24 10       	mov    0x10(%rsp),%rsi
 220a9c1:	48 85 f6             	test   %rsi,%rsi
 220a9c4:	7e 0d                	jle    220a9d3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3b3da5d>
 220a9c6:	48 8b 7c 24 18       	mov    0x18(%rsp),%rdi
 220a9cb:	31 d2                	xor    %edx,%edx
 220a9cd:	ff 15 cd 4a 2d 04    	call   *0x42d4acd(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 220a9d3:	48 89 df             	mov    %rbx,%rdi
 220a9d6:	e8 75 60 1e 04       	call   63f0a50 <_Unwind_Resume@plt>
