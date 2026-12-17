
work/storage-b/rebuilt/release/storage-upper-writer:     file format elf64-x86-64


Disassembly of section .text:

0000000000062ab0 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hce168f5d00596d59E>:
   62ab0:	41 57                	push   %r15
   62ab2:	41 56                	push   %r14
   62ab4:	41 55                	push   %r13
   62ab6:	41 54                	push   %r12
   62ab8:	53                   	push   %rbx
   62ab9:	48 83 ec 10          	sub    $0x10,%rsp
   62abd:	80 7f 18 00          	cmpb   $0x0,0x18(%rdi)
   62ac1:	0f 85 87 00 00 00    	jne    62b4e <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hce168f5d00596d59E+0x9e>
   62ac7:	48 89 fb             	mov    %rdi,%rbx
   62aca:	48 89 3c 24          	mov    %rdi,(%rsp)
   62ace:	48 8b 47 10          	mov    0x10(%rdi),%rax
   62ad2:	48 85 c0             	test   %rax,%rax
   62ad5:	74 77                	je     62b4e <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hce168f5d00596d59E+0x9e>
   62ad7:	4c 8d 63 20          	lea    0x20(%rbx),%r12
   62adb:	45 31 ff             	xor    %r15d,%r15d
   62ade:	4c 8b 2d 63 53 05 00 	mov    0x55363(%rip),%r13        # b7e48 <_DYNAMIC+0x508>
   62ae5:	66 66 2e 0f 1f 84 00 	data16 cs nopw 0x0(%rax,%rax,1)
   62aec:	00 00 00 00 
   62af0:	49 89 c6             	mov    %rax,%r14
   62af3:	c6 43 18 01          	movb   $0x1,0x18(%rbx)
   62af7:	48 89 c2             	mov    %rax,%rdx
   62afa:	4c 29 fa             	sub    %r15,%rdx
   62afd:	72 5d                	jb     62b5c <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hce168f5d00596d59E+0xac>
   62aff:	48 8b 73 08          	mov    0x8(%rbx),%rsi
   62b03:	4c 01 fe             	add    %r15,%rsi
   62b06:	4c 89 e7             	mov    %r12,%rdi
   62b09:	41 ff d5             	call   *%r13
   62b0c:	c6 43 18 00          	movb   $0x0,0x18(%rbx)
   62b10:	4d 39 fe             	cmp    %r15,%r14
   62b13:	74 0c                	je     62b21 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hce168f5d00596d59E+0x71>
   62b15:	48 8b 43 10          	mov    0x10(%rbx),%rax
   62b19:	4d 89 f7             	mov    %r14,%r15
   62b1c:	49 39 c6             	cmp    %rax,%r14
   62b1f:	72 cf                	jb     62af0 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hce168f5d00596d59E+0x40>
   62b21:	48 8b 53 10          	mov    0x10(%rbx),%rdx
   62b25:	49 89 d7             	mov    %rdx,%r15
   62b28:	4d 29 f7             	sub    %r14,%r15
   62b2b:	72 4c                	jb     62b79 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hce168f5d00596d59E+0xc9>
   62b2d:	48 c7 43 10 00 00 00 	movq   $0x0,0x10(%rbx)
   62b34:	00 
   62b35:	74 17                	je     62b4e <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hce168f5d00596d59E+0x9e>
   62b37:	48 8b 7b 08          	mov    0x8(%rbx),%rdi
   62b3b:	49 01 fe             	add    %rdi,%r14
   62b3e:	4c 89 f6             	mov    %r14,%rsi
   62b41:	4c 89 fa             	mov    %r15,%rdx
   62b44:	ff 15 c6 52 05 00    	call   *0x552c6(%rip)        # b7e10 <memmove@GLIBC_2.2.5>
   62b4a:	4c 89 7b 10          	mov    %r15,0x10(%rbx)
   62b4e:	48 83 c4 10          	add    $0x10,%rsp
   62b52:	5b                   	pop    %rbx
   62b53:	41 5c                	pop    %r12
   62b55:	41 5d                	pop    %r13
   62b57:	41 5e                	pop    %r14
   62b59:	41 5f                	pop    %r15
   62b5b:	c3                   	ret
   62b5c:	4c 89 7c 24 08       	mov    %r15,0x8(%rsp)
   62b61:	48 8d 0d 30 f9 04 00 	lea    0x4f930(%rip),%rcx        # b2498 <anon.eb89d4395b0ead844ef0b45b8b54da85.231.llvm.3643936799275306673>
   62b68:	4c 89 ff             	mov    %r15,%rdi
   62b6b:	4c 89 f6             	mov    %r14,%rsi
   62b6e:	4c 89 f2             	mov    %r14,%rdx
   62b71:	ff 15 c9 50 05 00    	call   *0x550c9(%rip)        # b7c40 <_DYNAMIC+0x300>
   62b77:	0f 0b                	ud2
   62b79:	48 8d 0d b8 fc 04 00 	lea    0x4fcb8(%rip),%rcx        # b2838 <anon.eb89d4395b0ead844ef0b45b8b54da85.409.llvm.3643936799275306673>
   62b80:	31 ff                	xor    %edi,%edi
   62b82:	4c 89 f6             	mov    %r14,%rsi
   62b85:	ff 15 b5 50 05 00    	call   *0x550b5(%rip)        # b7c40 <_DYNAMIC+0x300>
   62b8b:	48 89 c3             	mov    %rax,%rbx
   62b8e:	4c 89 7c 24 08       	mov    %r15,0x8(%rsp)
   62b93:	eb 03                	jmp    62b98 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17hce168f5d00596d59E+0xe8>
   62b95:	48 89 c3             	mov    %rax,%rbx
   62b98:	48 89 e7             	mov    %rsp,%rdi
   62b9b:	ff 15 ef 56 05 00    	call   *0x556ef(%rip)        # b8290 <_DYNAMIC+0x950>
   62ba1:	48 89 df             	mov    %rbx,%rdi
   62ba4:	e8 a7 c8 04 00       	call   af450 <_Unwind_Resume@plt>
   62ba9:	ff 15 f9 50 05 00    	call   *0x550f9(%rip)        # b7ca8 <_DYNAMIC+0x368>
