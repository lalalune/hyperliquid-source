
candidate.o:     file format elf64-x86-64


Disassembly of section .text.rearm:

0000000000000000 <rearm>:
   0:	50                   	push   %rax
   1:	48 89 d0             	mov    %rdx,%rax
   4:	0f b6 4f 29          	movzbl 0x29(%rdi),%ecx
   8:	84 c9                	test   %cl,%cl
   a:	74 10                	je     1c <rearm+0x1c>
   c:	80 f9 01             	cmp    $0x1,%cl
   f:	74 16                	je     27 <rearm+0x27>
  11:	81 78 18 00 ca 9a 3b 	cmpl   $0x3b9aca00,0x18(%rax)
  18:	74 0f                	je     29 <rearm+0x29>
  1a:	eb 0b                	jmp    27 <rearm+0x27>
  1c:	40 84 f6             	test   %sil,%sil
  1f:	74 08                	je     29 <rearm+0x29>
  21:	80 7f 28 00          	cmpb   $0x0,0x28(%rdi)
  25:	75 02                	jne    29 <rearm+0x29>
  27:	58                   	pop    %rax
  28:	c3                   	ret
  29:	c6 47 29 01          	movb   $0x1,0x29(%rdi)
  2d:	8b 50 38             	mov    0x38(%rax),%edx
  30:	81 fa 00 ca 9a 3b    	cmp    $0x3b9aca00,%edx
  36:	74 51                	je     89 <rearm+0x89>
  38:	48 8b 0f             	mov    (%rdi),%rcx
  3b:	48 8b 70 30          	mov    0x30(%rax),%rsi
  3f:	48 01 ce             	add    %rcx,%rsi
  42:	0f 90 c0             	seto   %al
  45:	48 85 c9             	test   %rcx,%rcx
  48:	0f 98 c1             	sets   %cl
  4b:	30 c1                	xor    %al,%cl
  4d:	75 21                	jne    70 <rearm+0x70>
  4f:	03 57 08             	add    0x8(%rdi),%edx
  52:	81 fa ff c9 9a 3b    	cmp    $0x3b9ac9ff,%edx
  58:	76 0b                	jbe    65 <rearm+0x65>
  5a:	48 ff c6             	inc    %rsi
  5d:	70 11                	jo     70 <rearm+0x70>
  5f:	81 c2 00 36 65 c4    	add    $0xc4653600,%edx
  65:	48 8b 7f 20          	mov    0x20(%rdi),%rdi
  69:	58                   	pop    %rax
  6a:	ff 25 00 00 00 00    	jmp    *0x0(%rip)        # 70 <rearm+0x70>
			6c: R_X86_64_GOTPCREL	reset_timer-0x4
  70:	48 8d 3d 00 00 00 00 	lea    0x0(%rip),%rdi        # 77 <rearm+0x77>
			73: R_X86_64_PC32	.rodata..Lanon.be4d085ce153e9ad11c584091e6ac7fa.3-0x4
  77:	48 8d 15 00 00 00 00 	lea    0x0(%rip),%rdx        # 7e <rearm+0x7e>
			7a: R_X86_64_PC32	.data.rel.ro._ZN6helper8OVERFLOW17h6283340496ca9264E-0x4
  7e:	be 28 00 00 00       	mov    $0x28,%esi
  83:	ff 15 00 00 00 00    	call   *0x0(%rip)        # 89 <rearm+0x89>
			85: R_X86_64_GOTPCREL	fail-0x4
  89:	48 8d 3d 00 00 00 00 	lea    0x0(%rip),%rdi        # 90 <rearm+0x90>
			8c: R_X86_64_PC32	.rodata..Lanon.be4d085ce153e9ad11c584091e6ac7fa.2-0x4
  90:	48 8d 15 00 00 00 00 	lea    0x0(%rip),%rdx        # 97 <rearm+0x97>
			93: R_X86_64_PC32	.data.rel.ro._ZN6helper7MISSING17h0ce077d674f9bd14E-0x4
  97:	be 1f 00 00 00       	mov    $0x1f,%esi
  9c:	ff 15 00 00 00 00    	call   *0x0(%rip)        # a2 <rearm+0xa2>
			9e: R_X86_64_GOTPCREL	fail-0x4
