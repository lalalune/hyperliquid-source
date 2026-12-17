
research/work-items/RE-001-i11388-w12n33-hyper-connector-cleanup/candidate.o:     file format elf64-x86-64


Disassembly of section .text.connector_cleanup:

0000000000000000 <connector_cleanup>:
   0:	53                   	push   %rbx
   1:	48 89 fb             	mov    %rdi,%rbx
   4:	48 8b 77 58          	mov    0x58(%rdi),%rsi
   8:	48 85 f6             	test   %rsi,%rsi
   b:	74 10                	je     1d <connector_cleanup+0x1d>
   d:	48 8b 7b 48          	mov    0x48(%rbx),%rdi
  11:	48 c1 e6 05          	shl    $0x5,%rsi
  15:	31 d2                	xor    %edx,%edx
  17:	ff 15 00 00 00 00    	call   *0x0(%rip)        # 1d <connector_cleanup+0x1d>
			19: R_X86_64_GOTPCREL	release_block-0x4
  1d:	48 8b 33             	mov    (%rbx),%rsi
  20:	48 85 f6             	test   %rsi,%rsi
  23:	74 0d                	je     32 <connector_cleanup+0x32>
  25:	48 8b 7b 08          	mov    0x8(%rbx),%rdi
  29:	31 d2                	xor    %edx,%edx
  2b:	5b                   	pop    %rbx
  2c:	ff 25 00 00 00 00    	jmp    *0x0(%rip)        # 32 <connector_cleanup+0x32>
			2e: R_X86_64_GOTPCREL	release_block-0x4
  32:	5b                   	pop    %rbx
  33:	c3                   	ret
