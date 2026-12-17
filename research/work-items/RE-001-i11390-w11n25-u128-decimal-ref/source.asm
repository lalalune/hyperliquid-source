
probe.o:     file format elf64-x86-64


Disassembly of section .text.recovered:

0000000000000000 <recovered>:
   0:	41 56                	push   %r14
   2:	53                   	push   %rbx
   3:	48 83 ec 28          	sub    $0x28,%rsp
   7:	48 89 f3             	mov    %rsi,%rbx
   a:	48 8b 07             	mov    (%rdi),%rax
   d:	48 8b 38             	mov    (%rax),%rdi
  10:	48 8b 70 08          	mov    0x8(%rax),%rsi
  14:	48 8d 54 24 01       	lea    0x1(%rsp),%rdx
  19:	41 be 27 00 00 00    	mov    $0x27,%r14d
  1f:	b9 27 00 00 00       	mov    $0x27,%ecx
  24:	e8 00 00 00 00       	call   29 <recovered+0x29>
			25: R_X86_64_PLT32	.text._ZN5probe14decimal_digits17h6404308b8d22e1a7E-0x4
  29:	49 29 c6             	sub    %rax,%r14
  2c:	4c 8d 04 04          	lea    (%rsp,%rax,1),%r8
  30:	49 ff c0             	inc    %r8
  33:	ba 01 00 00 00       	mov    $0x1,%edx
  38:	48 89 df             	mov    %rbx,%rdi
  3b:	be 01 00 00 00       	mov    $0x1,%esi
  40:	31 c9                	xor    %ecx,%ecx
  42:	4d 89 f1             	mov    %r14,%r9
  45:	ff 15 00 00 00 00    	call   *0x0(%rip)        # 4b <recovered+0x4b>
			47: R_X86_64_GOTPCREL	_RNvMsa_NtCsgEmfK2I1SDS_4core3fmtNtB5_9Formatter12pad_integral-0x4
  4b:	48 83 c4 28          	add    $0x28,%rsp
  4f:	5b                   	pop    %rbx
  50:	41 5e                	pop    %r14
  52:	c3                   	ret
