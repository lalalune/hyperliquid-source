
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002e7bfc0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ecc470>:
 2e7bfc0:	53                   	push   %rbx
 2e7bfc1:	48 89 fb             	mov    %rdi,%rbx
 2e7bfc4:	48 8b 77 58          	mov    0x58(%rdi),%rsi
 2e7bfc8:	48 85 f6             	test   %rsi,%rsi
 2e7bfcb:	74 10                	je     2e7bfdd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ecc453>
 2e7bfcd:	48 8b 7b 48          	mov    0x48(%rbx),%rdi
 2e7bfd1:	48 c1 e6 05          	shl    $0x5,%rsi
 2e7bfd5:	31 d2                	xor    %edx,%edx
 2e7bfd7:	ff 15 c3 34 66 03    	call   *0x36634c3(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 2e7bfdd:	48 8b 33             	mov    (%rbx),%rsi
 2e7bfe0:	48 85 f6             	test   %rsi,%rsi
 2e7bfe3:	74 0d                	je     2e7bff2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ecc43e>
 2e7bfe5:	48 8b 7b 08          	mov    0x8(%rbx),%rdi
 2e7bfe9:	31 d2                	xor    %edx,%edx
 2e7bfeb:	5b                   	pop    %rbx
 2e7bfec:	ff 25 ae 34 66 03    	jmp    *0x36634ae(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 2e7bff2:	5b                   	pop    %rbx
 2e7bff3:	c3                   	ret
