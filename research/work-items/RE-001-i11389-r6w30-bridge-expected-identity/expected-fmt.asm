
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000005c4f180 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf92b0>:
 5c4f180:	48 8b 07             	mov    (%rdi),%rax
 5c4f183:	48 8b 57 08          	mov    0x8(%rdi),%rdx
 5c4f187:	48 8b 3e             	mov    (%rsi),%rdi
 5c4f18a:	48 8b 4e 08          	mov    0x8(%rsi),%rcx
 5c4f18e:	48 8b 49 18          	mov    0x18(%rcx),%rcx
 5c4f192:	48 89 c6             	mov    %rax,%rsi
 5c4f195:	ff e1                	jmp    *%rcx
