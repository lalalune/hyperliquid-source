
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000004740f60 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16074d0>:
 4740f60:	48 8b 4f 08          	mov    0x8(%rdi),%rcx
 4740f64:	48 c7 47 08 00 00 00 	movq   $0x0,0x8(%rdi)
 4740f6b:	00
 4740f6c:	48 85 c9             	test   %rcx,%rcx
 4740f6f:	74 13                	je     4740f84 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16074ac>
 4740f71:	48 8b 07             	mov    (%rdi),%rax
 4740f74:	48 83 c0 10          	add    $0x10,%rax
 4740f78:	ba 03 00 00 00       	mov    $0x3,%edx
 4740f7d:	f0 48 0f b1 11       	lock cmpxchg %rdx,(%rcx)
 4740f82:	74 0f                	je     4740f93 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x160749d>
 4740f84:	48 8b 07             	mov    (%rdi),%rax
 4740f87:	f0 48 ff 08          	lock decq (%rax)
 4740f8b:	75 06                	jne    4740f93 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x160749d>
 4740f8d:	ff 25 bd 9f da 01    	jmp    *0x1da9fbd(%rip)        # 64eaf50 <__register_atfork@plt+0xf93c0>
 4740f93:	c3                   	ret
