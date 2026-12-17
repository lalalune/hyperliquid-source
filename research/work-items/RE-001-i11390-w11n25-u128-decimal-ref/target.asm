
/home/user/shards/run3/artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000005bdb6d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16cd60>:
 5bdb6d0:	41 56                	push   %r14
 5bdb6d2:	53                   	push   %rbx
 5bdb6d3:	48 83 ec 28          	sub    $0x28,%rsp
 5bdb6d7:	48 89 f3             	mov    %rsi,%rbx
 5bdb6da:	48 8b 07             	mov    (%rdi),%rax
 5bdb6dd:	48 8b 38             	mov    (%rax),%rdi
 5bdb6e0:	48 8b 70 08          	mov    0x8(%rax),%rsi
 5bdb6e4:	48 8d 54 24 01       	lea    0x1(%rsp),%rdx
 5bdb6e9:	41 be 27 00 00 00    	mov    $0x27,%r14d
 5bdb6ef:	b9 27 00 00 00       	mov    $0x27,%ecx
 5bdb6f4:	e8 37 1d aa fb       	call   167d430 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x46cb000>
 5bdb6f9:	49 29 c6             	sub    %rax,%r14
 5bdb6fc:	4c 8d 04 04          	lea    (%rsp,%rax,1),%r8
 5bdb700:	49 ff c0             	inc    %r8
 5bdb703:	ba 01 00 00 00       	mov    $0x1,%edx
 5bdb708:	48 89 df             	mov    %rbx,%rdi
 5bdb70b:	be 01 00 00 00       	mov    $0x1,%esi
 5bdb710:	31 c9                	xor    %ecx,%ecx
 5bdb712:	4d 89 f1             	mov    %r14,%r9
 5bdb715:	ff 15 e5 42 90 00    	call   *0x9042e5(%rip)        # 64dfa00 <__register_atfork@plt+0xede70>
 5bdb71b:	48 83 c4 28          	add    $0x28,%rsp
 5bdb71f:	5b                   	pop    %rbx
 5bdb720:	41 5e                	pop    %r14
 5bdb722:	c3                   	ret
