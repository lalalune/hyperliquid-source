
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000005a5ba50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec9e0>:
 5a5ba50:	41 56                	push   %r14
 5a5ba52:	53                   	push   %rbx
 5a5ba53:	50                   	push   %rax
 5a5ba54:	48 89 fb             	mov    %rdi,%rbx
 5a5ba57:	e8 54 f6 fd ff       	call   5a3b0b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x30d380>
 5a5ba5c:	48 8b 43 08          	mov    0x8(%rbx),%rax
 5a5ba60:	f0 48 ff 08          	lock decq (%rax)
 5a5ba64:	75 0a                	jne    5a5ba70 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec9c0>
 5a5ba66:	48 8d 7b 08          	lea    0x8(%rbx),%rdi
 5a5ba6a:	ff 15 40 b4 a8 00    	call   *0xa8b440(%rip)        # 64e6eb0 <__register_atfork@plt+0xf5320>
 5a5ba70:	48 8d 7b 20          	lea    0x20(%rbx),%rdi
 5a5ba74:	e8 77 f0 fd ff       	call   5a3aaf0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x30d940>
 5a5ba79:	48 83 c3 70          	add    $0x70,%rbx
 5a5ba7d:	48 89 df             	mov    %rbx,%rdi
 5a5ba80:	48 83 c4 08          	add    $0x8,%rsp
 5a5ba84:	5b                   	pop    %rbx
 5a5ba85:	41 5e                	pop    %r14
 5a5ba87:	e9 94 b3 ff ff       	jmp    5a56e20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f1610>
 5a5ba8c:	49 89 c6             	mov    %rax,%r14
 5a5ba8f:	eb 20                	jmp    5a5bab1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec97f>
 5a5ba91:	49 89 c6             	mov    %rax,%r14
 5a5ba94:	48 8b 43 08          	mov    0x8(%rbx),%rax
 5a5ba98:	f0 48 ff 08          	lock decq (%rax)
 5a5ba9c:	75 0a                	jne    5a5baa8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2ec988>
 5a5ba9e:	48 8d 7b 08          	lea    0x8(%rbx),%rdi
 5a5baa2:	ff 15 08 b4 a8 00    	call   *0xa8b408(%rip)        # 64e6eb0 <__register_atfork@plt+0xf5320>
 5a5baa8:	48 8d 7b 20          	lea    0x20(%rbx),%rdi
 5a5baac:	e8 3f f0 fd ff       	call   5a3aaf0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x30d940>
 5a5bab1:	48 83 c3 70          	add    $0x70,%rbx
 5a5bab5:	48 89 df             	mov    %rbx,%rdi
 5a5bab8:	e8 63 b3 ff ff       	call   5a56e20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f1610>
 5a5babd:	4c 89 f7             	mov    %r14,%rdi
 5a5bac0:	e8 8b 4f 99 00       	call   63f0a50 <_Unwind_Resume@plt>
 5a5bac5:	ff 15 f5 39 a8 00    	call   *0xa839f5(%rip)        # 64df4c0 <__register_atfork@plt+0xed930>
