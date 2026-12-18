
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000141ad30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x492d700>:
 141ad30:	41 57                	push   r15
 141ad32:	41 56                	push   r14
 141ad34:	53                   	push   rbx
 141ad35:	48 85 f6             	test   rsi,rsi
 141ad38:	79 08                	jns    141ad42 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x492d6ee>
 141ad3a:	31 ff                	xor    edi,edi
 141ad3c:	ff 15 56 47 0c 05    	call   QWORD PTR [rip+0x50c4756]        # 64df498 <__register_atfork@plt+0xed908>
 141ad42:	49 89 d6             	mov    r14,rdx
 141ad45:	48 89 fb             	mov    rbx,rdi
 141ad48:	74 16                	je     141ad60 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x492d6d0>
 141ad4a:	49 89 f7             	mov    r15,rsi
 141ad4d:	48 89 f7             	mov    rdi,rsi
 141ad50:	ff 15 2a 47 0c 05    	call   QWORD PTR [rip+0x50c472a]        # 64df480 <__register_atfork@plt+0xed8f0>
 141ad56:	48 85 c0             	test   rax,rax
 141ad59:	74 3b                	je     141ad96 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x492d69a>
 141ad5b:	4c 89 fe             	mov    rsi,r15
 141ad5e:	eb 05                	jmp    141ad65 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x492d6cb>
 141ad60:	b8 01 00 00 00       	mov    eax,0x1
 141ad65:	48 89 33             	mov    QWORD PTR [rbx],rsi
 141ad68:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 141ad6c:	48 c7 43 10 00 00 00 	mov    QWORD PTR [rbx+0x10],0x0
 141ad73:	00 
 141ad74:	c6 43 18 00          	mov    BYTE PTR [rbx+0x18],0x0
 141ad78:	48 89 df             	mov    rdi,rbx
 141ad7b:	48 83 c7 20          	add    rdi,0x20
 141ad7f:	ba 78 07 00 00       	mov    edx,0x778
 141ad84:	4c 89 f6             	mov    rsi,r14
 141ad87:	ff 15 7b 47 0c 05    	call   QWORD PTR [rip+0x50c477b]        # 64df508 <__register_atfork@plt+0xed978>
 141ad8d:	48 89 d8             	mov    rax,rbx
 141ad90:	5b                   	pop    rbx
 141ad91:	41 5e                	pop    r14
 141ad93:	41 5f                	pop    r15
 141ad95:	c3                   	ret
 141ad96:	bf 01 00 00 00       	mov    edi,0x1
 141ad9b:	4c 89 fe             	mov    rsi,r15
 141ad9e:	ff 15 f4 46 0c 05    	call   QWORD PTR [rip+0x50c46f4]        # 64df498 <__register_atfork@plt+0xed908>
