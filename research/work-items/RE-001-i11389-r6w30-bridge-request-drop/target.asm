
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000044e1bb0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1866880>:
 44e1bb0:	0f b6 07             	movzx  eax,BYTE PTR [rdi]
 44e1bb3:	48 8d 0d de e4 2e fc 	lea    rcx,[rip+0xfffffffffc2ee4de]        # 7d0098 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5578398>
 44e1bba:	48 63 04 81          	movsxd rax,DWORD PTR [rcx+rax*4]
 44e1bbe:	48 01 c8             	add    rax,rcx
 44e1bc1:	ff e0                	jmp    rax
 44e1bc3:	c3                   	ret
 44e1bc4:	48 8b 77 10          	mov    rsi,QWORD PTR [rdi+0x10]
 44e1bc8:	48 85 f6             	test   rsi,rsi
 44e1bcb:	74 f6                	je     44e1bc3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x186686d>
 44e1bcd:	48 8b 7f 18          	mov    rdi,QWORD PTR [rdi+0x18]
 44e1bd1:	48 c1 e6 05          	shl    rsi,0x5
 44e1bd5:	31 d2                	xor    edx,edx
 44e1bd7:	ff 25 c3 d8 ff 01    	jmp    QWORD PTR [rip+0x1ffd8c3]        # 64df4a0 <__register_atfork@plt+0xed910>
 44e1bdd:	48 83 c7 08          	add    rdi,0x8
 44e1be1:	e9 5a 29 45 ff       	jmp    3934540 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2413ef0>
 44e1be6:	48 83 c7 10          	add    rdi,0x10
 44e1bea:	e9 51 29 45 ff       	jmp    3934540 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2413ef0>
