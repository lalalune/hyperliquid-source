
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000293a70a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x340dd26>:
 293a70a:	48 8b 57 18          	mov    rdx,QWORD PTR [rdi+0x18]
 293a70e:	48 3b 56 18          	cmp    rdx,QWORD PTR [rsi+0x18]
 293a712:	0f 85 d5 00 00 00    	jne    293a7ed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x340dc43>
 293a718:	48 89 f3             	mov    rbx,rsi
 293a71b:	48 8b 76 10          	mov    rsi,QWORD PTR [rsi+0x10]
 293a71f:	49 89 fe             	mov    r14,rdi
 293a722:	48 8b 7f 10          	mov    rdi,QWORD PTR [rdi+0x10]
 293a726:	ff 15 cc 52 ba 03    	call   QWORD PTR [rip+0x3ba52cc]        # 64df9f8 <__register_atfork@plt+0xede68>
 293a72c:	85 c0                	test   eax,eax
 293a72e:	0f 85 b9 00 00 00    	jne    293a7ed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x340dc43>
 293a734:	49 8d 7e 38          	lea    rdi,[r14+0x38]
 293a738:	48 8d 73 38          	lea    rsi,[rbx+0x38]
 293a73c:	e8 0f 0b 50 00       	call   2e3b250 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f0d1e0>
 293a741:	84 c0                	test   al,al
 293a743:	0f 84 a4 00 00 00    	je     293a7ed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x340dc43>
 293a749:	49 8b 56 30          	mov    rdx,QWORD PTR [r14+0x30]
 293a74d:	48 3b 53 30          	cmp    rdx,QWORD PTR [rbx+0x30]
 293a751:	0f 85 96 00 00 00    	jne    293a7ed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x340dc43>
 293a757:	48 8b 73 28          	mov    rsi,QWORD PTR [rbx+0x28]
 293a75b:	49 8b 7e 28          	mov    rdi,QWORD PTR [r14+0x28]
 293a75f:	ff 15 93 52 ba 03    	call   QWORD PTR [rip+0x3ba5293]        # 64df9f8 <__register_atfork@plt+0xede68>
 293a765:	85 c0                	test   eax,eax
 293a767:	0f 85 80 00 00 00    	jne    293a7ed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x340dc43>
 293a76d:	49 8b 7e 60          	mov    rdi,QWORD PTR [r14+0x60]
 293a771:	49 8b 76 68          	mov    rsi,QWORD PTR [r14+0x68]
 293a775:	48 8b 53 60          	mov    rdx,QWORD PTR [rbx+0x60]
 293a779:	48 8b 4b 68          	mov    rcx,QWORD PTR [rbx+0x68]
 293a77d:	5b                   	pop    rbx
 293a77e:	41 5e                	pop    r14
 293a780:	41 5f                	pop    r15
 293a782:	e9 b9 6f 00 00       	jmp    2941740 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3406cf0>
