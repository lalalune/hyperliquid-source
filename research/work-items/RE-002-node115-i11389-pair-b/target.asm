
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000003b6a760 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x21ddcd0>:
 3b6a760:	53                   	push   rbx
 3b6a761:	48 83 ec 50          	sub    rsp,0x50
 3b6a765:	48 89 fb             	mov    rbx,rdi
 3b6a768:	40 0f b6 c6          	movzx  eax,sil
 3b6a76c:	48 89 44 24 40       	mov    QWORD PTR [rsp+0x40],rax
 3b6a771:	c6 44 24 38 01       	mov    BYTE PTR [rsp+0x38],0x1
 3b6a776:	48 83 c7 08          	add    rdi,0x8
 3b6a77a:	48 89 54 24 08       	mov    QWORD PTR [rsp+0x8],rdx
 3b6a77f:	48 8d 05 c2 83 90 02 	lea    rax,[rip+0x29083c2]        # 6472b48 <__register_atfork@plt+0x80fb8>
 3b6a786:	48 89 44 24 10       	mov    QWORD PTR [rsp+0x10],rax
 3b6a78b:	48 8d 44 24 38       	lea    rax,[rsp+0x38]
 3b6a790:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
 3b6a795:	48 8b 05 34 57 97 02 	mov    rax,QWORD PTR [rip+0x2975734]        # 64dfed0 <__register_atfork@plt+0xee340>
 3b6a79c:	48 89 44 24 20       	mov    QWORD PTR [rsp+0x20],rax
 3b6a7a1:	48 8d 44 24 08       	lea    rax,[rsp+0x8]
 3b6a7a6:	48 89 44 24 28       	mov    QWORD PTR [rsp+0x28],rax
 3b6a7ab:	48 8d 05 9e f8 9b 00 	lea    rax,[rip+0x9bf89e]        # 452a050 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x181e3e0>
 3b6a7b2:	48 89 44 24 30       	mov    QWORD PTR [rsp+0x30],rax
 3b6a7b7:	48 8d 35 bc 48 8e fc 	lea    rsi,[rip+0xfffffffffc8e48bc]        # 44f07a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f93b6>
 3b6a7be:	48 8d 54 24 18       	lea    rdx,[rsp+0x18]
 3b6a7c3:	e8 78 bf 4d ff       	call   3046740 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2d01cf0>
 3b6a7c8:	48 c7 03 01 00 00 00 	mov    QWORD PTR [rbx],0x1
 3b6a7cf:	48 89 d8             	mov    rax,rbx
 3b6a7d2:	48 83 c4 50          	add    rsp,0x50
 3b6a7d6:	5b                   	pop    rbx
 3b6a7d7:	c3                   	ret

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000036bd1f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x268b240>:
 36bd1f0:	41 56                	push   r14
 36bd1f2:	53                   	push   rbx
 36bd1f3:	48 81 ec 58 01 00 00 	sub    rsp,0x158
 36bd1fa:	48 89 fb             	mov    rbx,rdi
 36bd1fd:	48 8d 05 40 cf d9 fc 	lea    rax,[rip+0xfffffffffcd9cf40]        # 45a144 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee2ec>
 36bd204:	48 89 84 24 38 01 00 	mov    QWORD PTR [rsp+0x138],rax
 36bd20b:	00 
 36bd20c:	48 c7 84 24 40 01 00 	mov    QWORD PTR [rsp+0x140],0x4
 36bd213:	00 04 00 00 00 
 36bd218:	48 8d 05 58 08 0e fd 	lea    rax,[rip+0xfffffffffd0e0858]        # 79da77 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x55aa9b9>
 36bd21f:	48 89 84 24 48 01 00 	mov    QWORD PTR [rsp+0x148],rax
 36bd226:	00 
 36bd227:	48 c7 84 24 50 01 00 	mov    QWORD PTR [rsp+0x150],0x1d
 36bd22e:	00 1d 00 00 00 
 36bd233:	4c 8d 74 24 20       	lea    r14,[rsp+0x20]
 36bd238:	48 8d 94 24 38 01 00 	lea    rdx,[rsp+0x138]
 36bd23f:	00 
 36bd240:	4c 89 f7             	mov    rdi,r14
 36bd243:	e8 18 d5 4a 00       	call   3b6a760 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x21ddcd0>
 36bd248:	0f b6 44 24 28       	movzx  eax,BYTE PTR [rsp+0x28]
 36bd24d:	83 7c 24 20 01       	cmp    DWORD PTR [rsp+0x20],0x1
 36bd252:	75 41                	jne    36bd295 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x268b19b>

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002f988da <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2dafb56>:
 2f988da:	0f b6 75 00          	movzx  esi,BYTE PTR [rbp+0x0]
 2f988de:	48 8d 7c 24 30       	lea    rdi,[rsp+0x30]
 2f988e3:	e8 08 49 72 00       	call   36bd1f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x268b240>
