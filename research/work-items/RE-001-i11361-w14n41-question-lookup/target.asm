
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000469b1d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad260>:
 469b1d0:	55                   	push   rbp
 469b1d1:	41 57                	push   r15
 469b1d3:	41 56                	push   r14
 469b1d5:	41 55                	push   r13
 469b1d7:	41 54                	push   r12
 469b1d9:	53                   	push   rbx
 469b1da:	48 81 ec 88 00 00 00 	sub    rsp,0x88
 469b1e1:	49 89 cf             	mov    r15,rcx
 469b1e4:	49 89 d4             	mov    r12,rdx
 469b1e7:	49 89 f6             	mov    r14,rsi
 469b1ea:	48 89 fb             	mov    rbx,rdi
 469b1ed:	48 89 74 24 08       	mov    QWORD PTR [rsp+0x8],rsi
 469b1f2:	4c 8b aa 30 01 00 00 	mov    r13,QWORD PTR [rdx+0x130]
 469b1f9:	4d 85 ed             	test   r13,r13
 469b1fc:	0f 84 fa 00 00 00    	je     469b2fc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad134>
 469b202:	49 83 fd 01          	cmp    r13,0x1
 469b206:	75 37                	jne    469b23f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad1f1>
 469b208:	49 8b 84 24 28 01 00 	mov    rax,QWORD PTR [r12+0x128]
 469b20f:	00
 469b210:	4c 3b 70 70          	cmp    r14,QWORD PTR [rax+0x70]
 469b214:	0f 85 e2 00 00 00    	jne    469b2fc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad134>
 469b21a:	4c 89 74 24 18       	mov    QWORD PTR [rsp+0x18],r14
 469b21f:	66 c7 44 24 10 a2 01 	mov    WORD PTR [rsp+0x10],0x1a2
 469b226:	49 8b 84 24 28 01 00 	mov    rax,QWORD PTR [r12+0x128]
 469b22d:	00
 469b22e:	4c 3b 70 70          	cmp    r14,QWORD PTR [rax+0x70]
 469b232:	0f 85 11 01 00 00    	jne    469b349 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad0e7>
 469b238:	31 d2                	xor    edx,edx
 469b23a:	e9 91 00 00 00       	jmp    469b2d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad160>
 469b23f:	49 8d ac 24 20 01 00 	lea    rbp,[r12+0x120]
 469b246:	00
 469b247:	49 8b bc 24 58 01 00 	mov    rdi,QWORD PTR [r12+0x158]
 469b24e:	00
 469b24f:	49 8b b4 24 60 01 00 	mov    rsi,QWORD PTR [r12+0x160]
 469b256:	00
 469b257:	4c 89 f2             	mov    rdx,r14
 469b25a:	e8 61 c0 07 00       	call   47172c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1631170>
 469b25f:	48 8d 54 24 08       	lea    rdx,[rsp+0x8]
 469b264:	48 89 ef             	mov    rdi,rbp
 469b267:	48 89 c6             	mov    rsi,rax
 469b26a:	e8 a1 78 83 ff       	call   3ed2b10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1e75920>
 469b26f:	48 83 f8 01          	cmp    rax,0x1
 469b273:	0f 85 83 00 00 00    	jne    469b2fc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad134>
 469b279:	4c 89 74 24 18       	mov    QWORD PTR [rsp+0x18],r14
 469b27e:	66 c7 44 24 10 a2 01 	mov    WORD PTR [rsp+0x10],0x1a2
 469b285:	4c 89 74 24 08       	mov    QWORD PTR [rsp+0x8],r14
 469b28a:	49 8b bc 24 58 01 00 	mov    rdi,QWORD PTR [r12+0x158]
 469b291:	00
 469b292:	49 8b b4 24 60 01 00 	mov    rsi,QWORD PTR [r12+0x160]
 469b299:	00
 469b29a:	4c 89 f2             	mov    rdx,r14
 469b29d:	e8 1e c0 07 00       	call   47172c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1631170>
 469b2a2:	48 8d 54 24 08       	lea    rdx,[rsp+0x8]
 469b2a7:	48 89 ef             	mov    rdi,rbp
 469b2aa:	48 89 c6             	mov    rsi,rax
 469b2ad:	e8 5e 78 83 ff       	call   3ed2b10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1e75920>
 469b2b2:	a8 01                	test   al,0x1
 469b2b4:	0f 84 8f 00 00 00    	je     469b349 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad0e7>
 469b2ba:	4c 39 ea             	cmp    rdx,r13
 469b2bd:	0f 83 99 01 00 00    	jae    469b45c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16acfd4>
 469b2c3:	49 8b 84 24 28 01 00 	mov    rax,QWORD PTR [r12+0x128]
 469b2ca:	00
 469b2cb:	48 85 c0             	test   rax,rax
 469b2ce:	74 79                	je     469b349 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad0e7>
 469b2d0:	48 6b ca 78          	imul   rcx,rdx,0x78
 469b2d4:	48 01 c1             	add    rcx,rax
 469b2d7:	48 c7 43 08 00 00 00 	mov    QWORD PTR [rbx+0x8],0x0
 469b2de:	00
 469b2df:	4c 89 73 10          	mov    QWORD PTR [rbx+0x10],r14
 469b2e3:	48 89 4b 18          	mov    QWORD PTR [rbx+0x18],rcx
 469b2e7:	66 b8 a2 01          	mov    ax,0x1a2
 469b2eb:	66 89 03             	mov    WORD PTR [rbx],ax
 469b2ee:	66 81 7c 24 10 a2 01 	cmp    WORD PTR [rsp+0x10],0x1a2
 469b2f5:	75 66                	jne    469b35d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad0d3>
 469b2f7:	e9 4b 01 00 00       	jmp    469b447 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16acfe9>
 469b2fc:	66 c7 44 24 10 fd 00 	mov    WORD PTR [rsp+0x10],0xfd
 469b303:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 469b308:	e8 63 11 05 00       	call   46ec470 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x165bfc0>
 469b30d:	66 b8 fd 00          	mov    ax,0xfd
 469b311:	4d 3b b4 24 b0 01 00 	cmp    r14,QWORD PTR [r12+0x1b0]
 469b318:	00
 469b319:	73 22                	jae    469b33d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad0f3>
 469b31b:	4c 89 74 24 08       	mov    QWORD PTR [rsp+0x8],r14
 469b320:	4d 85 ed             	test   r13,r13
 469b323:	74 7d                	je     469b3a2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad08e>
 469b325:	49 83 fd 01          	cmp    r13,0x1
 469b329:	75 41                	jne    469b36c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad0c4>
 469b32b:	49 8b 84 24 28 01 00 	mov    rax,QWORD PTR [r12+0x128]
 469b332:	00
 469b333:	4c 3b 70 70          	cmp    r14,QWORD PTR [rax+0x70]
 469b337:	75 69                	jne    469b3a2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad08e>
 469b339:	66 b8 ff 00          	mov    ax,0xff
 469b33d:	66 89 03             	mov    WORD PTR [rbx],ax
 469b340:	4c 89 73 08          	mov    QWORD PTR [rbx+0x8],r14
 469b344:	e9 fe 00 00 00       	jmp    469b447 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16acfe9>
 469b349:	66 b8 fd 00          	mov    ax,0xfd
 469b34d:	66 89 03             	mov    WORD PTR [rbx],ax
 469b350:	66 81 7c 24 10 a2 01 	cmp    WORD PTR [rsp+0x10],0x1a2
 469b357:	0f 84 ea 00 00 00    	je     469b447 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16acfe9>
 469b35d:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 469b362:	e8 09 11 05 00       	call   46ec470 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x165bfc0>
 469b367:	e9 db 00 00 00       	jmp    469b447 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16acfe9>
 469b36c:	4d 8d ac 24 20 01 00 	lea    r13,[r12+0x120]
 469b373:	00
 469b374:	49 8b bc 24 58 01 00 	mov    rdi,QWORD PTR [r12+0x158]
 469b37b:	00
 469b37c:	49 8b b4 24 60 01 00 	mov    rsi,QWORD PTR [r12+0x160]
 469b383:	00
 469b384:	4c 89 f2             	mov    rdx,r14
 469b387:	e8 34 bf 07 00       	call   47172c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1631170>
 469b38c:	48 8d 54 24 08       	lea    rdx,[rsp+0x8]
 469b391:	4c 89 ef             	mov    rdi,r13
 469b394:	48 89 c6             	mov    rsi,rax
 469b397:	e8 74 77 83 ff       	call   3ed2b10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1e75920>
 469b39c:	48 83 f8 01          	cmp    rax,0x1
 469b3a0:	74 97                	je     469b339 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad0f7>
 469b3a2:	66 c7 44 24 10 fd 00 	mov    WORD PTR [rsp+0x10],0xfd
 469b3a9:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 469b3ae:	e8 bd 10 05 00       	call   46ec470 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x165bfc0>
 469b3b3:	4c 89 74 24 10       	mov    QWORD PTR [rsp+0x10],r14
 469b3b8:	4d 8b a7 a0 00 00 00 	mov    r12,QWORD PTR [r15+0xa0]
 469b3bf:	4d 85 e4             	test   r12,r12
 469b3c2:	74 76                	je     469b43a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16acff6>
 469b3c4:	49 83 fc 01          	cmp    r12,0x1
 469b3c8:	75 11                	jne    469b3db <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad055>
 469b3ca:	49 8b 87 98 00 00 00 	mov    rax,QWORD PTR [r15+0x98]
 469b3d1:	4c 3b 70 58          	cmp    r14,QWORD PTR [rax+0x58]
 469b3d5:	75 63                	jne    469b43a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16acff6>
 469b3d7:	31 d2                	xor    edx,edx
 469b3d9:	eb 42                	jmp    469b41d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16ad013>
 469b3db:	4d 8d af 90 00 00 00 	lea    r13,[r15+0x90]
 469b3e2:	49 8b bf c8 00 00 00 	mov    rdi,QWORD PTR [r15+0xc8]
 469b3e9:	49 8b b7 d0 00 00 00 	mov    rsi,QWORD PTR [r15+0xd0]
 469b3f0:	4c 89 f2             	mov    rdx,r14
 469b3f3:	e8 c8 be 07 00       	call   47172c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1631170>
 469b3f8:	48 8d 54 24 10       	lea    rdx,[rsp+0x10]
 469b3fd:	4c 89 ef             	mov    rdi,r13
 469b400:	48 89 c6             	mov    rsi,rax
 469b403:	e8 a8 70 83 ff       	call   3ed24b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1e75f80>
 469b408:	a8 01                	test   al,0x1
 469b40a:	74 2e                	je     469b43a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16acff6>
 469b40c:	4c 39 e2             	cmp    rdx,r12
 469b40f:	73 63                	jae    469b474 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16acfbc>
 469b411:	49 8b 87 98 00 00 00 	mov    rax,QWORD PTR [r15+0x98]
 469b418:	48 85 c0             	test   rax,rax
 469b41b:	74 1d                	je     469b43a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16acff6>
 469b41d:	48 8d 0c 52          	lea    rcx,[rdx+rdx*2]
 469b421:	48 c1 e1 05          	shl    rcx,0x5
 469b425:	48 01 c1             	add    rcx,rax
 469b428:	48 c7 43 08 01 00 00 	mov    QWORD PTR [rbx+0x8],0x1
 469b42f:	00
 469b430:	4c 89 73 10          	mov    QWORD PTR [rbx+0x10],r14
 469b434:	48 89 4b 18          	mov    QWORD PTR [rbx+0x18],rcx
 469b438:	eb 08                	jmp    469b442 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16acfee>
 469b43a:	48 c7 43 08 02 00 00 	mov    QWORD PTR [rbx+0x8],0x2
 469b441:	00
 469b442:	66 c7 03 a2 01       	mov    WORD PTR [rbx],0x1a2
 469b447:	48 89 d8             	mov    rax,rbx
 469b44a:	48 81 c4 88 00 00 00 	add    rsp,0x88
 469b451:	5b                   	pop    rbx
 469b452:	41 5c                	pop    r12
 469b454:	41 5d                	pop    r13
 469b456:	41 5e                	pop    r14
 469b458:	41 5f                	pop    r15
 469b45a:	5d                   	pop    rbp
 469b45b:	c3                   	ret
 469b45c:	48 8d 05 cd 86 df 01 	lea    rax,[rip+0x1df86cd]        # 6493b30 <__register_atfork@plt+0xa1fa0>
 469b463:	48 89 d7             	mov    rdi,rdx
 469b466:	4c 89 ee             	mov    rsi,r13
 469b469:	48 89 c2             	mov    rdx,rax
 469b46c:	ff 15 ae 41 e4 01    	call   QWORD PTR [rip+0x1e441ae]        # 64df620 <__register_atfork@plt+0xeda90>
 469b472:	0f 0b                	ud2
 469b474:	48 8d 05 b5 86 df 01 	lea    rax,[rip+0x1df86b5]        # 6493b30 <__register_atfork@plt+0xa1fa0>
 469b47b:	48 89 d7             	mov    rdi,rdx
 469b47e:	4c 89 e6             	mov    rsi,r12
 469b481:	48 89 c2             	mov    rdx,rax
 469b484:	ff 15 96 41 e4 01    	call   QWORD PTR [rip+0x1e44196]        # 64df620 <__register_atfork@plt+0xeda90>
 469b48a:	48 89 c3             	mov    rbx,rax
 469b48d:	66 81 7c 24 10 a2 01 	cmp    WORD PTR [rsp+0x10],0x1a2
 469b494:	74 0a                	je     469b4a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x16acf90>
 469b496:	48 8d 7c 24 10       	lea    rdi,[rsp+0x10]
 469b49b:	e8 d0 0f 05 00       	call   46ec470 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x165bfc0>
 469b4a0:	48 89 df             	mov    rdi,rbx
 469b4a3:	e8 a8 55 d5 01       	call   63f0a50 <_Unwind_Resume@plt>
 469b4a8:	ff 15 12 40 e4 01    	call   QWORD PTR [rip+0x1e44012]        # 64df4c0 <__register_atfork@plt+0xed930>
