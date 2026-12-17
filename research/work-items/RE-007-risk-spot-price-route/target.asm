
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000003bf61d0
 3bf61d0:	55                   	push   rbp
 3bf61d1:	41 57                	push   r15
 3bf61d3:	41 56                	push   r14
 3bf61d5:	41 55                	push   r13
 3bf61d7:	41 54                	push   r12
 3bf61d9:	53                   	push   rbx
 3bf61da:	48 83 ec 18          	sub    rsp,0x18
 3bf61de:	48 85 f6             	test   rsi,rsi
 3bf61e1:	0f 84 c9 02 00 00    	je     3bf64b0
 3bf61e7:	48 89 f3             	mov    rbx,rsi
 3bf61ea:	48 89 74 24 10       	mov    QWORD PTR [rsp+0x10],rsi
 3bf61ef:	4c 8b 77 68          	mov    r14,QWORD PTR [rdi+0x68]
 3bf61f3:	4d 85 f6             	test   r14,r14
 3bf61f6:	0f 84 91 01 00 00    	je     3bf638d
 3bf61fc:	49 83 fe 01          	cmp    r14,0x1
 3bf6200:	75 12                	jne    3bf6214
 3bf6202:	48 8b 47 60          	mov    rax,QWORD PTR [rdi+0x60]
 3bf6206:	48 3b 58 08          	cmp    rbx,QWORD PTR [rax+0x8]
 3bf620a:	0f 85 7d 01 00 00    	jne    3bf638d
 3bf6210:	31 c9                	xor    ecx,ecx
 3bf6212:	eb 51                	jmp    3bf6265
 3bf6214:	4c 8d 7f 58          	lea    r15,[rdi+0x58]
 3bf6218:	48 8b 87 90 00 00 00 	mov    rax,QWORD PTR [rdi+0x90]
 3bf621f:	48 8b b7 98 00 00 00 	mov    rsi,QWORD PTR [rdi+0x98]
 3bf6226:	49 89 fd             	mov    r13,rdi
 3bf6229:	48 89 c7             	mov    rdi,rax
 3bf622c:	49 89 d4             	mov    r12,rdx
 3bf622f:	48 89 da             	mov    rdx,rbx
 3bf6232:	e8 89 10 b2 00       	call   47172c0
 3bf6237:	48 8d 54 24 10       	lea    rdx,[rsp+0x10]
 3bf623c:	4c 89 ff             	mov    rdi,r15
 3bf623f:	48 89 c6             	mov    rsi,rax
 3bf6242:	e8 39 bf 2d 00       	call   3ed2180
 3bf6247:	4c 89 ef             	mov    rdi,r13
 3bf624a:	48 89 d1             	mov    rcx,rdx
 3bf624d:	4c 89 e2             	mov    rdx,r12
 3bf6250:	a8 01                	test   al,0x1
 3bf6252:	0f 84 35 01 00 00    	je     3bf638d
 3bf6258:	4c 39 f1             	cmp    rcx,r14
 3bf625b:	0f 83 8d 02 00 00    	jae    3bf64ee
 3bf6261:	48 8b 47 60          	mov    rax,QWORD PTR [rdi+0x60]
 3bf6265:	48 8d 0c 49          	lea    rcx,[rcx+rcx*2]
 3bf6269:	4c 8b 74 c8 10       	mov    r14,QWORD PTR [rax+rcx*8+0x10]
 3bf626e:	4c 89 74 24 08       	mov    QWORD PTR [rsp+0x8],r14
 3bf6273:	4c 8b bf b0 00 00 00 	mov    r15,QWORD PTR [rdi+0xb0]
 3bf627a:	4d 85 ff             	test   r15,r15
 3bf627d:	0f 84 0a 01 00 00    	je     3bf638d
 3bf6283:	49 83 ff 01          	cmp    r15,0x1
 3bf6287:	75 15                	jne    3bf629e
 3bf6289:	48 8b 87 a8 00 00 00 	mov    rax,QWORD PTR [rdi+0xa8]
 3bf6290:	4c 3b 70 08          	cmp    r14,QWORD PTR [rax+0x8]
 3bf6294:	0f 85 f3 00 00 00    	jne    3bf638d
 3bf629a:	31 c9                	xor    ecx,ecx
 3bf629c:	eb 57                	jmp    3bf62f5
 3bf629e:	4c 8d a7 a0 00 00 00 	lea    r12,[rdi+0xa0]
 3bf62a5:	48 8b 87 d8 00 00 00 	mov    rax,QWORD PTR [rdi+0xd8]
 3bf62ac:	48 8b b7 e0 00 00 00 	mov    rsi,QWORD PTR [rdi+0xe0]
 3bf62b3:	48 89 fd             	mov    rbp,rdi
 3bf62b6:	48 89 c7             	mov    rdi,rax
 3bf62b9:	49 89 d5             	mov    r13,rdx
 3bf62bc:	4c 89 f2             	mov    rdx,r14
 3bf62bf:	e8 fc 0f b2 00       	call   47172c0
 3bf62c4:	48 8d 54 24 08       	lea    rdx,[rsp+0x8]
 3bf62c9:	4c 89 e7             	mov    rdi,r12
 3bf62cc:	48 89 c6             	mov    rsi,rax
 3bf62cf:	e8 ac be 2d 00       	call   3ed2180
 3bf62d4:	48 89 ef             	mov    rdi,rbp
 3bf62d7:	48 89 d1             	mov    rcx,rdx
 3bf62da:	4c 89 ea             	mov    rdx,r13
 3bf62dd:	a8 01                	test   al,0x1
 3bf62df:	0f 84 a8 00 00 00    	je     3bf638d
 3bf62e5:	4c 39 f9             	cmp    rcx,r15
 3bf62e8:	0f 83 13 02 00 00    	jae    3bf6501
 3bf62ee:	48 8b 87 a8 00 00 00 	mov    rax,QWORD PTR [rdi+0xa8]
 3bf62f5:	48 8d 0c 49          	lea    rcx,[rcx+rcx*2]
 3bf62f9:	48 8b 44 c8 10       	mov    rax,QWORD PTR [rax+rcx*8+0x10]
 3bf62fe:	48 89 44 24 08       	mov    QWORD PTR [rsp+0x8],rax
 3bf6303:	4c 8b bf 40 01 00 00 	mov    r15,QWORD PTR [rdi+0x140]
 3bf630a:	4d 85 ff             	test   r15,r15
 3bf630d:	74 7e                	je     3bf638d
 3bf630f:	49 83 ff 01          	cmp    r15,0x1
 3bf6313:	75 11                	jne    3bf6326
 3bf6315:	48 8b b7 38 01 00 00 	mov    rsi,QWORD PTR [rdi+0x138]
 3bf631c:	48 3b 46 70          	cmp    rax,QWORD PTR [rsi+0x70]
 3bf6320:	75 6b                	jne    3bf638d
 3bf6322:	31 c9                	xor    ecx,ecx
 3bf6324:	eb 58                	jmp    3bf637e
 3bf6326:	4c 8d a7 30 01 00 00 	lea    r12,[rdi+0x130]
 3bf632d:	48 8b 8f 68 01 00 00 	mov    rcx,QWORD PTR [rdi+0x168]
 3bf6334:	48 8b b7 70 01 00 00 	mov    rsi,QWORD PTR [rdi+0x170]
 3bf633b:	48 89 fd             	mov    rbp,rdi
 3bf633e:	48 89 cf             	mov    rdi,rcx
 3bf6341:	49 89 d5             	mov    r13,rdx
 3bf6344:	48 89 c2             	mov    rdx,rax
 3bf6347:	e8 74 0f b2 00       	call   47172c0
 3bf634c:	48 8d 54 24 08       	lea    rdx,[rsp+0x8]
 3bf6351:	4c 89 e7             	mov    rdi,r12
 3bf6354:	48 89 c6             	mov    rsi,rax
 3bf6357:	e8 b4 c7 2d 00       	call   3ed2b10
 3bf635c:	48 89 ef             	mov    rdi,rbp
 3bf635f:	48 89 d1             	mov    rcx,rdx
 3bf6362:	4c 89 ea             	mov    rdx,r13
 3bf6365:	a8 01                	test   al,0x1
 3bf6367:	74 24                	je     3bf638d
 3bf6369:	4c 39 f9             	cmp    rcx,r15
 3bf636c:	0f 83 8f 01 00 00    	jae    3bf6501
 3bf6372:	48 8b b7 38 01 00 00 	mov    rsi,QWORD PTR [rdi+0x138]
 3bf6379:	48 85 f6             	test   rsi,rsi
 3bf637c:	74 0f                	je     3bf638d
 3bf637e:	48 6b c1 78          	imul   rax,rcx,0x78
 3bf6382:	4c 39 74 06 30       	cmp    QWORD PTR [rsi+rax*1+0x30],r14
 3bf6387:	0f 84 23 01 00 00    	je     3bf64b0
 3bf638d:	4c 8b 47 38          	mov    r8,QWORD PTR [rdi+0x38]
 3bf6391:	4c 39 c3             	cmp    rbx,r8
 3bf6394:	0f 83 27 01 00 00    	jae    3bf64c1
 3bf639a:	4c 8d 77 10          	lea    r14,[rdi+0x10]
 3bf639e:	4c 8b 4f 30          	mov    r9,QWORD PTR [rdi+0x30]
 3bf63a2:	48 69 c3 58 01 00 00 	imul   rax,rbx,0x158
 3bf63a9:	4d 8b 54 01 58       	mov    r10,QWORD PTR [r9+rax*1+0x58]
 3bf63ae:	4d 8b 5c 01 60       	mov    r11,QWORD PTR [r9+rax*1+0x60]
 3bf63b3:	48 8b 4f 18          	mov    rcx,QWORD PTR [rdi+0x18]
 3bf63b7:	48 8b 77 20          	mov    rsi,QWORD PTR [rdi+0x20]
 3bf63bb:	4a 8d 1c dd 00 00 00 00 	lea    rbx,[r11*8+0x0]
 3bf63c3:	45 31 ff             	xor    r15d,r15d
 3bf63c6:	66 2e 0f 1f 84 00 00 00 00 00 	cs nop WORD PTR [rax+rax*1+0x0]
 3bf63d0:	4c 39 fb             	cmp    rbx,r15
 3bf63d3:	74 37                	je     3bf640c
 3bf63d5:	4b 8b 04 3a          	mov    rax,QWORD PTR [r10+r15*1]
 3bf63d9:	48 39 f0             	cmp    rax,rsi
 3bf63dc:	0f 83 ec 00 00 00    	jae    3bf64ce
 3bf63e2:	49 89 c4             	mov    r12,rax
 3bf63e5:	49 c1 e4 05          	shl    r12,0x5
 3bf63e9:	49 83 c7 08          	add    r15,0x8
 3bf63ed:	4a 83 7c 21 08 00    	cmp    QWORD PTR [rcx+r12*1+0x8],0x0
 3bf63f3:	75 db                	jne    3bf63d0
 3bf63f5:	48 89 c6             	mov    rsi,rax
 3bf63f8:	48 83 c4 18          	add    rsp,0x18
 3bf63fc:	5b                   	pop    rbx
 3bf63fd:	41 5c                	pop    r12
 3bf63ff:	41 5d                	pop    r13
 3bf6401:	41 5e                	pop    r14
 3bf6403:	41 5f                	pop    r15
 3bf6405:	5d                   	pop    rbp
 3bf6406:	ff 25 84 ea 8e 02    	jmp    QWORD PTR [rip+0x28eea84]        # 64e4e90
 3bf640c:	4d 85 db             	test   r11,r11
 3bf640f:	0f 84 9b 00 00 00    	je     3bf64b0
 3bf6415:	49 8b 1a             	mov    rbx,QWORD PTR [r10]
 3bf6418:	48 39 f3             	cmp    rbx,rsi
 3bf641b:	0f 83 bd 00 00 00    	jae    3bf64de
 3bf6421:	48 89 d8             	mov    rax,rbx
 3bf6424:	48 c1 e0 05          	shl    rax,0x5
 3bf6428:	48 8b 44 01 08       	mov    rax,QWORD PTR [rcx+rax*1+0x8]
 3bf642d:	4c 39 c0             	cmp    rax,r8
 3bf6430:	0f 83 8b 00 00 00    	jae    3bf64c1
 3bf6436:	48 69 c0 58 01 00 00 	imul   rax,rax,0x158
 3bf643d:	4d 8b 44 01 58       	mov    r8,QWORD PTR [r9+rax*1+0x58]
 3bf6442:	4d 8b 4c 01 60       	mov    r9,QWORD PTR [r9+rax*1+0x60]
 3bf6447:	49 c1 e1 03          	shl    r9,0x3
 3bf644b:	45 31 d2             	xor    r10d,r10d
 3bf644e:	66 90                	xchg   ax,ax
 3bf6450:	4d 39 d1             	cmp    r9,r10
 3bf6453:	74 5b                	je     3bf64b0
 3bf6455:	4b 8b 04 10          	mov    rax,QWORD PTR [r8+r10*1]
 3bf6459:	48 39 f0             	cmp    rax,rsi
 3bf645c:	73 70                	jae    3bf64ce
 3bf645e:	49 89 c3             	mov    r11,rax
 3bf6461:	49 c1 e3 05          	shl    r11,0x5
 3bf6465:	49 83 c2 08          	add    r10,0x8
 3bf6469:	4a 83 7c 19 08 00    	cmp    QWORD PTR [rcx+r11*1+0x8],0x0
 3bf646f:	75 df                	jne    3bf6450
 3bf6471:	48 8b 2d 18 ea 8e 02 	mov    rbp,QWORD PTR [rip+0x28eea18]        # 64e4e90
 3bf6478:	49 89 ff             	mov    r15,rdi
 3bf647b:	48 89 c6             	mov    rsi,rax
 3bf647e:	49 89 d4             	mov    r12,rdx
 3bf6481:	ff d5                	call   rbp
 3bf6483:	49 89 c5             	mov    r13,rax
 3bf6486:	4c 89 ff             	mov    rdi,r15
 3bf6489:	48 89 de             	mov    rsi,rbx
 3bf648c:	4c 89 e2             	mov    rdx,r12
 3bf648f:	ff d5                	call   rbp
 3bf6491:	4c 89 ef             	mov    rdi,r13
 3bf6494:	48 89 c6             	mov    rsi,rax
 3bf6497:	48 89 da             	mov    rdx,rbx
 3bf649a:	4c 89 f1             	mov    rcx,r14
 3bf649d:	48 83 c4 18          	add    rsp,0x18
 3bf64a1:	5b                   	pop    rbx
 3bf64a2:	41 5c                	pop    r12
 3bf64a4:	41 5d                	pop    r13
 3bf64a6:	41 5e                	pop    r14
 3bf64a8:	41 5f                	pop    r15
 3bf64aa:	5d                   	pop    rbp
 3bf64ab:	e9 30 9d 02 00       	jmp    3c201e0
 3bf64b0:	31 c0                	xor    eax,eax
 3bf64b2:	48 83 c4 18          	add    rsp,0x18
 3bf64b6:	5b                   	pop    rbx
 3bf64b7:	41 5c                	pop    r12
 3bf64b9:	41 5d                	pop    r13
 3bf64bb:	41 5e                	pop    r14
 3bf64bd:	41 5f                	pop    r15
 3bf64bf:	5d                   	pop    rbp
 3bf64c0:	c3                   	ret
 3bf64c1:	48 8d 3d 10 04 88 02 	lea    rdi,[rip+0x2880410]        # 64768d8
 3bf64c8:	ff 15 62 93 8e 02    	call   QWORD PTR [rip+0x28e9362]        # 64df830
 3bf64ce:	48 8d 15 a3 01 88 02 	lea    rdx,[rip+0x28801a3]        # 6476678
 3bf64d5:	48 89 c7             	mov    rdi,rax
 3bf64d8:	ff 15 42 91 8e 02    	call   QWORD PTR [rip+0x28e9142]        # 64df620
 3bf64de:	48 8d 15 93 01 88 02 	lea    rdx,[rip+0x2880193]        # 6476678
 3bf64e5:	48 89 df             	mov    rdi,rbx
 3bf64e8:	ff 15 32 91 8e 02    	call   QWORD PTR [rip+0x28e9132]        # 64df620
 3bf64ee:	48 8d 15 3b d6 89 02 	lea    rdx,[rip+0x289d63b]        # 6493b30
 3bf64f5:	48 89 cf             	mov    rdi,rcx
 3bf64f8:	4c 89 f6             	mov    rsi,r14
 3bf64fb:	ff 15 1f 91 8e 02    	call   QWORD PTR [rip+0x28e911f]        # 64df620
 3bf6501:	48 8d 15 28 d6 89 02 	lea    rdx,[rip+0x289d628]        # 6493b30
 3bf6508:	48 89 cf             	mov    rdi,rcx
 3bf650b:	4c 89 fe             	mov    rsi,r15
 3bf650e:	ff 15 0c 91 8e 02    	call   QWORD PTR [rip+0x28e910c]        # 64df620
