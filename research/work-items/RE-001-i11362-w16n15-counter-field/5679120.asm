
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000005679120 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf310>:
 5679120:	55                   	push   rbp
 5679121:	41 57                	push   r15
 5679123:	41 56                	push   r14
 5679125:	41 55                	push   r13
 5679127:	41 54                	push   r12
 5679129:	53                   	push   rbx
 567912a:	48 83 ec 48          	sub    rsp,0x48
 567912e:	49 89 d7             	mov    r15,rdx
 5679131:	49 89 f6             	mov    r14,rsi
 5679134:	49 89 fd             	mov    r13,rdi
 5679137:	49 bc 00 00 00 00 00 	movabs r12,0x8000000000000000
 567913e:	00 00 80
 5679141:	80 7e 0b 00          	cmp    BYTE PTR [rsi+0xb],0x0
 5679145:	74 1e                	je     5679165 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf2cb>
 5679147:	48 8d 35 3a 02 2b fb 	lea    rsi,[rip+0xfffffffffb2b023a]        # 929388 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x541f0a8>
 567914e:	ba 03 00 00 00       	mov    edx,0x3
 5679153:	4c 89 f7             	mov    rdi,r14
 5679156:	e8 05 67 15 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 567915b:	48 83 f8 02          	cmp    rax,0x2
 567915f:	0f 85 78 03 00 00    	jne    56794dd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef53>
 5679165:	49 8b 9f c8 00 00 00 	mov    rbx,QWORD PTR [r15+0xc8]
 567916c:	49 8b af d0 00 00 00 	mov    rbp,QWORD PTR [r15+0xd0]
 5679173:	45 31 e4             	xor    r12d,r12d
 5679176:	48 85 ed             	test   rbp,rbp
 5679179:	41 0f 95 c4          	setne  r12b
 567917d:	48 83 fb 01          	cmp    rbx,0x1
 5679181:	41 83 dc ff          	sbb    r12d,0xffffffff
 5679185:	49 8b 87 d8 00 00 00 	mov    rax,QWORD PTR [r15+0xd8]
 567918c:	48 89 44 24 40       	mov    QWORD PTR [rsp+0x40],rax
 5679191:	48 83 f8 01          	cmp    rax,0x1
 5679195:	41 83 dc ff          	sbb    r12d,0xffffffff
 5679199:	49 8b 87 e0 00 00 00 	mov    rax,QWORD PTR [r15+0xe0]
 56791a0:	48 89 44 24 38       	mov    QWORD PTR [rsp+0x38],rax
 56791a5:	48 83 f8 01          	cmp    rax,0x1
 56791a9:	41 83 dc ff          	sbb    r12d,0xffffffff
 56791ad:	49 8b 87 e8 00 00 00 	mov    rax,QWORD PTR [r15+0xe8]
 56791b4:	48 89 44 24 30       	mov    QWORD PTR [rsp+0x30],rax
 56791b9:	48 83 f8 01          	cmp    rax,0x1
 56791bd:	41 83 dc ff          	sbb    r12d,0xffffffff
 56791c1:	49 8b 87 f0 00 00 00 	mov    rax,QWORD PTR [r15+0xf0]
 56791c8:	48 89 44 24 28       	mov    QWORD PTR [rsp+0x28],rax
 56791cd:	48 83 f8 01          	cmp    rax,0x1
 56791d1:	41 83 dc ff          	sbb    r12d,0xffffffff
 56791d5:	4c 89 ff             	mov    rdi,r15
 56791d8:	e8 33 bc 7c ff       	call   4e44e10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf03620>
 56791dd:	34 01                	xor    al,0x1
 56791df:	0f b6 d0             	movzx  edx,al
 56791e2:	44 01 e2             	add    edx,r12d
 56791e5:	4d 8b a7 f8 00 00 00 	mov    r12,QWORD PTR [r15+0xf8]
 56791ec:	49 83 fc 01          	cmp    r12,0x1
 56791f0:	83 da ff             	sbb    edx,0xffffffff
 56791f3:	41 80 7e 0b 00       	cmp    BYTE PTR [r14+0xb],0x0
 56791f8:	74 38                	je     5679232 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf1fe>
 56791fa:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 56791ff:	4c 89 f6             	mov    rsi,r14
 5679202:	e8 f9 4e 15 00       	call   57ce100 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x57a330>
 5679207:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 567920c:	48 83 f8 02          	cmp    rax,0x2
 5679210:	74 38                	je     567924a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf1e6>
 5679212:	48 8b 4c 24 10       	mov    rcx,QWORD PTR [rsp+0x10]
 5679217:	48 ba 00 00 00 00 00 	movabs rdx,0x8000000000000000
 567921e:	00 00 80
 5679221:	49 89 55 00          	mov    QWORD PTR [r13+0x0],rdx
 5679225:	49 89 45 08          	mov    QWORD PTR [r13+0x8],rax
 5679229:	49 89 4d 10          	mov    QWORD PTR [r13+0x10],rcx
 567922d:	e9 b7 02 00 00       	jmp    56794e9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef47>
 5679232:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 5679237:	4c 89 f6             	mov    rsi,r14
 567923a:	e8 61 59 15 00       	call   57ceba0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x579890>
 567923f:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 5679244:	48 83 f8 02          	cmp    rax,0x2
 5679248:	75 c8                	jne    5679212 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf21e>
 567924a:	4c 89 64 24 20       	mov    QWORD PTR [rsp+0x20],r12
 567924f:	48 85 db             	test   rbx,rbx
 5679252:	49 bc 00 00 00 00 00 	movabs r12,0x8000000000000000
 5679259:	00 00 80
 567925c:	74 44                	je     56792a2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf18e>
 567925e:	41 80 7e 0b 01       	cmp    BYTE PTR [r14+0xb],0x1
 5679263:	75 1e                	jne    5679283 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf1ad>
 5679265:	48 8d 35 fb 02 2b fb 	lea    rsi,[rip+0xfffffffffb2b02fb]        # 929567 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x541eec9>
 567926c:	ba 02 00 00 00       	mov    edx,0x2
 5679271:	4c 89 f7             	mov    rdi,r14
 5679274:	e8 e7 65 15 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 5679279:	48 83 f8 02          	cmp    rax,0x2
 567927d:	0f 85 5a 02 00 00    	jne    56794dd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef53>
 5679283:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 5679288:	4c 89 f6             	mov    rsi,r14
 567928b:	48 89 da             	mov    rdx,rbx
 567928e:	e8 1d 6e 15 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 5679293:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 5679298:	48 83 f8 02          	cmp    rax,0x2
 567929c:	0f 85 36 02 00 00    	jne    56794d8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef58>
 56792a2:	48 85 ed             	test   rbp,rbp
 56792a5:	4c 89 eb             	mov    rbx,r13
 56792a8:	74 44                	je     56792ee <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf142>
 56792aa:	41 80 7e 0b 01       	cmp    BYTE PTR [r14+0xb],0x1
 56792af:	75 1e                	jne    56792cf <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf161>
 56792b1:	48 8d 35 b1 02 2b fb 	lea    rsi,[rip+0xfffffffffb2b02b1]        # 929569 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x541eec7>
 56792b8:	ba 02 00 00 00       	mov    edx,0x2
 56792bd:	4c 89 f7             	mov    rdi,r14
 56792c0:	e8 9b 65 15 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 56792c5:	48 83 f8 02          	cmp    rax,0x2
 56792c9:	0f 85 fc 01 00 00    	jne    56794cb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef65>
 56792cf:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 56792d4:	4c 89 f6             	mov    rsi,r14
 56792d7:	48 89 ea             	mov    rdx,rbp
 56792da:	e8 d1 6d 15 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 56792df:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 56792e4:	48 83 f8 02          	cmp    rax,0x2
 56792e8:	0f 85 d8 01 00 00    	jne    56794c6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef6a>
 56792ee:	4c 8b 6c 24 40       	mov    r13,QWORD PTR [rsp+0x40]
 56792f3:	4d 85 ed             	test   r13,r13
 56792f6:	74 44                	je     567933c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf0f4>
 56792f8:	41 80 7e 0b 01       	cmp    BYTE PTR [r14+0xb],0x1
 56792fd:	75 1e                	jne    567931d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf113>
 56792ff:	48 8d 35 65 02 2b fb 	lea    rsi,[rip+0xfffffffffb2b0265]        # 92956b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x541eec5>
 5679306:	ba 02 00 00 00       	mov    edx,0x2
 567930b:	4c 89 f7             	mov    rdi,r14
 567930e:	e8 4d 65 15 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 5679313:	48 83 f8 02          	cmp    rax,0x2
 5679317:	0f 85 ae 01 00 00    	jne    56794cb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef65>
 567931d:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 5679322:	4c 89 f6             	mov    rsi,r14
 5679325:	4c 89 ea             	mov    rdx,r13
 5679328:	e8 83 6d 15 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 567932d:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 5679332:	48 83 f8 02          	cmp    rax,0x2
 5679336:	0f 85 8a 01 00 00    	jne    56794c6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef6a>
 567933c:	48 83 7c 24 38 00    	cmp    QWORD PTR [rsp+0x38],0x0
 5679342:	74 46                	je     567938a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf0a6>
 5679344:	41 80 7e 0b 01       	cmp    BYTE PTR [r14+0xb],0x1
 5679349:	75 1e                	jne    5679369 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf0c7>
 567934b:	48 8d 35 1b 02 2b fb 	lea    rsi,[rip+0xfffffffffb2b021b]        # 92956d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x541eec3>
 5679352:	ba 02 00 00 00       	mov    edx,0x2
 5679357:	4c 89 f7             	mov    rdi,r14
 567935a:	e8 01 65 15 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 567935f:	48 83 f8 02          	cmp    rax,0x2
 5679363:	0f 85 62 01 00 00    	jne    56794cb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef65>
 5679369:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 567936e:	4c 89 f6             	mov    rsi,r14
 5679371:	48 8b 54 24 38       	mov    rdx,QWORD PTR [rsp+0x38]
 5679376:	e8 35 6d 15 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 567937b:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 5679380:	48 83 f8 02          	cmp    rax,0x2
 5679384:	0f 85 3c 01 00 00    	jne    56794c6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef6a>
 567938a:	48 83 7c 24 30 00    	cmp    QWORD PTR [rsp+0x30],0x0
 5679390:	74 46                	je     56793d8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf058>
 5679392:	41 80 7e 0b 01       	cmp    BYTE PTR [r14+0xb],0x1
 5679397:	75 1e                	jne    56793b7 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf079>
 5679399:	48 8d 35 cf 01 2b fb 	lea    rsi,[rip+0xfffffffffb2b01cf]        # 92956f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x541eec1>
 56793a0:	ba 02 00 00 00       	mov    edx,0x2
 56793a5:	4c 89 f7             	mov    rdi,r14
 56793a8:	e8 b3 64 15 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 56793ad:	48 83 f8 02          	cmp    rax,0x2
 56793b1:	0f 85 14 01 00 00    	jne    56794cb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef65>
 56793b7:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 56793bc:	4c 89 f6             	mov    rsi,r14
 56793bf:	48 8b 54 24 30       	mov    rdx,QWORD PTR [rsp+0x30]
 56793c4:	e8 e7 6c 15 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 56793c9:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 56793ce:	48 83 f8 02          	cmp    rax,0x2
 56793d2:	0f 85 ee 00 00 00    	jne    56794c6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef6a>
 56793d8:	48 83 7c 24 28 00    	cmp    QWORD PTR [rsp+0x28],0x0
 56793de:	74 46                	je     5679426 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf00a>
 56793e0:	41 80 7e 0b 01       	cmp    BYTE PTR [r14+0xb],0x1
 56793e5:	75 1e                	jne    5679405 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cf02b>
 56793e7:	48 8d 35 83 01 2b fb 	lea    rsi,[rip+0xfffffffffb2b0183]        # 929571 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x541eebf>
 56793ee:	ba 02 00 00 00       	mov    edx,0x2
 56793f3:	4c 89 f7             	mov    rdi,r14
 56793f6:	e8 65 64 15 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 56793fb:	48 83 f8 02          	cmp    rax,0x2
 56793ff:	0f 85 c6 00 00 00    	jne    56794cb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef65>
 5679405:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 567940a:	4c 89 f6             	mov    rsi,r14
 567940d:	48 8b 54 24 28       	mov    rdx,QWORD PTR [rsp+0x28]
 5679412:	e8 99 6c 15 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 5679417:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 567941c:	48 83 f8 02          	cmp    rax,0x2
 5679420:	0f 85 a0 00 00 00    	jne    56794c6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef6a>
 5679426:	4c 89 ff             	mov    rdi,r15
 5679429:	e8 e2 b9 7c ff       	call   4e44e10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf03620>
 567942e:	84 c0                	test   al,al
 5679430:	75 45                	jne    5679477 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cefb9>
 5679432:	41 80 7e 0b 01       	cmp    BYTE PTR [r14+0xb],0x1
 5679437:	75 1e                	jne    5679457 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cefd9>
 5679439:	48 8d 35 33 01 2b fb 	lea    rsi,[rip+0xfffffffffb2b0133]        # 929573 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x541eebd>
 5679440:	ba 02 00 00 00       	mov    edx,0x2
 5679445:	4c 89 f7             	mov    rdi,r14
 5679448:	e8 13 64 15 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 567944d:	48 83 f8 02          	cmp    rax,0x2
 5679451:	0f 85 a1 00 00 00    	jne    56794f8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef38>
 5679457:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 567945c:	4c 89 fe             	mov    rsi,r15
 567945f:	4c 89 f2             	mov    rdx,r14
 5679462:	e8 e9 c3 71 ff       	call   4d95850 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2be0>
 5679467:	49 8d 44 24 04       	lea    rax,[r12+0x4]
 567946c:	48 39 44 24 08       	cmp    QWORD PTR [rsp+0x8],rax
 5679471:	0f 85 90 00 00 00    	jne    5679507 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef29>
 5679477:	48 83 7c 24 20 00    	cmp    QWORD PTR [rsp+0x20],0x0
 567947d:	74 3e                	je     56794bd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef73>
 567947f:	41 80 7e 0b 01       	cmp    BYTE PTR [r14+0xb],0x1
 5679484:	75 1a                	jne    56794a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef90>
 5679486:	48 8d 35 e8 00 2b fb 	lea    rsi,[rip+0xfffffffffb2b00e8]        # 929575 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x541eebb>
 567948d:	ba 02 00 00 00       	mov    edx,0x2
 5679492:	4c 89 f7             	mov    rdi,r14
 5679495:	e8 c6 63 15 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 567949a:	48 83 f8 02          	cmp    rax,0x2
 567949e:	75 2b                	jne    56794cb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef65>
 56794a0:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 56794a5:	4c 89 f6             	mov    rsi,r14
 56794a8:	48 8b 54 24 20       	mov    rdx,QWORD PTR [rsp+0x20]
 56794ad:	e8 fe 6b 15 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 56794b2:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 56794b7:	48 83 f8 02          	cmp    rax,0x2
 56794bb:	75 09                	jne    56794c6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef6a>
 56794bd:	49 83 c4 04          	add    r12,0x4
 56794c1:	4c 89 23             	mov    QWORD PTR [rbx],r12
 56794c4:	eb 23                	jmp    56794e9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef47>
 56794c6:	48 8b 54 24 10       	mov    rdx,QWORD PTR [rsp+0x10]
 56794cb:	4c 89 23             	mov    QWORD PTR [rbx],r12
 56794ce:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 56794d2:	48 89 53 10          	mov    QWORD PTR [rbx+0x10],rdx
 56794d6:	eb 11                	jmp    56794e9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef47>
 56794d8:	48 8b 54 24 10       	mov    rdx,QWORD PTR [rsp+0x10]
 56794dd:	4d 89 65 00          	mov    QWORD PTR [r13+0x0],r12
 56794e1:	49 89 45 08          	mov    QWORD PTR [r13+0x8],rax
 56794e5:	49 89 55 10          	mov    QWORD PTR [r13+0x10],rdx
 56794e9:	48 83 c4 48          	add    rsp,0x48
 56794ed:	5b                   	pop    rbx
 56794ee:	41 5c                	pop    r12
 56794f0:	41 5d                	pop    r13
 56794f2:	41 5e                	pop    r14
 56794f4:	41 5f                	pop    r15
 56794f6:	5d                   	pop    rbp
 56794f7:	c3                   	ret
 56794f8:	4c 89 64 24 08       	mov    QWORD PTR [rsp+0x8],r12
 56794fd:	48 89 44 24 10       	mov    QWORD PTR [rsp+0x10],rax
 5679502:	48 89 54 24 18       	mov    QWORD PTR [rsp+0x18],rdx
 5679507:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 567950c:	48 89 43 10          	mov    QWORD PTR [rbx+0x10],rax
 5679510:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 5679515:	48 89 03             	mov    QWORD PTR [rbx],rax
 5679518:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 567951d:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 5679521:	eb c6                	jmp    56794e9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x6cef47>
