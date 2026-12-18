
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000003dc21d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f86260>:
 3dc21d0:	55                   	push   rbp
 3dc21d1:	41 57                	push   r15
 3dc21d3:	41 56                	push   r14
 3dc21d5:	41 55                	push   r13
 3dc21d7:	41 54                	push   r12
 3dc21d9:	53                   	push   rbx
 3dc21da:	48 83 ec 28          	sub    rsp,0x28
 3dc21de:	48 39 d6             	cmp    rsi,rdx
 3dc21e1:	0f 84 13 01 00 00    	je     3dc22fa <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f86136>
 3dc21e7:	48 89 d5             	mov    rbp,rdx
 3dc21ea:	49 89 f7             	mov    r15,rsi
 3dc21ed:	48 89 7c 24 20       	mov    QWORD PTR [rsp+0x20],rdi
 3dc21f2:	4c 8d 6e 78          	lea    r13,[rsi+0x78]
 3dc21f6:	48 8b 5e 70          	mov    rbx,QWORD PTR [rsi+0x70]
 3dc21fa:	48 89 d0             	mov    rax,rdx
 3dc21fd:	4c 29 e8             	sub    rax,r13
 3dc2200:	48 c1 e8 03          	shr    rax,0x3
 3dc2204:	48 b9 ef ee ee ee ee ee ee ee 	movabs rcx,0xeeeeeeeeeeeeeeef
 3dc220e:	48 0f af c1          	imul   rax,rcx
 3dc2212:	48 83 f8 04          	cmp    rax,0x4
 3dc2216:	41 be 03 00 00 00    	mov    r14d,0x3
 3dc221c:	4c 0f 43 f0          	cmovae r14,rax
 3dc2220:	4e 8d 24 f5 08 00 00 00 	lea    r12,[r14*8+0x8]
 3dc2228:	4c 89 e7             	mov    rdi,r12
 3dc222b:	ff 15 4f d2 71 02    	call   QWORD PTR [rip+0x271d24f]        # 64df480 <__register_atfork@plt+0xed8f0>
 3dc2231:	48 85 c0             	test   rax,rax
 3dc2234:	0f 84 e9 00 00 00    	je     3dc2323 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f8610d>
 3dc223a:	49 ff c6             	inc    r14
 3dc223d:	48 89 18             	mov    QWORD PTR [rax],rbx
 3dc2240:	4c 89 74 24 08       	mov    QWORD PTR [rsp+0x8],r14
 3dc2245:	48 89 44 24 10       	mov    QWORD PTR [rsp+0x10],rax
 3dc224a:	48 c7 44 24 18 01 00 00 00 	mov    QWORD PTR [rsp+0x18],0x1
 3dc2253:	49 39 ed             	cmp    r13,rbp
 3dc2256:	0f 84 7d 00 00 00    	je     3dc22d9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f86157>
 3dc225c:	49 89 ee             	mov    r14,rbp
 3dc225f:	4d 29 fe             	sub    r14,r15
 3dc2262:	49 81 c6 10 ff ff ff 	add    r14,0xffffffffffffff10
 3dc2269:	41 bf 01 00 00 00    	mov    r15d,0x1
 3dc226f:	4c 8d 64 24 08       	lea    r12,[rsp+0x8]
 3dc2274:	eb 23                	jmp    3dc2299 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f86197>
 3dc2276:	66 2e 0f 1f 84 00 00 00 00 00 	cs nop WORD PTR [rax+rax*1+0x0]
 3dc2280:	49 83 c5 78          	add    r13,0x78
 3dc2284:	4a 89 1c f8          	mov    QWORD PTR [rax+r15*8],rbx
 3dc2288:	49 ff c7             	inc    r15
 3dc228b:	4c 89 7c 24 18       	mov    QWORD PTR [rsp+0x18],r15
 3dc2290:	49 83 c6 88          	add    r14,0xffffffffffffff88
 3dc2294:	49 39 ed             	cmp    r13,rbp
 3dc2297:	74 40                	je     3dc22d9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f86157>
 3dc2299:	49 8b 5d 70          	mov    rbx,QWORD PTR [r13+0x70]
 3dc229d:	4c 3b 7c 24 08       	cmp    r15,QWORD PTR [rsp+0x8]
 3dc22a2:	75 dc                	jne    3dc2280 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f861b0>
 3dc22a4:	4c 89 f2             	mov    rdx,r14
 3dc22a7:	48 c1 ea 03          	shr    rdx,0x3
 3dc22ab:	48 b8 ef ee ee ee ee ee ee ee 	movabs rax,0xeeeeeeeeeeeeeeef
 3dc22b5:	48 0f af d0          	imul   rdx,rax
 3dc22b9:	48 ff c2             	inc    rdx
 3dc22bc:	b9 08 00 00 00       	mov    ecx,0x8
 3dc22c1:	41 b8 08 00 00 00    	mov    r8d,0x8
 3dc22c7:	4c 89 e7             	mov    rdi,r12
 3dc22ca:	4c 89 fe             	mov    rsi,r15
 3dc22cd:	e8 3e b6 5f 00       	call   43bd910 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x198ab20>
 3dc22d2:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 3dc22d7:	eb a7                	jmp    3dc2280 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f861b0>
 3dc22d9:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 3dc22de:	48 8b 7c 24 20       	mov    rdi,QWORD PTR [rsp+0x20]
 3dc22e3:	48 89 47 10          	mov    QWORD PTR [rdi+0x10],rax
 3dc22e7:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 3dc22ec:	48 89 07             	mov    QWORD PTR [rdi],rax
 3dc22ef:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 3dc22f4:	48 89 47 08          	mov    QWORD PTR [rdi+0x8],rax
 3dc22f8:	eb 17                	jmp    3dc2311 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f8611f>
 3dc22fa:	48 c7 07 00 00 00 00 	mov    QWORD PTR [rdi],0x0
 3dc2301:	48 c7 47 08 08 00 00 00 	mov    QWORD PTR [rdi+0x8],0x8
 3dc2309:	48 c7 47 10 00 00 00 00 	mov    QWORD PTR [rdi+0x10],0x0
 3dc2311:	48 89 f8             	mov    rax,rdi
 3dc2314:	48 83 c4 28          	add    rsp,0x28
 3dc2318:	5b                   	pop    rbx
 3dc2319:	41 5c                	pop    r12
 3dc231b:	41 5d                	pop    r13
 3dc231d:	41 5e                	pop    r14
 3dc231f:	41 5f                	pop    r15
 3dc2321:	5d                   	pop    rbp
 3dc2322:	c3                   	ret
 3dc2323:	bf 08 00 00 00       	mov    edi,0x8
 3dc2328:	4c 89 e6             	mov    rsi,r12
 3dc232b:	ff 15 67 d1 71 02    	call   QWORD PTR [rip+0x271d167]        # 64df498 <__register_atfork@plt+0xed908>
 3dc2331:	48 89 c3             	mov    rbx,rax
 3dc2334:	48 8b 74 24 08       	mov    rsi,QWORD PTR [rsp+0x8]
 3dc2339:	48 85 f6             	test   rsi,rsi
 3dc233c:	74 11                	je     3dc234f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f860e1>
 3dc233e:	48 8b 7c 24 10       	mov    rdi,QWORD PTR [rsp+0x10]
 3dc2343:	48 c1 e6 03          	shl    rsi,0x3
 3dc2347:	31 d2                	xor    edx,edx
 3dc2349:	ff 15 51 d1 71 02    	call   QWORD PTR [rip+0x271d151]        # 64df4a0 <__register_atfork@plt+0xed910>
 3dc234f:	48 89 df             	mov    rdi,rbx
 3dc2352:	e8 f9 e6 62 02       	call   63f0a50 <_Unwind_Resume@plt>
