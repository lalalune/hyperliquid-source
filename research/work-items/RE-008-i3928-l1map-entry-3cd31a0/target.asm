
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000003cd31a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2075290>:
 3cd31a0:	55                   	push   %rbp
 3cd31a1:	41 57                	push   %r15
 3cd31a3:	41 56                	push   %r14
 3cd31a5:	41 55                	push   %r13
 3cd31a7:	41 54                	push   %r12
 3cd31a9:	53                   	push   %rbx
 3cd31aa:	48 81 ec 98 00 00 00 	sub    $0x98,%rsp
 3cd31b1:	49 89 d7             	mov    %rdx,%r15
 3cd31b4:	49 89 f6             	mov    %rsi,%r14
 3cd31b7:	48 89 fb             	mov    %rdi,%rbx
 3cd31ba:	4c 8b 2e             	mov    (%rsi),%r13
 3cd31bd:	48 8b 46 18          	mov    0x18(%rsi),%rax
 3cd31c1:	4c 89 e9             	mov    %r13,%rcx
 3cd31c4:	48 f7 d9             	neg    %rcx
 3cd31c7:	0f 90 c1             	seto   %cl
 3cd31ca:	48 83 f8 20          	cmp    $0x20,%rax
 3cd31ce:	0f 92 c2             	setb   %dl
 3cd31d1:	20 ca                	and    %cl,%dl
 3cd31d3:	80 fa 01             	cmp    $0x1,%dl
 3cd31d6:	0f 85 97 00 00 00    	jne    3cd3273 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20751bd>
 3cd31dc:	49 8b 4e 08          	mov    0x8(%r14),%rcx
 3cd31e0:	49 8b 56 10          	mov    0x10(%r14),%rdx
 3cd31e4:	49 c7 46 08 00 00 00 	movq   $0x0,0x8(%r14)
 3cd31eb:	00
 3cd31ec:	49 c7 46 18 00 00 00 	movq   $0x0,0x18(%r14)
 3cd31f3:	00
 3cd31f4:	48 85 c9             	test   %rcx,%rcx
 3cd31f7:	74 2d                	je     3cd3226 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x207520a>
 3cd31f9:	48 c7 44 24 38 00 00 	movq   $0x0,0x38(%rsp)
 3cd3200:	00 00
 3cd3202:	48 89 4c 24 40       	mov    %rcx,0x40(%rsp)
 3cd3207:	48 89 54 24 48       	mov    %rdx,0x48(%rsp)
 3cd320c:	48 c7 44 24 58 00 00 	movq   $0x0,0x58(%rsp)
 3cd3213:	00 00
 3cd3215:	48 89 4c 24 60       	mov    %rcx,0x60(%rsp)
 3cd321a:	48 89 54 24 68       	mov    %rdx,0x68(%rsp)
 3cd321f:	b9 01 00 00 00       	mov    $0x1,%ecx
 3cd3224:	eb 04                	jmp    3cd322a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2075206>
 3cd3226:	31 c9                	xor    %ecx,%ecx
 3cd3228:	31 c0                	xor    %eax,%eax
 3cd322a:	48 89 4c 24 30       	mov    %rcx,0x30(%rsp)
 3cd322f:	48 89 4c 24 50       	mov    %rcx,0x50(%rsp)
 3cd3234:	48 89 44 24 70       	mov    %rax,0x70(%rsp)
 3cd3239:	48 8d 7c 24 10       	lea    0x10(%rsp),%rdi
 3cd323e:	48 8d 74 24 30       	lea    0x30(%rsp),%rsi
 3cd3243:	e8 58 81 10 00       	call   3ddb3a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f6d090>
 3cd3248:	4c 8b 6c 24 10       	mov    0x10(%rsp),%r13
 3cd324d:	4c 8b 64 24 18       	mov    0x18(%rsp),%r12
 3cd3252:	48 8b 6c 24 20       	mov    0x20(%rsp),%rbp
 3cd3257:	49 8d 7e 08          	lea    0x8(%r14),%rdi
 3cd325b:	e8 70 3f c6 ff       	call   39371d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2411260>
 3cd3260:	4d 89 2e             	mov    %r13,(%r14)
 3cd3263:	4d 89 66 08          	mov    %r12,0x8(%r14)
 3cd3267:	49 c7 46 10 00 00 00 	movq   $0x0,0x10(%r14)
 3cd326e:	00
 3cd326f:	49 89 6e 18          	mov    %rbp,0x18(%r14)
 3cd3273:	49 bc 00 00 00 00 00 	movabs $0x8000000000000000,%r12
 3cd327a:	00 00 80
 3cd327d:	4d 39 e5             	cmp    %r12,%r13
 3cd3280:	0f 84 60 01 00 00    	je     3cd33e6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x207504a>
 3cd3286:	4c 89 f7             	mov    %r14,%rdi
 3cd3289:	4c 89 fe             	mov    %r15,%rsi
 3cd328c:	e8 7f 54 88 00       	call   4558710 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17efd20>
 3cd3291:	48 85 c0             	test   %rax,%rax
 3cd3294:	74 59                	je     3cd32ef <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2075141>
 3cd3296:	49 83 7e 18 3f       	cmpq   $0x3f,0x18(%r14)
 3cd329b:	76 52                	jbe    3cd32ef <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2075141>
 3cd329d:	41 0f 10 06          	movups (%r14),%xmm0
 3cd32a1:	41 0f 10 4e 10       	movups 0x10(%r14),%xmm1
 3cd32a6:	0f 29 4c 24 40       	movaps %xmm1,0x40(%rsp)
 3cd32ab:	0f 29 44 24 30       	movaps %xmm0,0x30(%rsp)
 3cd32b0:	49 c7 06 00 00 00 00 	movq   $0x0,(%r14)
 3cd32b7:	4d 8d 6e 08          	lea    0x8(%r14),%r13
 3cd32bb:	49 c7 46 08 08 00 00 	movq   $0x8,0x8(%r14)
 3cd32c2:	00
 3cd32c3:	0f 57 c0             	xorps  %xmm0,%xmm0
 3cd32c6:	41 0f 11 46 10       	movups %xmm0,0x10(%r14)
 3cd32cb:	48 8d 7c 24 10       	lea    0x10(%rsp),%rdi
 3cd32d0:	48 8d 74 24 30       	lea    0x30(%rsp),%rsi
 3cd32d5:	e8 16 01 bc ff       	call   38933f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x24b5040>
 3cd32da:	49 8b 36             	mov    (%r14),%rsi
 3cd32dd:	4c 39 e6             	cmp    %r12,%rsi
 3cd32e0:	75 50                	jne    3cd3332 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20750fe>
 3cd32e2:	4c 89 ef             	mov    %r13,%rdi
 3cd32e5:	e8 e6 3e c6 ff       	call   39371d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2411260>
 3cd32ea:	e9 e1 00 00 00       	jmp    3cd33d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2075060>
 3cd32ef:	4d 39 26             	cmp    %r12,(%r14)
 3cd32f2:	0f 84 ee 00 00 00    	je     3cd33e6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x207504a>
 3cd32f8:	48 83 f8 01          	cmp    $0x1,%rax
 3cd32fc:	75 6c                	jne    3cd336a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20750c6>
 3cd32fe:	41 0f 10 07          	movups (%r15),%xmm0
 3cd3302:	0f 11 84 24 88 00 00 	movups %xmm0,0x88(%rsp)
 3cd3309:	00
 3cd330a:	c6 03 02             	movb   $0x2,(%rbx)
 3cd330d:	0f 10 84 24 81 00 00 	movups 0x81(%rsp),%xmm0
 3cd3314:	00
 3cd3315:	0f 11 43 01          	movups %xmm0,0x1(%rbx)
 3cd3319:	48 8b 84 24 90 00 00 	mov    0x90(%rsp),%rax
 3cd3320:	00
 3cd3321:	48 89 43 10          	mov    %rax,0x10(%rbx)
 3cd3325:	4c 89 73 18          	mov    %r14,0x18(%rbx)
 3cd3329:	48 89 53 20          	mov    %rdx,0x20(%rbx)
 3cd332d:	e9 87 01 00 00       	jmp    3cd34b9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2074f77>
 3cd3332:	49 8b 4e 18          	mov    0x18(%r14),%rcx
 3cd3336:	48 85 c9             	test   %rcx,%rcx
 3cd3339:	4c 89 ef             	mov    %r13,%rdi
 3cd333c:	74 41                	je     3cd337f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20750b1>
 3cd333e:	49 8d 46 10          	lea    0x10(%r14),%rax
 3cd3342:	48 8b 00             	mov    (%rax),%rax
 3cd3345:	31 d2                	xor    %edx,%edx
 3cd3347:	48 39 f0             	cmp    %rsi,%rax
 3cd334a:	48 0f 43 d6          	cmovae %rsi,%rdx
 3cd334e:	48 29 d0             	sub    %rdx,%rax
 3cd3351:	48 89 f2             	mov    %rsi,%rdx
 3cd3354:	48 29 c2             	sub    %rax,%rdx
 3cd3357:	49 89 cd             	mov    %rcx,%r13
 3cd335a:	49 29 d5             	sub    %rdx,%r13
 3cd335d:	77 27                	ja     3cd3386 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20750aa>
 3cd335f:	48 01 c1             	add    %rax,%rcx
 3cd3362:	45 31 ed             	xor    %r13d,%r13d
 3cd3365:	48 89 ce             	mov    %rcx,%rsi
 3cd3368:	eb 1c                	jmp    3cd3386 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x20750aa>
 3cd336a:	48 c7 43 08 00 00 00 	movq   $0x0,0x8(%rbx)
 3cd3371:	00
 3cd3372:	4c 89 73 10          	mov    %r14,0x10(%rbx)
 3cd3376:	48 89 53 18          	mov    %rdx,0x18(%rbx)
 3cd337a:	e9 37 01 00 00       	jmp    3cd34b6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2074f7a>
 3cd337f:	45 31 ed             	xor    %r13d,%r13d
 3cd3382:	31 f6                	xor    %esi,%esi
 3cd3384:	31 c0                	xor    %eax,%eax
 3cd3386:	48 89 7c 24 28       	mov    %rdi,0x28(%rsp)
 3cd338b:	48 8b 2f             	mov    (%rdi),%rbp
 3cd338e:	48 8d 0c c0          	lea    (%rax,%rax,8),%rcx
 3cd3392:	48 8d 3c cd 00 00 00 	lea    0x0(,%rcx,8),%rdi
 3cd3399:	00
 3cd339a:	48 01 ef             	add    %rbp,%rdi
 3cd339d:	48 29 c6             	sub    %rax,%rsi
 3cd33a0:	e8 7b f3 85 00       	call   4532720 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1815d10>
 3cd33a5:	48 89 ef             	mov    %rbp,%rdi
 3cd33a8:	4c 89 ee             	mov    %r13,%rsi
 3cd33ab:	e8 70 f3 85 00       	call   4532720 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1815d10>
 3cd33b0:	49 8b 06             	mov    (%r14),%rax
 3cd33b3:	48 85 c0             	test   %rax,%rax
 3cd33b6:	4d 8d 6e 08          	lea    0x8(%r14),%r13
 3cd33ba:	74 14                	je     3cd33d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2075060>
 3cd33bc:	49 8b 7d 00          	mov    0x0(%r13),%rdi
 3cd33c0:	48 c1 e0 03          	shl    $0x3,%rax
 3cd33c4:	48 8d 34 c0          	lea    (%rax,%rax,8),%rsi
 3cd33c8:	31 d2                	xor    %edx,%edx
 3cd33ca:	ff 15 d0 c0 80 02    	call   *0x280c0d0(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 3cd33d0:	4d 89 26             	mov    %r12,(%r14)
 3cd33d3:	48 8b 44 24 20       	mov    0x20(%rsp),%rax
 3cd33d8:	49 89 45 10          	mov    %rax,0x10(%r13)
 3cd33dc:	0f 10 44 24 10       	movups 0x10(%rsp),%xmm0
 3cd33e1:	41 0f 11 45 00       	movups %xmm0,0x0(%r13)
 3cd33e6:	4d 8d 66 08          	lea    0x8(%r14),%r12
 3cd33ea:	41 0f 10 07          	movups (%r15),%xmm0
 3cd33ee:	0f 29 44 24 10       	movaps %xmm0,0x10(%rsp)
 3cd33f3:	49 8b 76 08          	mov    0x8(%r14),%rsi
 3cd33f7:	48 85 f6             	test   %rsi,%rsi
 3cd33fa:	74 73                	je     3cd346f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2074fc1>
 3cd33fc:	49 8b 56 10          	mov    0x10(%r14),%rdx
 3cd3400:	48 8d 7c 24 30       	lea    0x30(%rsp),%rdi
 3cd3405:	48 8d 4c 24 10       	lea    0x10(%rsp),%rcx
 3cd340a:	e8 21 bc 8e ff       	call   35bf030 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2789400>
 3cd340f:	48 8b 4c 24 40       	mov    0x40(%rsp),%rcx
 3cd3414:	80 7c 24 30 00       	cmpb   $0x0,0x30(%rsp)
 3cd3419:	74 7e                	je     3cd3499 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2074f97>
 3cd341b:	48 8b 44 24 38       	mov    0x38(%rsp),%rax
 3cd3420:	48 8b 74 24 48       	mov    0x48(%rsp),%rsi
 3cd3425:	0f b6 7c 24 10       	movzbl 0x10(%rsp),%edi
 3cd342a:	41 8b 57 01          	mov    0x1(%r15),%edx
 3cd342e:	45 8b 47 04          	mov    0x4(%r15),%r8d
 3cd3432:	89 54 24 08          	mov    %edx,0x8(%rsp)
 3cd3436:	44 89 44 24 0b       	mov    %r8d,0xb(%rsp)
 3cd343b:	48 8b 54 24 18       	mov    0x18(%rsp),%rdx
 3cd3440:	40 80 ff 02          	cmp    $0x2,%dil
 3cd3444:	74 4b                	je     3cd3491 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2074f9f>
 3cd3446:	40 88 3b             	mov    %dil,(%rbx)
 3cd3449:	8b 7c 24 08          	mov    0x8(%rsp),%edi
 3cd344d:	44 8b 44 24 0b       	mov    0xb(%rsp),%r8d
 3cd3452:	89 7b 01             	mov    %edi,0x1(%rbx)
 3cd3455:	44 89 43 04          	mov    %r8d,0x4(%rbx)
 3cd3459:	48 89 53 08          	mov    %rdx,0x8(%rbx)
 3cd345d:	4c 89 63 10          	mov    %r12,0x10(%rbx)
 3cd3461:	48 89 43 18          	mov    %rax,0x18(%rbx)
 3cd3465:	48 89 4b 20          	mov    %rcx,0x20(%rbx)
 3cd3469:	48 89 73 28          	mov    %rsi,0x28(%rbx)
 3cd346d:	eb 4a                	jmp    3cd34b9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2074f77>
 3cd346f:	0f b6 7c 24 10       	movzbl 0x10(%rsp),%edi
 3cd3474:	41 8b 47 01          	mov    0x1(%r15),%eax
 3cd3478:	41 8b 4f 04          	mov    0x4(%r15),%ecx
 3cd347c:	89 44 24 08          	mov    %eax,0x8(%rsp)
 3cd3480:	89 4c 24 0b          	mov    %ecx,0xb(%rsp)
 3cd3484:	48 8b 54 24 18       	mov    0x18(%rsp),%rdx
 3cd3489:	31 c0                	xor    %eax,%eax
 3cd348b:	40 80 ff 02          	cmp    $0x2,%dil
 3cd348f:	75 b5                	jne    3cd3446 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2074fea>
 3cd3491:	4c 89 e6             	mov    %r12,%rsi
 3cd3494:	49 89 cc             	mov    %rcx,%r12
 3cd3497:	eb 0d                	jmp    3cd34a6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2074f8a>
 3cd3499:	48 8b 54 24 38       	mov    0x38(%rsp),%rdx
 3cd349e:	48 8b 44 24 48       	mov    0x48(%rsp),%rax
 3cd34a3:	48 89 ce             	mov    %rcx,%rsi
 3cd34a6:	48 89 53 08          	mov    %rdx,0x8(%rbx)
 3cd34aa:	48 89 73 10          	mov    %rsi,0x10(%rbx)
 3cd34ae:	48 89 43 18          	mov    %rax,0x18(%rbx)
 3cd34b2:	4c 89 63 20          	mov    %r12,0x20(%rbx)
 3cd34b6:	c6 03 03             	movb   $0x3,(%rbx)
 3cd34b9:	48 89 d8             	mov    %rbx,%rax
 3cd34bc:	48 81 c4 98 00 00 00 	add    $0x98,%rsp
 3cd34c3:	5b                   	pop    %rbx
 3cd34c4:	41 5c                	pop    %r12
 3cd34c6:	41 5d                	pop    %r13
 3cd34c8:	41 5e                	pop    %r14
 3cd34ca:	41 5f                	pop    %r15
 3cd34cc:	5d                   	pop    %rbp
 3cd34cd:	c3                   	ret
 3cd34ce:	48 89 c3             	mov    %rax,%rbx
 3cd34d1:	eb 0e                	jmp    3cd34e1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2074f4f>
 3cd34d3:	48 89 c3             	mov    %rax,%rbx
 3cd34d6:	48 89 ef             	mov    %rbp,%rdi
 3cd34d9:	4c 89 ee             	mov    %r13,%rsi
 3cd34dc:	e8 3f f2 85 00       	call   4532720 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1815d10>
 3cd34e1:	49 8b 06             	mov    (%r14),%rax
 3cd34e4:	48 85 c0             	test   %rax,%rax
 3cd34e7:	74 27                	je     3cd3510 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2074f20>
 3cd34e9:	49 8d 4e 08          	lea    0x8(%r14),%rcx
 3cd34ed:	48 8b 39             	mov    (%rcx),%rdi
 3cd34f0:	48 c1 e0 03          	shl    $0x3,%rax
 3cd34f4:	48 8d 34 c0          	lea    (%rax,%rax,8),%rsi
 3cd34f8:	31 d2                	xor    %edx,%edx
 3cd34fa:	ff 15 a0 bf 80 02    	call   *0x280bfa0(%rip)        # 64df4a0 <__register_atfork@plt+0xed910>
 3cd3500:	eb 0e                	jmp    3cd3510 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2074f20>
 3cd3502:	ff 15 b8 bf 80 02    	call   *0x280bfb8(%rip)        # 64df4c0 <__register_atfork@plt+0xed930>
 3cd3508:	4c 89 6c 24 28       	mov    %r13,0x28(%rsp)
 3cd350d:	48 89 c3             	mov    %rax,%rbx
 3cd3510:	4d 89 26             	mov    %r12,(%r14)
 3cd3513:	48 8b 44 24 20       	mov    0x20(%rsp),%rax
 3cd3518:	48 8b 4c 24 28       	mov    0x28(%rsp),%rcx
 3cd351d:	48 89 41 10          	mov    %rax,0x10(%rcx)
 3cd3521:	0f 10 44 24 10       	movups 0x10(%rsp),%xmm0
 3cd3526:	0f 11 01             	movups %xmm0,(%rcx)
 3cd3529:	48 89 df             	mov    %rbx,%rdi
 3cd352c:	e8 1f d5 71 02       	call   63f0a50 <_Unwind_Resume@plt>
 3cd3531:	4d 89 2e             	mov    %r13,(%r14)
 3cd3534:	4d 89 66 08          	mov    %r12,0x8(%r14)
 3cd3538:	49 c7 46 10 00 00 00 	movq   $0x0,0x10(%r14)
 3cd353f:	00
 3cd3540:	49 89 6e 18          	mov    %rbp,0x18(%r14)
 3cd3544:	48 89 c7             	mov    %rax,%rdi
 3cd3547:	e8 04 d5 71 02       	call   63f0a50 <_Unwind_Resume@plt>
