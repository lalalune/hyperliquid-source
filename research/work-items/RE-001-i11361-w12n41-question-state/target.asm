
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002f162c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e32170>:
 2f162c0:	41 56                	push   %r14
 2f162c2:	53                   	push   %rbx
 2f162c3:	50                   	push   %rax
 2f162c4:	48 89 fb             	mov    %rdi,%rbx
 2f162c7:	83 3f 01             	cmpl   $0x1,(%rdi)
 2f162ca:	75 45                	jne    2f16311 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e3211f>
 2f162cc:	4c 8b 36             	mov    (%rsi),%r14
 2f162cf:	49 8b 76 10          	mov    0x10(%r14),%rsi
 2f162d3:	49 39 36             	cmp    %rsi,(%r14)
 2f162d6:	0f 84 34 01 00 00    	je     2f16410 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e32020>
 2f162dc:	49 8b 46 08          	mov    0x8(%r14),%rax
 2f162e0:	c6 04 30 7b          	movb   $0x7b,(%rax,%rsi,1)
 2f162e4:	48 ff c6             	inc    %rsi
 2f162e7:	49 89 76 10          	mov    %rsi,0x10(%r14)
 2f162eb:	49 39 36             	cmp    %rsi,(%r14)
 2f162ee:	0f 84 3d 01 00 00    	je     2f16431 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e31fff>
 2f162f4:	49 8b 46 08          	mov    0x8(%r14),%rax
 2f162f8:	c6 04 30 22          	movb   $0x22,(%rax,%rsi,1)
 2f162fc:	48 ff c6             	inc    %rsi
 2f162ff:	49 89 76 10          	mov    %rsi,0x10(%r14)
 2f16303:	48 8d 35 70 e1 72 fd 	lea    -0x28d1e90(%rip),%rsi        # 64447a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5703fb6>
 2f1630a:	ba 07 00 00 00       	mov    $0x7,%edx
 2f1630f:	eb 43                	jmp    2f16354 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e320dc>
 2f16311:	4c 8b 36             	mov    (%rsi),%r14
 2f16314:	49 8b 76 10          	mov    0x10(%r14),%rsi
 2f16318:	49 39 36             	cmp    %rsi,(%r14)
 2f1631b:	0f 84 31 01 00 00    	je     2f16452 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e31fde>
 2f16321:	49 8b 46 08          	mov    0x8(%r14),%rax
 2f16325:	c6 04 30 7b          	movb   $0x7b,(%rax,%rsi,1)
 2f16329:	48 ff c6             	inc    %rsi
 2f1632c:	49 89 76 10          	mov    %rsi,0x10(%r14)
 2f16330:	49 39 36             	cmp    %rsi,(%r14)
 2f16333:	0f 84 3a 01 00 00    	je     2f16473 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e31fbd>
 2f16339:	49 8b 46 08          	mov    0x8(%r14),%rax
 2f1633d:	c6 04 30 22          	movb   $0x22,(%rax,%rsi,1)
 2f16341:	48 ff c6             	inc    %rsi
 2f16344:	49 89 76 10          	mov    %rsi,0x10(%r14)
 2f16348:	48 8d 35 25 e1 72 fd 	lea    -0x28d1edb(%rip),%rsi        # 644474 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5703fbc>
 2f1634f:	ba 06 00 00 00       	mov    $0x6,%edx
 2f16354:	4c 89 f7             	mov    %r14,%rdi
 2f16357:	e8 74 48 fb ff       	call   2ecabd0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e7d860>
 2f1635c:	49 8b 76 10          	mov    0x10(%r14),%rsi
 2f16360:	49 39 36             	cmp    %rsi,(%r14)
 2f16363:	74 51                	je     2f163b6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e3207a>
 2f16365:	49 8b 46 08          	mov    0x8(%r14),%rax
 2f16369:	c6 04 30 22          	movb   $0x22,(%rax,%rsi,1)
 2f1636d:	48 ff c6             	inc    %rsi
 2f16370:	49 89 76 10          	mov    %rsi,0x10(%r14)
 2f16374:	49 39 36             	cmp    %rsi,(%r14)
 2f16377:	74 5b                	je     2f163d4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e3205c>
 2f16379:	49 8b 46 08          	mov    0x8(%r14),%rax
 2f1637d:	c6 04 30 3a          	movb   $0x3a,(%rax,%rsi,1)
 2f16381:	48 ff c6             	inc    %rsi
 2f16384:	49 89 76 10          	mov    %rsi,0x10(%r14)
 2f16388:	48 8b 73 08          	mov    0x8(%rbx),%rsi
 2f1638c:	4c 89 f7             	mov    %r14,%rdi
 2f1638f:	e8 4c bb fc ff       	call   2ee1ee0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e66550>
 2f16394:	49 8b 76 10          	mov    0x10(%r14),%rsi
 2f16398:	49 39 36             	cmp    %rsi,(%r14)
 2f1639b:	74 55                	je     2f163f2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e3203e>
 2f1639d:	49 8b 46 08          	mov    0x8(%r14),%rax
 2f163a1:	c6 04 30 7d          	movb   $0x7d,(%rax,%rsi,1)
 2f163a5:	48 ff c6             	inc    %rsi
 2f163a8:	49 89 76 10          	mov    %rsi,0x10(%r14)
 2f163ac:	31 c0                	xor    %eax,%eax
 2f163ae:	48 83 c4 08          	add    $0x8,%rsp
 2f163b2:	5b                   	pop    %rbx
 2f163b3:	41 5e                	pop    %r14
 2f163b5:	c3                   	ret
 2f163b6:	ba 01 00 00 00       	mov    $0x1,%edx
 2f163bb:	b9 01 00 00 00       	mov    $0x1,%ecx
 2f163c0:	41 b8 01 00 00 00    	mov    $0x1,%r8d
 2f163c6:	4c 89 f7             	mov    %r14,%rdi
 2f163c9:	e8 a2 d3 fd ff       	call   2ef3770 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e54cc0>
 2f163ce:	49 8b 76 10          	mov    0x10(%r14),%rsi
 2f163d2:	eb 91                	jmp    2f16365 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e320cb>
 2f163d4:	ba 01 00 00 00       	mov    $0x1,%edx
 2f163d9:	b9 01 00 00 00       	mov    $0x1,%ecx
 2f163de:	41 b8 01 00 00 00    	mov    $0x1,%r8d
 2f163e4:	4c 89 f7             	mov    %r14,%rdi
 2f163e7:	e8 84 d3 fd ff       	call   2ef3770 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e54cc0>
 2f163ec:	49 8b 76 10          	mov    0x10(%r14),%rsi
 2f163f0:	eb 87                	jmp    2f16379 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e320b7>
 2f163f2:	ba 01 00 00 00       	mov    $0x1,%edx
 2f163f7:	b9 01 00 00 00       	mov    $0x1,%ecx
 2f163fc:	41 b8 01 00 00 00    	mov    $0x1,%r8d
 2f16402:	4c 89 f7             	mov    %r14,%rdi
 2f16405:	e8 66 d3 fd ff       	call   2ef3770 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e54cc0>
 2f1640a:	49 8b 76 10          	mov    0x10(%r14),%rsi
 2f1640e:	eb 8d                	jmp    2f1639d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e32093>
 2f16410:	ba 01 00 00 00       	mov    $0x1,%edx
 2f16415:	b9 01 00 00 00       	mov    $0x1,%ecx
 2f1641a:	41 b8 01 00 00 00    	mov    $0x1,%r8d
 2f16420:	4c 89 f7             	mov    %r14,%rdi
 2f16423:	e8 48 d3 fd ff       	call   2ef3770 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e54cc0>
 2f16428:	49 8b 76 10          	mov    0x10(%r14),%rsi
 2f1642c:	e9 ab fe ff ff       	jmp    2f162dc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e32154>
 2f16431:	ba 01 00 00 00       	mov    $0x1,%edx
 2f16436:	b9 01 00 00 00       	mov    $0x1,%ecx
 2f1643b:	41 b8 01 00 00 00    	mov    $0x1,%r8d
 2f16441:	4c 89 f7             	mov    %r14,%rdi
 2f16444:	e8 27 d3 fd ff       	call   2ef3770 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e54cc0>
 2f16449:	49 8b 76 10          	mov    0x10(%r14),%rsi
 2f1644d:	e9 a2 fe ff ff       	jmp    2f162f4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e3213c>
 2f16452:	ba 01 00 00 00       	mov    $0x1,%edx
 2f16457:	b9 01 00 00 00       	mov    $0x1,%ecx
 2f1645c:	41 b8 01 00 00 00    	mov    $0x1,%r8d
 2f16462:	4c 89 f7             	mov    %r14,%rdi
 2f16465:	e8 06 d3 fd ff       	call   2ef3770 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e54cc0>
 2f1646a:	49 8b 76 10          	mov    0x10(%r14),%rsi
 2f1646e:	e9 ae fe ff ff       	jmp    2f16321 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e3210f>
 2f16473:	ba 01 00 00 00       	mov    $0x1,%edx
 2f16478:	b9 01 00 00 00       	mov    $0x1,%ecx
 2f1647d:	41 b8 01 00 00 00    	mov    $0x1,%r8d
 2f16483:	4c 89 f7             	mov    %r14,%rdi
 2f16486:	e8 e5 d2 fd ff       	call   2ef3770 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e54cc0>
 2f1648b:	49 8b 76 10          	mov    0x10(%r14),%rsi
 2f1648f:	e9 a5 fe ff ff       	jmp    2f16339 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2e320f7>
