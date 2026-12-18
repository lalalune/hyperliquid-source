
candidate.o:     file format elf64-x86-64


Disassembly of section .text._ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E:

0000000000000000 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E>:
   0:	55                   	push   %rbp
   1:	41 57                	push   %r15
   3:	41 56                	push   %r14
   5:	41 55                	push   %r13
   7:	41 54                	push   %r12
   9:	53                   	push   %rbx
   a:	48 81 ec 88 00 00 00 	sub    $0x88,%rsp
  11:	48 89 54 24 08       	mov    %rdx,0x8(%rsp)
  16:	49 89 f7             	mov    %rsi,%r15
  19:	48 89 3c 24          	mov    %rdi,(%rsp)
  1d:	4c 8b 2e             	mov    (%rsi),%r13
  20:	48 8b 46 18          	mov    0x18(%rsi),%rax
  24:	4c 89 e9             	mov    %r13,%rcx
  27:	48 f7 d9             	neg    %rcx
  2a:	0f 90 c1             	seto   %cl
  2d:	48 83 f8 20          	cmp    $0x20,%rax
  31:	0f 92 c2             	setb   %dl
  34:	20 ca                	and    %cl,%dl
  36:	80 fa 01             	cmp    $0x1,%dl
  39:	0f 85 9a 00 00 00    	jne    d9 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0xd9>
  3f:	4d 8d 67 08          	lea    0x8(%r15),%r12
  43:	49 8b 4f 08          	mov    0x8(%r15),%rcx
  47:	49 8b 57 10          	mov    0x10(%r15),%rdx
  4b:	49 c7 47 08 00 00 00 	movq   $0x0,0x8(%r15)
  52:	00
  53:	49 c7 47 18 00 00 00 	movq   $0x0,0x18(%r15)
  5a:	00
  5b:	48 85 c9             	test   %rcx,%rcx
  5e:	74 2d                	je     8d <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x8d>
  60:	48 c7 44 24 38 00 00 	movq   $0x0,0x38(%rsp)
  67:	00 00
  69:	48 89 4c 24 40       	mov    %rcx,0x40(%rsp)
  6e:	48 89 54 24 48       	mov    %rdx,0x48(%rsp)
  73:	48 c7 44 24 58 00 00 	movq   $0x0,0x58(%rsp)
  7a:	00 00
  7c:	48 89 4c 24 60       	mov    %rcx,0x60(%rsp)
  81:	48 89 54 24 68       	mov    %rdx,0x68(%rsp)
  86:	b9 01 00 00 00       	mov    $0x1,%ecx
  8b:	eb 04                	jmp    91 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x91>
  8d:	31 c9                	xor    %ecx,%ecx
  8f:	31 c0                	xor    %eax,%eax
  91:	48 89 4c 24 30       	mov    %rcx,0x30(%rsp)
  96:	48 89 4c 24 50       	mov    %rcx,0x50(%rsp)
  9b:	48 89 44 24 70       	mov    %rax,0x70(%rsp)
  a0:	48 8d 7c 24 18       	lea    0x18(%rsp),%rdi
  a5:	48 8d 74 24 30       	lea    0x30(%rsp),%rsi
  aa:	e8 00 00 00 00       	call   af <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0xaf>
			ab: R_X86_64_PLT32	_ZN98_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$alloc..vec..spec_from_iter..SpecFromIter$LT$T$C$I$GT$$GT$9from_iter17h4bf45d1ad45ad8adE-0x4
  af:	4c 8b 6c 24 18       	mov    0x18(%rsp),%r13
  b4:	48 8b 6c 24 20       	mov    0x20(%rsp),%rbp
  b9:	4c 8b 74 24 28       	mov    0x28(%rsp),%r14
  be:	4c 89 e7             	mov    %r12,%rdi
  c1:	e8 00 00 00 00       	call   c6 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0xc6>
			c2: R_X86_64_PLT32	_ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h1b69449961f0cda4E-0x4
  c6:	4d 89 2f             	mov    %r13,(%r15)
  c9:	49 89 6f 08          	mov    %rbp,0x8(%r15)
  cd:	49 c7 47 10 00 00 00 	movq   $0x0,0x10(%r15)
  d4:	00
  d5:	4d 89 77 18          	mov    %r14,0x18(%r15)
  d9:	49 bc 00 00 00 00 00 	movabs $0x8000000000000000,%r12
  e0:	00 00 80
  e3:	4d 39 e5             	cmp    %r12,%r13
  e6:	0f 84 54 01 00 00    	je     240 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x240>
  ec:	4c 89 ff             	mov    %r15,%rdi
  ef:	48 8b 74 24 08       	mov    0x8(%rsp),%rsi
  f4:	e8 00 00 00 00       	call   f9 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0xf9>
			f5: R_X86_64_PLT32	_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$16binary_search_by17hc345c49cf4b79fe9E-0x4
  f9:	48 85 c0             	test   %rax,%rax
  fc:	74 59                	je     157 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x157>
  fe:	49 83 7f 18 3f       	cmpq   $0x3f,0x18(%r15)
 103:	76 52                	jbe    157 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x157>
 105:	41 0f 10 07          	movups (%r15),%xmm0
 109:	41 0f 10 4f 10       	movups 0x10(%r15),%xmm1
 10e:	0f 29 4c 24 40       	movaps %xmm1,0x40(%rsp)
 113:	0f 29 44 24 30       	movaps %xmm0,0x30(%rsp)
 118:	49 c7 07 00 00 00 00 	movq   $0x0,(%r15)
 11f:	4d 8d 77 08          	lea    0x8(%r15),%r14
 123:	49 c7 47 08 08 00 00 	movq   $0x8,0x8(%r15)
 12a:	00
 12b:	0f 57 c0             	xorps  %xmm0,%xmm0
 12e:	41 0f 11 47 10       	movups %xmm0,0x10(%r15)
 133:	48 8d 7c 24 18       	lea    0x18(%rsp),%rdi
 138:	48 8d 74 24 30       	lea    0x30(%rsp),%rsi
 13d:	e8 00 00 00 00       	call   142 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x142>
			13e: R_X86_64_PLT32	_ZN136_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..collect..FromIterator$LT$$LP$K$C$V$RP$$GT$$GT$9from_iter17h78853d0ba8e43209E-0x4
 142:	49 8b 37             	mov    (%r15),%rsi
 145:	4c 39 e6             	cmp    %r12,%rsi
 148:	75 45                	jne    18f <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x18f>
 14a:	4c 89 f7             	mov    %r14,%rdi
 14d:	e8 00 00 00 00       	call   152 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x152>
			14e: R_X86_64_PLT32	_ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h1b69449961f0cda4E-0x4
 152:	e9 d4 00 00 00       	jmp    22b <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x22b>
 157:	4d 39 27             	cmp    %r12,(%r15)
 15a:	0f 84 e0 00 00 00    	je     240 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x240>
 160:	48 83 f8 01          	cmp    $0x1,%rax
 164:	75 5e                	jne    1c4 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x1c4>
 166:	48 8b 74 24 08       	mov    0x8(%rsp),%rsi
 16b:	8b 4e 10             	mov    0x10(%rsi),%ecx
 16e:	48 8b 04 24          	mov    (%rsp),%rax
 172:	89 48 30             	mov    %ecx,0x30(%rax)
 175:	0f 10 06             	movups (%rsi),%xmm0
 178:	0f 11 40 20          	movups %xmm0,0x20(%rax)
 17c:	4c 89 78 10          	mov    %r15,0x10(%rax)
 180:	48 89 50 18          	mov    %rdx,0x18(%rax)
 184:	0f 57 c0             	xorps  %xmm0,%xmm0
 187:	0f 11 00             	movups %xmm0,(%rax)
 18a:	e9 d3 01 00 00       	jmp    362 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x362>
 18f:	49 8b 4f 18          	mov    0x18(%r15),%rcx
 193:	48 85 c9             	test   %rcx,%rcx
 196:	74 4c                	je     1e4 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x1e4>
 198:	49 8d 47 10          	lea    0x10(%r15),%rax
 19c:	48 8b 00             	mov    (%rax),%rax
 19f:	31 d2                	xor    %edx,%edx
 1a1:	48 39 f0             	cmp    %rsi,%rax
 1a4:	48 0f 43 d6          	cmovae %rsi,%rdx
 1a8:	48 29 d0             	sub    %rdx,%rax
 1ab:	48 89 f2             	mov    %rsi,%rdx
 1ae:	48 29 c2             	sub    %rax,%rdx
 1b1:	49 89 cd             	mov    %rcx,%r13
 1b4:	49 29 d5             	sub    %rdx,%r13
 1b7:	77 32                	ja     1eb <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x1eb>
 1b9:	48 01 c1             	add    %rax,%rcx
 1bc:	45 31 ed             	xor    %r13d,%r13d
 1bf:	48 89 ce             	mov    %rcx,%rsi
 1c2:	eb 27                	jmp    1eb <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x1eb>
 1c4:	48 8b 04 24          	mov    (%rsp),%rax
 1c8:	48 c7 40 08 00 00 00 	movq   $0x0,0x8(%rax)
 1cf:	00
 1d0:	4c 89 78 10          	mov    %r15,0x10(%rax)
 1d4:	48 89 50 18          	mov    %rdx,0x18(%rax)
 1d8:	48 c7 00 01 00 00 00 	movq   $0x1,(%rax)
 1df:	e9 7e 01 00 00       	jmp    362 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x362>
 1e4:	45 31 ed             	xor    %r13d,%r13d
 1e7:	31 f6                	xor    %esi,%esi
 1e9:	31 c0                	xor    %eax,%eax
 1eb:	49 8b 2e             	mov    (%r14),%rbp
 1ee:	48 8d 0c c0          	lea    (%rax,%rax,8),%rcx
 1f2:	48 8d 3c cd 00 00 00 	lea    0x0(,%rcx,8),%rdi
 1f9:	00
 1fa:	48 01 ef             	add    %rbp,%rdi
 1fd:	48 29 c6             	sub    %rax,%rsi
 200:	e8 00 00 00 00       	call   205 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x205>
			201: R_X86_64_PLT32	_ZN4core3ptr157drop_in_place$LT$$u5b$$LP$$u5b$u8$u3b$$u20$20$u5d$$C$$LP$$u5b$u64$u3b$$u20$2$u5d$$C$down..l1map..L1Map$LT$u64$C$$u5b$u64$u3b$$u20$5$u5d$$GT$$RP$$RP$$u5d$$GT$17hb7089f000a5f91adE.llvm.13282025476088404884-0x4
 205:	48 89 ef             	mov    %rbp,%rdi
 208:	4c 89 ee             	mov    %r13,%rsi
 20b:	e8 00 00 00 00       	call   210 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x210>
			20c: R_X86_64_PLT32	_ZN4core3ptr157drop_in_place$LT$$u5b$$LP$$u5b$u8$u3b$$u20$20$u5d$$C$$LP$$u5b$u64$u3b$$u20$2$u5d$$C$down..l1map..L1Map$LT$u64$C$$u5b$u64$u3b$$u20$5$u5d$$GT$$RP$$RP$$u5d$$GT$17hb7089f000a5f91adE.llvm.13282025476088404884-0x4
 210:	49 8b 07             	mov    (%r15),%rax
 213:	48 85 c0             	test   %rax,%rax
 216:	74 13                	je     22b <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x22b>
 218:	49 8b 3e             	mov    (%r14),%rdi
 21b:	48 c1 e0 03          	shl    $0x3,%rax
 21f:	48 8d 34 c0          	lea    (%rax,%rax,8),%rsi
 223:	31 d2                	xor    %edx,%edx
 225:	ff 15 00 00 00 00    	call   *0x0(%rip)        # 22b <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x22b>
			227: R_X86_64_GOTPCREL	_rjem_sdallocx-0x4
 22b:	4d 89 27             	mov    %r12,(%r15)
 22e:	48 8b 44 24 28       	mov    0x28(%rsp),%rax
 233:	49 89 46 10          	mov    %rax,0x10(%r14)
 237:	0f 10 44 24 18       	movups 0x18(%rsp),%xmm0
 23c:	41 0f 11 06          	movups %xmm0,(%r14)
 240:	49 8d 7f 08          	lea    0x8(%r15),%rdi
 244:	4d 8b 6f 08          	mov    0x8(%r15),%r13
 248:	4d 85 ed             	test   %r13,%r13
 24b:	0f 84 be 00 00 00    	je     30f <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x30f>
 251:	48 89 7c 24 10       	mov    %rdi,0x10(%rsp)
 256:	4d 8b 7f 10          	mov    0x10(%r15),%r15
 25a:	4c 8b 25 00 00 00 00 	mov    0x0(%rip),%r12        # 261 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x261>
			25d: R_X86_64_GOTPCREL	memcmp-0x4
 261:	41 0f b7 85 f6 02 00 	movzwl 0x2f6(%r13),%eax
 268:	00
 269:	48 89 84 24 80 00 00 	mov    %rax,0x80(%rsp)
 270:	00
 271:	8d 04 85 00 00 00 00 	lea    0x0(,%rax,4),%eax
 278:	48 8d 1c 80          	lea    (%rax,%rax,4),%rbx
 27c:	48 f7 db             	neg    %rbx
 27f:	48 c7 c5 ff ff ff ff 	mov    $0xffffffffffffffff,%rbp
 286:	41 be 18 02 00 00    	mov    $0x218,%r14d
 28c:	0f 1f 40 00          	nopl   0x0(%rax)
 290:	4a 8d 04 33          	lea    (%rbx,%r14,1),%rax
 294:	48 3d 18 02 00 00    	cmp    $0x218,%rax
 29a:	74 34                	je     2d0 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x2d0>
 29c:	4b 8d 34 2e          	lea    (%r14,%r13,1),%rsi
 2a0:	ba 14 00 00 00       	mov    $0x14,%edx
 2a5:	48 8b 7c 24 08       	mov    0x8(%rsp),%rdi
 2aa:	41 ff d4             	call   *%r12
 2ad:	48 98                	cltq
 2af:	48 85 c0             	test   %rax,%rax
 2b2:	0f 98 c1             	sets   %cl
 2b5:	0f 9f c0             	setg   %al
 2b8:	28 c8                	sub    %cl,%al
 2ba:	48 ff c5             	inc    %rbp
 2bd:	49 83 c6 14          	add    $0x14,%r14
 2c1:	3c 01                	cmp    $0x1,%al
 2c3:	74 cb                	je     290 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x290>
 2c5:	0f b6 c0             	movzbl %al,%eax
 2c8:	85 c0                	test   %eax,%eax
 2ca:	75 0c                	jne    2d8 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x2d8>
 2cc:	eb 21                	jmp    2ef <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x2ef>
 2ce:	66 90                	xchg   %ax,%ax
 2d0:	48 8b ac 24 80 00 00 	mov    0x80(%rsp),%rbp
 2d7:	00
 2d8:	49 83 ef 01          	sub    $0x1,%r15
 2dc:	0f 82 92 00 00 00    	jb     374 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x374>
 2e2:	4d 8b ac ed f8 02 00 	mov    0x2f8(%r13,%rbp,8),%r13
 2e9:	00
 2ea:	e9 72 ff ff ff       	jmp    261 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x261>
 2ef:	48 8b 04 24          	mov    (%rsp),%rax
 2f3:	4c 89 68 08          	mov    %r13,0x8(%rax)
 2f7:	4c 89 78 10          	mov    %r15,0x10(%rax)
 2fb:	48 89 68 18          	mov    %rbp,0x18(%rax)
 2ff:	48 8b 4c 24 10       	mov    0x10(%rsp),%rcx
 304:	48 89 48 20          	mov    %rcx,0x20(%rax)
 308:	b9 01 00 00 00       	mov    $0x1,%ecx
 30d:	eb 50                	jmp    35f <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x35f>
 30f:	45 31 ed             	xor    %r13d,%r13d
 312:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 317:	48 8b 30             	mov    (%rax),%rsi
 31a:	48 8b 48 08          	mov    0x8(%rax),%rcx
 31e:	8b 50 10             	mov    0x10(%rax),%edx
 321:	89 54 24 38          	mov    %edx,0x38(%rsp)
 325:	48 89 4c 24 30       	mov    %rcx,0x30(%rsp)
 32a:	48 8b 04 24          	mov    (%rsp),%rax
 32e:	48 89 78 08          	mov    %rdi,0x8(%rax)
 332:	4c 89 68 10          	mov    %r13,0x10(%rax)
 336:	48 c7 40 18 00 00 00 	movq   $0x0,0x18(%rax)
 33d:	00
 33e:	48 89 68 20          	mov    %rbp,0x20(%rax)
 342:	48 89 70 28          	mov    %rsi,0x28(%rax)
 346:	48 8b 4c 24 30       	mov    0x30(%rsp),%rcx
 34b:	48 89 48 30          	mov    %rcx,0x30(%rax)
 34f:	8b 4c 24 38          	mov    0x38(%rsp),%ecx
 353:	89 48 38             	mov    %ecx,0x38(%rax)
 356:	8b 4c 24 3c          	mov    0x3c(%rsp),%ecx
 35a:	89 48 3c             	mov    %ecx,0x3c(%rax)
 35d:	31 c9                	xor    %ecx,%ecx
 35f:	48 89 08             	mov    %rcx,(%rax)
 362:	48 81 c4 88 00 00 00 	add    $0x88,%rsp
 369:	5b                   	pop    %rbx
 36a:	41 5c                	pop    %r12
 36c:	41 5d                	pop    %r13
 36e:	41 5e                	pop    %r14
 370:	41 5f                	pop    %r15
 372:	5d                   	pop    %rbp
 373:	c3                   	ret
 374:	48 8b 7c 24 10       	mov    0x10(%rsp),%rdi
 379:	eb 97                	jmp    312 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x312>
 37b:	48 89 c3             	mov    %rax,%rbx
 37e:	eb 0e                	jmp    38e <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x38e>
 380:	48 89 c3             	mov    %rax,%rbx
 383:	48 89 ef             	mov    %rbp,%rdi
 386:	4c 89 ee             	mov    %r13,%rsi
 389:	e8 00 00 00 00       	call   38e <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x38e>
			38a: R_X86_64_PLT32	_ZN4core3ptr157drop_in_place$LT$$u5b$$LP$$u5b$u8$u3b$$u20$20$u5d$$C$$LP$$u5b$u64$u3b$$u20$2$u5d$$C$down..l1map..L1Map$LT$u64$C$$u5b$u64$u3b$$u20$5$u5d$$GT$$RP$$RP$$u5d$$GT$17hb7089f000a5f91adE.llvm.13282025476088404884-0x4
 38e:	49 8b 07             	mov    (%r15),%rax
 391:	48 85 c0             	test   %rax,%rax
 394:	74 1e                	je     3b4 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x3b4>
 396:	49 8b 3e             	mov    (%r14),%rdi
 399:	48 c1 e0 03          	shl    $0x3,%rax
 39d:	48 8d 34 c0          	lea    (%rax,%rax,8),%rsi
 3a1:	31 d2                	xor    %edx,%edx
 3a3:	ff 15 00 00 00 00    	call   *0x0(%rip)        # 3a9 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x3a9>
			3a5: R_X86_64_GOTPCREL	_rjem_sdallocx-0x4
 3a9:	eb 09                	jmp    3b4 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x3b4>
 3ab:	ff 15 00 00 00 00    	call   *0x0(%rip)        # 3b1 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x3b1>
			3ad: R_X86_64_GOTPCREL	_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup-0x4
 3b1:	48 89 c3             	mov    %rax,%rbx
 3b4:	4d 89 27             	mov    %r12,(%r15)
 3b7:	48 8b 44 24 28       	mov    0x28(%rsp),%rax
 3bc:	49 89 46 10          	mov    %rax,0x10(%r14)
 3c0:	0f 10 44 24 18       	movups 0x18(%rsp),%xmm0
 3c5:	41 0f 11 06          	movups %xmm0,(%r14)
 3c9:	48 89 df             	mov    %rbx,%rdi
 3cc:	e8 00 00 00 00       	call   3d1 <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x3d1>
			3cd: R_X86_64_PLT32	_Unwind_Resume-0x4
 3d1:	4d 89 2f             	mov    %r13,(%r15)
 3d4:	49 89 6f 08          	mov    %rbp,0x8(%r15)
 3d8:	49 c7 47 10 00 00 00 	movq   $0x0,0x10(%r15)
 3df:	00
 3e0:	4d 89 77 18          	mov    %r14,0x18(%r15)
 3e4:	48 89 c7             	mov    %rax,%rdi
 3e7:	e8 00 00 00 00       	call   3ec <_ZN4down5l1map18L1Map$LT$K$C$V$GT$5entry17hcfe959900b9c43c1E+0x3ec>
			3e8: R_X86_64_PLT32	_Unwind_Resume-0x4
