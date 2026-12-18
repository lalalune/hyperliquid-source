
/workspace/workers/storage-b/work/storage-b/native-build/release/storage-writer-native:     file format elf64-x86-64


Disassembly of section .text:

00000000000663a0 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658>:
   663a0:	55                   	push   %rbp
   663a1:	41 57                	push   %r15
   663a3:	41 56                	push   %r14
   663a5:	41 55                	push   %r13
   663a7:	41 54                	push   %r12
   663a9:	53                   	push   %rbx
   663aa:	50                   	push   %rax
   663ab:	48 b8 00 00 00 00 00 	movabs $0x8000000000000000,%rax
   663b2:	00 00 80 
   663b5:	4c 8b 27             	mov    (%rdi),%r12
   663b8:	48 8d 48 01          	lea    0x1(%rax),%rcx
   663bc:	49 39 cc             	cmp    %rcx,%r12
   663bf:	75 0f                	jne    663d0 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658+0x30>
   663c1:	48 83 c4 08          	add    $0x8,%rsp
   663c5:	5b                   	pop    %rbx
   663c6:	41 5c                	pop    %r12
   663c8:	41 5d                	pop    %r13
   663ca:	41 5e                	pop    %r14
   663cc:	41 5f                	pop    %r15
   663ce:	5d                   	pop    %rbp
   663cf:	c3                   	ret
   663d0:	49 39 c4             	cmp    %rax,%r12
   663d3:	75 27                	jne    663fc <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658+0x5c>
   663d5:	4c 8b 77 08          	mov    0x8(%rdi),%r14
   663d9:	4c 89 f7             	mov    %r14,%rdi
   663dc:	e8 ef fc ff ff       	call   660d0 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h60066af669f0fdf7E>
   663e1:	49 8b 36             	mov    (%r14),%rsi
   663e4:	48 85 f6             	test   %rsi,%rsi
   663e7:	74 0c                	je     663f5 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658+0x55>
   663e9:	49 8b 7e 08          	mov    0x8(%r14),%rdi
   663ed:	31 d2                	xor    %edx,%edx
   663ef:	ff 15 13 3e 06 00    	call   *0x63e13(%rip)        # ca208 <_DYNAMIC+0x248>
   663f5:	be a0 07 00 00       	mov    $0x7a0,%esi
   663fa:	eb 38                	jmp    66434 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658+0x94>
   663fc:	4c 8b 77 08          	mov    0x8(%rdi),%r14
   66400:	4c 8b 6f 10          	mov    0x10(%rdi),%r13
   66404:	49 ff c5             	inc    %r13
   66407:	4c 89 f7             	mov    %r14,%rdi
   6640a:	66 0f 1f 44 00 00    	nopw   0x0(%rax,%rax,1)
   66410:	49 83 fd 01          	cmp    $0x1,%r13
   66414:	74 11                	je     66427 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658+0x87>
   66416:	4c 8d 7f 18          	lea    0x18(%rdi),%r15
   6641a:	49 ff cd             	dec    %r13
   6641d:	e8 7e ff ff ff       	call   663a0 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658>
   66422:	4c 89 ff             	mov    %r15,%rdi
   66425:	eb e9                	jmp    66410 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658+0x70>
   66427:	4d 85 e4             	test   %r12,%r12
   6642a:	74 95                	je     663c1 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658+0x21>
   6642c:	49 c1 e4 03          	shl    $0x3,%r12
   66430:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
   66434:	4c 89 f7             	mov    %r14,%rdi
   66437:	31 d2                	xor    %edx,%edx
   66439:	48 83 c4 08          	add    $0x8,%rsp
   6643d:	5b                   	pop    %rbx
   6643e:	41 5c                	pop    %r12
   66440:	41 5d                	pop    %r13
   66442:	41 5e                	pop    %r14
   66444:	41 5f                	pop    %r15
   66446:	5d                   	pop    %rbp
   66447:	ff 25 bb 3d 06 00    	jmp    *0x63dbb(%rip)        # ca208 <_DYNAMIC+0x248>
   6644d:	48 89 c3             	mov    %rax,%rbx
   66450:	49 8b 36             	mov    (%r14),%rsi
   66453:	48 85 f6             	test   %rsi,%rsi
   66456:	74 0c                	je     66464 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658+0xc4>
   66458:	49 8b 7e 08          	mov    0x8(%r14),%rdi
   6645c:	31 d2                	xor    %edx,%edx
   6645e:	ff 15 a4 3d 06 00    	call   *0x63da4(%rip)        # ca208 <_DYNAMIC+0x248>
   66464:	be a0 07 00 00       	mov    $0x7a0,%esi
   66469:	eb 28                	jmp    66493 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658+0xf3>
   6646b:	48 89 c3             	mov    %rax,%rbx
   6646e:	66 90                	xchg   %ax,%ax
   66470:	49 ff cd             	dec    %r13
   66473:	74 11                	je     66486 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658+0xe6>
   66475:	49 8d 6f 18          	lea    0x18(%r15),%rbp
   66479:	4c 89 ff             	mov    %r15,%rdi
   6647c:	e8 1f ff ff ff       	call   663a0 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658>
   66481:	49 89 ef             	mov    %rbp,%r15
   66484:	eb ea                	jmp    66470 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658+0xd0>
   66486:	4d 85 e4             	test   %r12,%r12
   66489:	74 13                	je     6649e <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658+0xfe>
   6648b:	49 c1 e4 03          	shl    $0x3,%r12
   6648f:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
   66493:	4c 89 f7             	mov    %r14,%rdi
   66496:	31 d2                	xor    %edx,%edx
   66498:	ff 15 6a 3d 06 00    	call   *0x63d6a(%rip)        # ca208 <_DYNAMIC+0x248>
   6649e:	48 89 df             	mov    %rbx,%rdi
   664a1:	e8 6a b2 05 00       	call   c1710 <_Unwind_Resume@plt>
   664a6:	ff 15 04 3f 06 00    	call   *0x63f04(%rip)        # ca3b0 <_DYNAMIC+0x3f0>

/workspace/workers/storage-b/work/storage-b/native-build/release/storage-writer-native:     file format elf64-x86-64


Disassembly of section .text:

0000000000066270 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h726e835bdd0406a9E>:
   66270:	55                   	push   %rbp
   66271:	41 57                	push   %r15
   66273:	41 56                	push   %r14
   66275:	41 55                	push   %r13
   66277:	41 54                	push   %r12
   66279:	53                   	push   %rbx
   6627a:	50                   	push   %rax
   6627b:	4c 8b 27             	mov    (%rdi),%r12
   6627e:	4c 89 e0             	mov    %r12,%rax
   66281:	48 f7 d8             	neg    %rax
   66284:	71 27                	jno    662ad <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h726e835bdd0406a9E+0x3d>
   66286:	4c 8b 77 08          	mov    0x8(%rdi),%r14
   6628a:	4c 89 f7             	mov    %r14,%rdi
   6628d:	e8 3e fe ff ff       	call   660d0 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h60066af669f0fdf7E>
   66292:	49 8b 36             	mov    (%r14),%rsi
   66295:	48 85 f6             	test   %rsi,%rsi
   66298:	74 0c                	je     662a6 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h726e835bdd0406a9E+0x36>
   6629a:	49 8b 7e 08          	mov    0x8(%r14),%rdi
   6629e:	31 d2                	xor    %edx,%edx
   662a0:	ff 15 62 3f 06 00    	call   *0x63f62(%rip)        # ca208 <_DYNAMIC+0x248>
   662a6:	be a0 07 00 00       	mov    $0x7a0,%esi
   662ab:	eb 37                	jmp    662e4 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h726e835bdd0406a9E+0x74>
   662ad:	4c 8b 77 08          	mov    0x8(%rdi),%r14
   662b1:	4c 8b 6f 10          	mov    0x10(%rdi),%r13
   662b5:	49 ff c5             	inc    %r13
   662b8:	4c 89 f7             	mov    %r14,%rdi
   662bb:	0f 1f 44 00 00       	nopl   0x0(%rax,%rax,1)
   662c0:	49 83 fd 01          	cmp    $0x1,%r13
   662c4:	74 11                	je     662d7 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h726e835bdd0406a9E+0x67>
   662c6:	4c 8d 7f 18          	lea    0x18(%rdi),%r15
   662ca:	49 ff cd             	dec    %r13
   662cd:	e8 ce 00 00 00       	call   663a0 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658>
   662d2:	4c 89 ff             	mov    %r15,%rdi
   662d5:	eb e9                	jmp    662c0 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h726e835bdd0406a9E+0x50>
   662d7:	4d 85 e4             	test   %r12,%r12
   662da:	74 21                	je     662fd <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h726e835bdd0406a9E+0x8d>
   662dc:	49 c1 e4 03          	shl    $0x3,%r12
   662e0:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
   662e4:	4c 89 f7             	mov    %r14,%rdi
   662e7:	31 d2                	xor    %edx,%edx
   662e9:	48 83 c4 08          	add    $0x8,%rsp
   662ed:	5b                   	pop    %rbx
   662ee:	41 5c                	pop    %r12
   662f0:	41 5d                	pop    %r13
   662f2:	41 5e                	pop    %r14
   662f4:	41 5f                	pop    %r15
   662f6:	5d                   	pop    %rbp
   662f7:	ff 25 0b 3f 06 00    	jmp    *0x63f0b(%rip)        # ca208 <_DYNAMIC+0x248>
   662fd:	48 83 c4 08          	add    $0x8,%rsp
   66301:	5b                   	pop    %rbx
   66302:	41 5c                	pop    %r12
   66304:	41 5d                	pop    %r13
   66306:	41 5e                	pop    %r14
   66308:	41 5f                	pop    %r15
   6630a:	5d                   	pop    %rbp
   6630b:	c3                   	ret
   6630c:	48 89 c3             	mov    %rax,%rbx
   6630f:	49 8b 36             	mov    (%r14),%rsi
   66312:	48 85 f6             	test   %rsi,%rsi
   66315:	74 0c                	je     66323 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h726e835bdd0406a9E+0xb3>
   66317:	49 8b 7e 08          	mov    0x8(%r14),%rdi
   6631b:	31 d2                	xor    %edx,%edx
   6631d:	ff 15 e5 3e 06 00    	call   *0x63ee5(%rip)        # ca208 <_DYNAMIC+0x248>
   66323:	be a0 07 00 00       	mov    $0x7a0,%esi
   66328:	eb 29                	jmp    66353 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h726e835bdd0406a9E+0xe3>
   6632a:	48 89 c3             	mov    %rax,%rbx
   6632d:	0f 1f 00             	nopl   (%rax)
   66330:	49 ff cd             	dec    %r13
   66333:	74 11                	je     66346 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h726e835bdd0406a9E+0xd6>
   66335:	49 8d 6f 18          	lea    0x18(%r15),%rbp
   66339:	4c 89 ff             	mov    %r15,%rdi
   6633c:	e8 5f 00 00 00       	call   663a0 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf8ae4b0646a62d6fE.llvm.17548676155144446658>
   66341:	49 89 ef             	mov    %rbp,%r15
   66344:	eb ea                	jmp    66330 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h726e835bdd0406a9E+0xc0>
   66346:	4d 85 e4             	test   %r12,%r12
   66349:	74 13                	je     6635e <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h726e835bdd0406a9E+0xee>
   6634b:	49 c1 e4 03          	shl    $0x3,%r12
   6634f:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
   66353:	4c 89 f7             	mov    %r14,%rdi
   66356:	31 d2                	xor    %edx,%edx
   66358:	ff 15 aa 3e 06 00    	call   *0x63eaa(%rip)        # ca208 <_DYNAMIC+0x248>
   6635e:	48 89 df             	mov    %rbx,%rdi
   66361:	e8 aa b3 05 00       	call   c1710 <_Unwind_Resume@plt>
   66366:	ff 15 44 40 06 00    	call   *0x64044(%rip)        # ca3b0 <_DYNAMIC+0x3f0>

/workspace/workers/storage-b/work/storage-b/native-build/release/storage-writer-native:     file format elf64-x86-64


Disassembly of section .text:

00000000000660d0 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h60066af669f0fdf7E>:
   660d0:	41 57                	push   %r15
   660d2:	41 56                	push   %r14
   660d4:	41 55                	push   %r13
   660d6:	41 54                	push   %r12
   660d8:	53                   	push   %rbx
   660d9:	48 83 ec 10          	sub    $0x10,%rsp
   660dd:	80 7f 18 00          	cmpb   $0x0,0x18(%rdi)
   660e1:	0f 85 87 00 00 00    	jne    6616e <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h60066af669f0fdf7E+0x9e>
   660e7:	48 89 fb             	mov    %rdi,%rbx
   660ea:	48 89 3c 24          	mov    %rdi,(%rsp)
   660ee:	48 8b 47 10          	mov    0x10(%rdi),%rax
   660f2:	48 85 c0             	test   %rax,%rax
   660f5:	74 77                	je     6616e <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h60066af669f0fdf7E+0x9e>
   660f7:	4c 8d 63 20          	lea    0x20(%rbx),%r12
   660fb:	45 31 ff             	xor    %r15d,%r15d
   660fe:	4c 8b 2d b3 41 06 00 	mov    0x641b3(%rip),%r13        # ca2b8 <_DYNAMIC+0x2f8>
   66105:	66 66 2e 0f 1f 84 00 	data16 cs nopw 0x0(%rax,%rax,1)
   6610c:	00 00 00 00 
   66110:	49 89 c6             	mov    %rax,%r14
   66113:	c6 43 18 01          	movb   $0x1,0x18(%rbx)
   66117:	48 89 c2             	mov    %rax,%rdx
   6611a:	4c 29 fa             	sub    %r15,%rdx
   6611d:	72 5d                	jb     6617c <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h60066af669f0fdf7E+0xac>
   6611f:	48 8b 73 08          	mov    0x8(%rbx),%rsi
   66123:	4c 01 fe             	add    %r15,%rsi
   66126:	4c 89 e7             	mov    %r12,%rdi
   66129:	41 ff d5             	call   *%r13
   6612c:	c6 43 18 00          	movb   $0x0,0x18(%rbx)
   66130:	4d 39 fe             	cmp    %r15,%r14
   66133:	74 0c                	je     66141 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h60066af669f0fdf7E+0x71>
   66135:	48 8b 43 10          	mov    0x10(%rbx),%rax
   66139:	4d 89 f7             	mov    %r14,%r15
   6613c:	49 39 c6             	cmp    %rax,%r14
   6613f:	72 cf                	jb     66110 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h60066af669f0fdf7E+0x40>
   66141:	48 8b 53 10          	mov    0x10(%rbx),%rdx
   66145:	49 89 d7             	mov    %rdx,%r15
   66148:	4d 29 f7             	sub    %r14,%r15
   6614b:	72 4c                	jb     66199 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h60066af669f0fdf7E+0xc9>
   6614d:	48 c7 43 10 00 00 00 	movq   $0x0,0x10(%rbx)
   66154:	00 
   66155:	74 17                	je     6616e <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h60066af669f0fdf7E+0x9e>
   66157:	48 8b 7b 08          	mov    0x8(%rbx),%rdi
   6615b:	49 01 fe             	add    %rdi,%r14
   6615e:	4c 89 f6             	mov    %r14,%rsi
   66161:	4c 89 fa             	mov    %r15,%rdx
   66164:	ff 15 86 43 06 00    	call   *0x64386(%rip)        # ca4f0 <memmove@GLIBC_2.2.5>
   6616a:	4c 89 7b 10          	mov    %r15,0x10(%rbx)
   6616e:	48 83 c4 10          	add    $0x10,%rsp
   66172:	5b                   	pop    %rbx
   66173:	41 5c                	pop    %r12
   66175:	41 5d                	pop    %r13
   66177:	41 5e                	pop    %r14
   66179:	41 5f                	pop    %r15
   6617b:	c3                   	ret
   6617c:	4c 89 7c 24 08       	mov    %r15,0x8(%rsp)
   66181:	48 8d 0d a0 e9 05 00 	lea    0x5e9a0(%rip),%rcx        # c4b28 <anon.eb89d4395b0ead844ef0b45b8b54da85.231.llvm.3643936799275306673>
   66188:	4c 89 ff             	mov    %r15,%rdi
   6618b:	4c 89 f6             	mov    %r14,%rsi
   6618e:	4c 89 f2             	mov    %r14,%rdx
   66191:	ff 15 09 41 06 00    	call   *0x64109(%rip)        # ca2a0 <_DYNAMIC+0x2e0>
   66197:	0f 0b                	ud2
   66199:	48 8d 0d 28 ed 05 00 	lea    0x5ed28(%rip),%rcx        # c4ec8 <anon.eb89d4395b0ead844ef0b45b8b54da85.409.llvm.3643936799275306673>
   661a0:	31 ff                	xor    %edi,%edi
   661a2:	4c 89 f6             	mov    %r14,%rsi
   661a5:	ff 15 f5 40 06 00    	call   *0x640f5(%rip)        # ca2a0 <_DYNAMIC+0x2e0>
   661ab:	48 89 c3             	mov    %rax,%rbx
   661ae:	4c 89 7c 24 08       	mov    %r15,0x8(%rsp)
   661b3:	eb 03                	jmp    661b8 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h60066af669f0fdf7E+0xe8>
   661b5:	48 89 c3             	mov    %rax,%rbx
   661b8:	48 89 e7             	mov    %rsp,%rdi
   661bb:	ff 15 9f 47 06 00    	call   *0x6479f(%rip)        # ca960 <_DYNAMIC+0x9a0>
   661c1:	48 89 df             	mov    %rbx,%rdi
   661c4:	e8 47 b5 05 00       	call   c1710 <_Unwind_Resume@plt>
   661c9:	ff 15 e1 41 06 00    	call   *0x641e1(%rip)        # ca3b0 <_DYNAMIC+0x3f0>
