
/workspace/workers/storage-b/work/storage-b/native-build/release/storage-writer-native:     file format elf64-x86-64


Disassembly of section .text:

000000000006f3e0 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286>:
   6f3e0:	55                   	push   %rbp
   6f3e1:	41 57                	push   %r15
   6f3e3:	41 56                	push   %r14
   6f3e5:	41 55                	push   %r13
   6f3e7:	41 54                	push   %r12
   6f3e9:	53                   	push   %rbx
   6f3ea:	50                   	push   %rax
   6f3eb:	48 b8 00 00 00 00 00 	movabs $0x8000000000000000,%rax
   6f3f2:	00 00 80 
   6f3f5:	4c 8b 27             	mov    (%rdi),%r12
   6f3f8:	48 8d 48 01          	lea    0x1(%rax),%rcx
   6f3fc:	49 39 cc             	cmp    %rcx,%r12
   6f3ff:	75 0f                	jne    6f410 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286+0x30>
   6f401:	48 83 c4 08          	add    $0x8,%rsp
   6f405:	5b                   	pop    %rbx
   6f406:	41 5c                	pop    %r12
   6f408:	41 5d                	pop    %r13
   6f40a:	41 5e                	pop    %r14
   6f40c:	41 5f                	pop    %r15
   6f40e:	5d                   	pop    %rbp
   6f40f:	c3                   	ret
   6f410:	49 39 c4             	cmp    %rax,%r12
   6f413:	75 27                	jne    6f43c <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286+0x5c>
   6f415:	4c 8b 77 08          	mov    0x8(%rdi),%r14
   6f419:	4c 89 f7             	mov    %r14,%rdi
   6f41c:	e8 ef fc ff ff       	call   6f110 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h0194b18cc95109aaE>
   6f421:	49 8b 36             	mov    (%r14),%rsi
   6f424:	48 85 f6             	test   %rsi,%rsi
   6f427:	74 0c                	je     6f435 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286+0x55>
   6f429:	49 8b 7e 08          	mov    0x8(%r14),%rdi
   6f42d:	31 d2                	xor    %edx,%edx
   6f42f:	ff 15 33 52 05 00    	call   *0x55233(%rip)        # c4668 <_DYNAMIC+0x248>
   6f435:	be a0 07 00 00       	mov    $0x7a0,%esi
   6f43a:	eb 38                	jmp    6f474 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286+0x94>
   6f43c:	4c 8b 77 08          	mov    0x8(%rdi),%r14
   6f440:	4c 8b 6f 10          	mov    0x10(%rdi),%r13
   6f444:	49 ff c5             	inc    %r13
   6f447:	4c 89 f7             	mov    %r14,%rdi
   6f44a:	66 0f 1f 44 00 00    	nopw   0x0(%rax,%rax,1)
   6f450:	49 83 fd 01          	cmp    $0x1,%r13
   6f454:	74 11                	je     6f467 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286+0x87>
   6f456:	4c 8d 7f 18          	lea    0x18(%rdi),%r15
   6f45a:	49 ff cd             	dec    %r13
   6f45d:	e8 7e ff ff ff       	call   6f3e0 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286>
   6f462:	4c 89 ff             	mov    %r15,%rdi
   6f465:	eb e9                	jmp    6f450 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286+0x70>
   6f467:	4d 85 e4             	test   %r12,%r12
   6f46a:	74 95                	je     6f401 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286+0x21>
   6f46c:	49 c1 e4 03          	shl    $0x3,%r12
   6f470:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
   6f474:	4c 89 f7             	mov    %r14,%rdi
   6f477:	31 d2                	xor    %edx,%edx
   6f479:	48 83 c4 08          	add    $0x8,%rsp
   6f47d:	5b                   	pop    %rbx
   6f47e:	41 5c                	pop    %r12
   6f480:	41 5d                	pop    %r13
   6f482:	41 5e                	pop    %r14
   6f484:	41 5f                	pop    %r15
   6f486:	5d                   	pop    %rbp
   6f487:	ff 25 db 51 05 00    	jmp    *0x551db(%rip)        # c4668 <_DYNAMIC+0x248>
   6f48d:	48 89 c3             	mov    %rax,%rbx
   6f490:	49 8b 36             	mov    (%r14),%rsi
   6f493:	48 85 f6             	test   %rsi,%rsi
   6f496:	74 0c                	je     6f4a4 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286+0xc4>
   6f498:	49 8b 7e 08          	mov    0x8(%r14),%rdi
   6f49c:	31 d2                	xor    %edx,%edx
   6f49e:	ff 15 c4 51 05 00    	call   *0x551c4(%rip)        # c4668 <_DYNAMIC+0x248>
   6f4a4:	be a0 07 00 00       	mov    $0x7a0,%esi
   6f4a9:	eb 28                	jmp    6f4d3 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286+0xf3>
   6f4ab:	48 89 c3             	mov    %rax,%rbx
   6f4ae:	66 90                	xchg   %ax,%ax
   6f4b0:	49 ff cd             	dec    %r13
   6f4b3:	74 11                	je     6f4c6 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286+0xe6>
   6f4b5:	49 8d 6f 18          	lea    0x18(%r15),%rbp
   6f4b9:	4c 89 ff             	mov    %r15,%rdi
   6f4bc:	e8 1f ff ff ff       	call   6f3e0 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286>
   6f4c1:	49 89 ef             	mov    %rbp,%r15
   6f4c4:	eb ea                	jmp    6f4b0 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286+0xd0>
   6f4c6:	4d 85 e4             	test   %r12,%r12
   6f4c9:	74 13                	je     6f4de <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286+0xfe>
   6f4cb:	49 c1 e4 03          	shl    $0x3,%r12
   6f4cf:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
   6f4d3:	4c 89 f7             	mov    %r14,%rdi
   6f4d6:	31 d2                	xor    %edx,%edx
   6f4d8:	ff 15 8a 51 05 00    	call   *0x5518a(%rip)        # c4668 <_DYNAMIC+0x248>
   6f4de:	48 89 df             	mov    %rbx,%rdi
   6f4e1:	e8 6a c5 04 00       	call   bba50 <_Unwind_Resume@plt>
   6f4e6:	ff 15 14 53 05 00    	call   *0x55314(%rip)        # c4800 <_DYNAMIC+0x3e0>

/workspace/workers/storage-b/work/storage-b/native-build/release/storage-writer-native:     file format elf64-x86-64


Disassembly of section .text:

000000000006f2b0 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h7da02edd6a6b725dE>:
   6f2b0:	55                   	push   %rbp
   6f2b1:	41 57                	push   %r15
   6f2b3:	41 56                	push   %r14
   6f2b5:	41 55                	push   %r13
   6f2b7:	41 54                	push   %r12
   6f2b9:	53                   	push   %rbx
   6f2ba:	50                   	push   %rax
   6f2bb:	4c 8b 27             	mov    (%rdi),%r12
   6f2be:	4c 89 e0             	mov    %r12,%rax
   6f2c1:	48 f7 d8             	neg    %rax
   6f2c4:	71 27                	jno    6f2ed <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h7da02edd6a6b725dE+0x3d>
   6f2c6:	4c 8b 77 08          	mov    0x8(%rdi),%r14
   6f2ca:	4c 89 f7             	mov    %r14,%rdi
   6f2cd:	e8 3e fe ff ff       	call   6f110 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h0194b18cc95109aaE>
   6f2d2:	49 8b 36             	mov    (%r14),%rsi
   6f2d5:	48 85 f6             	test   %rsi,%rsi
   6f2d8:	74 0c                	je     6f2e6 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h7da02edd6a6b725dE+0x36>
   6f2da:	49 8b 7e 08          	mov    0x8(%r14),%rdi
   6f2de:	31 d2                	xor    %edx,%edx
   6f2e0:	ff 15 82 53 05 00    	call   *0x55382(%rip)        # c4668 <_DYNAMIC+0x248>
   6f2e6:	be a0 07 00 00       	mov    $0x7a0,%esi
   6f2eb:	eb 37                	jmp    6f324 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h7da02edd6a6b725dE+0x74>
   6f2ed:	4c 8b 77 08          	mov    0x8(%rdi),%r14
   6f2f1:	4c 8b 6f 10          	mov    0x10(%rdi),%r13
   6f2f5:	49 ff c5             	inc    %r13
   6f2f8:	4c 89 f7             	mov    %r14,%rdi
   6f2fb:	0f 1f 44 00 00       	nopl   0x0(%rax,%rax,1)
   6f300:	49 83 fd 01          	cmp    $0x1,%r13
   6f304:	74 11                	je     6f317 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h7da02edd6a6b725dE+0x67>
   6f306:	4c 8d 7f 18          	lea    0x18(%rdi),%r15
   6f30a:	49 ff cd             	dec    %r13
   6f30d:	e8 ce 00 00 00       	call   6f3e0 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286>
   6f312:	4c 89 ff             	mov    %r15,%rdi
   6f315:	eb e9                	jmp    6f300 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h7da02edd6a6b725dE+0x50>
   6f317:	4d 85 e4             	test   %r12,%r12
   6f31a:	74 21                	je     6f33d <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h7da02edd6a6b725dE+0x8d>
   6f31c:	49 c1 e4 03          	shl    $0x3,%r12
   6f320:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
   6f324:	4c 89 f7             	mov    %r14,%rdi
   6f327:	31 d2                	xor    %edx,%edx
   6f329:	48 83 c4 08          	add    $0x8,%rsp
   6f32d:	5b                   	pop    %rbx
   6f32e:	41 5c                	pop    %r12
   6f330:	41 5d                	pop    %r13
   6f332:	41 5e                	pop    %r14
   6f334:	41 5f                	pop    %r15
   6f336:	5d                   	pop    %rbp
   6f337:	ff 25 2b 53 05 00    	jmp    *0x5532b(%rip)        # c4668 <_DYNAMIC+0x248>
   6f33d:	48 83 c4 08          	add    $0x8,%rsp
   6f341:	5b                   	pop    %rbx
   6f342:	41 5c                	pop    %r12
   6f344:	41 5d                	pop    %r13
   6f346:	41 5e                	pop    %r14
   6f348:	41 5f                	pop    %r15
   6f34a:	5d                   	pop    %rbp
   6f34b:	c3                   	ret
   6f34c:	48 89 c3             	mov    %rax,%rbx
   6f34f:	49 8b 36             	mov    (%r14),%rsi
   6f352:	48 85 f6             	test   %rsi,%rsi
   6f355:	74 0c                	je     6f363 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h7da02edd6a6b725dE+0xb3>
   6f357:	49 8b 7e 08          	mov    0x8(%r14),%rdi
   6f35b:	31 d2                	xor    %edx,%edx
   6f35d:	ff 15 05 53 05 00    	call   *0x55305(%rip)        # c4668 <_DYNAMIC+0x248>
   6f363:	be a0 07 00 00       	mov    $0x7a0,%esi
   6f368:	eb 29                	jmp    6f393 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h7da02edd6a6b725dE+0xe3>
   6f36a:	48 89 c3             	mov    %rax,%rbx
   6f36d:	0f 1f 00             	nopl   (%rax)
   6f370:	49 ff cd             	dec    %r13
   6f373:	74 11                	je     6f386 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h7da02edd6a6b725dE+0xd6>
   6f375:	49 8d 6f 18          	lea    0x18(%r15),%rbp
   6f379:	4c 89 ff             	mov    %r15,%rdi
   6f37c:	e8 5f 00 00 00       	call   6f3e0 <_ZN4core3ptr121drop_in_place$LT$core..option..Option$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$$GT$17hf9fb09399c613abfE.llvm.1789885649829030286>
   6f381:	49 89 ef             	mov    %rbp,%r15
   6f384:	eb ea                	jmp    6f370 <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h7da02edd6a6b725dE+0xc0>
   6f386:	4d 85 e4             	test   %r12,%r12
   6f389:	74 13                	je     6f39e <_ZN4core3ptr93drop_in_place$LT$storage_writer_native..snapshot_root..SnapshotRoot$LT$blake3..Hasher$GT$$GT$17h7da02edd6a6b725dE+0xee>
   6f38b:	49 c1 e4 03          	shl    $0x3,%r12
   6f38f:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
   6f393:	4c 89 f7             	mov    %r14,%rdi
   6f396:	31 d2                	xor    %edx,%edx
   6f398:	ff 15 ca 52 05 00    	call   *0x552ca(%rip)        # c4668 <_DYNAMIC+0x248>
   6f39e:	48 89 df             	mov    %rbx,%rdi
   6f3a1:	e8 aa c6 04 00       	call   bba50 <_Unwind_Resume@plt>
   6f3a6:	ff 15 54 54 05 00    	call   *0x55454(%rip)        # c4800 <_DYNAMIC+0x3e0>

/workspace/workers/storage-b/work/storage-b/native-build/release/storage-writer-native:     file format elf64-x86-64


Disassembly of section .text:

000000000006f110 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h0194b18cc95109aaE>:
   6f110:	41 57                	push   %r15
   6f112:	41 56                	push   %r14
   6f114:	41 55                	push   %r13
   6f116:	41 54                	push   %r12
   6f118:	53                   	push   %rbx
   6f119:	48 83 ec 10          	sub    $0x10,%rsp
   6f11d:	80 7f 18 00          	cmpb   $0x0,0x18(%rdi)
   6f121:	0f 85 87 00 00 00    	jne    6f1ae <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h0194b18cc95109aaE+0x9e>
   6f127:	48 89 fb             	mov    %rdi,%rbx
   6f12a:	48 89 3c 24          	mov    %rdi,(%rsp)
   6f12e:	48 8b 47 10          	mov    0x10(%rdi),%rax
   6f132:	48 85 c0             	test   %rax,%rax
   6f135:	74 77                	je     6f1ae <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h0194b18cc95109aaE+0x9e>
   6f137:	4c 8d 63 20          	lea    0x20(%rbx),%r12
   6f13b:	45 31 ff             	xor    %r15d,%r15d
   6f13e:	4c 8b 2d cb 55 05 00 	mov    0x555cb(%rip),%r13        # c4710 <_DYNAMIC+0x2f0>
   6f145:	66 66 2e 0f 1f 84 00 	data16 cs nopw 0x0(%rax,%rax,1)
   6f14c:	00 00 00 00 
   6f150:	49 89 c6             	mov    %rax,%r14
   6f153:	c6 43 18 01          	movb   $0x1,0x18(%rbx)
   6f157:	48 89 c2             	mov    %rax,%rdx
   6f15a:	4c 29 fa             	sub    %r15,%rdx
   6f15d:	72 5d                	jb     6f1bc <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h0194b18cc95109aaE+0xac>
   6f15f:	48 8b 73 08          	mov    0x8(%rbx),%rsi
   6f163:	4c 01 fe             	add    %r15,%rsi
   6f166:	4c 89 e7             	mov    %r12,%rdi
   6f169:	41 ff d5             	call   *%r13
   6f16c:	c6 43 18 00          	movb   $0x0,0x18(%rbx)
   6f170:	4d 39 fe             	cmp    %r15,%r14
   6f173:	74 0c                	je     6f181 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h0194b18cc95109aaE+0x71>
   6f175:	48 8b 43 10          	mov    0x10(%rbx),%rax
   6f179:	4d 89 f7             	mov    %r14,%r15
   6f17c:	49 39 c6             	cmp    %rax,%r14
   6f17f:	72 cf                	jb     6f150 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h0194b18cc95109aaE+0x40>
   6f181:	48 8b 53 10          	mov    0x10(%rbx),%rdx
   6f185:	49 89 d7             	mov    %rdx,%r15
   6f188:	4d 29 f7             	sub    %r14,%r15
   6f18b:	72 4c                	jb     6f1d9 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h0194b18cc95109aaE+0xc9>
   6f18d:	48 c7 43 10 00 00 00 	movq   $0x0,0x10(%rbx)
   6f194:	00 
   6f195:	74 17                	je     6f1ae <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h0194b18cc95109aaE+0x9e>
   6f197:	48 8b 7b 08          	mov    0x8(%rbx),%rdi
   6f19b:	49 01 fe             	add    %rdi,%r14
   6f19e:	4c 89 f6             	mov    %r14,%rsi
   6f1a1:	4c 89 fa             	mov    %r15,%rdx
   6f1a4:	ff 15 96 57 05 00    	call   *0x55796(%rip)        # c4940 <memmove@GLIBC_2.2.5>
   6f1aa:	4c 89 7b 10          	mov    %r15,0x10(%rbx)
   6f1ae:	48 83 c4 10          	add    $0x10,%rsp
   6f1b2:	5b                   	pop    %rbx
   6f1b3:	41 5c                	pop    %r12
   6f1b5:	41 5d                	pop    %r13
   6f1b7:	41 5e                	pop    %r14
   6f1b9:	41 5f                	pop    %r15
   6f1bb:	c3                   	ret
   6f1bc:	4c 89 7c 24 08       	mov    %r15,0x8(%rsp)
   6f1c1:	48 8d 0d c0 fd 04 00 	lea    0x4fdc0(%rip),%rcx        # bef88 <anon.eb89d4395b0ead844ef0b45b8b54da85.231.llvm.3643936799275306673>
   6f1c8:	4c 89 ff             	mov    %r15,%rdi
   6f1cb:	4c 89 f6             	mov    %r14,%rsi
   6f1ce:	4c 89 f2             	mov    %r14,%rdx
   6f1d1:	ff 15 21 55 05 00    	call   *0x55521(%rip)        # c46f8 <_DYNAMIC+0x2d8>
   6f1d7:	0f 0b                	ud2
   6f1d9:	48 8d 0d 48 01 05 00 	lea    0x50148(%rip),%rcx        # bf328 <anon.eb89d4395b0ead844ef0b45b8b54da85.409.llvm.3643936799275306673>
   6f1e0:	31 ff                	xor    %edi,%edi
   6f1e2:	4c 89 f6             	mov    %r14,%rsi
   6f1e5:	ff 15 0d 55 05 00    	call   *0x5550d(%rip)        # c46f8 <_DYNAMIC+0x2d8>
   6f1eb:	48 89 c3             	mov    %rax,%rbx
   6f1ee:	4c 89 7c 24 08       	mov    %r15,0x8(%rsp)
   6f1f3:	eb 03                	jmp    6f1f8 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h0194b18cc95109aaE+0xe8>
   6f1f5:	48 89 c3             	mov    %rax,%rbx
   6f1f8:	48 89 e7             	mov    %rsp,%rdi
   6f1fb:	ff 15 af 5b 05 00    	call   *0x55baf(%rip)        # c4db0 <_DYNAMIC+0x990>
   6f201:	48 89 df             	mov    %rbx,%rdi
   6f204:	e8 47 c8 04 00       	call   bba50 <_Unwind_Resume@plt>
   6f209:	ff 15 f1 55 05 00    	call   *0x555f1(%rip)        # c4800 <_DYNAMIC+0x3e0>
