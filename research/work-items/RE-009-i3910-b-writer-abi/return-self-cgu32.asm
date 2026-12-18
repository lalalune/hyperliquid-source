
/workspace/workers/storage-b/work/storage-b/rebuilt/release/storage-writer-abi:     file format elf64-x86-64


Disassembly of section .text:

0000000000062c80 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h0230a7de492ef79fE>:
   62c80:	55                   	push   %rbp
   62c81:	41 57                	push   %r15
   62c83:	41 56                	push   %r14
   62c85:	41 55                	push   %r13
   62c87:	41 54                	push   %r12
   62c89:	53                   	push   %rbx
   62c8a:	50                   	push   %rax
   62c8b:	4c 8b 27             	mov    (%rdi),%r12
   62c8e:	4c 89 e0             	mov    %r12,%rax
   62c91:	48 f7 d8             	neg    %rax
   62c94:	71 3c                	jno    62cd2 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h0230a7de492ef79fE+0x52>
   62c96:	4c 8b 77 08          	mov    0x8(%rdi),%r14
   62c9a:	4c 89 f7             	mov    %r14,%rdi
   62c9d:	e8 3e fe ff ff       	call   62ae0 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h1e91e3d99c8e2ab2E>
   62ca2:	49 8b 36             	mov    (%r14),%rsi
   62ca5:	48 85 f6             	test   %rsi,%rsi
   62ca8:	74 0c                	je     62cb6 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h0230a7de492ef79fE+0x36>
   62caa:	49 8b 7e 08          	mov    0x8(%r14),%rdi
   62cae:	31 d2                	xor    %edx,%edx
   62cb0:	ff 15 12 4f 05 00    	call   *0x54f12(%rip)        # b7bc8 <_DYNAMIC+0x248>
   62cb6:	41 83 be b0 00 00 00 	cmpl   $0x0,0xb0(%r14)
   62cbd:	00 
   62cbe:	74 0b                	je     62ccb <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h0230a7de492ef79fE+0x4b>
   62cc0:	41 c7 86 b0 00 00 00 	movl   $0x0,0xb0(%r14)
   62cc7:	00 00 00 00 
   62ccb:	be 98 07 00 00       	mov    $0x798,%esi
   62cd0:	eb 32                	jmp    62d04 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h0230a7de492ef79fE+0x84>
   62cd2:	4c 8b 77 08          	mov    0x8(%rdi),%r14
   62cd6:	4c 8b 6f 10          	mov    0x10(%rdi),%r13
   62cda:	49 ff c5             	inc    %r13
   62cdd:	4c 89 f7             	mov    %r14,%rdi
   62ce0:	49 83 fd 01          	cmp    $0x1,%r13
   62ce4:	74 11                	je     62cf7 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h0230a7de492ef79fE+0x77>
   62ce6:	4c 8d 7f 18          	lea    0x18(%rdi),%r15
   62cea:	49 ff cd             	dec    %r13
   62ced:	e8 ee 00 00 00       	call   62de0 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196>
   62cf2:	4c 89 ff             	mov    %r15,%rdi
   62cf5:	eb e9                	jmp    62ce0 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h0230a7de492ef79fE+0x60>
   62cf7:	4d 85 e4             	test   %r12,%r12
   62cfa:	74 21                	je     62d1d <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h0230a7de492ef79fE+0x9d>
   62cfc:	49 c1 e4 03          	shl    $0x3,%r12
   62d00:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
   62d04:	4c 89 f7             	mov    %r14,%rdi
   62d07:	31 d2                	xor    %edx,%edx
   62d09:	48 83 c4 08          	add    $0x8,%rsp
   62d0d:	5b                   	pop    %rbx
   62d0e:	41 5c                	pop    %r12
   62d10:	41 5d                	pop    %r13
   62d12:	41 5e                	pop    %r14
   62d14:	41 5f                	pop    %r15
   62d16:	5d                   	pop    %rbp
   62d17:	ff 25 ab 4e 05 00    	jmp    *0x54eab(%rip)        # b7bc8 <_DYNAMIC+0x248>
   62d1d:	48 83 c4 08          	add    $0x8,%rsp
   62d21:	5b                   	pop    %rbx
   62d22:	41 5c                	pop    %r12
   62d24:	41 5d                	pop    %r13
   62d26:	41 5e                	pop    %r14
   62d28:	41 5f                	pop    %r15
   62d2a:	5d                   	pop    %rbp
   62d2b:	c3                   	ret
   62d2c:	48 89 c3             	mov    %rax,%rbx
   62d2f:	49 8b 36             	mov    (%r14),%rsi
   62d32:	48 85 f6             	test   %rsi,%rsi
   62d35:	74 0c                	je     62d43 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h0230a7de492ef79fE+0xc3>
   62d37:	49 8b 7e 08          	mov    0x8(%r14),%rdi
   62d3b:	31 d2                	xor    %edx,%edx
   62d3d:	ff 15 85 4e 05 00    	call   *0x54e85(%rip)        # b7bc8 <_DYNAMIC+0x248>
   62d43:	41 83 be b0 00 00 00 	cmpl   $0x0,0xb0(%r14)
   62d4a:	00 
   62d4b:	74 0b                	je     62d58 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h0230a7de492ef79fE+0xd8>
   62d4d:	41 c7 86 b0 00 00 00 	movl   $0x0,0xb0(%r14)
   62d54:	00 00 00 00 
   62d58:	be 98 07 00 00       	mov    $0x798,%esi
   62d5d:	eb 34                	jmp    62d93 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h0230a7de492ef79fE+0x113>
   62d5f:	48 89 c3             	mov    %rax,%rbx
   62d62:	66 66 66 66 66 2e 0f 	data16 data16 data16 data16 cs nopw 0x0(%rax,%rax,1)
   62d69:	1f 84 00 00 00 00 00 
   62d70:	49 ff cd             	dec    %r13
   62d73:	74 11                	je     62d86 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h0230a7de492ef79fE+0x106>
   62d75:	49 8d 6f 18          	lea    0x18(%r15),%rbp
   62d79:	4c 89 ff             	mov    %r15,%rdi
   62d7c:	e8 5f 00 00 00       	call   62de0 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196>
   62d81:	49 89 ef             	mov    %rbp,%r15
   62d84:	eb ea                	jmp    62d70 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h0230a7de492ef79fE+0xf0>
   62d86:	4d 85 e4             	test   %r12,%r12
   62d89:	74 13                	je     62d9e <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h0230a7de492ef79fE+0x11e>
   62d8b:	49 c1 e4 03          	shl    $0x3,%r12
   62d8f:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
   62d93:	4c 89 f7             	mov    %r14,%rdi
   62d96:	31 d2                	xor    %edx,%edx
   62d98:	ff 15 2a 4e 05 00    	call   *0x54e2a(%rip)        # b7bc8 <_DYNAMIC+0x248>
   62d9e:	48 89 df             	mov    %rbx,%rdi
   62da1:	e8 da c6 04 00       	call   af480 <_Unwind_Resume@plt>
   62da6:	ff 15 3c 4f 05 00    	call   *0x54f3c(%rip)        # b7ce8 <_DYNAMIC+0x368>

/workspace/workers/storage-b/work/storage-b/rebuilt/release/storage-writer-abi:     file format elf64-x86-64


Disassembly of section .text:

0000000000062de0 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196>:
   62de0:	55                   	push   %rbp
   62de1:	41 57                	push   %r15
   62de3:	41 56                	push   %r14
   62de5:	41 55                	push   %r13
   62de7:	41 54                	push   %r12
   62de9:	53                   	push   %rbx
   62dea:	50                   	push   %rax
   62deb:	48 b8 00 00 00 00 00 	movabs $0x8000000000000000,%rax
   62df2:	00 00 80 
   62df5:	4c 8b 27             	mov    (%rdi),%r12
   62df8:	48 8d 48 01          	lea    0x1(%rax),%rcx
   62dfc:	49 39 cc             	cmp    %rcx,%r12
   62dff:	75 0f                	jne    62e10 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196+0x30>
   62e01:	48 83 c4 08          	add    $0x8,%rsp
   62e05:	5b                   	pop    %rbx
   62e06:	41 5c                	pop    %r12
   62e08:	41 5d                	pop    %r13
   62e0a:	41 5e                	pop    %r14
   62e0c:	41 5f                	pop    %r15
   62e0e:	5d                   	pop    %rbp
   62e0f:	c3                   	ret
   62e10:	49 39 c4             	cmp    %rax,%r12
   62e13:	75 3c                	jne    62e51 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196+0x71>
   62e15:	4c 8b 77 08          	mov    0x8(%rdi),%r14
   62e19:	4c 89 f7             	mov    %r14,%rdi
   62e1c:	e8 bf fc ff ff       	call   62ae0 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h1e91e3d99c8e2ab2E>
   62e21:	49 8b 36             	mov    (%r14),%rsi
   62e24:	48 85 f6             	test   %rsi,%rsi
   62e27:	74 0c                	je     62e35 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196+0x55>
   62e29:	49 8b 7e 08          	mov    0x8(%r14),%rdi
   62e2d:	31 d2                	xor    %edx,%edx
   62e2f:	ff 15 93 4d 05 00    	call   *0x54d93(%rip)        # b7bc8 <_DYNAMIC+0x248>
   62e35:	41 83 be b0 00 00 00 	cmpl   $0x0,0xb0(%r14)
   62e3c:	00 
   62e3d:	74 0b                	je     62e4a <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196+0x6a>
   62e3f:	41 c7 86 b0 00 00 00 	movl   $0x0,0xb0(%r14)
   62e46:	00 00 00 00 
   62e4a:	be 98 07 00 00       	mov    $0x798,%esi
   62e4f:	eb 33                	jmp    62e84 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196+0xa4>
   62e51:	4c 8b 77 08          	mov    0x8(%rdi),%r14
   62e55:	4c 8b 6f 10          	mov    0x10(%rdi),%r13
   62e59:	49 ff c5             	inc    %r13
   62e5c:	4c 89 f7             	mov    %r14,%rdi
   62e5f:	90                   	nop
   62e60:	49 83 fd 01          	cmp    $0x1,%r13
   62e64:	74 11                	je     62e77 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196+0x97>
   62e66:	4c 8d 7f 18          	lea    0x18(%rdi),%r15
   62e6a:	49 ff cd             	dec    %r13
   62e6d:	e8 6e ff ff ff       	call   62de0 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196>
   62e72:	4c 89 ff             	mov    %r15,%rdi
   62e75:	eb e9                	jmp    62e60 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196+0x80>
   62e77:	4d 85 e4             	test   %r12,%r12
   62e7a:	74 85                	je     62e01 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196+0x21>
   62e7c:	49 c1 e4 03          	shl    $0x3,%r12
   62e80:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
   62e84:	4c 89 f7             	mov    %r14,%rdi
   62e87:	31 d2                	xor    %edx,%edx
   62e89:	48 83 c4 08          	add    $0x8,%rsp
   62e8d:	5b                   	pop    %rbx
   62e8e:	41 5c                	pop    %r12
   62e90:	41 5d                	pop    %r13
   62e92:	41 5e                	pop    %r14
   62e94:	41 5f                	pop    %r15
   62e96:	5d                   	pop    %rbp
   62e97:	ff 25 2b 4d 05 00    	jmp    *0x54d2b(%rip)        # b7bc8 <_DYNAMIC+0x248>
   62e9d:	48 89 c3             	mov    %rax,%rbx
   62ea0:	49 8b 36             	mov    (%r14),%rsi
   62ea3:	48 85 f6             	test   %rsi,%rsi
   62ea6:	74 0c                	je     62eb4 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196+0xd4>
   62ea8:	49 8b 7e 08          	mov    0x8(%r14),%rdi
   62eac:	31 d2                	xor    %edx,%edx
   62eae:	ff 15 14 4d 05 00    	call   *0x54d14(%rip)        # b7bc8 <_DYNAMIC+0x248>
   62eb4:	41 83 be b0 00 00 00 	cmpl   $0x0,0xb0(%r14)
   62ebb:	00 
   62ebc:	74 0b                	je     62ec9 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196+0xe9>
   62ebe:	41 c7 86 b0 00 00 00 	movl   $0x0,0xb0(%r14)
   62ec5:	00 00 00 00 
   62ec9:	be 98 07 00 00       	mov    $0x798,%esi
   62ece:	eb 33                	jmp    62f03 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196+0x123>
   62ed0:	48 89 c3             	mov    %rax,%rbx
   62ed3:	66 66 66 66 2e 0f 1f 	data16 data16 data16 cs nopw 0x0(%rax,%rax,1)
   62eda:	84 00 00 00 00 00 
   62ee0:	49 ff cd             	dec    %r13
   62ee3:	74 11                	je     62ef6 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196+0x116>
   62ee5:	49 8d 6f 18          	lea    0x18(%r15),%rbp
   62ee9:	4c 89 ff             	mov    %r15,%rdi
   62eec:	e8 ef fe ff ff       	call   62de0 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196>
   62ef1:	49 89 ef             	mov    %rbp,%r15
   62ef4:	eb ea                	jmp    62ee0 <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196+0x100>
   62ef6:	4d 85 e4             	test   %r12,%r12
   62ef9:	74 13                	je     62f0e <_ZN4core3ptr128drop_in_place$LT$core..option..Option$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$$GT$17h36a18241e38d6239E.llvm.13776815149787609196+0x12e>
   62efb:	49 c1 e4 03          	shl    $0x3,%r12
   62eff:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
   62f03:	4c 89 f7             	mov    %r14,%rdi
   62f06:	31 d2                	xor    %edx,%edx
   62f08:	ff 15 ba 4c 05 00    	call   *0x54cba(%rip)        # b7bc8 <_DYNAMIC+0x248>
   62f0e:	48 89 df             	mov    %rbx,%rdi
   62f11:	e8 6a c5 04 00       	call   af480 <_Unwind_Resume@plt>
   62f16:	ff 15 cc 4d 05 00    	call   *0x54dcc(%rip)        # b7ce8 <_DYNAMIC+0x368>

/workspace/workers/storage-b/work/storage-b/rebuilt/release/storage-writer-abi:     file format elf64-x86-64


Disassembly of section .text:

0000000000062ae0 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h1e91e3d99c8e2ab2E>:
   62ae0:	41 57                	push   %r15
   62ae2:	41 56                	push   %r14
   62ae4:	41 55                	push   %r13
   62ae6:	41 54                	push   %r12
   62ae8:	53                   	push   %rbx
   62ae9:	48 83 ec 10          	sub    $0x10,%rsp
   62aed:	80 7f 18 00          	cmpb   $0x0,0x18(%rdi)
   62af1:	0f 85 87 00 00 00    	jne    62b7e <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h1e91e3d99c8e2ab2E+0x9e>
   62af7:	48 89 fb             	mov    %rdi,%rbx
   62afa:	48 89 3c 24          	mov    %rdi,(%rsp)
   62afe:	48 8b 47 10          	mov    0x10(%rdi),%rax
   62b02:	48 85 c0             	test   %rax,%rax
   62b05:	74 77                	je     62b7e <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h1e91e3d99c8e2ab2E+0x9e>
   62b07:	4c 8d 63 20          	lea    0x20(%rbx),%r12
   62b0b:	45 31 ff             	xor    %r15d,%r15d
   62b0e:	4c 8b 2d eb 57 05 00 	mov    0x557eb(%rip),%r13        # b8300 <_DYNAMIC+0x980>
   62b15:	66 66 2e 0f 1f 84 00 	data16 cs nopw 0x0(%rax,%rax,1)
   62b1c:	00 00 00 00 
   62b20:	49 89 c6             	mov    %rax,%r14
   62b23:	c6 43 18 01          	movb   $0x1,0x18(%rbx)
   62b27:	48 89 c2             	mov    %rax,%rdx
   62b2a:	4c 29 fa             	sub    %r15,%rdx
   62b2d:	72 5d                	jb     62b8c <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h1e91e3d99c8e2ab2E+0xac>
   62b2f:	48 8b 73 08          	mov    0x8(%rbx),%rsi
   62b33:	4c 01 fe             	add    %r15,%rsi
   62b36:	4c 89 e7             	mov    %r12,%rdi
   62b39:	41 ff d5             	call   *%r13
   62b3c:	c6 43 18 00          	movb   $0x0,0x18(%rbx)
   62b40:	4d 39 fe             	cmp    %r15,%r14
   62b43:	74 0c                	je     62b51 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h1e91e3d99c8e2ab2E+0x71>
   62b45:	48 8b 43 10          	mov    0x10(%rbx),%rax
   62b49:	4d 89 f7             	mov    %r14,%r15
   62b4c:	49 39 c6             	cmp    %rax,%r14
   62b4f:	72 cf                	jb     62b20 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h1e91e3d99c8e2ab2E+0x40>
   62b51:	48 8b 53 10          	mov    0x10(%rbx),%rdx
   62b55:	49 89 d7             	mov    %rdx,%r15
   62b58:	4d 29 f7             	sub    %r14,%r15
   62b5b:	72 4c                	jb     62ba9 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h1e91e3d99c8e2ab2E+0xc9>
   62b5d:	48 c7 43 10 00 00 00 	movq   $0x0,0x10(%rbx)
   62b64:	00 
   62b65:	74 17                	je     62b7e <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h1e91e3d99c8e2ab2E+0x9e>
   62b67:	48 8b 7b 08          	mov    0x8(%rbx),%rdi
   62b6b:	49 01 fe             	add    %rdi,%r14
   62b6e:	4c 89 f6             	mov    %r14,%rsi
   62b71:	4c 89 fa             	mov    %r15,%rdx
   62b74:	ff 15 d6 52 05 00    	call   *0x552d6(%rip)        # b7e50 <memmove@GLIBC_2.2.5>
   62b7a:	4c 89 7b 10          	mov    %r15,0x10(%rbx)
   62b7e:	48 83 c4 10          	add    $0x10,%rsp
   62b82:	5b                   	pop    %rbx
   62b83:	41 5c                	pop    %r12
   62b85:	41 5d                	pop    %r13
   62b87:	41 5e                	pop    %r14
   62b89:	41 5f                	pop    %r15
   62b8b:	c3                   	ret
   62b8c:	4c 89 7c 24 08       	mov    %r15,0x8(%rsp)
   62b91:	48 8d 0d 40 f9 04 00 	lea    0x4f940(%rip),%rcx        # b24d8 <anon.eb89d4395b0ead844ef0b45b8b54da85.231.llvm.3643936799275306673>
   62b98:	4c 89 ff             	mov    %r15,%rdi
   62b9b:	4c 89 f6             	mov    %r14,%rsi
   62b9e:	4c 89 f2             	mov    %r14,%rdx
   62ba1:	ff 15 d9 50 05 00    	call   *0x550d9(%rip)        # b7c80 <_DYNAMIC+0x300>
   62ba7:	0f 0b                	ud2
   62ba9:	48 8d 0d c8 fc 04 00 	lea    0x4fcc8(%rip),%rcx        # b2878 <anon.eb89d4395b0ead844ef0b45b8b54da85.409.llvm.3643936799275306673>
   62bb0:	31 ff                	xor    %edi,%edi
   62bb2:	4c 89 f6             	mov    %r14,%rsi
   62bb5:	ff 15 c5 50 05 00    	call   *0x550c5(%rip)        # b7c80 <_DYNAMIC+0x300>
   62bbb:	48 89 c3             	mov    %rax,%rbx
   62bbe:	4c 89 7c 24 08       	mov    %r15,0x8(%rsp)
   62bc3:	eb 03                	jmp    62bc8 <_ZN90_$LT$std..io..buffered..bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h1e91e3d99c8e2ab2E+0xe8>
   62bc5:	48 89 c3             	mov    %rax,%rbx
   62bc8:	48 89 e7             	mov    %rsp,%rdi
   62bcb:	ff 15 ff 56 05 00    	call   *0x556ff(%rip)        # b82d0 <_DYNAMIC+0x950>
   62bd1:	48 89 df             	mov    %rbx,%rdi
   62bd4:	e8 a7 c8 04 00       	call   af480 <_Unwind_Resume@plt>
   62bd9:	ff 15 09 51 05 00    	call   *0x55109(%rip)        # b7ce8 <_DYNAMIC+0x368>
