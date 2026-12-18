
/workspace/workers/storage-b/work/storage-b/rebuilt/release/storage-writer-abi:     file format elf64-x86-64


Disassembly of section .text:

0000000000062ac0 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE>:
   62ac0:	55                   	push   %rbp
   62ac1:	41 57                	push   %r15
   62ac3:	41 56                	push   %r14
   62ac5:	41 55                	push   %r13
   62ac7:	41 54                	push   %r12
   62ac9:	53                   	push   %rbx
   62aca:	48 83 ec 18          	sub    $0x18,%rsp
   62ace:	49 bd 01 00 00 00 00 	movabs $0x8000000000000001,%r13
   62ad5:	00 00 80 
   62ad8:	4c 8b 27             	mov    (%rdi),%r12
   62adb:	49 8d 45 ff          	lea    -0x1(%r13),%rax
   62adf:	49 39 c4             	cmp    %rax,%r12
   62ae2:	0f 85 cc 00 00 00    	jne    62bb4 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0xf4>
   62ae8:	48 8b 5f 08          	mov    0x8(%rdi),%rbx
   62aec:	80 7b 18 00          	cmpb   $0x0,0x18(%rbx)
   62af0:	0f 85 90 00 00 00    	jne    62b86 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0xc6>
   62af6:	48 89 5c 24 08       	mov    %rbx,0x8(%rsp)
   62afb:	48 8b 43 10          	mov    0x10(%rbx),%rax
   62aff:	48 85 c0             	test   %rax,%rax
   62b02:	0f 84 7e 00 00 00    	je     62b86 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0xc6>
   62b08:	4c 8d 63 20          	lea    0x20(%rbx),%r12
   62b0c:	45 31 ff             	xor    %r15d,%r15d
   62b0f:	4c 8b 2d ea 55 05 00 	mov    0x555ea(%rip),%r13        # b8100 <_DYNAMIC+0x980>
   62b16:	66 2e 0f 1f 84 00 00 	cs nopw 0x0(%rax,%rax,1)
   62b1d:	00 00 00 
   62b20:	49 89 c6             	mov    %rax,%r14
   62b23:	c6 43 18 01          	movb   $0x1,0x18(%rbx)
   62b27:	48 89 c2             	mov    %rax,%rdx
   62b2a:	4c 29 fa             	sub    %r15,%rdx
   62b2d:	0f 82 04 01 00 00    	jb     62c37 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x177>
   62b33:	48 8b 73 08          	mov    0x8(%rbx),%rsi
   62b37:	4c 01 fe             	add    %r15,%rsi
   62b3a:	4c 89 e7             	mov    %r12,%rdi
   62b3d:	41 ff d5             	call   *%r13
   62b40:	c6 43 18 00          	movb   $0x0,0x18(%rbx)
   62b44:	4d 39 fe             	cmp    %r15,%r14
   62b47:	74 0c                	je     62b55 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x95>
   62b49:	48 8b 43 10          	mov    0x10(%rbx),%rax
   62b4d:	4d 89 f7             	mov    %r14,%r15
   62b50:	49 39 c6             	cmp    %rax,%r14
   62b53:	72 cb                	jb     62b20 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x60>
   62b55:	48 8b 53 10          	mov    0x10(%rbx),%rdx
   62b59:	49 89 d7             	mov    %rdx,%r15
   62b5c:	4d 29 f7             	sub    %r14,%r15
   62b5f:	0f 82 ef 00 00 00    	jb     62c54 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x194>
   62b65:	48 c7 43 10 00 00 00 	movq   $0x0,0x10(%rbx)
   62b6c:	00 
   62b6d:	74 17                	je     62b86 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0xc6>
   62b6f:	48 8b 7b 08          	mov    0x8(%rbx),%rdi
   62b73:	49 01 fe             	add    %rdi,%r14
   62b76:	4c 89 f6             	mov    %r14,%rsi
   62b79:	4c 89 fa             	mov    %r15,%rdx
   62b7c:	ff 15 ce 50 05 00    	call   *0x550ce(%rip)        # b7c50 <memmove@GLIBC_2.2.5>
   62b82:	4c 89 7b 10          	mov    %r15,0x10(%rbx)
   62b86:	48 8b 33             	mov    (%rbx),%rsi
   62b89:	48 85 f6             	test   %rsi,%rsi
   62b8c:	74 0c                	je     62b9a <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0xda>
   62b8e:	48 8b 7b 08          	mov    0x8(%rbx),%rdi
   62b92:	31 d2                	xor    %edx,%edx
   62b94:	ff 15 2e 4e 05 00    	call   *0x54e2e(%rip)        # b79c8 <_DYNAMIC+0x248>
   62b9a:	83 bb b0 00 00 00 00 	cmpl   $0x0,0xb0(%rbx)
   62ba1:	74 0a                	je     62bad <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0xed>
   62ba3:	c7 83 b0 00 00 00 00 	movl   $0x0,0xb0(%rbx)
   62baa:	00 00 00 
   62bad:	be 98 07 00 00       	mov    $0x798,%esi
   62bb2:	eb 5b                	jmp    62c0f <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x14f>
   62bb4:	48 8b 5f 08          	mov    0x8(%rdi),%rbx
   62bb8:	48 8b 47 10          	mov    0x10(%rdi),%rax
   62bbc:	48 85 c0             	test   %rax,%rax
   62bbf:	74 41                	je     62c02 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x142>
   62bc1:	bd 01 00 00 00       	mov    $0x1,%ebp
   62bc6:	48 29 c5             	sub    %rax,%rbp
   62bc9:	49 c7 c6 e8 ff ff ff 	mov    $0xffffffffffffffe8,%r14
   62bd0:	45 31 ff             	xor    %r15d,%r15d
   62bd3:	eb 1c                	jmp    62bf1 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x131>
   62bd5:	66 66 2e 0f 1f 84 00 	data16 cs nopw 0x0(%rax,%rax,1)
   62bdc:	00 00 00 00 
   62be0:	49 83 c6 e8          	add    $0xffffffffffffffe8,%r14
   62be4:	48 ff c5             	inc    %rbp
   62be7:	49 83 c7 18          	add    $0x18,%r15
   62beb:	48 83 fd 01          	cmp    $0x1,%rbp
   62bef:	74 11                	je     62c02 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x142>
   62bf1:	4e 39 2c 3b          	cmp    %r13,(%rbx,%r15,1)
   62bf5:	74 e9                	je     62be0 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x120>
   62bf7:	4a 8d 3c 3b          	lea    (%rbx,%r15,1),%rdi
   62bfb:	e8 c0 fe ff ff       	call   62ac0 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE>
   62c00:	eb de                	jmp    62be0 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x120>
   62c02:	4d 85 e4             	test   %r12,%r12
   62c05:	74 21                	je     62c28 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x168>
   62c07:	49 c1 e4 03          	shl    $0x3,%r12
   62c0b:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
   62c0f:	48 89 df             	mov    %rbx,%rdi
   62c12:	31 d2                	xor    %edx,%edx
   62c14:	48 83 c4 18          	add    $0x18,%rsp
   62c18:	5b                   	pop    %rbx
   62c19:	41 5c                	pop    %r12
   62c1b:	41 5d                	pop    %r13
   62c1d:	41 5e                	pop    %r14
   62c1f:	41 5f                	pop    %r15
   62c21:	5d                   	pop    %rbp
   62c22:	ff 25 a0 4d 05 00    	jmp    *0x54da0(%rip)        # b79c8 <_DYNAMIC+0x248>
   62c28:	48 83 c4 18          	add    $0x18,%rsp
   62c2c:	5b                   	pop    %rbx
   62c2d:	41 5c                	pop    %r12
   62c2f:	41 5d                	pop    %r13
   62c31:	41 5e                	pop    %r14
   62c33:	41 5f                	pop    %r15
   62c35:	5d                   	pop    %rbp
   62c36:	c3                   	ret
   62c37:	4c 89 7c 24 10       	mov    %r15,0x10(%rsp)
   62c3c:	48 8d 0d 95 f6 04 00 	lea    0x4f695(%rip),%rcx        # b22d8 <anon.eb89d4395b0ead844ef0b45b8b54da85.231.llvm.3643936799275306673>
   62c43:	4c 89 ff             	mov    %r15,%rdi
   62c46:	4c 89 f6             	mov    %r14,%rsi
   62c49:	4c 89 f2             	mov    %r14,%rdx
   62c4c:	ff 15 2e 4e 05 00    	call   *0x54e2e(%rip)        # b7a80 <_DYNAMIC+0x300>
   62c52:	eb 12                	jmp    62c66 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x1a6>
   62c54:	48 8d 0d 1d fa 04 00 	lea    0x4fa1d(%rip),%rcx        # b2678 <anon.eb89d4395b0ead844ef0b45b8b54da85.409.llvm.3643936799275306673>
   62c5b:	31 ff                	xor    %edi,%edi
   62c5d:	4c 89 f6             	mov    %r14,%rsi
   62c60:	ff 15 1a 4e 05 00    	call   *0x54e1a(%rip)        # b7a80 <_DYNAMIC+0x300>
   62c66:	0f 0b                	ud2
   62c68:	49 89 c6             	mov    %rax,%r14
   62c6b:	4c 89 7c 24 10       	mov    %r15,0x10(%rsp)
   62c70:	eb 64                	jmp    62cd6 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x216>
   62c72:	48 89 04 24          	mov    %rax,(%rsp)
   62c76:	48 85 ed             	test   %rbp,%rbp
   62c79:	75 21                	jne    62c9c <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x1dc>
   62c7b:	4d 85 e4             	test   %r12,%r12
   62c7e:	74 13                	je     62c93 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x1d3>
   62c80:	49 c1 e4 03          	shl    $0x3,%r12
   62c84:	4b 8d 34 64          	lea    (%r12,%r12,2),%rsi
   62c88:	48 89 df             	mov    %rbx,%rdi
   62c8b:	31 d2                	xor    %edx,%edx
   62c8d:	ff 15 35 4d 05 00    	call   *0x54d35(%rip)        # b79c8 <_DYNAMIC+0x248>
   62c93:	48 8b 3c 24          	mov    (%rsp),%rdi
   62c97:	e8 f4 c5 04 00       	call   af290 <_Unwind_Resume@plt>
   62c9c:	49 89 df             	mov    %rbx,%r15
   62c9f:	4d 29 f7             	sub    %r14,%r15
   62ca2:	48 f7 dd             	neg    %rbp
   62ca5:	eb 12                	jmp    62cb9 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x1f9>
   62ca7:	66 0f 1f 84 00 00 00 	nopw   0x0(%rax,%rax,1)
   62cae:	00 00 
   62cb0:	49 83 c7 18          	add    $0x18,%r15
   62cb4:	48 ff cd             	dec    %rbp
   62cb7:	74 c2                	je     62c7b <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x1bb>
   62cb9:	4d 39 2f             	cmp    %r13,(%r15)
   62cbc:	74 f2                	je     62cb0 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x1f0>
   62cbe:	4c 89 ff             	mov    %r15,%rdi
   62cc1:	e8 fa fd ff ff       	call   62ac0 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE>
   62cc6:	eb e8                	jmp    62cb0 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x1f0>
   62cc8:	ff 15 1a 4e 05 00    	call   *0x54e1a(%rip)        # b7ae8 <_DYNAMIC+0x368>
   62cce:	49 89 c6             	mov    %rax,%r14
   62cd1:	eb 0e                	jmp    62ce1 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x221>
   62cd3:	49 89 c6             	mov    %rax,%r14
   62cd6:	48 8d 7c 24 08       	lea    0x8(%rsp),%rdi
   62cdb:	ff 15 ef 53 05 00    	call   *0x553ef(%rip)        # b80d0 <_DYNAMIC+0x950>
   62ce1:	48 8b 33             	mov    (%rbx),%rsi
   62ce4:	48 85 f6             	test   %rsi,%rsi
   62ce7:	74 0c                	je     62cf5 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x235>
   62ce9:	48 8b 7b 08          	mov    0x8(%rbx),%rdi
   62ced:	31 d2                	xor    %edx,%edx
   62cef:	ff 15 d3 4c 05 00    	call   *0x54cd3(%rip)        # b79c8 <_DYNAMIC+0x248>
   62cf5:	83 bb b0 00 00 00 00 	cmpl   $0x0,0xb0(%rbx)
   62cfc:	74 0a                	je     62d08 <_ZN4core3ptr100drop_in_place$LT$storage_writer_abi..snapshot_root..SnapshotRoot$LT$storage_writer_abi..Sink$GT$$GT$17h4e3990094412143dE+0x248>
   62cfe:	c7 83 b0 00 00 00 00 	movl   $0x0,0xb0(%rbx)
   62d05:	00 00 00 
   62d08:	be 98 07 00 00       	mov    $0x798,%esi
   62d0d:	48 89 df             	mov    %rbx,%rdi
   62d10:	31 d2                	xor    %edx,%edx
   62d12:	ff 15 b0 4c 05 00    	call   *0x54cb0(%rip)        # b79c8 <_DYNAMIC+0x248>
   62d18:	4c 89 f7             	mov    %r14,%rdi
   62d1b:	e8 70 c5 04 00       	call   af290 <_Unwind_Resume@plt>
   62d20:	ff 15 c2 4d 05 00    	call   *0x54dc2(%rip)        # b7ae8 <_DYNAMIC+0x368>
