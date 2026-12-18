
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002bc2ae0 <std::ctype<char>::do_widen(char) const@@Base-0x3185950>:
 2bc2ae0:	e8 1b de ff ff       	call   2bc0900 <std::ctype<char>::do_widen(char) const@@Base-0x3187b30>
 2bc2ae5:	4c 39 64 24 10       	cmp    %r12,0x10(%rsp)
 2bc2aea:	0f 85 a7 00 00 00    	jne    2bc2b97 <std::ctype<char>::do_widen(char) const@@Base-0x3185899>
 2bc2af0:	48 83 7c 24 60 00    	cmpq   $0x0,0x60(%rsp)
 2bc2af6:	74 25                	je     2bc2b1d <std::ctype<char>::do_widen(char) const@@Base-0x3185913>
 2bc2af8:	48 8d 15 84 98 a4 fd 	lea    -0x25b677c(%rip),%rdx        # 60c383 <std::ctype<char>::do_widen(char) const@@Base-0x573c0ad>
 2bc2aff:	48 8d 7c 24 10       	lea    0x10(%rsp),%rdi
 2bc2b04:	48 8d 74 24 08       	lea    0x8(%rsp),%rsi
 2bc2b09:	b9 1e 00 00 00       	mov    $0x1e,%ecx
 2bc2b0e:	4d 89 f0             	mov    %r14,%r8
 2bc2b11:	e8 2a 1b 63 ff       	call   21f4640 <std::ctype<char>::do_widen(char) const@@Base-0x3b53df0>
 2bc2b16:	4c 39 64 24 10       	cmp    %r12,0x10(%rsp)
 2bc2b1b:	75 7a                	jne    2bc2b97 <std::ctype<char>::do_widen(char) const@@Base-0x3185899>
 2bc2b1d:	4d 8d 7c 24 fd       	lea    -0x3(%r12),%r15
 2bc2b22:	4c 89 7c 24 10       	mov    %r15,0x10(%rsp)
 2bc2b27:	48 8d 7c 24 10       	lea    0x10(%rsp),%rdi
 2bc2b2c:	e8 7f 1a af ff       	call   26b45b0 <std::ctype<char>::do_widen(char) const@@Base-0x3693e80>
 2bc2b31:	4c 39 7c 24 58       	cmp    %r15,0x58(%rsp)
 2bc2b36:	74 29                	je     2bc2b61 <std::ctype<char>::do_widen(char) const@@Base-0x31858cf>
 2bc2b38:	4d 8d 86 90 00 00 00 	lea    0x90(%r14),%r8
 2bc2b3f:	48 8d 15 5b 98 a4 fd 	lea    -0x25b67a5(%rip),%rdx        # 60c3a1 <std::ctype<char>::do_widen(char) const@@Base-0x573c08f>
 2bc2b46:	48 8d 7c 24 10       	lea    0x10(%rsp),%rdi
 2bc2b4b:	48 8d 74 24 08       	lea    0x8(%rsp),%rsi
 2bc2b50:	b9 02 00 00 00       	mov    $0x2,%ecx
 2bc2b55:	e8 d6 31 63 ff       	call   21f5d30 <std::ctype<char>::do_widen(char) const@@Base-0x3b52700>
 2bc2b5a:	4c 39 64 24 10       	cmp    %r12,0x10(%rsp)
 2bc2b5f:	75 36                	jne    2bc2b97 <std::ctype<char>::do_widen(char) const@@Base-0x3185899>
 2bc2b61:	48 83 7c 24 50 00    	cmpq   $0x0,0x50(%rsp)
 2bc2b67:	74 29                	je     2bc2b92 <std::ctype<char>::do_widen(char) const@@Base-0x318589e>
 2bc2b69:	49 83 c6 48          	add    $0x48,%r14
 2bc2b6d:	48 8d 15 2f 98 a4 fd 	lea    -0x25b67d1(%rip),%rdx        # 60c3a3 <std::ctype<char>::do_widen(char) const@@Base-0x573c08d>
 2bc2b74:	48 8d 7c 24 10       	lea    0x10(%rsp),%rdi
 2bc2b79:	48 8d 74 24 08       	lea    0x8(%rsp),%rsi
 2bc2b7e:	b9 02 00 00 00       	mov    $0x2,%ecx
 2bc2b83:	4d 89 f0             	mov    %r14,%r8
 2bc2b86:	e8 35 33 63 ff       	call   21f5ec0 <std::ctype<char>::do_widen(char) const@@Base-0x3b52570>
 2bc2b8b:	4c 39 64 24 10       	cmp    %r12,0x10(%rsp)
 2bc2b90:	75 05                	jne    2bc2b97 <std::ctype<char>::do_widen(char) const@@Base-0x3185899>
 2bc2b92:	4c 89 23             	mov    %r12,(%rbx)
 2bc2b95:	eb 11                	jmp    2bc2ba8 <std::ctype<char>::do_widen(char) const@@Base-0x3185888>
 2bc2b97:	48 8b 44 24 20       	mov    0x20(%rsp),%rax
 2bc2b9c:	48 89 43 10          	mov    %rax,0x10(%rbx)
 2bc2ba0:	0f 10 44 24 10       	movups 0x10(%rsp),%xmm0
 2bc2ba5:	0f 11 03             	movups %xmm0,(%rbx)
 2bc2ba8:	48 89 d8             	mov    %rbx,%rax
 2bc2bab:	48 83 c4 68          	add    $0x68,%rsp
 2bc2baf:	5b                   	pop    %rbx
 2bc2bb0:	41 5c                	pop    %r12
 2bc2bb2:	41 5d                	pop    %r13
 2bc2bb4:	41 5e                	pop    %r14
 2bc2bb6:	41 5f                	pop    %r15
 2bc2bb8:	5d                   	pop    %rbp
 2bc2bb9:	c3                   	ret
 2bc2bba:	4c 89 6c 24 10       	mov    %r13,0x10(%rsp)
 2bc2bbf:	48                   	rex.W

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000044f7310 <std::ctype<char>::do_widen(char) const@@Base-0x1851120>:
 44f7310:	04 65                	add    $0x65,%al
 44f7312:	c7 04 02 73 74 61 74 	movl   $0x74617473,(%rdx,%rax,1)
 44f7319:	48 83 c0 05          	add    $0x5,%rax
 44f731d:	49 89 47 10          	mov    %rax,0x10(%r15)
 44f7321:	48 89 e7             	mov    %rsp,%rdi
 44f7324:	4c 89 fa             	mov    %r15,%rdx
 44f7327:	e8 94 68 fa ff       	call   449dbc0 <std::ctype<char>::do_widen(char) const@@Base-0x18aa870>
 44f732c:	4c 39 24 24          	cmp    %r12,(%rsp)
 44f7330:	0f 85 8c 00 00 00    	jne    44f73c2 <std::ctype<char>::do_widen(char) const@@Base-0x185106e>
 44f7336:	48 85 ed             	test   %rbp,%rbp
 44f7339:	74 22                	je     44f735d <std::ctype<char>::do_widen(char) const@@Base-0x18510d3>
 44f733b:	48 8d 15 22 94 2d fc 	lea    -0x3d26bde(%rip),%rdx        # 7d0764 <std::ctype<char>::do_widen(char) const@@Base-0x5577ccc>
 44f7342:	48 89 e7             	mov    %rsp,%rdi
 44f7345:	48 8d 74 24 20       	lea    0x20(%rsp),%rsi
 44f734a:	b9 1e 00 00 00       	mov    $0x1e,%ecx
 44f734f:	4d 89 f0             	mov    %r14,%r8
 44f7352:	e8 d9 12 c3 ff       	call   4128630 <std::ctype<char>::do_widen(char) const@@Base-0x1c1fe00>
 44f7357:	4c 39 24 24          	cmp    %r12,(%rsp)
 44f735b:	75 65                	jne    44f73c2 <std::ctype<char>::do_widen(char) const@@Base-0x185106e>
 44f735d:	49 8d 44 24 fd       	lea    -0x3(%r12),%rax
 44f7362:	48 39 44 24 30       	cmp    %rax,0x30(%rsp)
 44f7367:	74 26                	je     44f738f <std::ctype<char>::do_widen(char) const@@Base-0x18510a1>
 44f7369:	4d 8d 86 90 00 00 00 	lea    0x90(%r14),%r8
 44f7370:	48 8d 15 0b 94 2d fc 	lea    -0x3d26bf5(%rip),%rdx        # 7d0782 <std::ctype<char>::do_widen(char) const@@Base-0x5577cae>
 44f7377:	48 89 e7             	mov    %rsp,%rdi
 44f737a:	48 8d 74 24 20       	lea    0x20(%rsp),%rsi
 44f737f:	b9 02 00 00 00       	mov    $0x2,%ecx
 44f7384:	e8 27 04 c3 ff       	call   41277b0 <std::ctype<char>::do_widen(char) const@@Base-0x1c20c80>
 44f7389:	4c 39 24 24          	cmp    %r12,(%rsp)
 44f738d:	75 33                	jne    44f73c2 <std::ctype<char>::do_widen(char) const@@Base-0x185106e>
 44f738f:	48 83 7c 24 28 00    	cmpq   $0x0,0x28(%rsp)
 44f7395:	74 26                	je     44f73bd <std::ctype<char>::do_widen(char) const@@Base-0x1851073>
 44f7397:	49 83 c6 48          	add    $0x48,%r14
 44f739b:	48 8d 15 e2 93 2d fc 	lea    -0x3d26c1e(%rip),%rdx        # 7d0784 <std::ctype<char>::do_widen(char) const@@Base-0x5577cac>
 44f73a2:	48 89 e7             	mov    %rsp,%rdi
 44f73a5:	48 8d 74 24 20       	lea    0x20(%rsp),%rsi
 44f73aa:	b9 02 00 00 00       	mov    $0x2,%ecx
 44f73af:	4d 89 f0             	mov    %r14,%r8
 44f73b2:	e8 59 1c c3 ff       	call   4129010 <std::ctype<char>::do_widen(char) const@@Base-0x1c1f420>
 44f73b7:	4c 39 24 24          	cmp    %r12,(%rsp)
 44f73bb:	75 05                	jne    44f73c2 <std::ctype<char>::do_widen(char) const@@Base-0x185106e>
 44f73bd:	4c 89 23             	mov    %r12,(%rbx)
 44f73c0:	eb 10                	jmp    44f73d2 <std::ctype<char>::do_widen(char) const@@Base-0x185105e>
 44f73c2:	48 8b 44 24 10       	mov    0x10(%rsp),%rax
 44f73c7:	48 89 43 10          	mov    %rax,0x10(%rbx)
 44f73cb:	0f 10 04 24          	movups (%rsp),%xmm0
 44f73cf:	0f 11 03             	movups %xmm0,(%rbx)
 44f73d2:	48 83 c4 38          	add    $0x38,%rsp
 44f73d6:	5b                   	pop    %rbx
 44f73d7:	41 5c                	pop    %r12
 44f73d9:	41 5d                	pop    %r13
 44f73db:	41 5e                	pop    %r14
 44f73dd:	41 5f                	pop    %r15
 44f73df:	5d                   	pop    %rbp
 44f73e0:	c3                   	ret
 44f73e1:	4c 89 2c 24          	mov    %r13,(%rsp)
 44f73e5:	48 89 44 24 08       	mov    %rax,0x8(%rsp)
 44f73ea:	48 89 54 24 10       	mov    %rdx,0x10(%rsp)
 44f73ef:	48                   	rex.W

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000549db40 <std::ctype<char>::do_widen(char) const@@Base-0x8aa8f0>:
 549db40:	e8 0b de ff ff       	call   549b950 <std::ctype<char>::do_widen(char) const@@Base-0x8acae0>
 549db45:	4c 39 64 24 10       	cmp    %r12,0x10(%rsp)
 549db4a:	0f 85 a7 00 00 00    	jne    549dbf7 <std::ctype<char>::do_widen(char) const@@Base-0x8aa839>
 549db50:	48 83 7c 24 60 00    	cmpq   $0x0,0x60(%rsp)
 549db56:	74 25                	je     549db7d <std::ctype<char>::do_widen(char) const@@Base-0x8aa8b3>
 549db58:	48 8d 15 f7 b2 48 fb 	lea    -0x4b74d09(%rip),%rdx        # 928e56 <std::ctype<char>::do_widen(char) const@@Base-0x541f5da>
 549db5f:	48 8d 7c 24 10       	lea    0x10(%rsp),%rdi
 549db64:	48 8d 74 24 08       	lea    0x8(%rsp),%rsi
 549db69:	b9 1e 00 00 00       	mov    $0x1e,%ecx
 549db6e:	4d 89 f0             	mov    %r14,%r8
 549db71:	e8 7a 2b dd ff       	call   52706f0 <std::ctype<char>::do_widen(char) const@@Base-0xad7d40>
 549db76:	4c 39 64 24 10       	cmp    %r12,0x10(%rsp)
 549db7b:	75 7a                	jne    549dbf7 <std::ctype<char>::do_widen(char) const@@Base-0x8aa839>
 549db7d:	4d 8d 7c 24 fd       	lea    -0x3(%r12),%r15
 549db82:	4c 89 7c 24 10       	mov    %r15,0x10(%rsp)
 549db87:	48 8d 7c 24 10       	lea    0x10(%rsp),%rdi
 549db8c:	e8 7f 42 9b ff       	call   4e51e10 <std::ctype<char>::do_widen(char) const@@Base-0xef6620>
 549db91:	4c 39 7c 24 58       	cmp    %r15,0x58(%rsp)
 549db96:	74 29                	je     549dbc1 <std::ctype<char>::do_widen(char) const@@Base-0x8aa86f>
 549db98:	4d 8d 86 90 00 00 00 	lea    0x90(%r14),%r8
 549db9f:	48 8d 15 ce b2 48 fb 	lea    -0x4b74d32(%rip),%rdx        # 928e74 <std::ctype<char>::do_widen(char) const@@Base-0x541f5bc>
 549dba6:	48 8d 7c 24 10       	lea    0x10(%rsp),%rdi
 549dbab:	48 8d 74 24 08       	lea    0x8(%rsp),%rsi
 549dbb0:	b9 02 00 00 00       	mov    $0x2,%ecx
 549dbb5:	e8 86 0d dd ff       	call   526e940 <std::ctype<char>::do_widen(char) const@@Base-0xad9af0>
 549dbba:	4c 39 64 24 10       	cmp    %r12,0x10(%rsp)
 549dbbf:	75                   	.byte 0x75
