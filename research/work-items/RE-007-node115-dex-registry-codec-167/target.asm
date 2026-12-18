
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000021f5d30 <std::ctype<char>::do_widen(char) const@@Base-0x3b52700>:
 21f5d30:	41 57                	push   %r15
 21f5d32:	41 56                	push   %r14
 21f5d34:	41 54                	push   %r12
 21f5d36:	53                   	push   %rbx
 21f5d37:	50                   	push   %rax
 21f5d38:	4d 89 c7             	mov    %r8,%r15
 21f5d3b:	48 89 fb             	mov    %rdi,%rbx
 21f5d3e:	49 bc 01 00 00 00 00 00 00 80 	movabs $0x8000000000000001,%r12
 21f5d48:	4c 8b 36             	mov    (%rsi),%r14
 21f5d4b:	41 80 7e 1b 00       	cmpb   $0x0,0x1b(%r14)
 21f5d50:	74 14                	je     21f5d66 <std::ctype<char>::do_widen(char) const@@Base-0x3b526ca>
 21f5d52:	4c 89 f7             	mov    %r14,%rdi
 21f5d55:	48 89 d6             	mov    %rdx,%rsi
 21f5d58:	48 89 ca             	mov    %rcx,%rdx
 21f5d5b:	e8 90 2e 3f 00       	call   25e8bf0 <std::ctype<char>::do_widen(char) const@@Base-0x375f840>
 21f5d60:	48 83 f8 02          	cmp    $0x2,%rax
 21f5d64:	75 36                	jne    21f5d9c <std::ctype<char>::do_widen(char) const@@Base-0x3b52694>
 21f5d66:	4d 39 27             	cmp    %r12,(%r15)
 21f5d69:	75 21                	jne    21f5d8c <std::ctype<char>::do_widen(char) const@@Base-0x3b526a4>
 21f5d6b:	49 8b 76 10          	mov    0x10(%r14),%rsi
 21f5d6f:	49 39 36             	cmp    %rsi,(%r14)
 21f5d72:	74 45                	je     21f5db9 <std::ctype<char>::do_widen(char) const@@Base-0x3b52677>
 21f5d74:	49 8b 46 08          	mov    0x8(%r14),%rax
 21f5d78:	c6 04 30 c0          	movb   $0xc0,(%rax,%rsi,1)
 21f5d7c:	48 ff c6             	inc    %rsi
 21f5d7f:	49 89 76 10          	mov    %rsi,0x10(%r14)
 21f5d83:	49 83 c4 03          	add    $0x3,%r12
 21f5d87:	4c 89 23             	mov    %r12,(%rbx)
 21f5d8a:	eb 1e                	jmp    21f5daa <std::ctype<char>::do_widen(char) const@@Base-0x3b52686>
 21f5d8c:	48 89 df             	mov    %rbx,%rdi
 21f5d8f:	4c 89 fe             	mov    %r15,%rsi
 21f5d92:	4c 89 f2             	mov    %r14,%rdx
 21f5d95:	e8 06 da 9c 00       	call   2bc37a0 <std::ctype<char>::do_widen(char) const@@Base-0x3184c90>
 21f5d9a:	eb 0e                	jmp    21f5daa <std::ctype<char>::do_widen(char) const@@Base-0x3b52686>
 21f5d9c:	49 ff cc             	dec    %r12
 21f5d9f:	4c 89 23             	mov    %r12,(%rbx)
 21f5da2:	48 89 43 08          	mov    %rax,0x8(%rbx)
 21f5da6:	48 89 53 10          	mov    %rdx,0x10(%rbx)
 21f5daa:	48 89 d8             	mov    %rbx,%rax
 21f5dad:	48 83 c4 08          	add    $0x8,%rsp
 21f5db1:	5b                   	pop    %rbx
 21f5db2:	41 5c                	pop    %r12
 21f5db4:	41 5e                	pop    %r14
 21f5db6:	41 5f                	pop    %r15
 21f5db8:	c3                   	ret
 21f5db9:	ba 01 00 00 00       	mov    $0x1,%edx
 21f5dbe:	b9 01 00 00 00       	mov    $0x1,%ecx
 21f5dc3:	41 b8 01 00 00 00    	mov    $0x1,%r8d
 21f5dc9:	4c 89 f7             	mov    %r14,%rdi
 21f5dcc:	e8 7f 82 12 00       	call   231e050 <std::ctype<char>::do_widen(char) const@@Base-0x3a2a3e0>
 21f5dd1:	49 8b 76 10          	mov    0x10(%r14),%rsi
 21f5dd5:	eb 9d                	jmp    21f5d74 <std::ctype<char>::do_widen(char) const@@Base-0x3b526bc>

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000041277b0 <std::ctype<char>::do_widen(char) const@@Base-0x1c20c80>:
 41277b0:	41 57                	push   %r15
 41277b2:	41 56                	push   %r14
 41277b4:	41 54                	push   %r12
 41277b6:	53                   	push   %rbx
 41277b7:	50                   	push   %rax
 41277b8:	4d 89 c7             	mov    %r8,%r15
 41277bb:	48 89 fb             	mov    %rdi,%rbx
 41277be:	49 bc 01 00 00 00 00 00 00 80 	movabs $0x8000000000000001,%r12
 41277c8:	4c 8b 36             	mov    (%rsi),%r14
 41277cb:	41 80 7e 1b 00       	cmpb   $0x0,0x1b(%r14)
 41277d0:	74 14                	je     41277e6 <std::ctype<char>::do_widen(char) const@@Base-0x1c20c4a>
 41277d2:	4c 89 f7             	mov    %r14,%rdi
 41277d5:	48 89 d6             	mov    %rdx,%rsi
 41277d8:	48 89 ca             	mov    %rcx,%rdx
 41277db:	e8 30 ee 09 00       	call   41c6610 <std::ctype<char>::do_widen(char) const@@Base-0x1b81e20>
 41277e0:	48 83 f8 02          	cmp    $0x2,%rax
 41277e4:	75 36                	jne    412781c <std::ctype<char>::do_widen(char) const@@Base-0x1c20c14>
 41277e6:	4d 39 27             	cmp    %r12,(%r15)
 41277e9:	75 21                	jne    412780c <std::ctype<char>::do_widen(char) const@@Base-0x1c20c24>
 41277eb:	49 8b 76 10          	mov    0x10(%r14),%rsi
 41277ef:	49 39 36             	cmp    %rsi,(%r14)
 41277f2:	74 45                	je     4127839 <std::ctype<char>::do_widen(char) const@@Base-0x1c20bf7>
 41277f4:	49 8b 46 08          	mov    0x8(%r14),%rax
 41277f8:	c6 04 30 c0          	movb   $0xc0,(%rax,%rsi,1)
 41277fc:	48 ff c6             	inc    %rsi
 41277ff:	49 89 76 10          	mov    %rsi,0x10(%r14)
 4127803:	49 83 c4 03          	add    $0x3,%r12
 4127807:	4c 89 23             	mov    %r12,(%rbx)
 412780a:	eb 1e                	jmp    412782a <std::ctype<char>::do_widen(char) const@@Base-0x1c20c06>
 412780c:	48 89 df             	mov    %rbx,%rdi
 412780f:	4c 89 fe             	mov    %r15,%rsi
 4127812:	4c 89 f2             	mov    %r14,%rdx
 4127815:	e8 b6 85 37 00       	call   449fdd0 <std::ctype<char>::do_widen(char) const@@Base-0x18a8660>
 412781a:	eb 0e                	jmp    412782a <std::ctype<char>::do_widen(char) const@@Base-0x1c20c06>
 412781c:	49 ff cc             	dec    %r12
 412781f:	4c 89 23             	mov    %r12,(%rbx)
 4127822:	48 89 43 08          	mov    %rax,0x8(%rbx)
 4127826:	48 89 53 10          	mov    %rdx,0x10(%rbx)
 412782a:	48 89 d8             	mov    %rbx,%rax
 412782d:	48 83 c4 08          	add    $0x8,%rsp
 4127831:	5b                   	pop    %rbx
 4127832:	41 5c                	pop    %r12
 4127834:	41 5e                	pop    %r14
 4127836:	41 5f                	pop    %r15
 4127838:	c3                   	ret
 4127839:	ba 01 00 00 00       	mov    $0x1,%edx
 412783e:	b9 01 00 00 00       	mov    $0x1,%ecx
 4127843:	41 b8 01 00 00 00    	mov    $0x1,%r8d
 4127849:	4c 89 f7             	mov    %r14,%rdi
 412784c:	e8 bf 60 29 00       	call   43bd910 <std::ctype<char>::do_widen(char) const@@Base-0x198ab20>
 4127851:	49 8b 76 10          	mov    0x10(%r14),%rsi
 4127855:	eb 9d                	jmp    41277f4 <std::ctype<char>::do_widen(char) const@@Base-0x1c20c3c>

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000526e940 <std::ctype<char>::do_widen(char) const@@Base-0xad9af0>:
 526e940:	41 57                	push   %r15
 526e942:	41 56                	push   %r14
 526e944:	41 54                	push   %r12
 526e946:	53                   	push   %rbx
 526e947:	50                   	push   %rax
 526e948:	4d 89 c7             	mov    %r8,%r15
 526e94b:	48 89 fb             	mov    %rdi,%rbx
 526e94e:	49 bc 01 00 00 00 00 00 00 80 	movabs $0x8000000000000001,%r12
 526e958:	4c 8b 36             	mov    (%rsi),%r14
 526e95b:	41 80 7e 1b 00       	cmpb   $0x0,0x1b(%r14)
 526e960:	74 14                	je     526e976 <std::ctype<char>::do_widen(char) const@@Base-0xad9aba>
 526e962:	4c 89 f7             	mov    %r14,%rdi
 526e965:	48 89 d6             	mov    %rdx,%rsi
 526e968:	48 89 ca             	mov    %rcx,%rdx
 526e96b:	e8 60 0c 56 00       	call   57cf5d0 <std::ctype<char>::do_widen(char) const@@Base-0x578e60>
 526e970:	48 83 f8 02          	cmp    $0x2,%rax
 526e974:	75 36                	jne    526e9ac <std::ctype<char>::do_widen(char) const@@Base-0xad9a84>
 526e976:	4d 39 27             	cmp    %r12,(%r15)
 526e979:	75 21                	jne    526e99c <std::ctype<char>::do_widen(char) const@@Base-0xad9a94>
 526e97b:	49 8b 76 10          	mov    0x10(%r14),%rsi
 526e97f:	49 39 36             	cmp    %rsi,(%r14)
 526e982:	74 45                	je     526e9c9 <std::ctype<char>::do_widen(char) const@@Base-0xad9a67>
 526e984:	49 8b 46 08          	mov    0x8(%r14),%rax
 526e988:	c6 04 30 c0          	movb   $0xc0,(%rax,%rsi,1)
 526e98c:	48 ff c6             	inc    %rsi
 526e98f:	49 89 76 10          	mov    %rsi,0x10(%r14)
 526e993:	49 83 c4 03          	add    $0x3,%r12
 526e997:	4c 89 23             	mov    %r12,(%rbx)
 526e99a:	eb 1e                	jmp    526e9ba <std::ctype<char>::do_widen(char) const@@Base-0xad9a76>
 526e99c:	48 89 df             	mov    %rbx,%rdi
 526e99f:	4c 89 fe             	mov    %r15,%rsi
 526e9a2:	4c 89 f2             	mov    %r14,%rdx
 526e9a5:	e8 c6 fe 22 00       	call   549e870 <std::ctype<char>::do_widen(char) const@@Base-0x8a9bc0>
 526e9aa:	eb 0e                	jmp    526e9ba <std::ctype<char>::do_widen(char) const@@Base-0xad9a76>
 526e9ac:	49 ff cc             	dec    %r12
 526e9af:	4c 89 23             	mov    %r12,(%rbx)
 526e9b2:	48 89 43 08          	mov    %rax,0x8(%rbx)
 526e9b6:	48 89 53 10          	mov    %rdx,0x10(%rbx)
 526e9ba:	48 89 d8             	mov    %rbx,%rax
 526e9bd:	48 83 c4 08          	add    $0x8,%rsp
 526e9c1:	5b                   	pop    %rbx
 526e9c2:	41 5c                	pop    %r12
 526e9c4:	41 5e                	pop    %r14
 526e9c6:	41 5f                	pop    %r15
 526e9c8:	c3                   	ret
 526e9c9:	ba 01 00 00 00       	mov    $0x1,%edx
 526e9ce:	b9 01 00 00 00       	mov    $0x1,%ecx
 526e9d3:	41 b8 01 00 00 00    	mov    $0x1,%r8d
 526e9d9:	4c 89 f7             	mov    %r14,%rdi
 526e9dc:	e8 2f 50 6f 00       	call   5963a10 <std::ctype<char>::do_widen(char) const@@Base-0x3e4a20>
 526e9e1:	49 8b 76 10          	mov    0x10(%r14),%rsi
 526e9e5:	eb 9d                	jmp    526e984 <std::ctype<char>::do_widen(char) const@@Base-0xad9aac>
