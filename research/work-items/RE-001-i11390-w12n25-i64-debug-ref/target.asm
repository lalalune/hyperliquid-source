
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000025ead20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x375d710>:
 25ead20:	48 83 ec 18          	sub    $0x18,%rsp
 25ead24:	48 8b 07             	mov    (%rdi),%rax
 25ead27:	48 8b 00             	mov    (%rax),%rax
 25ead2a:	48 89 04 24          	mov    %rax,(%rsp)
 25ead2e:	8b 4e 10             	mov    0x10(%rsi),%ecx
 25ead31:	f7 c1 00 00 00 02    	test   $0x2000000,%ecx
 25ead37:	75 16                	jne    25ead4f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x375d6e1>
 25ead39:	f7 c1 00 00 00 04    	test   $0x4000000,%ecx
 25ead3f:	75 3b                	jne    25ead7c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x375d6b4>
 25ead41:	48 89 e7             	mov    %rsp,%rdi
 25ead44:	ff 15 7e 5e ef 03    	call   *0x3ef5e7e(%rip)        # 64e0bc8 <__register_atfork@plt+0xef038>
 25ead4a:	48 83 c4 18          	add    $0x18,%rsp
 25ead4e:	c3                   	ret
 25ead4f:	45 31 c9             	xor    %r9d,%r9d
 25ead52:	48 8d 0d e7 af e6 fd 	lea    -0x2195019(%rip),%rcx        # 455d40 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f26f0>
 25ead59:	0f 1f 80 00 00 00 00 	nopl   0x0(%rax)
 25ead60:	89 c2                	mov    %eax,%edx
 25ead62:	83 e2 0f             	and    $0xf,%edx
 25ead65:	48 c1 e8 04          	shr    $0x4,%rax
 25ead69:	0f b6 14 0a          	movzbl (%rdx,%rcx,1),%edx
 25ead6d:	42 88 54 0c 17       	mov    %dl,0x17(%rsp,%r9,1)
 25ead72:	49 ff c9             	dec    %r9
 25ead75:	48 85 c0             	test   %rax,%rax
 25ead78:	75 e6                	jne    25ead60 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x375d6d0>
 25ead7a:	eb 2e                	jmp    25eadaa <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x375d686>
 25ead7c:	45 31 c9             	xor    %r9d,%r9d
 25ead7f:	48 8d 0d da 5d e6 fd 	lea    -0x219a226(%rip),%rcx        # 450b60 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f78d0>
 25ead86:	66 2e 0f 1f 84 00 00 	cs nopw 0x0(%rax,%rax,1)
 25ead8d:	00 00 00
 25ead90:	89 c2                	mov    %eax,%edx
 25ead92:	83 e2 0f             	and    $0xf,%edx
 25ead95:	48 c1 e8 04          	shr    $0x4,%rax
 25ead99:	0f b6 14 0a          	movzbl (%rdx,%rcx,1),%edx
 25ead9d:	42 88 54 0c 17       	mov    %dl,0x17(%rsp,%r9,1)
 25eada2:	49 ff c9             	dec    %r9
 25eada5:	48 85 c0             	test   %rax,%rax
 25eada8:	75 e6                	jne    25ead90 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x375d6a0>
 25eadaa:	4e 8d 04 0c          	lea    (%rsp,%r9,1),%r8
 25eadae:	49 83 c0 18          	add    $0x18,%r8
 25eadb2:	49 f7 d9             	neg    %r9
 25eadb5:	48 8d 15 11 e3 e8 fd 	lea    -0x2171cef(%rip),%rdx        # 4790cd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58cf363>
 25eadbc:	b9 02 00 00 00       	mov    $0x2,%ecx
 25eadc1:	48 89 f7             	mov    %rsi,%rdi
 25eadc4:	be 01 00 00 00       	mov    $0x1,%esi
 25eadc9:	ff 15 31 4c ef 03    	call   *0x3ef4c31(%rip)        # 64dfa00 <__register_atfork@plt+0xede70>
 25eadcf:	48 83 c4 18          	add    $0x18,%rsp
 25eadd3:	c3                   	ret
