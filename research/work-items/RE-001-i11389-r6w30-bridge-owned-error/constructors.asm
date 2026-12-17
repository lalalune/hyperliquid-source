
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000018be120 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x448a310>:
 18be120:	41 57                	push   %r15
 18be122:	41 56                	push   %r14
 18be124:	41 54                	push   %r12
 18be126:	53                   	push   %rbx
 18be127:	48 83 ec 18          	sub    $0x18,%rsp
 18be12b:	49 89 d6             	mov    %rdx,%r14
 18be12e:	48 89 fb             	mov    %rdi,%rbx
 18be131:	41 f6 c6 01          	test   $0x1,%r14b
 18be135:	75 0e                	jne    18be145 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x448a2eb>
 18be137:	48 89 e7             	mov    %rsp,%rdi
 18be13a:	4c 89 f2             	mov    %r14,%rdx
 18be13d:	ff 15 a5 15 c2 04    	call   *0x4c215a5(%rip)        # 64df6e8 <__register_atfork@plt+0xedb58>
 18be143:	eb 3e                	jmp    18be183 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x448a2ad>
 18be145:	49 d1 ee             	shr    $1,%r14
 18be148:	74 25                	je     18be16f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x448a2c1>
 18be14a:	49 89 f4             	mov    %rsi,%r12
 18be14d:	4c 89 f7             	mov    %r14,%rdi
 18be150:	ff 15 2a 13 c2 04    	call   *0x4c2132a(%rip)        # 64df480 <__register_atfork@plt+0xed8f0>
 18be156:	48 85 c0             	test   %rax,%rax
 18be159:	74 51                	je     18be1ac <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x448a284>
 18be15b:	49 89 c7             	mov    %rax,%r15
 18be15e:	48 89 c7             	mov    %rax,%rdi
 18be161:	4c 89 e6             	mov    %r12,%rsi
 18be164:	4c 89 f2             	mov    %r14,%rdx
 18be167:	ff 15 9b 13 c2 04    	call   *0x4c2139b(%rip)        # 64df508 <__register_atfork@plt+0xed978>
 18be16d:	eb 06                	jmp    18be175 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x448a2bb>
 18be16f:	41 bf 01 00 00 00    	mov    $0x1,%r15d
 18be175:	4c 89 34 24          	mov    %r14,(%rsp)
 18be179:	4c 89 7c 24 08       	mov    %r15,0x8(%rsp)
 18be17e:	4c 89 74 24 10       	mov    %r14,0x10(%rsp)
 18be183:	48 8b 44 24 10       	mov    0x10(%rsp),%rax
 18be188:	48 89 43 18          	mov    %rax,0x18(%rbx)
 18be18c:	48 8b 04 24          	mov    (%rsp),%rax
 18be190:	48 89 43 08          	mov    %rax,0x8(%rbx)
 18be194:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 18be199:	48 89 43 10          	mov    %rax,0x10(%rbx)
 18be19d:	c6 03 06             	movb   $0x6,(%rbx)
 18be1a0:	48 83 c4 18          	add    $0x18,%rsp
 18be1a4:	5b                   	pop    %rbx
 18be1a5:	41 5c                	pop    %r12
 18be1a7:	41 5e                	pop    %r14
 18be1a9:	41 5f                	pop    %r15
 18be1ab:	c3                   	ret
 18be1ac:	bf 01 00 00 00       	mov    $0x1,%edi
 18be1b1:	4c 89 f6             	mov    %r14,%rsi
 18be1b4:	ff 15 de 12 c2 04    	call   *0x4c212de(%rip)        # 64df498 <__register_atfork@plt+0xed908>

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000003046740 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2d01cf0>:
 3046740:	41 57                	push   %r15
 3046742:	41 56                	push   %r14
 3046744:	41 54                	push   %r12
 3046746:	53                   	push   %rbx
 3046747:	48 83 ec 18          	sub    $0x18,%rsp
 304674b:	49 89 d6             	mov    %rdx,%r14
 304674e:	48 89 fb             	mov    %rdi,%rbx
 3046751:	41 f6 c6 01          	test   $0x1,%r14b
 3046755:	75 0e                	jne    3046765 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2d01ccb>
 3046757:	48 89 e7             	mov    %rsp,%rdi
 304675a:	4c 89 f2             	mov    %r14,%rdx
 304675d:	ff 15 85 8f 49 03    	call   *0x3498f85(%rip)        # 64df6e8 <__register_atfork@plt+0xedb58>
 3046763:	eb 3e                	jmp    30467a3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2d01c8d>
 3046765:	49 d1 ee             	shr    $1,%r14
 3046768:	74 25                	je     304678f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2d01ca1>
 304676a:	49 89 f4             	mov    %rsi,%r12
 304676d:	4c 89 f7             	mov    %r14,%rdi
 3046770:	ff 15 0a 8d 49 03    	call   *0x3498d0a(%rip)        # 64df480 <__register_atfork@plt+0xed8f0>
 3046776:	48 85 c0             	test   %rax,%rax
 3046779:	74 51                	je     30467cc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2d01c64>
 304677b:	49 89 c7             	mov    %rax,%r15
 304677e:	48 89 c7             	mov    %rax,%rdi
 3046781:	4c 89 e6             	mov    %r12,%rsi
 3046784:	4c 89 f2             	mov    %r14,%rdx
 3046787:	ff 15 7b 8d 49 03    	call   *0x3498d7b(%rip)        # 64df508 <__register_atfork@plt+0xed978>
 304678d:	eb 06                	jmp    3046795 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2d01c9b>
 304678f:	41 bf 01 00 00 00    	mov    $0x1,%r15d
 3046795:	4c 89 34 24          	mov    %r14,(%rsp)
 3046799:	4c 89 7c 24 08       	mov    %r15,0x8(%rsp)
 304679e:	4c 89 74 24 10       	mov    %r14,0x10(%rsp)
 30467a3:	48 8b 44 24 10       	mov    0x10(%rsp),%rax
 30467a8:	48 89 43 18          	mov    %rax,0x18(%rbx)
 30467ac:	48 8b 04 24          	mov    (%rsp),%rax
 30467b0:	48 89 43 08          	mov    %rax,0x8(%rbx)
 30467b4:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 30467b9:	48 89 43 10          	mov    %rax,0x10(%rbx)
 30467bd:	c6 03 06             	movb   $0x6,(%rbx)
 30467c0:	48 83 c4 18          	add    $0x18,%rsp
 30467c4:	5b                   	pop    %rbx
 30467c5:	41 5c                	pop    %r12
 30467c7:	41 5e                	pop    %r14
 30467c9:	41 5f                	pop    %r15
 30467cb:	c3                   	ret
 30467cc:	bf 01 00 00 00       	mov    $0x1,%edi
 30467d1:	4c 89 f6             	mov    %r14,%rsi
 30467d4:	ff 15 be 8c 49 03    	call   *0x3498cbe(%rip)        # 64df498 <__register_atfork@plt+0xed908>

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000004892290 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14b61a0>:
 4892290:	41 57                	push   %r15
 4892292:	41 56                	push   %r14
 4892294:	41 54                	push   %r12
 4892296:	53                   	push   %rbx
 4892297:	48 83 ec 18          	sub    $0x18,%rsp
 489229b:	49 89 d6             	mov    %rdx,%r14
 489229e:	48 89 fb             	mov    %rdi,%rbx
 48922a1:	41 f6 c6 01          	test   $0x1,%r14b
 48922a5:	75 0e                	jne    48922b5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14b617b>
 48922a7:	48 89 e7             	mov    %rsp,%rdi
 48922aa:	4c 89 f2             	mov    %r14,%rdx
 48922ad:	ff 15 35 d4 c4 01    	call   *0x1c4d435(%rip)        # 64df6e8 <__register_atfork@plt+0xedb58>
 48922b3:	eb 3e                	jmp    48922f3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14b613d>
 48922b5:	49 d1 ee             	shr    $1,%r14
 48922b8:	74 25                	je     48922df <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14b6151>
 48922ba:	49 89 f4             	mov    %rsi,%r12
 48922bd:	4c 89 f7             	mov    %r14,%rdi
 48922c0:	ff 15 ba d1 c4 01    	call   *0x1c4d1ba(%rip)        # 64df480 <__register_atfork@plt+0xed8f0>
 48922c6:	48 85 c0             	test   %rax,%rax
 48922c9:	74 51                	je     489231c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14b6114>
 48922cb:	49 89 c7             	mov    %rax,%r15
 48922ce:	48 89 c7             	mov    %rax,%rdi
 48922d1:	4c 89 e6             	mov    %r12,%rsi
 48922d4:	4c 89 f2             	mov    %r14,%rdx
 48922d7:	ff 15 2b d2 c4 01    	call   *0x1c4d22b(%rip)        # 64df508 <__register_atfork@plt+0xed978>
 48922dd:	eb 06                	jmp    48922e5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x14b614b>
 48922df:	41 bf 01 00 00 00    	mov    $0x1,%r15d
 48922e5:	4c 89 34 24          	mov    %r14,(%rsp)
 48922e9:	4c 89 7c 24 08       	mov    %r15,0x8(%rsp)
 48922ee:	4c 89 74 24 10       	mov    %r14,0x10(%rsp)
 48922f3:	48 8b 44 24 10       	mov    0x10(%rsp),%rax
 48922f8:	48 89 43 18          	mov    %rax,0x18(%rbx)
 48922fc:	48 8b 04 24          	mov    (%rsp),%rax
 4892300:	48 89 43 08          	mov    %rax,0x8(%rbx)
 4892304:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 4892309:	48 89 43 10          	mov    %rax,0x10(%rbx)
 489230d:	c6 03 06             	movb   $0x6,(%rbx)
 4892310:	48 83 c4 18          	add    $0x18,%rsp
 4892314:	5b                   	pop    %rbx
 4892315:	41 5c                	pop    %r12
 4892317:	41 5e                	pop    %r14
 4892319:	41 5f                	pop    %r15
 489231b:	c3                   	ret
 489231c:	bf 01 00 00 00       	mov    $0x1,%edi
 4892321:	4c 89 f6             	mov    %r14,%rsi
 4892324:	ff 15 6e d1 c4 01    	call   *0x1c4d16e(%rip)        # 64df498 <__register_atfork@plt+0xed908>
