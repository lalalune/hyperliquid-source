
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002360700 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39e7d30>:
 2360700:	55                   	push   rbp
 2360701:	41 57                	push   r15
 2360703:	41 56                	push   r14
 2360705:	41 55                	push   r13
 2360707:	41 54                	push   r12
 2360709:	53                   	push   rbx
 236070a:	50                   	push   rax
 236070b:	4c 8b 26             	mov    r12,QWORD PTR [rsi]
 236070e:	4c 8b 6e 08          	mov    r13,QWORD PTR [rsi+0x8]
 2360712:	4d 89 ef             	mov    r15,r13
 2360715:	4d 29 e7             	sub    r15,r12
 2360718:	4b 8d 04 3f          	lea    rax,[r15+r15*1]
 236071c:	48 b9 f8 ff ff ff ff 	movabs rcx,0x7ffffffffffffff8
 2360723:	ff ff 7f
 2360726:	49 39 cf             	cmp    r15,rcx
 2360729:	0f 97 c2             	seta   dl
 236072c:	48 39 c8             	cmp    rax,rcx
 236072f:	0f 97 c1             	seta   cl
 2360732:	08 d1                	or     cl,dl
 2360734:	74 0b                	je     2360741 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39e7cef>
 2360736:	31 ff                	xor    edi,edi
 2360738:	48 89 c6             	mov    rsi,rax
 236073b:	ff 15 57 ed 17 04    	call   QWORD PTR [rip+0x417ed57]        # 64df498 <__register_atfork@plt+0xed908>
 2360741:	49 c1 ef 03          	shr    r15,0x3
 2360745:	48 85 c0             	test   rax,rax
 2360748:	74 1b                	je     2360765 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39e7ccb>
 236074a:	48 89 f5             	mov    rbp,rsi
 236074d:	49 89 fe             	mov    r14,rdi
 2360750:	48 83 f8 07          	cmp    rax,0x7
 2360754:	48 89 04 24          	mov    QWORD PTR [rsp],rax
 2360758:	48 89 c7             	mov    rdi,rax
 236075b:	76 11                	jbe    236076e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39e7cc2>
 236075d:	ff 15 1d ed 17 04    	call   QWORD PTR [rip+0x417ed1d]        # 64df480 <__register_atfork@plt+0xed8f0>
 2360763:	eb 14                	jmp    2360779 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39e7cb7>
 2360765:	bb 08 00 00 00       	mov    ebx,0x8
 236076a:	31 c0                	xor    eax,eax
 236076c:	eb 1c                	jmp    236078a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39e7ca6>
 236076e:	be 03 00 00 00       	mov    esi,0x3
 2360773:	ff 15 17 ee 17 04    	call   QWORD PTR [rip+0x417ee17]        # 64df590 <__register_atfork@plt+0xeda00>
 2360779:	48 89 c3             	mov    rbx,rax
 236077c:	4c 89 f8             	mov    rax,r15
 236077f:	48 85 db             	test   rbx,rbx
 2360782:	4c 89 f7             	mov    rdi,r14
 2360785:	48 89 ee             	mov    rsi,rbp
 2360788:	74 78                	je     2360802 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39e7c2e>
 236078a:	4d 39 ec             	cmp    r12,r13
 236078d:	74 41                	je     23607d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39e7c60>
 236078f:	49 89 c6             	mov    r14,rax
 2360792:	48 8b 4e 10          	mov    rcx,QWORD PTR [rsi+0x10]
 2360796:	31 d2                	xor    edx,edx
 2360798:	4d 89 f8             	mov    r8,r15
 236079b:	0f 1f 44 00 00       	nop    DWORD PTR [rax+rax*1+0x0]
 23607a0:	49 8b 04 14          	mov    rax,QWORD PTR [r12+rdx*1]
 23607a4:	48 8b 71 10          	mov    rsi,QWORD PTR [rcx+0x10]
 23607a8:	48 39 f0             	cmp    rax,rsi
 23607ab:	73 43                	jae    23607f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39e7c40>
 23607ad:	48 8d 34 c0          	lea    rsi,[rax+rax*8]
 23607b1:	48 c1 e6 05          	shl    rsi,0x5
 23607b5:	48 03 71 08          	add    rsi,QWORD PTR [rcx+0x8]
 23607b9:	48 89 04 53          	mov    QWORD PTR [rbx+rdx*2],rax
 23607bd:	48 89 74 53 08       	mov    QWORD PTR [rbx+rdx*2+0x8],rsi
 23607c2:	48 83 c2 08          	add    rdx,0x8
 23607c6:	49 ff c8             	dec    r8
 23607c9:	75 d5                	jne    23607a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39e7c90>
 23607cb:	4c 89 f0             	mov    rax,r14
 23607ce:	eb 03                	jmp    23607d3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39e7c5d>
 23607d0:	45 31 ff             	xor    r15d,r15d
 23607d3:	48 89 07             	mov    QWORD PTR [rdi],rax
 23607d6:	48 89 5f 08          	mov    QWORD PTR [rdi+0x8],rbx
 23607da:	4c 89 7f 10          	mov    QWORD PTR [rdi+0x10],r15
 23607de:	48 89 f8             	mov    rax,rdi
 23607e1:	48 83 c4 08          	add    rsp,0x8
 23607e5:	5b                   	pop    rbx
 23607e6:	41 5c                	pop    r12
 23607e8:	41 5d                	pop    r13
 23607ea:	41 5e                	pop    r14
 23607ec:	41 5f                	pop    r15
 23607ee:	5d                   	pop    rbp
 23607ef:	c3                   	ret
 23607f0:	48 8d 15 31 6d 0d 04 	lea    rdx,[rip+0x40d6d31]        # 6437528 <__register_atfork@plt+0x45998>
 23607f7:	48 89 c7             	mov    rdi,rax
 23607fa:	ff 15 20 ee 17 04    	call   QWORD PTR [rip+0x417ee20]        # 64df620 <__register_atfork@plt+0xeda90>
 2360800:	0f 0b                	ud2
 2360802:	bf 08 00 00 00       	mov    edi,0x8
 2360807:	48 8b 34 24          	mov    rsi,QWORD PTR [rsp]
 236080b:	ff 15 87 ec 17 04    	call   QWORD PTR [rip+0x417ec87]        # 64df498 <__register_atfork@plt+0xed908>
 2360811:	49 89 c7             	mov    r15,rax
 2360814:	4d 85 f6             	test   r14,r14
 2360817:	74 12                	je     236082b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39e7c05>
 2360819:	4c 89 f6             	mov    rsi,r14
 236081c:	48 c1 e6 04          	shl    rsi,0x4
 2360820:	48 89 df             	mov    rdi,rbx
 2360823:	31 d2                	xor    edx,edx
 2360825:	ff 15 75 ec 17 04    	call   QWORD PTR [rip+0x417ec75]        # 64df4a0 <__register_atfork@plt+0xed910>
 236082b:	4c 89 ff             	mov    rdi,r15
 236082e:	e8 1d 02 09 04       	call   63f0a50 <_Unwind_Resume@plt>
