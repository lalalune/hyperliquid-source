
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000023856c0
 23856c0:	50                   	push   rax
 23856c1:	48 8b 47 40          	mov    rax,QWORD PTR [rdi+0x40]
 23856c5:	48 85 c0             	test   rax,rax
 23856c8:	74 39                	je     2385703
 23856ca:	48 ff c8             	dec    rax
 23856cd:	48 89 47 40          	mov    QWORD PTR [rdi+0x40],rax
 23856d1:	83 3f 01             	cmp    DWORD PTR [rdi],0x1
 23856d4:	0f 85 ff 01 00 00    	jne    23858d9
 23856da:	48 8b 47 08          	mov    rax,QWORD PTR [rdi+0x8]
 23856de:	48 85 c0             	test   rax,rax
 23856e1:	74 24                	je     2385707
 23856e3:	48 8b 77 10          	mov    rsi,QWORD PTR [rdi+0x10]
 23856e7:	48 8b 57 18          	mov    rdx,QWORD PTR [rdi+0x18]
 23856eb:	0f b7 88 96 01 00 00 	movzx  ecx,WORD PTR [rax+0x196]
 23856f2:	48 39 ca             	cmp    rdx,rcx
 23856f5:	0f 83 c5 00 00 00    	jae    23857c0
 23856fb:	48 89 c1             	mov    rcx,rax
 23856fe:	e9 e3 00 00 00       	jmp    23857e6
 2385703:	31 c0                	xor    eax,eax
 2385705:	59                   	pop    rcx
 2385706:	c3                   	ret
 2385707:	48 8d 4f 10          	lea    rcx,[rdi+0x10]
 238570b:	48 8b 47 10          	mov    rax,QWORD PTR [rdi+0x10]
 238570f:	48 8b 57 18          	mov    rdx,QWORD PTR [rdi+0x18]
 2385713:	48 85 d2             	test   rdx,rdx
 2385716:	74 76                	je     238578e
 2385718:	48 89 d6             	mov    rsi,rdx
 238571b:	48 83 e6 07          	and    rsi,0x7
 238571f:	0f 84 93 01 00 00    	je     23858b8
 2385725:	45 31 c0             	xor    r8d,r8d
 2385728:	0f 1f 84 00 00 00 00 	nop    DWORD PTR [rax+rax*1+0x0]
 238572f:	00
 2385730:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 2385737:	49 ff c0             	inc    r8
 238573a:	4c 39 c6             	cmp    rsi,r8
 238573d:	75 f1                	jne    2385730
 238573f:	48 89 d6             	mov    rsi,rdx
 2385742:	4c 29 c6             	sub    rsi,r8
 2385745:	48 83 fa 08          	cmp    rdx,0x8
 2385749:	72 43                	jb     238578e
 238574b:	0f 1f 44 00 00       	nop    DWORD PTR [rax+rax*1+0x0]
 2385750:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 2385757:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 238575e:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 2385765:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 238576c:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 2385773:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 238577a:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 2385781:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 2385788:	48 83 c6 f8          	add    rsi,0xfffffffffffffff8
 238578c:	75 c2                	jne    2385750
 238578e:	48 c7 07 01 00 00 00 	mov    QWORD PTR [rdi],0x1
 2385795:	48 89 47 08          	mov    QWORD PTR [rdi+0x8],rax
 2385799:	0f 57 c0             	xorps  xmm0,xmm0
 238579c:	0f 11 01             	movups XMMWORD PTR [rcx],xmm0
 238579f:	31 d2                	xor    edx,edx
 23857a1:	31 f6                	xor    esi,esi
 23857a3:	0f b7 88 96 01 00 00 	movzx  ecx,WORD PTR [rax+0x196]
 23857aa:	48 39 ca             	cmp    rdx,rcx
 23857ad:	0f 82 48 ff ff ff    	jb     23856fb
 23857b3:	66 66 66 66 2e 0f 1f 	data16 data16 data16 cs nop WORD PTR [rax+rax*1+0x0]
 23857ba:	84 00 00 00 00 00
 23857c0:	48 8b 88 b0 00 00 00 	mov    rcx,QWORD PTR [rax+0xb0]
 23857c7:	48 85 c9             	test   rcx,rcx
 23857ca:	0f 84 fa 00 00 00    	je     23858ca
 23857d0:	48 ff c6             	inc    rsi
 23857d3:	0f b7 90 94 01 00 00 	movzx  edx,WORD PTR [rax+0x194]
 23857da:	48 89 c8             	mov    rax,rcx
 23857dd:	66 3b 91 96 01 00 00 	cmp    dx,WORD PTR [rcx+0x196]
 23857e4:	73 da                	jae    23857c0
 23857e6:	48 85 f6             	test   rsi,rsi
 23857e9:	74 47                	je     2385832
 23857eb:	48 8d 04 d1          	lea    rax,[rcx+rdx*8]
 23857ef:	48 05 a0 01 00 00    	add    rax,0x1a0
 23857f5:	49 89 f1             	mov    r9,rsi
 23857f8:	49 83 e1 07          	and    r9,0x7
 23857fc:	74 3d                	je     238583b
 23857fe:	45 31 d2             	xor    r10d,r10d
 2385801:	66 66 66 66 66 66 2e 	data16 data16 data16 data16 data16 cs nop WORD PTR [rax+rax*1+0x0]
 2385808:	0f 1f 84 00 00 00 00
 238580f:	00
 2385810:	4c 8b 00             	mov    r8,QWORD PTR [rax]
 2385813:	49 8d 80 98 01 00 00 	lea    rax,[r8+0x198]
 238581a:	49 ff c2             	inc    r10
 238581d:	4d 39 d1             	cmp    r9,r10
 2385820:	75 ee                	jne    2385810
 2385822:	49 89 f1             	mov    r9,rsi
 2385825:	4d 29 d1             	sub    r9,r10
 2385828:	48 83 fe 08          	cmp    rsi,0x8
 238582c:	73 16                	jae    2385844
 238582e:	31 f6                	xor    esi,esi
 2385830:	eb 5f                	jmp    2385891
 2385832:	48 8d 72 01          	lea    rsi,[rdx+0x1]
 2385836:	49 89 c8             	mov    r8,rcx
 2385839:	eb 56                	jmp    2385891
 238583b:	49 89 f1             	mov    r9,rsi
 238583e:	48 83 fe 08          	cmp    rsi,0x8
 2385842:	72 ea                	jb     238582e
 2385844:	31 f6                	xor    esi,esi
 2385846:	66 2e 0f 1f 84 00 00 	cs nop WORD PTR [rax+rax*1+0x0]
 238584d:	00 00 00
 2385850:	48 8b 00             	mov    rax,QWORD PTR [rax]
 2385853:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 238585a:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 2385861:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 2385868:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 238586f:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 2385876:	48 8b 80 98 01 00 00 	mov    rax,QWORD PTR [rax+0x198]
 238587d:	4c 8b 80 98 01 00 00 	mov    r8,QWORD PTR [rax+0x198]
 2385884:	49 8d 80 98 01 00 00 	lea    rax,[r8+0x198]
 238588b:	49 83 c1 f8          	add    r9,0xfffffffffffffff8
 238588f:	75 bf                	jne    2385850
 2385891:	48 8d 04 92          	lea    rax,[rdx+rdx*4]
 2385895:	48 8d 04 81          	lea    rax,[rcx+rax*4]
 2385899:	48 05 b8 00 00 00    	add    rax,0xb8
 238589f:	48 c1 e2 04          	shl    rdx,0x4
 23858a3:	48 01 ca             	add    rdx,rcx
 23858a6:	4c 89 47 08          	mov    QWORD PTR [rdi+0x8],r8
 23858aa:	48 c7 47 10 00 00 00 	mov    QWORD PTR [rdi+0x10],0x0
 23858b1:	00
 23858b2:	48 89 77 18          	mov    QWORD PTR [rdi+0x18],rsi
 23858b6:	59                   	pop    rcx
 23858b7:	c3                   	ret
 23858b8:	48 89 d6             	mov    rsi,rdx
 23858bb:	48 83 fa 08          	cmp    rdx,0x8
 23858bf:	0f 83 8b fe ff ff    	jae    2385750
 23858c5:	e9 c4 fe ff ff       	jmp    238578e
 23858ca:	48 8d 3d ef a2 0a 04 	lea    rdi,[rip+0x40aa2ef]        # 642fbc0
 23858d1:	ff 15 59 9f 15 04    	call   QWORD PTR [rip+0x4159f59]        # 64df830
 23858d7:	0f 0b                	ud2
 23858d9:	48 8d 3d 38 8a 0a 04 	lea    rdi,[rip+0x40a8a38]        # 642e318
 23858e0:	ff 15 4a 9f 15 04    	call   QWORD PTR [rip+0x4159f4a]        # 64df830
 23858e6:	0f 0b                	ud2
