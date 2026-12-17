
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002d57390
 2d57390:	53                   	push   rbx
 2d57391:	48 83 ec 50          	sub    rsp,0x50
 2d57395:	48 89 fb             	mov    rbx,rdi
 2d57398:	48 8b 06             	mov    rax,QWORD PTR [rsi]
 2d5739b:	48 89 c1             	mov    rcx,rax
 2d5739e:	48 f7 d9             	neg    rcx
 2d573a1:	71 25                	jno    2d573c8
 2d573a3:	48 8b 46 08          	mov    rax,QWORD PTR [rsi+0x8]
 2d573a7:	31 c9                	xor    ecx,ecx
 2d573a9:	48 89 c7             	mov    rdi,rax
 2d573ac:	48 85 c0             	test   rax,rax
 2d573af:	41 0f 95 c0          	setne  r8b
 2d573b3:	74 04                	je     2d573b9
 2d573b5:	48 8b 7e 18          	mov    rdi,QWORD PTR [rsi+0x18]
 2d573b9:	48 8b 76 10          	mov    rsi,QWORD PTR [rsi+0x10]
 2d573bd:	44 88 c1             	mov    cl,r8b
 2d573c0:	45 31 c0             	xor    r8d,r8d
 2d573c3:	49 89 c9             	mov    r9,rcx
 2d573c6:	eb 59                	jmp    2d57421
 2d573c8:	4c 8b 46 18          	mov    r8,QWORD PTR [rsi+0x18]
 2d573cc:	4d 85 c0             	test   r8,r8
 2d573cf:	74 28                	je     2d573f9
 2d573d1:	48 8b 4e 10          	mov    rcx,QWORD PTR [rsi+0x10]
 2d573d5:	31 ff                	xor    edi,edi
 2d573d7:	48 39 c1             	cmp    rcx,rax
 2d573da:	48 0f 43 f8          	cmovae rdi,rax
 2d573de:	48 29 f9             	sub    rcx,rdi
 2d573e1:	49 89 c1             	mov    r9,rax
 2d573e4:	49 29 c9             	sub    r9,rcx
 2d573e7:	4c 89 c7             	mov    rdi,r8
 2d573ea:	4c 29 cf             	sub    rdi,r9
 2d573ed:	77 10                	ja     2d573ff
 2d573ef:	49 01 c8             	add    r8,rcx
 2d573f2:	31 ff                	xor    edi,edi
 2d573f4:	4c 89 c0             	mov    rax,r8
 2d573f7:	eb 06                	jmp    2d573ff
 2d573f9:	31 c9                	xor    ecx,ecx
 2d573fb:	31 c0                	xor    eax,eax
 2d573fd:	31 ff                	xor    edi,edi
 2d573ff:	48 8b 76 08          	mov    rsi,QWORD PTR [rsi+0x8]
 2d57403:	48 8d 0c 89          	lea    rcx,[rcx+rcx*4]
 2d57407:	4c 8d 04 ce          	lea    r8,[rsi+rcx*8]
 2d5740b:	48 8d 04 80          	lea    rax,[rax+rax*4]
 2d5740f:	48 8d 04 c6          	lea    rax,[rsi+rax*8]
 2d57413:	48 8d 0c bf          	lea    rcx,[rdi+rdi*4]
 2d57417:	48 8d 0c ce          	lea    rcx,[rsi+rcx*8]
 2d5741b:	41 b9 02 00 00 00    	mov    r9d,0x2
 2d57421:	4c 89 4c 24 08       	mov    QWORD PTR [rsp+0x8],r9
 2d57426:	4c 89 44 24 10       	mov    QWORD PTR [rsp+0x10],r8
 2d5742b:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
 2d57430:	48 89 74 24 20       	mov    QWORD PTR [rsp+0x20],rsi
 2d57435:	48 89 4c 24 28       	mov    QWORD PTR [rsp+0x28],rcx
 2d5743a:	48 c7 44 24 30 00 00 	mov    QWORD PTR [rsp+0x30],0x0
 2d57441:	00 00
 2d57443:	48 89 44 24 38       	mov    QWORD PTR [rsp+0x38],rax
 2d57448:	48 89 74 24 40       	mov    QWORD PTR [rsp+0x40],rsi
 2d5744d:	48 89 7c 24 48       	mov    QWORD PTR [rsp+0x48],rdi
 2d57452:	48 8d 44 24 08       	lea    rax,[rsp+0x8]
 2d57457:	48 89 df             	mov    rdi,rbx
 2d5745a:	48 89 d6             	mov    rsi,rdx
 2d5745d:	48 89 c2             	mov    rdx,rax
 2d57460:	e8 cb e3 4d ff       	call   2235830
 2d57465:	48 89 d8             	mov    rax,rbx
 2d57468:	48 83 c4 50          	add    rsp,0x50
 2d5746c:	5b                   	pop    rbx
 2d5746d:	c3                   	ret

artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002235830
 2235830:	55                   	push   rbp
 2235831:	41 57                	push   r15
 2235833:	41 56                	push   r14
 2235835:	41 55                	push   r13
 2235837:	41 54                	push   r12
 2235839:	53                   	push   rbx
 223583a:	48 81 ec e8 00 00 00 	sub    rsp,0xe8
 2235841:	48 89 d0             	mov    rax,rdx
 2235844:	49 89 f7             	mov    r15,rsi
 2235847:	49 89 fe             	mov    r14,rdi
 223584a:	48 83 3a 02          	cmp    QWORD PTR [rdx],0x2
 223584e:	75 2f                	jne    223587f
 2235850:	48 8b 48 10          	mov    rcx,QWORD PTR [rax+0x10]
 2235854:	48 8b 50 20          	mov    rdx,QWORD PTR [rax+0x20]
 2235858:	48 2b 48 08          	sub    rcx,QWORD PTR [rax+0x8]
 223585c:	48 c1 e9 03          	shr    rcx,0x3
 2235860:	48 be cd cc cc cc cc 	movabs rsi,0xcccccccccccccccd
 2235867:	cc cc cc
 223586a:	48 2b 50 18          	sub    rdx,QWORD PTR [rax+0x18]
 223586e:	48 0f af ce          	imul   rcx,rsi
 2235872:	48 c1 ea 03          	shr    rdx,0x3
 2235876:	48 0f af d6          	imul   rdx,rsi
 223587a:	48 01 ca             	add    rdx,rcx
 223587d:	eb 04                	jmp    2235883
 223587f:	48 8b 50 40          	mov    rdx,QWORD PTR [rax+0x40]
 2235883:	48 bd 00 00 00 00 00 	movabs rbp,0x8000000000000000
 223588a:	00 00 80
 223588d:	48 89 d1             	mov    rcx,rdx
 2235890:	48 c1 e9 20          	shr    rcx,0x20
 2235894:	48 8b 48 40          	mov    rcx,QWORD PTR [rax+0x40]
 2235898:	48 89 8c 24 e0 00 00 	mov    QWORD PTR [rsp+0xe0],rcx
 223589f:	00
 22358a0:	0f 10 00             	movups xmm0,XMMWORD PTR [rax]
 22358a3:	0f 10 48 10          	movups xmm1,XMMWORD PTR [rax+0x10]
 22358a7:	0f 10 50 20          	movups xmm2,XMMWORD PTR [rax+0x20]
 22358ab:	0f 10 58 30          	movups xmm3,XMMWORD PTR [rax+0x30]
 22358af:	0f 11 9c 24 d0 00 00 	movups XMMWORD PTR [rsp+0xd0],xmm3
 22358b6:	00
 22358b7:	0f 11 94 24 c0 00 00 	movups XMMWORD PTR [rsp+0xc0],xmm2
 22358be:	00
 22358bf:	0f 11 8c 24 b0 00 00 	movups XMMWORD PTR [rsp+0xb0],xmm1
 22358c6:	00
 22358c7:	0f 11 84 24 a0 00 00 	movups XMMWORD PTR [rsp+0xa0],xmm0
 22358ce:	00
 22358cf:	75 28                	jne    22358f9
 22358d1:	48 8d 7c 24 40       	lea    rdi,[rsp+0x40]
 22358d6:	4c 89 fe             	mov    rsi,r15
 22358d9:	e8 32 23 3b 00       	call   25e7c10
 22358de:	48 8b 44 24 40       	mov    rax,QWORD PTR [rsp+0x40]
 22358e3:	48 83 f8 02          	cmp    rax,0x2
 22358e7:	0f 85 1a 02 00 00    	jne    2235b07
 22358ed:	4c 89 74 24 08       	mov    QWORD PTR [rsp+0x8],r14
 22358f2:	31 c9                	xor    ecx,ecx
 22358f4:	48 89 eb             	mov    rbx,rbp
 22358f7:	eb 3f                	jmp    2235938
 22358f9:	bb 80 00 00 00       	mov    ebx,0x80
 22358fe:	bf 80 00 00 00       	mov    edi,0x80
 2235903:	ff 15 77 9b 2a 04    	call   QWORD PTR [rip+0x42a9b77]        # 64df480
 2235909:	48 85 c0             	test   rax,rax
 223590c:	0f 84 29 02 00 00    	je     2235b3b
 2235912:	4c 89 74 24 08       	mov    QWORD PTR [rsp+0x8],r14
 2235917:	41 0f b7 57 1a       	movzx  edx,WORD PTR [r15+0x1a]
 223591c:	41 0f b6 4f 1c       	movzx  ecx,BYTE PTR [r15+0x1c]
 2235921:	c1 e1 10             	shl    ecx,0x10
 2235924:	09 d1                	or     ecx,edx
 2235926:	41 0f b7 57 18       	movzx  edx,WORD PTR [r15+0x18]
 223592b:	81 e1 01 01 ff 00    	and    ecx,0xff0101
 2235931:	48 c1 e1 10          	shl    rcx,0x10
 2235935:	48 09 d1             	or     rcx,rdx
 2235938:	4c 8d b4 24 a0 00 00 	lea    r14,[rsp+0xa0]
 223593f:	00
 2235940:	48 89 5c 24 10       	mov    QWORD PTR [rsp+0x10],rbx
 2235945:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
 223594a:	48 c7 44 24 20 00 00 	mov    QWORD PTR [rsp+0x20],0x0
 2235951:	00 00
 2235953:	48 89 4c 24 28       	mov    QWORD PTR [rsp+0x28],rcx
 2235958:	c7 44 24 30 00 00 00 	mov    DWORD PTR [rsp+0x30],0x0
 223595f:	00
 2235960:	4c 89 7c 24 38       	mov    QWORD PTR [rsp+0x38],r15
 2235965:	48 c7 84 24 88 00 00 	mov    QWORD PTR [rsp+0x88],0x0
 223596c:	00 00 00 00 00
 2235971:	4c 8d 7c 24 70       	lea    r15,[rsp+0x70]
 2235976:	48 8d 5d 04          	lea    rbx,[rbp+0x4]
 223597a:	4c 8d 64 24 40       	lea    r12,[rsp+0x40]
 223597f:	4c 8d 6c 24 10       	lea    r13,[rsp+0x10]
 2235984:	83 bc 24 a0 00 00 00 	cmp    DWORD PTR [rsp+0xa0],0x2
 223598b:	02
 223598c:	74 3a                	je     22359c8
 223598e:	e9 8d 00 00 00       	jmp    2235a20
 2235993:	66 66 66 66 2e 0f 1f 	data16 data16 data16 cs nop WORD PTR [rax+rax*1+0x0]
 223599a:	84 00 00 00 00 00
 22359a0:	48 8b 4c 24 38       	mov    rcx,QWORD PTR [rsp+0x38]
 22359a5:	4c 89 ff             	mov    rdi,r15
 22359a8:	48 89 c6             	mov    rsi,rax
 22359ab:	e8 e0 82 05 00       	call   228dc90
 22359b0:	48 8b 44 24 70       	mov    rax,QWORD PTR [rsp+0x70]
 22359b5:	48 39 d8             	cmp    rax,rbx
 22359b8:	0f 85 e7 00 00 00    	jne    2235aa5
 22359be:	83 bc 24 a0 00 00 00 	cmp    DWORD PTR [rsp+0xa0],0x2
 22359c5:	02
 22359c6:	75 58                	jne    2235a20
 22359c8:	48 8b 84 24 a8 00 00 	mov    rax,QWORD PTR [rsp+0xa8]
 22359cf:	00
 22359d0:	48 8b 8c 24 b0 00 00 	mov    rcx,QWORD PTR [rsp+0xb0]
 22359d7:	00
 22359d8:	48 39 c8             	cmp    rax,rcx
 22359db:	75 2c                	jne    2235a09
 22359dd:	41 0f 10 46 18       	movups xmm0,XMMWORD PTR [r14+0x18]
 22359e2:	41 0f 11 46 08       	movups XMMWORD PTR [r14+0x8],xmm0
 22359e7:	48 89 84 24 b8 00 00 	mov    QWORD PTR [rsp+0xb8],rax
 22359ee:	00
 22359ef:	48 89 8c 24 c0 00 00 	mov    QWORD PTR [rsp+0xc0],rcx
 22359f6:	00
 22359f7:	48 8b 84 24 a8 00 00 	mov    rax,QWORD PTR [rsp+0xa8]
 22359fe:	00
 22359ff:	48 3b 84 24 b0 00 00 	cmp    rax,QWORD PTR [rsp+0xb0]
 2235a06:	00
 2235a07:	74 12                	je     2235a1b
 2235a09:	48 8d 48 28          	lea    rcx,[rax+0x28]
 2235a0d:	48 89 8c 24 a8 00 00 	mov    QWORD PTR [rsp+0xa8],rcx
 2235a14:	00
 2235a15:	48 8d 50 18          	lea    rdx,[rax+0x18]
 2235a19:	eb 0d                	jmp    2235a28
 2235a1b:	31 c0                	xor    eax,eax
 2235a1d:	eb f6                	jmp    2235a15
 2235a1f:	90                   	nop
 2235a20:	4c 89 f7             	mov    rdi,r14
 2235a23:	e8 98 fc 14 00       	call   23856c0
 2235a28:	48 85 c0             	test   rax,rax
 2235a2b:	0f 84 a4 00 00 00    	je     2235ad5
 2235a31:	48 39 6c 24 10       	cmp    QWORD PTR [rsp+0x10],rbp
 2235a36:	0f 84 64 ff ff ff    	je     22359a0
 2235a3c:	4c 89 e7             	mov    rdi,r12
 2235a3f:	48 89 c6             	mov    rsi,rax
 2235a42:	4c 89 e9             	mov    rcx,r13
 2235a45:	e8 46 82 05 00       	call   228dc90
 2235a4a:	48 39 5c 24 40       	cmp    QWORD PTR [rsp+0x40],rbx
 2235a4f:	75 2f                	jne    2235a80
 2235a51:	8b 44 24 30          	mov    eax,DWORD PTR [rsp+0x30]
 2235a55:	83 f8 ff             	cmp    eax,0xffffffff
 2235a58:	0f 84 ce 00 00 00    	je     2235b2c
 2235a5e:	ff c0                	inc    eax
 2235a60:	89 44 24 30          	mov    DWORD PTR [rsp+0x30],eax
 2235a64:	83 bc 24 a0 00 00 00 	cmp    DWORD PTR [rsp+0xa0],0x2
 2235a6b:	02
 2235a6c:	0f 84 56 ff ff ff    	je     22359c8
 2235a72:	eb ac                	jmp    2235a20
 2235a74:	66 66 66 2e 0f 1f 84 	data16 data16 cs nop WORD PTR [rax+rax*1+0x0]
 2235a7b:	00 00 00 00 00
 2235a80:	48 8b 44 24 50       	mov    rax,QWORD PTR [rsp+0x50]
 2235a85:	48 89 84 24 80 00 00 	mov    QWORD PTR [rsp+0x80],rax
 2235a8c:	00
 2235a8d:	0f 10 44 24 40       	movups xmm0,XMMWORD PTR [rsp+0x40]
 2235a92:	0f 29 44 24 70       	movaps XMMWORD PTR [rsp+0x70],xmm0
 2235a97:	48 8b 44 24 70       	mov    rax,QWORD PTR [rsp+0x70]
 2235a9c:	48 39 d8             	cmp    rax,rbx
 2235a9f:	0f 84 19 ff ff ff    	je     22359be
 2235aa5:	0f 10 44 24 78       	movups xmm0,XMMWORD PTR [rsp+0x78]
 2235aaa:	4c 8b 74 24 08       	mov    r14,QWORD PTR [rsp+0x8]
 2235aaf:	41 0f 11 46 08       	movups XMMWORD PTR [r14+0x8],xmm0
 2235ab4:	48 8b 74 24 10       	mov    rsi,QWORD PTR [rsp+0x10]
 2235ab9:	49 89 06             	mov    QWORD PTR [r14],rax
 2235abc:	48 39 ee             	cmp    rsi,rbp
 2235abf:	74 56                	je     2235b17
 2235ac1:	48 85 f6             	test   rsi,rsi
 2235ac4:	74 51                	je     2235b17
 2235ac6:	48 8b 7c 24 18       	mov    rdi,QWORD PTR [rsp+0x18]
 2235acb:	31 d2                	xor    edx,edx
 2235acd:	ff 15 cd 99 2a 04    	call   QWORD PTR [rip+0x42a99cd]        # 64df4a0
 2235ad3:	eb 42                	jmp    2235b17
 2235ad5:	0f 10 44 24 10       	movups xmm0,XMMWORD PTR [rsp+0x10]
 2235ada:	0f 10 4c 24 20       	movups xmm1,XMMWORD PTR [rsp+0x20]
 2235adf:	0f 10 54 24 30       	movups xmm2,XMMWORD PTR [rsp+0x30]
 2235ae4:	0f 29 54 24 60       	movaps XMMWORD PTR [rsp+0x60],xmm2
 2235ae9:	0f 29 4c 24 50       	movaps XMMWORD PTR [rsp+0x50],xmm1
 2235aee:	0f 29 44 24 40       	movaps XMMWORD PTR [rsp+0x40],xmm0
 2235af3:	48 8d 74 24 40       	lea    rsi,[rsp+0x40]
 2235af8:	4c 8b 74 24 08       	mov    r14,QWORD PTR [rsp+0x8]
 2235afd:	4c 89 f7             	mov    rdi,r14
 2235b00:	e8 ab 86 04 00       	call   227e1b0
 2235b05:	eb 10                	jmp    2235b17
 2235b07:	48 8b 4c 24 48       	mov    rcx,QWORD PTR [rsp+0x48]
 2235b0c:	49 89 2e             	mov    QWORD PTR [r14],rbp
 2235b0f:	49 89 46 08          	mov    QWORD PTR [r14+0x8],rax
 2235b13:	49 89 4e 10          	mov    QWORD PTR [r14+0x10],rcx
 2235b17:	4c 89 f0             	mov    rax,r14
 2235b1a:	48 81 c4 e8 00 00 00 	add    rsp,0xe8
 2235b21:	5b                   	pop    rbx
 2235b22:	41 5c                	pop    r12
 2235b24:	41 5d                	pop    r13
 2235b26:	41 5e                	pop    r14
 2235b28:	41 5f                	pop    r15
 2235b2a:	5d                   	pop    rbp
 2235b2b:	c3                   	ret
 2235b2c:	48 8d 3d ad 66 1f 04 	lea    rdi,[rip+0x41f66ad]        # 642c1e0
 2235b33:	ff 15 e7 99 2a 04    	call   QWORD PTR [rip+0x42a99e7]        # 64df520
 2235b39:	0f 0b                	ud2
 2235b3b:	bf 01 00 00 00       	mov    edi,0x1
 2235b40:	be 80 00 00 00       	mov    esi,0x80
 2235b45:	ff 15 4d 99 2a 04    	call   QWORD PTR [rip+0x42a994d]        # 64df498
 2235b4b:	eb 00                	jmp    2235b4d
 2235b4d:	48 89 c3             	mov    rbx,rax
 2235b50:	48 8b 74 24 10       	mov    rsi,QWORD PTR [rsp+0x10]
 2235b55:	48 85 f6             	test   rsi,rsi
 2235b58:	7e 0d                	jle    2235b67
 2235b5a:	48 8b 7c 24 18       	mov    rdi,QWORD PTR [rsp+0x18]
 2235b5f:	31 d2                	xor    edx,edx
 2235b61:	ff 15 39 99 2a 04    	call   QWORD PTR [rip+0x42a9939]        # 64df4a0
 2235b67:	48 89 df             	mov    rdi,rbx
 2235b6a:	e8 e1 ae 1b 04       	call   63f0a50
