
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000003694920 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3b10>:
 3694920:	55                   	push   rbp
 3694921:	41 57                	push   r15
 3694923:	41 56                	push   r14
 3694925:	41 55                	push   r13
 3694927:	41 54                	push   r12
 3694929:	53                   	push   rbx
 369492a:	50                   	push   rax
 369492b:	4d 89 c4             	mov    r12,r8
 369492e:	89 cd                	mov    ebp,ecx
 3694930:	49 89 d6             	mov    r14,rdx
 3694933:	49 89 f7             	mov    r15,rsi
 3694936:	48 89 fb             	mov    rbx,rdi
 3694939:	48 89 14 24          	mov    QWORD PTR [rsp],rdx
 369493d:	4d 8b 28             	mov    r13,QWORD PTR [r8]
 3694940:	4c 89 e8             	mov    rax,r13
 3694943:	48 f7 d8             	neg    rax
 3694946:	0f 81 87 00 00 00    	jno    36949d3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3a5d>
 369494c:	49 8b 44 24 08       	mov    rax,QWORD PTR [r12+0x8]
 3694951:	48 85 c0             	test   rax,rax
 3694954:	0f 84 b5 00 00 00    	je     3694a0f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3a21>
 369495a:	49 8b 4c 24 10       	mov    rcx,QWORD PTR [r12+0x10]
 369495f:	0f b7 b0 f2 07 00 00 	movzx  esi,WORD PTR [rax+0x7f2]
 3694966:	4c 69 c6 b0 00 00 00 	imul   r8,rsi,0xb0
 369496d:	48 c7 c2 ff ff ff ff 	mov    rdx,0xffffffffffffffff
 3694974:	31 ff                	xor    edi,edi
 3694976:	66 2e 0f 1f 84 00 00 	cs nop WORD PTR [rax+rax*1+0x0]
 369497d:	00 00 00 
 3694980:	4d 89 c1             	mov    r9,r8
 3694983:	49 01 f9             	add    r9,rdi
 3694986:	74 38                	je     36949c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3a70>
 3694988:	4c 3b b4 d0 a0 07 00 	cmp    r14,QWORD PTR [rax+rdx*8+0x7a0]
 369498f:	00 
 3694990:	41 0f 97 c1          	seta   r9b
 3694994:	41 80 d9 00          	sbb    r9b,0x0
 3694998:	48 81 c7 50 ff ff ff 	add    rdi,0xffffffffffffff50
 369499f:	48 ff c2             	inc    rdx
 36949a2:	41 80 f9 01          	cmp    r9b,0x1
 36949a6:	74 d8                	je     3694980 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3ab0>
 36949a8:	41 0f b6 f1          	movzx  esi,r9b
 36949ac:	85 f6                	test   esi,esi
 36949ae:	74 69                	je     3694a19 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3a17>
 36949b0:	eb 11                	jmp    36949c3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3a6d>
 36949b2:	66 66 66 66 66 2e 0f 	data16 data16 data16 data16 cs nop WORD PTR [rax+rax*1+0x0]
 36949b9:	1f 84 00 00 00 00 00 
 36949c0:	48 89 f2             	mov    rdx,rsi
 36949c3:	48 83 e9 01          	sub    rcx,0x1
 36949c7:	72 46                	jb     3694a0f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3a21>
 36949c9:	48 8b 84 d0 f8 07 00 	mov    rax,QWORD PTR [rax+rdx*8+0x7f8]
 36949d0:	00 
 36949d1:	eb 8c                	jmp    369495f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3ad1>
 36949d3:	48 89 e6             	mov    rsi,rsp
 36949d6:	4c 89 e7             	mov    rdi,r12
 36949d9:	e8 32 1a ec 00       	call   4556410 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17f2020>
 36949de:	a8 01                	test   al,0x1
 36949e0:	75 2d                	jne    3694a0f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3a21>
 36949e2:	49 3b 54 24 18       	cmp    rdx,QWORD PTR [r12+0x18]
 36949e7:	73 26                	jae    3694a0f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3a21>
 36949e9:	49 03 54 24 10       	add    rdx,QWORD PTR [r12+0x10]
 36949ee:	31 c0                	xor    eax,eax
 36949f0:	4c 39 ea             	cmp    rdx,r13
 36949f3:	49 0f 43 c5          	cmovae rax,r13
 36949f7:	48 29 c2             	sub    rdx,rax
 36949fa:	49 8b 44 24 08       	mov    rax,QWORD PTR [r12+0x8]
 36949ff:	48 69 ca b8 00 00 00 	imul   rcx,rdx,0xb8
 3694a06:	48 01 c8             	add    rax,rcx
 3694a09:	48 83 c0 08          	add    rax,0x8
 3694a0d:	eb 13                	jmp    3694a22 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3a0e>
 3694a0f:	66 c7 03 01 09       	mov    WORD PTR [rbx],0x901
 3694a14:	e9 7e 01 00 00       	jmp    3694b97 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3899>
 3694a19:	48 29 f8             	sub    rax,rdi
 3694a1c:	48 05 50 ff ff ff    	add    rax,0xffffffffffffff50
 3694a22:	48 b9 00 00 00 00 00 	movabs rcx,0x8000000000000000
 3694a29:	00 00 80 
 3694a2c:	89 ea                	mov    edx,ebp
 3694a2e:	80 f2 01             	xor    dl,0x1
 3694a31:	44 0f b6 e2          	movzx  r12d,dl
 3694a35:	44 89 e2             	mov    edx,r12d
 3694a38:	c1 e2 05             	shl    edx,0x5
 3694a3b:	4c 8b 54 10 58       	mov    r10,QWORD PTR [rax+rdx*1+0x58]
 3694a40:	4c 89 34 24          	mov    QWORD PTR [rsp],r14
 3694a44:	4d 8b 2f             	mov    r13,QWORD PTR [r15]
 3694a47:	49 39 cd             	cmp    r13,rcx
 3694a4a:	75 76                	jne    3694ac2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b396e>
 3694a4c:	49 8b 47 08          	mov    rax,QWORD PTR [r15+0x8]
 3694a50:	48 85 c0             	test   rax,rax
 3694a53:	0f 84 a6 00 00 00    	je     3694aff <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3931>
 3694a59:	49 8b 4f 10          	mov    rcx,QWORD PTR [r15+0x10]
 3694a5d:	0f b7 b0 c2 01 00 00 	movzx  esi,WORD PTR [rax+0x1c2]
 3694a64:	41 89 f0             	mov    r8d,esi
 3694a67:	41 c1 e0 05          	shl    r8d,0x5
 3694a6b:	48 c7 c2 ff ff ff ff 	mov    rdx,0xffffffffffffffff
 3694a72:	31 ff                	xor    edi,edi
 3694a74:	66 66 66 2e 0f 1f 84 	data16 data16 cs nop WORD PTR [rax+rax*1+0x0]
 3694a7b:	00 00 00 00 00 
 3694a80:	4d 89 c1             	mov    r9,r8
 3694a83:	49 01 f9             	add    r9,rdi
 3694a86:	74 27                	je     3694aaf <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3981>
 3694a88:	4c 3b b4 d0 70 01 00 	cmp    r14,QWORD PTR [rax+rdx*8+0x170]
 3694a8f:	00 
 3694a90:	41 0f 97 c1          	seta   r9b
 3694a94:	41 80 d9 00          	sbb    r9b,0x0
 3694a98:	48 83 c7 e0          	add    rdi,0xffffffffffffffe0
 3694a9c:	48 ff c2             	inc    rdx
 3694a9f:	41 80 f9 01          	cmp    r9b,0x1
 3694aa3:	74 db                	je     3694a80 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b39b0>
 3694aa5:	41 0f b6 f1          	movzx  esi,r9b
 3694aa9:	85 f6                	test   esi,esi
 3694aab:	74 5f                	je     3694b0c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3924>
 3694aad:	eb 03                	jmp    3694ab2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b397e>
 3694aaf:	48 89 f2             	mov    rdx,rsi
 3694ab2:	48 83 e9 01          	sub    rcx,0x1
 3694ab6:	72 47                	jb     3694aff <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3931>
 3694ab8:	48 8b 84 d0 c8 01 00 	mov    rax,QWORD PTR [rax+rdx*8+0x1c8]
 3694abf:	00 
 3694ac0:	eb 9b                	jmp    3694a5d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b39d3>
 3694ac2:	48 89 e6             	mov    rsi,rsp
 3694ac5:	4c 89 ff             	mov    rdi,r15
 3694ac8:	4d 89 d6             	mov    r14,r10
 3694acb:	e8 e0 6c ec 00       	call   455b7b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17ecc80>
 3694ad0:	a8 01                	test   al,0x1
 3694ad2:	75 2b                	jne    3694aff <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3931>
 3694ad4:	49 3b 57 18          	cmp    rdx,QWORD PTR [r15+0x18]
 3694ad8:	73 25                	jae    3694aff <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b3931>
 3694ada:	4d 89 f2             	mov    r10,r14
 3694add:	49 03 57 10          	add    rdx,QWORD PTR [r15+0x10]
 3694ae1:	31 c0                	xor    eax,eax
 3694ae3:	4c 39 ea             	cmp    rdx,r13
 3694ae6:	49 0f 43 c5          	cmovae rax,r13
 3694aea:	48 29 c2             	sub    rdx,rax
 3694aed:	49 8b 47 08          	mov    rax,QWORD PTR [r15+0x8]
 3694af1:	48 8d 0c 92          	lea    rcx,[rdx+rdx*4]
 3694af5:	48 8d 04 c8          	lea    rax,[rax+rcx*8]
 3694af9:	48 83 c0 08          	add    rax,0x8
 3694afd:	eb 14                	jmp    3694b13 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b391d>
 3694aff:	48 c7 43 08 00 00 00 	mov    QWORD PTR [rbx+0x8],0x0
 3694b06:	00 
 3694b07:	e9 87 00 00 00       	jmp    3694b93 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b389d>
 3694b0c:	48 29 f8             	sub    rax,rdi
 3694b0f:	48 83 c0 e0          	add    rax,0xffffffffffffffe0
 3694b13:	41 c1 e4 04          	shl    r12d,0x4
 3694b17:	4e 8b 74 20 08       	mov    r14,QWORD PTR [rax+r12*1+0x8]
 3694b1c:	4c 89 f0             	mov    rax,r14
 3694b1f:	49 f7 e2             	mul    r10
 3694b22:	49 89 d7             	mov    r15,rdx
 3694b25:	49 89 c4             	mov    r12,rax
 3694b28:	49 bd 00 40 7a 10 f3 	movabs r13,0x5af3107a4000
 3694b2f:	5a 00 00 
 3694b32:	48 89 c7             	mov    rdi,rax
 3694b35:	48 89 d6             	mov    rsi,rdx
 3694b38:	4c 89 ea             	mov    rdx,r13
 3694b3b:	31 c9                	xor    ecx,ecx
 3694b3d:	ff 15 b5 af e4 02    	call   QWORD PTR [rip+0x2e4afb5]        # 64dfaf8 <__register_atfork@plt+0xedf68>
 3694b43:	48 89 c1             	mov    rcx,rax
 3694b46:	48 89 d6             	mov    rsi,rdx
 3694b49:	40 84 ed             	test   bpl,bpl
 3694b4c:	74 22                	je     3694b70 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b38c0>
 3694b4e:	48 89 c8             	mov    rax,rcx
 3694b51:	49 f7 e5             	mul    r13
 3694b54:	4c 0f af ee          	imul   r13,rsi
 3694b58:	49 01 d5             	add    r13,rdx
 3694b5b:	49 29 c4             	sub    r12,rax
 3694b5e:	4d 19 ef             	sbb    r15,r13
 3694b61:	31 c0                	xor    eax,eax
 3694b63:	4d 09 e7             	or     r15,r12
 3694b66:	0f 95 c0             	setne  al
 3694b69:	48 01 c1             	add    rcx,rax
 3694b6c:	48 83 d6 00          	adc    rsi,0x0
 3694b70:	48 85 f6             	test   rsi,rsi
 3694b73:	74 08                	je     3694b7d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b38b3>
 3694b75:	c6 43 01 03          	mov    BYTE PTR [rbx+0x1],0x3
 3694b79:	b0 01                	mov    al,0x1
 3694b7b:	eb 18                	jmp    3694b95 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b389b>
 3694b7d:	4d 85 f6             	test   r14,r14
 3694b80:	75 0d                	jne    3694b8f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b38a1>
 3694b82:	48 09 ce             	or     rsi,rcx
 3694b85:	74 08                	je     3694b8f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b38a1>
 3694b87:	c6 43 01 02          	mov    BYTE PTR [rbx+0x1],0x2
 3694b8b:	b0 01                	mov    al,0x1
 3694b8d:	eb 06                	jmp    3694b95 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26b389b>
 3694b8f:	48 89 4b 08          	mov    QWORD PTR [rbx+0x8],rcx
 3694b93:	31 c0                	xor    eax,eax
 3694b95:	88 03                	mov    BYTE PTR [rbx],al
 3694b97:	48 89 d8             	mov    rax,rbx
 3694b9a:	48 83 c4 08          	add    rsp,0x8
 3694b9e:	5b                   	pop    rbx
 3694b9f:	41 5c                	pop    r12
 3694ba1:	41 5d                	pop    r13
 3694ba3:	41 5e                	pop    r14
 3694ba5:	41 5f                	pop    r15
 3694ba7:	5d                   	pop    rbp
 3694ba8:	c3                   	ret
