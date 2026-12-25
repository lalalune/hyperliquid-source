
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000036c5720 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2682d10>:
 36c5720:	41 57                	push   r15
 36c5722:	41 56                	push   r14
 36c5724:	41 55                	push   r13
 36c5726:	41 54                	push   r12
 36c5728:	53                   	push   rbx
 36c5729:	48 81 ec 00 01 00 00 	sub    rsp,0x100
 36c5730:	49 89 f6             	mov    r14,rsi
 36c5733:	48 89 fb             	mov    rbx,rdi
 36c5736:	48 8b 06             	mov    rax,QWORD PTR [rsi]
 36c5739:	48 2d 86 00 00 00    	sub    rax,0x86
 36c573f:	b9 14 00 00 00       	mov    ecx,0x14
 36c5744:	48 0f 43 c8          	cmovae rcx,rax
 36c5748:	49 bc 00 00 00 00 00 	movabs r12,0x8000000000000000
 36c574f:	00 00 80
 36c5752:	48 8d 05 17 5e 0d fd 	lea    rax,[rip+0xfffffffffd0d5e17]        # 79b570 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x55acec0>
 36c5759:	48 63 0c 88          	movsxd rcx,DWORD PTR [rax+rcx*4]
 36c575d:	48 01 c1             	add    rcx,rax
 36c5760:	ff e1                	jmp    rcx
 36c5762:	4c 89 64 24 08       	mov    QWORD PTR [rsp+0x8],r12
 36c5767:	66 c7 04 24 a2 01    	mov    WORD PTR [rsp],0x1a2
 36c576d:	bf 01 00 00 00       	mov    edi,0x1
 36c5772:	ff 15 08 9d e1 02    	call   QWORD PTR [rip+0x2e19d08]        # 64df480 <__register_atfork@plt+0xed8f0>
 36c5778:	48 85 c0             	test   rax,rax
 36c577b:	0f 84 97 02 00 00    	je     36c5a18 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2682a18>
 36c5781:	49 89 c7             	mov    r15,rax
 36c5784:	c6 00 00             	mov    BYTE PTR [rax],0x0
 36c5787:	48 c7 84 24 80 00 00 	mov    QWORD PTR [rsp+0x80],0x0
 36c578e:	00 00 00 00 00
 36c5793:	48 c7 84 24 88 00 00 	mov    QWORD PTR [rsp+0x88],0x1
 36c579a:	00 01 00 00 00
 36c579f:	48 c7 84 24 90 00 00 	mov    QWORD PTR [rsp+0x90],0x0
 36c57a6:	00 00 00 00 00
 36c57ab:	48 8d 84 24 80 00 00 	lea    rax,[rsp+0x80]
 36c57b2:	00
 36c57b3:	48 89 44 24 70       	mov    QWORD PTR [rsp+0x70],rax
 36c57b8:	c7 44 24 78 00 04 00 	mov    DWORD PTR [rsp+0x78],0x400
 36c57bf:	00
 36c57c0:	c6 44 24 7c 00       	mov    BYTE PTR [rsp+0x7c],0x0
 36c57c5:	48 8d bc 24 b0 00 00 	lea    rdi,[rsp+0xb0]
 36c57cc:	00
 36c57cd:	48 8d 54 24 70       	lea    rdx,[rsp+0x70]
 36c57d2:	4c 89 f6             	mov    rsi,r14
 36c57d5:	e8 26 be fe ff       	call   36b1600 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2696e30>
 36c57da:	4c 8b ac 24 b0 00 00 	mov    r13,QWORD PTR [rsp+0xb0]
 36c57e1:	00
 36c57e2:	49 83 c4 04          	add    r12,0x4
 36c57e6:	4d 39 e5             	cmp    r13,r12
 36c57e9:	0f 85 90 00 00 00    	jne    36c587f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2682bb1>
 36c57ef:	48 8d 84 24 88 00 00 	lea    rax,[rsp+0x88]
 36c57f6:	00
 36c57f7:	4c 8b b4 24 80 00 00 	mov    r14,QWORD PTR [rsp+0x80]
 36c57fe:	00
 36c57ff:	0f 10 00             	movups xmm0,XMMWORD PTR [rax]
 36c5802:	0f 29 44 24 70       	movaps XMMWORD PTR [rsp+0x70],xmm0
 36c5807:	4c 89 74 24 18       	mov    QWORD PTR [rsp+0x18],r14
 36c580c:	0f 11 44 24 20       	movups XMMWORD PTR [rsp+0x20],xmm0
 36c5811:	48 c7 04 24 01 00 00 	mov    QWORD PTR [rsp],0x1
 36c5818:	00
 36c5819:	4c 89 7c 24 08       	mov    QWORD PTR [rsp+0x8],r15
 36c581e:	48 c7 44 24 10 01 00 	mov    QWORD PTR [rsp+0x10],0x1
 36c5825:	00 00
 36c5827:	48 8d bc 24 b0 00 00 	lea    rdi,[rsp+0xb0]
 36c582e:	00
 36c582f:	48 89 e6             	mov    rsi,rsp
 36c5832:	ba 02 00 00 00       	mov    edx,0x2
 36c5837:	e8 e4 8f 6d 00       	call   3d9e820 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fa9c10>
 36c583c:	be 01 00 00 00       	mov    esi,0x1
 36c5841:	4c 89 ff             	mov    rdi,r15
 36c5844:	31 d2                	xor    edx,edx
 36c5846:	ff 15 54 9c e1 02    	call   QWORD PTR [rip+0x2e19c54]        # 64df4a0 <__register_atfork@plt+0xed910>
 36c584c:	4d 85 f6             	test   r14,r14
 36c584f:	74 10                	je     36c5861 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2682bcf>
 36c5851:	48 8b 7c 24 20       	mov    rdi,QWORD PTR [rsp+0x20]
 36c5856:	4c 89 f6             	mov    rsi,r14
 36c5859:	31 d2                	xor    edx,edx
 36c585b:	ff 15 3f 9c e1 02    	call   QWORD PTR [rip+0x2e19c3f]        # 64df4a0 <__register_atfork@plt+0xed910>
 36c5861:	4c 8b ac 24 b0 00 00 	mov    r13,QWORD PTR [rsp+0xb0]
 36c5868:	00
 36c5869:	0f 10 84 24 b8 00 00 	movups xmm0,XMMWORD PTR [rsp+0xb8]
 36c5870:	00
 36c5871:	0f 29 84 24 80 00 00 	movaps XMMWORD PTR [rsp+0x80],xmm0
 36c5878:	00
 36c5879:	66 b8 a2 01          	mov    ax,0x1a2
 36c587d:	eb 4b                	jmp    36c58ca <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2682b66>
 36c587f:	0f 10 84 24 b8 00 00 	movups xmm0,XMMWORD PTR [rsp+0xb8]
 36c5886:	00
 36c5887:	0f 29 44 24 70       	movaps XMMWORD PTR [rsp+0x70],xmm0
 36c588c:	48 8b b4 24 80 00 00 	mov    rsi,QWORD PTR [rsp+0x80]
 36c5893:	00
 36c5894:	48 85 f6             	test   rsi,rsi
 36c5897:	74 10                	je     36c58a9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2682b87>
 36c5899:	48 8b bc 24 88 00 00 	mov    rdi,QWORD PTR [rsp+0x88]
 36c58a0:	00
 36c58a1:	31 d2                	xor    edx,edx
 36c58a3:	ff 15 f7 9b e1 02    	call   QWORD PTR [rip+0x2e19bf7]        # 64df4a0 <__register_atfork@plt+0xed910>
 36c58a9:	0f 28 44 24 70       	movaps xmm0,XMMWORD PTR [rsp+0x70]
 36c58ae:	0f 29 84 24 80 00 00 	movaps XMMWORD PTR [rsp+0x80],xmm0
 36c58b5:	00
 36c58b6:	be 01 00 00 00       	mov    esi,0x1
 36c58bb:	4c 89 ff             	mov    rdi,r15
 36c58be:	31 d2                	xor    edx,edx
 36c58c0:	ff 15 da 9b e1 02    	call   QWORD PTR [rip+0x2e19bda]        # 64df4a0 <__register_atfork@plt+0xed910>
 36c58c6:	66 b8 c1 00          	mov    ax,0xc1
 36c58ca:	66 89 03             	mov    WORD PTR [rbx],ax
 36c58cd:	8b 44 24 70          	mov    eax,DWORD PTR [rsp+0x70]
 36c58d1:	89 43 02             	mov    DWORD PTR [rbx+0x2],eax
 36c58d4:	0f b7 44 24 74       	movzx  eax,WORD PTR [rsp+0x74]
 36c58d9:	66 89 43 06          	mov    WORD PTR [rbx+0x6],ax
 36c58dd:	4c 89 6b 08          	mov    QWORD PTR [rbx+0x8],r13
 36c58e1:	0f 28 84 24 80 00 00 	movaps xmm0,XMMWORD PTR [rsp+0x80]
 36c58e8:	00
 36c58e9:	0f 29 43 10          	movaps XMMWORD PTR [rbx+0x10],xmm0
 36c58ed:	0f 28 84 24 b0 00 00 	movaps xmm0,XMMWORD PTR [rsp+0xb0]
 36c58f4:	00
 36c58f5:	0f 28 8c 24 c0 00 00 	movaps xmm1,XMMWORD PTR [rsp+0xc0]
 36c58fc:	00
 36c58fd:	0f 28 94 24 d0 00 00 	movaps xmm2,XMMWORD PTR [rsp+0xd0]
 36c5904:	00
 36c5905:	0f 28 9c 24 e0 00 00 	movaps xmm3,XMMWORD PTR [rsp+0xe0]
 36c590c:	00
 36c590d:	0f 29 43 20          	movaps XMMWORD PTR [rbx+0x20],xmm0
 36c5911:	0f 29 4b 30          	movaps XMMWORD PTR [rbx+0x30],xmm1
 36c5915:	0f 29 53 40          	movaps XMMWORD PTR [rbx+0x40],xmm2
 36c5919:	0f 29 5b 50          	movaps XMMWORD PTR [rbx+0x50],xmm3
 36c591d:	0f 28 84 24 f0 00 00 	movaps xmm0,XMMWORD PTR [rsp+0xf0]
 36c5924:	00
 36c5925:	0f 29 43 60          	movaps XMMWORD PTR [rbx+0x60],xmm0
 36c5929:	48 89 d8             	mov    rax,rbx
 36c592c:	48 81 c4 00 01 00 00 	add    rsp,0x100
 36c5933:	5b                   	pop    rbx
 36c5934:	41 5c                	pop    r12
 36c5936:	41 5d                	pop    r13
 36c5938:	41 5e                	pop    r14
 36c593a:	41 5f                	pop    r15
 36c593c:	c3                   	ret
 36c593d:	49 8d 76 08          	lea    rsi,[r14+0x8]
 36c5941:	48 89 e7             	mov    rdi,rsp
 36c5944:	ff 15 3e 36 e2 02    	call   QWORD PTR [rip+0x2e2363e]        # 64e8f88 <__register_atfork@plt+0xf73f8>
 36c594a:	eb 0d                	jmp    36c5959 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2682ad7>
 36c594c:	49 8d 76 08          	lea    rsi,[r14+0x8]
 36c5950:	48 89 e7             	mov    rdi,rsp
 36c5953:	ff 15 37 36 e2 02    	call   QWORD PTR [rip+0x2e23637]        # 64e8f90 <__register_atfork@plt+0xf7400>
 36c5959:	0f b7 04 24          	movzx  eax,WORD PTR [rsp]
 36c595d:	3d a2 01 00 00       	cmp    eax,0x1a2
 36c5962:	75 30                	jne    36c5994 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2682a9c>
 36c5964:	4c 8b 6c 24 08       	mov    r13,QWORD PTR [rsp+0x8]
 36c5969:	0f 28 44 24 10       	movaps xmm0,XMMWORD PTR [rsp+0x10]
 36c596e:	0f 29 84 24 a0 00 00 	movaps XMMWORD PTR [rsp+0xa0],xmm0
 36c5975:	00
 36c5976:	4d 39 e5             	cmp    r13,r12
 36c5979:	0f 84 ee fd ff ff    	je     36c576d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2682cc3>
 36c597f:	0f 28 84 24 a0 00 00 	movaps xmm0,XMMWORD PTR [rsp+0xa0]
 36c5986:	00
 36c5987:	0f 11 84 24 b8 00 00 	movups XMMWORD PTR [rsp+0xb8],xmm0
 36c598e:	00
 36c598f:	e9 d5 fe ff ff       	jmp    36c5869 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2682bc7>
 36c5994:	0f b7 4c 24 06       	movzx  ecx,WORD PTR [rsp+0x6]
 36c5999:	66 89 4c 24 74       	mov    WORD PTR [rsp+0x74],cx
 36c599e:	8b 4c 24 02          	mov    ecx,DWORD PTR [rsp+0x2]
 36c59a2:	89 4c 24 70          	mov    DWORD PTR [rsp+0x70],ecx
 36c59a6:	4c 8b 6c 24 08       	mov    r13,QWORD PTR [rsp+0x8]
 36c59ab:	0f 28 44 24 10       	movaps xmm0,XMMWORD PTR [rsp+0x10]
 36c59b0:	0f 29 84 24 a0 00 00 	movaps XMMWORD PTR [rsp+0xa0],xmm0
 36c59b7:	00
 36c59b8:	0f 28 44 24 20       	movaps xmm0,XMMWORD PTR [rsp+0x20]
 36c59bd:	0f 29 84 24 b0 00 00 	movaps XMMWORD PTR [rsp+0xb0],xmm0
 36c59c4:	00
 36c59c5:	0f 28 44 24 30       	movaps xmm0,XMMWORD PTR [rsp+0x30]
 36c59ca:	0f 29 84 24 c0 00 00 	movaps XMMWORD PTR [rsp+0xc0],xmm0
 36c59d1:	00
 36c59d2:	0f 28 44 24 40       	movaps xmm0,XMMWORD PTR [rsp+0x40]
 36c59d7:	0f 29 84 24 d0 00 00 	movaps XMMWORD PTR [rsp+0xd0],xmm0
 36c59de:	00
 36c59df:	0f 28 44 24 50       	movaps xmm0,XMMWORD PTR [rsp+0x50]
 36c59e4:	0f 29 84 24 e0 00 00 	movaps XMMWORD PTR [rsp+0xe0],xmm0
 36c59eb:	00
 36c59ec:	0f 28 44 24 60       	movaps xmm0,XMMWORD PTR [rsp+0x60]
 36c59f1:	0f 29 84 24 f0 00 00 	movaps XMMWORD PTR [rsp+0xf0],xmm0
 36c59f8:	00
 36c59f9:	0f 10 84 24 a0 00 00 	movups xmm0,XMMWORD PTR [rsp+0xa0]
 36c5a00:	00
 36c5a01:	0f 29 84 24 80 00 00 	movaps XMMWORD PTR [rsp+0x80],xmm0
 36c5a08:	00
 36c5a09:	e9 bc fe ff ff       	jmp    36c58ca <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2682b66>
 36c5a0e:	4c 89 64 24 08       	mov    QWORD PTR [rsp+0x8],r12
 36c5a13:	e9 55 fd ff ff       	jmp    36c576d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2682cc3>
 36c5a18:	bf 01 00 00 00       	mov    edi,0x1
 36c5a1d:	be 01 00 00 00       	mov    esi,0x1
 36c5a22:	ff 15 68 9a e1 02    	call   QWORD PTR [rip+0x2e19a68]        # 64df490 <__register_atfork@plt+0xed900>
 36c5a28:	48 89 c3             	mov    rbx,rax
 36c5a2b:	48 89 e7             	mov    rdi,rsp
 36c5a2e:	e8 5d 98 00 00       	call   36cf290 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26791a0>
 36c5a33:	48 89 df             	mov    rdi,rbx
 36c5a36:	e8 15 b0 d2 02       	call   63f0a50 <_Unwind_Resume@plt>
 36c5a3b:	48 89 c3             	mov    rbx,rax
 36c5a3e:	48 8b b4 24 80 00 00 	mov    rsi,QWORD PTR [rsp+0x80]
 36c5a45:	00
 36c5a46:	48 85 f6             	test   rsi,rsi
 36c5a49:	74 10                	je     36c5a5b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26829d5>
 36c5a4b:	48 8b bc 24 88 00 00 	mov    rdi,QWORD PTR [rsp+0x88]
 36c5a52:	00
 36c5a53:	31 d2                	xor    edx,edx
 36c5a55:	ff 15 45 9a e1 02    	call   QWORD PTR [rip+0x2e19a45]        # 64df4a0 <__register_atfork@plt+0xed910>
 36c5a5b:	be 01 00 00 00       	mov    esi,0x1
 36c5a60:	4c 89 ff             	mov    rdi,r15
 36c5a63:	31 d2                	xor    edx,edx
 36c5a65:	ff 15 35 9a e1 02    	call   QWORD PTR [rip+0x2e19a35]        # 64df4a0 <__register_atfork@plt+0xed910>
 36c5a6b:	48 89 df             	mov    rdi,rbx
 36c5a6e:	e8 dd af d2 02       	call   63f0a50 <_Unwind_Resume@plt>
