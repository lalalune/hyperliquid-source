
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000044d6680 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871db0>:
 44d6680:	55                   	push   rbp
 44d6681:	41 57                	push   r15
 44d6683:	41 56                	push   r14
 44d6685:	41 55                	push   r13
 44d6687:	41 54                	push   r12
 44d6689:	53                   	push   rbx
 44d668a:	48 81 ec 58 01 00 00 	sub    rsp,0x158
 44d6691:	49 89 cf             	mov    r15,rcx
 44d6694:	49 89 f6             	mov    r14,rsi
 44d6697:	48 89 fb             	mov    rbx,rdi
 44d669a:	8b 42 18             	mov    eax,DWORD PTR [rdx+0x18]
 44d669d:	89 84 24 8c 00 00 00 	mov    DWORD PTR [rsp+0x8c],eax
 44d66a4:	0f 10 42 08          	movups xmm0,XMMWORD PTR [rdx+0x8]
 44d66a8:	0f 11 44 24 7c       	movups XMMWORD PTR [rsp+0x7c],xmm0
 44d66ad:	48 8b 2a             	mov    rbp,QWORD PTR [rdx]
 44d66b0:	48 89 6c 24 68       	mov    QWORD PTR [rsp+0x68],rbp
 44d66b5:	8b 41 08             	mov    eax,DWORD PTR [rcx+0x8]
 44d66b8:	89 44 24 78          	mov    DWORD PTR [rsp+0x78],eax
 44d66bc:	48 8b 01             	mov    rax,QWORD PTR [rcx]
 44d66bf:	48 89 44 24 70       	mov    QWORD PTR [rsp+0x70],rax
 44d66c4:	48 8d b7 60 01 00 00 	lea    rsi,[rdi+0x160]
 44d66cb:	41 0f 10 06          	movups xmm0,XMMWORD PTR [r14]
 44d66cf:	41 0f 10 4e 10       	movups xmm1,XMMWORD PTR [r14+0x10]
 44d66d4:	41 0f 10 56 20       	movups xmm2,XMMWORD PTR [r14+0x20]
 44d66d9:	41 0f 10 5e 30       	movups xmm3,XMMWORD PTR [r14+0x30]
 44d66de:	0f 29 5c 24 30       	movaps XMMWORD PTR [rsp+0x30],xmm3
 44d66e3:	0f 29 54 24 20       	movaps XMMWORD PTR [rsp+0x20],xmm2
 44d66e8:	0f 29 4c 24 10       	movaps XMMWORD PTR [rsp+0x10],xmm1
 44d66ed:	0f 29 04 24          	movaps XMMWORD PTR [rsp],xmm0
 44d66f1:	48 8d bc 24 90 00 00 	lea    rdi,[rsp+0x90]
 44d66f8:	00 
 44d66f9:	48 89 e2             	mov    rdx,rsp
 44d66fc:	e8 af 54 7f ff       	call   3ccbbb0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x207c880>
 44d6701:	0f b6 84 24 e8 00 00 	movzx  eax,BYTE PTR [rsp+0xe8]
 44d6708:	00 
 44d6709:	3c 07                	cmp    al,0x7
 44d670b:	75 42                	jne    44d674f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871ce1>
 44d670d:	48 83 bc 24 90 00 00 	cmp    QWORD PTR [rsp+0x90],0x0
 44d6714:	00 00 
 44d6716:	0f 85 1b 02 00 00    	jne    44d6937 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871af9>
 44d671c:	48 8b 84 24 a0 00 00 	mov    rax,QWORD PTR [rsp+0xa0]
 44d6723:	00 
 44d6724:	48 8b 8c 24 98 00 00 	mov    rcx,QWORD PTR [rsp+0x98]
 44d672b:	00 
 44d672c:	48 3b 41 18          	cmp    rax,QWORD PTR [rcx+0x18]
 44d6730:	0f 82 01 02 00 00    	jb     44d6937 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871af9>
 44d6736:	48 8d 3d 10 fb 2e fc 	lea    rdi,[rip+0xfffffffffc2efb10]        # 7c624d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x55821e3>
 44d673d:	48 8d 15 2c 75 fa 01 	lea    rdx,[rip+0x1fa752c]        # 647dc70 <__register_atfork@plt+0x8c0e0>
 44d6744:	be 14 00 00 00       	mov    esi,0x14
 44d6749:	ff 15 21 90 00 02    	call   QWORD PTR [rip+0x2009021]        # 64df770 <__register_atfork@plt+0xedbe0>
 44d674f:	3c 06                	cmp    al,0x6
 44d6751:	0f 85 82 00 00 00    	jne    44d67d9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871c57>
 44d6757:	4c 8b ac 24 90 00 00 	mov    r13,QWORD PTR [rsp+0x90]
 44d675e:	00 
 44d675f:	4c 8b a4 24 98 00 00 	mov    r12,QWORD PTR [rsp+0x98]
 44d6766:	00 
 44d6767:	0f 10 84 24 d0 00 00 	movups xmm0,XMMWORD PTR [rsp+0xd0]
 44d676e:	00 
 44d676f:	0f 29 44 24 30       	movaps XMMWORD PTR [rsp+0x30],xmm0
 44d6774:	0f 10 84 24 c0 00 00 	movups xmm0,XMMWORD PTR [rsp+0xc0]
 44d677b:	00 
 44d677c:	0f 29 44 24 20       	movaps XMMWORD PTR [rsp+0x20],xmm0
 44d6781:	0f 10 84 24 b0 00 00 	movups xmm0,XMMWORD PTR [rsp+0xb0]
 44d6788:	00 
 44d6789:	0f 29 44 24 10       	movaps XMMWORD PTR [rsp+0x10],xmm0
 44d678e:	0f 10 84 24 a0 00 00 	movups xmm0,XMMWORD PTR [rsp+0xa0]
 44d6795:	00 
 44d6796:	0f 29 04 24          	movaps XMMWORD PTR [rsp],xmm0
 44d679a:	0f 10 44 24 68       	movups xmm0,XMMWORD PTR [rsp+0x68]
 44d679f:	0f 10 4c 24 78       	movups xmm1,XMMWORD PTR [rsp+0x78]
 44d67a4:	0f 29 44 24 40       	movaps XMMWORD PTR [rsp+0x40],xmm0
 44d67a9:	0f 29 4c 24 50       	movaps XMMWORD PTR [rsp+0x50],xmm1
 44d67ae:	48 8b 84 24 88 00 00 	mov    rax,QWORD PTR [rsp+0x88]
 44d67b5:	00 
 44d67b6:	48 89 44 24 60       	mov    QWORD PTR [rsp+0x60],rax
 44d67bb:	48 89 e2             	mov    rdx,rsp
 44d67be:	4c 89 e7             	mov    rdi,r12
 44d67c1:	4c 89 ee             	mov    rsi,r13
 44d67c4:	e8 37 7c 07 00       	call   454e400 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17fa030>
 44d67c9:	4d 3b 6c 24 18       	cmp    r13,QWORD PTR [r12+0x18]
 44d67ce:	0f 82 96 00 00 00    	jb     44d686a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871bc6>
 44d67d4:	e9 72 01 00 00       	jmp    44d694b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871ae5>
 44d67d9:	0f 10 84 24 e0 00 00 	movups xmm0,XMMWORD PTR [rsp+0xe0]
 44d67e0:	00 
 44d67e1:	0f 29 84 24 40 01 00 	movaps XMMWORD PTR [rsp+0x140],xmm0
 44d67e8:	00 
 44d67e9:	0f 10 84 24 d0 00 00 	movups xmm0,XMMWORD PTR [rsp+0xd0]
 44d67f0:	00 
 44d67f1:	0f 29 84 24 30 01 00 	movaps XMMWORD PTR [rsp+0x130],xmm0
 44d67f8:	00 
 44d67f9:	0f 10 84 24 90 00 00 	movups xmm0,XMMWORD PTR [rsp+0x90]
 44d6800:	00 
 44d6801:	0f 10 8c 24 a0 00 00 	movups xmm1,XMMWORD PTR [rsp+0xa0]
 44d6808:	00 
 44d6809:	0f 10 94 24 b0 00 00 	movups xmm2,XMMWORD PTR [rsp+0xb0]
 44d6810:	00 
 44d6811:	0f 10 9c 24 c0 00 00 	movups xmm3,XMMWORD PTR [rsp+0xc0]
 44d6818:	00 
 44d6819:	0f 29 9c 24 20 01 00 	movaps XMMWORD PTR [rsp+0x120],xmm3
 44d6820:	00 
 44d6821:	0f 29 94 24 10 01 00 	movaps XMMWORD PTR [rsp+0x110],xmm2
 44d6828:	00 
 44d6829:	0f 29 8c 24 00 01 00 	movaps XMMWORD PTR [rsp+0x100],xmm1
 44d6830:	00 
 44d6831:	0f 29 84 24 f0 00 00 	movaps XMMWORD PTR [rsp+0xf0],xmm0
 44d6838:	00 
 44d6839:	48 89 e7             	mov    rdi,rsp
 44d683c:	48 8d b4 24 f0 00 00 	lea    rsi,[rsp+0xf0]
 44d6843:	00 
 44d6844:	48 8d 54 24 68       	lea    rdx,[rsp+0x68]
 44d6849:	e8 22 9b 23 ff       	call   3710370 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26380c0>
 44d684e:	48 83 3c 24 00       	cmp    QWORD PTR [rsp],0x0
 44d6853:	75 15                	jne    44d686a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871bc6>
 44d6855:	4c 8b 64 24 08       	mov    r12,QWORD PTR [rsp+0x8]
 44d685a:	4c 8b 6c 24 10       	mov    r13,QWORD PTR [rsp+0x10]
 44d685f:	4d 3b 6c 24 18       	cmp    r13,QWORD PTR [r12+0x18]
 44d6864:	0f 83 e1 00 00 00    	jae    44d694b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871ae5>
 44d686a:	41 8b 47 08          	mov    eax,DWORD PTR [r15+0x8]
 44d686e:	89 44 24 08          	mov    DWORD PTR [rsp+0x8],eax
 44d6872:	49 8b 07             	mov    rax,QWORD PTR [r15]
 44d6875:	48 89 04 24          	mov    QWORD PTR [rsp],rax
 44d6879:	41 0f 10 06          	movups xmm0,XMMWORD PTR [r14]
 44d687d:	41 0f 10 4e 10       	movups xmm1,XMMWORD PTR [r14+0x10]
 44d6882:	41 0f 10 56 20       	movups xmm2,XMMWORD PTR [r14+0x20]
 44d6887:	41 0f 10 5e 30       	movups xmm3,XMMWORD PTR [r14+0x30]
 44d688c:	0f 11 5c 24 40       	movups XMMWORD PTR [rsp+0x40],xmm3
 44d6891:	0f 11 54 24 30       	movups XMMWORD PTR [rsp+0x30],xmm2
 44d6896:	0f 11 4c 24 20       	movups XMMWORD PTR [rsp+0x20],xmm1
 44d689b:	0f 11 44 24 10       	movups XMMWORD PTR [rsp+0x10],xmm0
 44d68a0:	48 8b 53 60          	mov    rdx,QWORD PTR [rbx+0x60]
 44d68a4:	48 8b 4b 78          	mov    rcx,QWORD PTR [rbx+0x78]
 44d68a8:	48 39 d1             	cmp    rcx,rdx
 44d68ab:	75 12                	jne    44d68bf <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871b71>
 44d68ad:	48 8d 7b 60          	lea    rdi,[rbx+0x60]
 44d68b1:	ff 15 d9 be 00 02    	call   QWORD PTR [rip+0x200bed9]        # 64e2790 <__register_atfork@plt+0xf0c00>
 44d68b7:	48 8b 53 60          	mov    rdx,QWORD PTR [rbx+0x60]
 44d68bb:	48 8b 4b 78          	mov    rcx,QWORD PTR [rbx+0x78]
 44d68bf:	48 8d 41 01          	lea    rax,[rcx+0x1]
 44d68c3:	48 89 43 78          	mov    QWORD PTR [rbx+0x78],rax
 44d68c7:	48 03 4b 70          	add    rcx,QWORD PTR [rbx+0x70]
 44d68cb:	31 c0                	xor    eax,eax
 44d68cd:	48 39 d1             	cmp    rcx,rdx
 44d68d0:	be 00 00 00 00       	mov    esi,0x0
 44d68d5:	48 0f 43 f2          	cmovae rsi,rdx
 44d68d9:	48 29 f1             	sub    rcx,rsi
 44d68dc:	48 8b 53 68          	mov    rdx,QWORD PTR [rbx+0x68]
 44d68e0:	48 8d 0c 89          	lea    rcx,[rcx+rcx*4]
 44d68e4:	48 c1 e1 04          	shl    rcx,0x4
 44d68e8:	0f 10 44 24 40       	movups xmm0,XMMWORD PTR [rsp+0x40]
 44d68ed:	0f 11 44 0a 40       	movups XMMWORD PTR [rdx+rcx*1+0x40],xmm0
 44d68f2:	0f 10 04 24          	movups xmm0,XMMWORD PTR [rsp]
 44d68f6:	0f 10 4c 24 10       	movups xmm1,XMMWORD PTR [rsp+0x10]
 44d68fb:	0f 10 54 24 20       	movups xmm2,XMMWORD PTR [rsp+0x20]
 44d6900:	0f 10 5c 24 30       	movups xmm3,XMMWORD PTR [rsp+0x30]
 44d6905:	0f 11 5c 0a 30       	movups XMMWORD PTR [rdx+rcx*1+0x30],xmm3
 44d690a:	0f 11 54 0a 20       	movups XMMWORD PTR [rdx+rcx*1+0x20],xmm2
 44d690f:	0f 11 4c 0a 10       	movups XMMWORD PTR [rdx+rcx*1+0x10],xmm1
 44d6914:	0f 11 04 0a          	movups XMMWORD PTR [rdx+rcx*1],xmm0
 44d6918:	49 8b 0e             	mov    rcx,QWORD PTR [r14]
 44d691b:	48 3b 8b d0 01 00 00 	cmp    rcx,QWORD PTR [rbx+0x1d0]
 44d6922:	76 15                	jbe    44d6939 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871af7>
 44d6924:	8b 05 ae 98 01 02    	mov    eax,DWORD PTR [rip+0x20198ae]        # 64f01d8 <__register_atfork@plt+0xfe648>
 44d692a:	85 c0                	test   eax,eax
 44d692c:	75 36                	jne    44d6964 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871acc>
 44d692e:	48 81 fd 40 4b 4c 00 	cmp    rbp,0x4c4b40
 44d6935:	73 74                	jae    44d69ab <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871a85>
 44d6937:	31 c0                	xor    eax,eax
 44d6939:	48 81 c4 58 01 00 00 	add    rsp,0x158
 44d6940:	5b                   	pop    rbx
 44d6941:	41 5c                	pop    r12
 44d6943:	41 5d                	pop    r13
 44d6945:	41 5e                	pop    r14
 44d6947:	41 5f                	pop    r15
 44d6949:	5d                   	pop    rbp
 44d694a:	c3                   	ret
 44d694b:	48 8d 3d fb f8 2e fc 	lea    rdi,[rip+0xfffffffffc2ef8fb]        # 7c624d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x55821e3>
 44d6952:	48 8d 15 2f 73 fa 01 	lea    rdx,[rip+0x1fa732f]        # 647dc88 <__register_atfork@plt+0x8c0f8>
 44d6959:	be 14 00 00 00       	mov    esi,0x14
 44d695e:	ff 15 0c 8e 00 02    	call   QWORD PTR [rip+0x2008e0c]        # 64df770 <__register_atfork@plt+0xedbe0>
 44d6964:	48 8d 05 55 98 01 02 	lea    rax,[rip+0x2019855]        # 64f01c0 <__register_atfork@plt+0xfe630>
 44d696b:	48 89 84 24 f0 00 00 	mov    QWORD PTR [rsp+0xf0],rax
 44d6972:	00 
 44d6973:	48 8d 84 24 f0 00 00 	lea    rax,[rsp+0xf0]
 44d697a:	00 
 44d697b:	48 89 04 24          	mov    QWORD PTR [rsp],rax
 44d697f:	48 8d 3d 52 98 01 02 	lea    rdi,[rip+0x2019852]        # 64f01d8 <__register_atfork@plt+0xfe648>
 44d6986:	48 8d 0d c3 78 f2 01 	lea    rcx,[rip+0x1f278c3]        # 63fe250 <__register_atfork@plt+0xc6c0>
 44d698d:	4c 8d 05 e4 78 f2 01 	lea    r8,[rip+0x1f278e4]        # 63fe278 <__register_atfork@plt+0xc6e8>
 44d6994:	48 89 e2             	mov    rdx,rsp
 44d6997:	be 01 00 00 00       	mov    esi,0x1
 44d699c:	ff 15 4e 90 00 02    	call   QWORD PTR [rip+0x200904e]        # 64df9f0 <__register_atfork@plt+0xede60>
 44d69a2:	48 81 fd 40 4b 4c 00 	cmp    rbp,0x4c4b40
 44d69a9:	72 8c                	jb     44d6937 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871af9>
 44d69ab:	4c 8b b3 c8 01 00 00 	mov    r14,QWORD PTR [rbx+0x1c8]
 44d69b2:	4c 89 f0             	mov    rax,r14
 44d69b5:	48 01 e8             	add    rax,rbp
 44d69b8:	72 0e                	jb     44d69c8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871a68>
 44d69ba:	48 89 83 c8 01 00 00 	mov    QWORD PTR [rbx+0x1c8],rax
 44d69c1:	b0 01                	mov    al,0x1
 44d69c3:	e9 71 ff ff ff       	jmp    44d6939 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871af7>
 44d69c8:	48 8d 35 71 53 fb 01 	lea    rsi,[rip+0x1fb5371]        # 648bd40 <__register_atfork@plt+0x9a1b0>
 44d69cf:	31 ff                	xor    edi,edi
 44d69d1:	ff 15 d1 e4 00 02    	call   QWORD PTR [rip+0x200e4d1]        # 64e4ea8 <__register_atfork@plt+0xf3318>
 44d69d7:	49 01 ee             	add    r14,rbp
 44d69da:	48 c7 c0 ff ff ff ff 	mov    rax,0xffffffffffffffff
 44d69e1:	49 0f 43 c6          	cmovae rax,r14
 44d69e5:	eb d3                	jmp    44d69ba <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1871a76>
