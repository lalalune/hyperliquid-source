
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000002dd0650 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77de0>:
 2dd0650:	55                   	push   rbp
 2dd0651:	41 57                	push   r15
 2dd0653:	41 56                	push   r14
 2dd0655:	41 55                	push   r13
 2dd0657:	41 54                	push   r12
 2dd0659:	53                   	push   rbx
 2dd065a:	48 81 ec c8 00 00 00 	sub    rsp,0xc8
 2dd0661:	49 89 f6             	mov    r14,rsi
 2dd0664:	48 89 fb             	mov    rbx,rdi
 2dd0667:	4c 8b 2e             	mov    r13,QWORD PTR [rsi]
 2dd066a:	4c 89 e8             	mov    rax,r13
 2dd066d:	48 f7 d8             	neg    rax
 2dd0670:	0f 81 8e 00 00 00    	jno    2dd0704 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77d2c>
 2dd0676:	48 be 00 00 00 00 00 	movabs rsi,0x8000000000000000
 2dd067d:	00 00 80
 2dd0680:	4d 8b 6e 18          	mov    r13,QWORD PTR [r14+0x18]
 2dd0684:	4d 85 ed             	test   r13,r13
 2dd0687:	0f 84 1f 01 00 00    	je     2dd07ac <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77c84>
 2dd068d:	49 8d 6e 08          	lea    rbp,[r14+0x8]
 2dd0691:	48 83 7d 00 00       	cmp    QWORD PTR [rbp+0x0],0x0
 2dd0696:	0f 84 40 04 00 00    	je     2dd0adc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77954>
 2dd069c:	48 89 ef             	mov    rdi,rbp
 2dd069f:	48 89 d6             	mov    rsi,rdx
 2dd06a2:	e8 69 1a f0 fe       	call   1cd2110 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4076320>
 2dd06a7:	49 89 c7             	mov    r15,rax
 2dd06aa:	49 89 d4             	mov    r12,rdx
 2dd06ad:	48 89 44 24 30       	mov    QWORD PTR [rsp+0x30],rax
 2dd06b2:	48 89 54 24 38       	mov    QWORD PTR [rsp+0x38],rdx
 2dd06b7:	48 8d 54 24 30       	lea    rdx,[rsp+0x30]
 2dd06bc:	4c 89 ef             	mov    rdi,r13
 2dd06bf:	48 89 ee             	mov    rsi,rbp
 2dd06c2:	e8 19 fd ef fe       	call   1cd03e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x4078050>
 2dd06c7:	48 be 00 00 00 00 00 	movabs rsi,0x8000000000000000
 2dd06ce:	00 00 80
 2dd06d1:	49 89 d5             	mov    r13,rdx
 2dd06d4:	49 89 46 18          	mov    QWORD PTR [r14+0x18],rax
 2dd06d8:	4c 89 7c 24 10       	mov    QWORD PTR [rsp+0x10],r15
 2dd06dd:	4c 89 64 24 28       	mov    QWORD PTR [rsp+0x28],r12
 2dd06e2:	4c 89 64 24 18       	mov    QWORD PTR [rsp+0x18],r12
 2dd06e7:	49 39 36             	cmp    QWORD PTR [r14],rsi
 2dd06ea:	0f 94 c1             	sete   cl
 2dd06ed:	4c 89 6c 24 20       	mov    QWORD PTR [rsp+0x20],r13
 2dd06f2:	48 89 74 24 08       	mov    QWORD PTR [rsp+0x8],rsi
 2dd06f7:	84 c9                	test   cl,cl
 2dd06f9:	0f 85 d2 00 00 00    	jne    2dd07d1 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77c5f>
 2dd06ff:	e9 e0 01 00 00       	jmp    2dd08e4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77b4c>
 2dd0704:	4c 89 f7             	mov    rdi,r14
 2dd0707:	48 89 d6             	mov    rsi,rdx
 2dd070a:	e8 01 41 6f ff       	call   24c4810 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3883c20>
 2dd070f:	49 8b 6e 18          	mov    rbp,QWORD PTR [r14+0x18]
 2dd0713:	49 89 ef             	mov    r15,rbp
 2dd0716:	49 29 c7             	sub    r15,rax
 2dd0719:	0f 82 a4 03 00 00    	jb     2dd0ac3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f7796d>
 2dd071f:	4c 89 f9             	mov    rcx,r15
 2dd0722:	48 c1 e1 05          	shl    rcx,0x5
 2dd0726:	48 8d 34 49          	lea    rsi,[rcx+rcx*2]
 2dd072a:	48 b9 56 55 55 55 55 	movabs rcx,0x155555555555556
 2dd0731:	55 55 01
 2dd0734:	48 ff c9             	dec    rcx
 2dd0737:	49 39 cf             	cmp    r15,rcx
 2dd073a:	76 08                	jbe    2dd0744 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77cec>
 2dd073c:	31 ff                	xor    edi,edi
 2dd073e:	ff 15 54 ed 70 03    	call   QWORD PTR [rip+0x370ed54]        # 64df498 <__register_atfork@plt+0xed908>
 2dd0744:	48 85 f6             	test   rsi,rsi
 2dd0747:	0f 84 76 02 00 00    	je     2dd09c3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77a6d>
 2dd074d:	49 89 c4             	mov    r12,rax
 2dd0750:	48 89 34 24          	mov    QWORD PTR [rsp],rsi
 2dd0754:	48 89 f7             	mov    rdi,rsi
 2dd0757:	ff 15 23 ed 70 03    	call   QWORD PTR [rip+0x370ed23]        # 64df480 <__register_atfork@plt+0xed8f0>
 2dd075d:	48 85 c0             	test   rax,rax
 2dd0760:	0f 84 83 03 00 00    	je     2dd0ae9 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77947>
 2dd0766:	48 89 c7             	mov    rdi,rax
 2dd0769:	4c 89 fe             	mov    rsi,r15
 2dd076c:	4c 89 e0             	mov    rax,r12
 2dd076f:	48 85 ed             	test   rbp,rbp
 2dd0772:	48 89 34 24          	mov    QWORD PTR [rsp],rsi
 2dd0776:	0f 84 5b 02 00 00    	je     2dd09d7 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77a59>
 2dd077c:	49 8b 56 10          	mov    rdx,QWORD PTR [r14+0x10]
 2dd0780:	31 c9                	xor    ecx,ecx
 2dd0782:	4c 39 ea             	cmp    rdx,r13
 2dd0785:	49 0f 43 cd          	cmovae rcx,r13
 2dd0789:	48 29 ca             	sub    rdx,rcx
 2dd078c:	4c 89 e9             	mov    rcx,r13
 2dd078f:	48 29 d1             	sub    rcx,rdx
 2dd0792:	49 89 ec             	mov    r12,rbp
 2dd0795:	49 29 cc             	sub    r12,rcx
 2dd0798:	0f 87 41 02 00 00    	ja     2dd09df <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77a51>
 2dd079e:	48 01 d5             	add    rbp,rdx
 2dd07a1:	45 31 e4             	xor    r12d,r12d
 2dd07a4:	49 89 ed             	mov    r13,rbp
 2dd07a7:	e9 33 02 00 00       	jmp    2dd09df <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77a51>
 2dd07ac:	48 c7 44 24 10 00 00 	mov    QWORD PTR [rsp+0x10],0x0
 2dd07b3:	00 00
 2dd07b5:	b1 01                	mov    cl,0x1
 2dd07b7:	45 31 ff             	xor    r15d,r15d
 2dd07ba:	31 c0                	xor    eax,eax
 2dd07bc:	45 31 ed             	xor    r13d,r13d
 2dd07bf:	4c 89 6c 24 20       	mov    QWORD PTR [rsp+0x20],r13
 2dd07c4:	48 89 74 24 08       	mov    QWORD PTR [rsp+0x8],rsi
 2dd07c9:	84 c9                	test   cl,cl
 2dd07cb:	0f 84 13 01 00 00    	je     2dd08e4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77b4c>
 2dd07d1:	48 83 f8 1f          	cmp    rax,0x1f
 2dd07d5:	0f 87 09 01 00 00    	ja     2dd08e4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77b4c>
 2dd07db:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 2dd07df:	49 8b 56 10          	mov    rdx,QWORD PTR [r14+0x10]
 2dd07e3:	49 c7 46 08 00 00 00 	mov    QWORD PTR [r14+0x8],0x0
 2dd07ea:	00
 2dd07eb:	49 c7 46 18 00 00 00 	mov    QWORD PTR [r14+0x18],0x0
 2dd07f2:	00
 2dd07f3:	48 85 c9             	test   rcx,rcx
 2dd07f6:	74 3f                	je     2dd0837 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77bf9>
 2dd07f8:	48 c7 84 24 80 00 00 	mov    QWORD PTR [rsp+0x80],0x0
 2dd07ff:	00 00 00 00 00
 2dd0804:	48 89 8c 24 88 00 00 	mov    QWORD PTR [rsp+0x88],rcx
 2dd080b:	00
 2dd080c:	48 89 94 24 90 00 00 	mov    QWORD PTR [rsp+0x90],rdx
 2dd0813:	00
 2dd0814:	48 c7 84 24 a0 00 00 	mov    QWORD PTR [rsp+0xa0],0x0
 2dd081b:	00 00 00 00 00
 2dd0820:	48 89 8c 24 a8 00 00 	mov    QWORD PTR [rsp+0xa8],rcx
 2dd0827:	00
 2dd0828:	48 89 94 24 b0 00 00 	mov    QWORD PTR [rsp+0xb0],rdx
 2dd082f:	00
 2dd0830:	b9 01 00 00 00       	mov    ecx,0x1
 2dd0835:	eb 04                	jmp    2dd083b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77bf5>
 2dd0837:	31 c9                	xor    ecx,ecx
 2dd0839:	31 c0                	xor    eax,eax
 2dd083b:	48 89 4c 24 78       	mov    QWORD PTR [rsp+0x78],rcx
 2dd0840:	48 89 8c 24 98 00 00 	mov    QWORD PTR [rsp+0x98],rcx
 2dd0847:	00
 2dd0848:	48 89 84 24 b8 00 00 	mov    QWORD PTR [rsp+0xb8],rax
 2dd084f:	00
 2dd0850:	48 8d 7c 24 30       	lea    rdi,[rsp+0x30]
 2dd0855:	48 8d 74 24 78       	lea    rsi,[rsp+0x78]
 2dd085a:	e8 81 fd 5a ff       	call   23805e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39c7e50>
 2dd085f:	48 8b 6c 24 38       	mov    rbp,QWORD PTR [rsp+0x38]
 2dd0864:	48 8b 44 24 40       	mov    rax,QWORD PTR [rsp+0x40]
 2dd0869:	48 89 04 24          	mov    QWORD PTR [rsp],rax
 2dd086d:	49 8b 4e 08          	mov    rcx,QWORD PTR [r14+0x8]
 2dd0871:	48 85 c9             	test   rcx,rcx
 2dd0874:	74 35                	je     2dd08ab <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77b85>
 2dd0876:	49 8b 56 10          	mov    rdx,QWORD PTR [r14+0x10]
 2dd087a:	49 8b 46 18          	mov    rax,QWORD PTR [r14+0x18]
 2dd087e:	48 c7 44 24 38 00 00 	mov    QWORD PTR [rsp+0x38],0x0
 2dd0885:	00 00
 2dd0887:	48 89 4c 24 40       	mov    QWORD PTR [rsp+0x40],rcx
 2dd088c:	48 89 54 24 48       	mov    QWORD PTR [rsp+0x48],rdx
 2dd0891:	48 c7 44 24 58 00 00 	mov    QWORD PTR [rsp+0x58],0x0
 2dd0898:	00 00
 2dd089a:	48 89 4c 24 60       	mov    QWORD PTR [rsp+0x60],rcx
 2dd089f:	48 89 54 24 68       	mov    QWORD PTR [rsp+0x68],rdx
 2dd08a4:	b9 01 00 00 00       	mov    ecx,0x1
 2dd08a9:	eb 04                	jmp    2dd08af <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77b81>
 2dd08ab:	31 c9                	xor    ecx,ecx
 2dd08ad:	31 c0                	xor    eax,eax
 2dd08af:	4c 8b 64 24 30       	mov    r12,QWORD PTR [rsp+0x30]
 2dd08b4:	48 89 4c 24 30       	mov    QWORD PTR [rsp+0x30],rcx
 2dd08b9:	48 89 4c 24 50       	mov    QWORD PTR [rsp+0x50],rcx
 2dd08be:	48 89 44 24 70       	mov    QWORD PTR [rsp+0x70],rax
 2dd08c3:	48 8d 7c 24 30       	lea    rdi,[rsp+0x30]
 2dd08c8:	e8 93 00 6b ff       	call   2480960 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x38c7ad0>
 2dd08cd:	4d 89 26             	mov    QWORD PTR [r14],r12
 2dd08d0:	49 89 6e 08          	mov    QWORD PTR [r14+0x8],rbp
 2dd08d4:	49 c7 46 10 00 00 00 	mov    QWORD PTR [r14+0x10],0x0
 2dd08db:	00
 2dd08dc:	48 8b 04 24          	mov    rax,QWORD PTR [rsp]
 2dd08e0:	49 89 46 18          	mov    QWORD PTR [r14+0x18],rax
 2dd08e4:	49 83 fd 1f          	cmp    r13,0x1f
 2dd08e8:	0f 87 9d 01 00 00    	ja     2dd0a8b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f779a5>
 2dd08ee:	48 c7 44 24 10 00 00 	mov    QWORD PTR [rsp+0x10],0x0
 2dd08f5:	00 00
 2dd08f7:	48 c7 44 24 20 00 00 	mov    QWORD PTR [rsp+0x20],0x0
 2dd08fe:	00 00
 2dd0900:	4d 85 ff             	test   r15,r15
 2dd0903:	74 44                	je     2dd0949 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77ae7>
 2dd0905:	48 c7 84 24 80 00 00 	mov    QWORD PTR [rsp+0x80],0x0
 2dd090c:	00 00 00 00 00
 2dd0911:	4c 89 bc 24 88 00 00 	mov    QWORD PTR [rsp+0x88],r15
 2dd0918:	00
 2dd0919:	48 8b 44 24 28       	mov    rax,QWORD PTR [rsp+0x28]
 2dd091e:	48 89 84 24 90 00 00 	mov    QWORD PTR [rsp+0x90],rax
 2dd0925:	00
 2dd0926:	48 c7 84 24 a0 00 00 	mov    QWORD PTR [rsp+0xa0],0x0
 2dd092d:	00 00 00 00 00
 2dd0932:	4c 89 bc 24 a8 00 00 	mov    QWORD PTR [rsp+0xa8],r15
 2dd0939:	00
 2dd093a:	48 89 84 24 b0 00 00 	mov    QWORD PTR [rsp+0xb0],rax
 2dd0941:	00
 2dd0942:	b8 01 00 00 00       	mov    eax,0x1
 2dd0947:	eb 05                	jmp    2dd094e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77ae2>
 2dd0949:	31 c0                	xor    eax,eax
 2dd094b:	45 31 ed             	xor    r13d,r13d
 2dd094e:	48 89 44 24 78       	mov    QWORD PTR [rsp+0x78],rax
 2dd0953:	48 89 84 24 98 00 00 	mov    QWORD PTR [rsp+0x98],rax
 2dd095a:	00
 2dd095b:	4c 89 ac 24 b8 00 00 	mov    QWORD PTR [rsp+0xb8],r13
 2dd0962:	00
 2dd0963:	48 8d 7c 24 30       	lea    rdi,[rsp+0x30]
 2dd0968:	48 8d 74 24 78       	lea    rsi,[rsp+0x78]
 2dd096d:	e8 6e fc 5a ff       	call   23805e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x39c7e50>
 2dd0972:	4c 8b 64 24 30       	mov    r12,QWORD PTR [rsp+0x30]
 2dd0977:	4c 8b 7c 24 38       	mov    r15,QWORD PTR [rsp+0x38]
 2dd097c:	4c 8b 74 24 40       	mov    r14,QWORD PTR [rsp+0x40]
 2dd0981:	48 c7 44 24 30 00 00 	mov    QWORD PTR [rsp+0x30],0x0
 2dd0988:	00 00
 2dd098a:	48 c7 44 24 50 00 00 	mov    QWORD PTR [rsp+0x50],0x0
 2dd0991:	00 00
 2dd0993:	48 c7 44 24 70 00 00 	mov    QWORD PTR [rsp+0x70],0x0
 2dd099a:	00 00
 2dd099c:	48 8d 7c 24 30       	lea    rdi,[rsp+0x30]
 2dd09a1:	e8 ba ff 6a ff       	call   2480960 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x38c7ad0>
 2dd09a6:	4c 89 64 24 08       	mov    QWORD PTR [rsp+0x8],r12
 2dd09ab:	4c 89 7c 24 10       	mov    QWORD PTR [rsp+0x10],r15
 2dd09b0:	48 c7 44 24 18 00 00 	mov    QWORD PTR [rsp+0x18],0x0
 2dd09b7:	00 00
 2dd09b9:	4c 89 74 24 20       	mov    QWORD PTR [rsp+0x20],r14
 2dd09be:	e9 c8 00 00 00       	jmp    2dd0a8b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f779a5>
 2dd09c3:	bf 08 00 00 00       	mov    edi,0x8
 2dd09c8:	31 f6                	xor    esi,esi
 2dd09ca:	48 85 ed             	test   rbp,rbp
 2dd09cd:	48 89 34 24          	mov    QWORD PTR [rsp],rsi
 2dd09d1:	0f 85 a5 fd ff ff    	jne    2dd077c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f77cb4>
 2dd09d7:	31 d2                	xor    edx,edx
 2dd09d9:	45 31 ed             	xor    r13d,r13d
 2dd09dc:	45 31 e4             	xor    r12d,r12d
 2dd09df:	49 8b 76 08          	mov    rsi,QWORD PTR [r14+0x8]
 2dd09e3:	49 29 d5             	sub    r13,rdx
 2dd09e6:	48 89 c1             	mov    rcx,rax
 2dd09e9:	4c 29 e9             	sub    rcx,r13
 2dd09ec:	73 5b                	jae    2dd0a49 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f779e7>
 2dd09ee:	48 8d 0c 52          	lea    rcx,[rdx+rdx*2]
 2dd09f2:	48 c1 e1 05          	shl    rcx,0x5
 2dd09f6:	49 29 c5             	sub    r13,rax
 2dd09f9:	48 8d 14 40          	lea    rdx,[rax+rax*2]
 2dd09fd:	48 c1 e2 05          	shl    rdx,0x5
 2dd0a01:	48 01 ca             	add    rdx,rcx
 2dd0a04:	48 01 f2             	add    rdx,rsi
 2dd0a07:	49 c1 e5 05          	shl    r13,0x5
 2dd0a0b:	4f 8d 6c 6d 00       	lea    r13,[r13+r13*2+0x0]
 2dd0a10:	48 89 fd             	mov    rbp,rdi
 2dd0a13:	48 89 74 24 28       	mov    QWORD PTR [rsp+0x28],rsi
 2dd0a18:	48 89 d6             	mov    rsi,rdx
 2dd0a1b:	48 89 84 24 c0 00 00 	mov    QWORD PTR [rsp+0xc0],rax
 2dd0a22:	00
 2dd0a23:	4c 89 ea             	mov    rdx,r13
 2dd0a26:	ff 15 dc ea 70 03    	call   QWORD PTR [rip+0x370eadc]        # 64df508 <__register_atfork@plt+0xed978>
 2dd0a2c:	49 01 ed             	add    r13,rbp
 2dd0a2f:	49 c1 e4 05          	shl    r12,0x5
 2dd0a33:	4b 8d 14 64          	lea    rdx,[r12+r12*2]
 2dd0a37:	4c 89 ef             	mov    rdi,r13
 2dd0a3a:	4c 8b ac 24 c0 00 00 	mov    r13,QWORD PTR [rsp+0xc0]
 2dd0a41:	00
 2dd0a42:	48 8b 74 24 28       	mov    rsi,QWORD PTR [rsp+0x28]
 2dd0a47:	eb 1c                	jmp    2dd0a65 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f779cb>
 2dd0a49:	49 29 cc             	sub    r12,rcx
 2dd0a4c:	48 8d 0c 49          	lea    rcx,[rcx+rcx*2]
 2dd0a50:	48 c1 e1 05          	shl    rcx,0x5
 2dd0a54:	48 01 ce             	add    rsi,rcx
 2dd0a57:	49 c1 e4 05          	shl    r12,0x5
 2dd0a5b:	49 89 c5             	mov    r13,rax
 2dd0a5e:	4b 8d 14 64          	lea    rdx,[r12+r12*2]
 2dd0a62:	48 89 fd             	mov    rbp,rdi
 2dd0a65:	ff 15 9d ea 70 03    	call   QWORD PTR [rip+0x370ea9d]        # 64df508 <__register_atfork@plt+0xed978>
 2dd0a6b:	4d 89 6e 18          	mov    QWORD PTR [r14+0x18],r13
 2dd0a6f:	48 8b 04 24          	mov    rax,QWORD PTR [rsp]
 2dd0a73:	48 89 44 24 08       	mov    QWORD PTR [rsp+0x8],rax
 2dd0a78:	48 89 6c 24 10       	mov    QWORD PTR [rsp+0x10],rbp
 2dd0a7d:	48 c7 44 24 18 00 00 	mov    QWORD PTR [rsp+0x18],0x0
 2dd0a84:	00 00
 2dd0a86:	4c 89 7c 24 20       	mov    QWORD PTR [rsp+0x20],r15
 2dd0a8b:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 2dd0a90:	48 8b 4c 24 10       	mov    rcx,QWORD PTR [rsp+0x10]
 2dd0a95:	48 8b 54 24 18       	mov    rdx,QWORD PTR [rsp+0x18]
 2dd0a9a:	48 89 53 10          	mov    QWORD PTR [rbx+0x10],rdx
 2dd0a9e:	48 8b 54 24 20       	mov    rdx,QWORD PTR [rsp+0x20]
 2dd0aa3:	48 89 53 18          	mov    QWORD PTR [rbx+0x18],rdx
 2dd0aa7:	48 89 03             	mov    QWORD PTR [rbx],rax
 2dd0aaa:	48 89 4b 08          	mov    QWORD PTR [rbx+0x8],rcx
 2dd0aae:	48 89 d8             	mov    rax,rbx
 2dd0ab1:	48 81 c4 c8 00 00 00 	add    rsp,0xc8
 2dd0ab8:	5b                   	pop    rbx
 2dd0ab9:	41 5c                	pop    r12
 2dd0abb:	41 5d                	pop    r13
 2dd0abd:	41 5e                	pop    r14
 2dd0abf:	41 5f                	pop    r15
 2dd0ac1:	5d                   	pop    rbp
 2dd0ac2:	c3                   	ret
 2dd0ac3:	48 8d 3d 99 68 84 fd 	lea    rdi,[rip+0xfffffffffd846899]        # 617363 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x57310cd>
 2dd0aca:	48 8d 15 37 12 68 03 	lea    rdx,[rip+0x3681237]        # 6451d08 <__register_atfork@plt+0x60178>
 2dd0ad1:	be 25 00 00 00       	mov    esi,0x25
 2dd0ad6:	ff 15 dc eb 70 03    	call   QWORD PTR [rip+0x370ebdc]        # 64df6b8 <__register_atfork@plt+0xedb28>
 2dd0adc:	48 8d 3d ad f0 65 03 	lea    rdi,[rip+0x365f0ad]        # 642fb90 <__register_atfork@plt+0x3e000>
 2dd0ae3:	ff 15 47 ed 70 03    	call   QWORD PTR [rip+0x370ed47]        # 64df830 <__register_atfork@plt+0xedca0>
 2dd0ae9:	bf 08 00 00 00       	mov    edi,0x8
 2dd0aee:	48 8b 34 24          	mov    rsi,QWORD PTR [rsp]
 2dd0af2:	ff 15 a0 e9 70 03    	call   QWORD PTR [rip+0x370e9a0]        # 64df498 <__register_atfork@plt+0xed908>
 2dd0af8:	48 89 c3             	mov    rbx,rax
 2dd0afb:	4c 89 64 24 08       	mov    QWORD PTR [rsp+0x8],r12
 2dd0b00:	4c 89 7c 24 10       	mov    QWORD PTR [rsp+0x10],r15
 2dd0b05:	48 c7 44 24 18 00 00 	mov    QWORD PTR [rsp+0x18],0x0
 2dd0b0c:	00 00
 2dd0b0e:	4c 89 74 24 20       	mov    QWORD PTR [rsp+0x20],r14
 2dd0b13:	eb 1f                	jmp    2dd0b34 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f778fc>
 2dd0b15:	48 89 c3             	mov    rbx,rax
 2dd0b18:	4d 89 26             	mov    QWORD PTR [r14],r12
 2dd0b1b:	49 89 6e 08          	mov    QWORD PTR [r14+0x8],rbp
 2dd0b1f:	49 c7 46 10 00 00 00 	mov    QWORD PTR [r14+0x10],0x0
 2dd0b26:	00
 2dd0b27:	48 8b 04 24          	mov    rax,QWORD PTR [rsp]
 2dd0b2b:	49 89 46 18          	mov    QWORD PTR [r14+0x18],rax
 2dd0b2f:	eb 03                	jmp    2dd0b34 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f778fc>
 2dd0b31:	48 89 c3             	mov    rbx,rax
 2dd0b34:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 2dd0b39:	e8 c2 2a 02 00       	call   2df3600 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2f54e30>
 2dd0b3e:	48 89 df             	mov    rdi,rbx
 2dd0b41:	e8 0a ff 61 03       	call   63f0a50 <_Unwind_Resume@plt>
 2dd0b46:	ff 15 74 e9 70 03    	call   QWORD PTR [rip+0x370e974]        # 64df4c0 <__register_atfork@plt+0xed930>
