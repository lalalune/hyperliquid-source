
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000366f900 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d8b30>:
 366f900:	55                   	push   rbp
 366f901:	41 57                	push   r15
 366f903:	41 56                	push   r14
 366f905:	41 55                	push   r13
 366f907:	41 54                	push   r12
 366f909:	53                   	push   rbx
 366f90a:	48 81 ec c8 00 00 00 	sub    rsp,0xc8
 366f911:	89 cd                	mov    ebp,ecx
 366f913:	48 89 f3             	mov    rbx,rsi
 366f916:	49 89 fe             	mov    r14,rdi
 366f919:	48 8d 7c 24 50       	lea    rdi,[rsp+0x50]
 366f91e:	89 ce                	mov    esi,ecx
 366f920:	ff 15 a2 93 e7 02    	call   QWORD PTR [rip+0x2e793a2]        # 64e8cc8 <__register_atfork@plt+0xf7138>
 366f926:	44 0f b7 6c 24 50    	movzx  r13d,WORD PTR [rsp+0x50]
 366f92c:	4c 8b 7c 24 58       	mov    r15,QWORD PTR [rsp+0x58]
 366f931:	41 81 fd a2 01 00 00 	cmp    r13d,0x1a2
 366f938:	74 0a                	je     366f944 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d8aec>
 366f93a:	48 8d 7c 24 50       	lea    rdi,[rsp+0x50]
 366f93f:	e8 ec b4 06 00       	call   36dae30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x266d600>
 366f944:	c6 44 24 28 00       	mov    BYTE PTR [rsp+0x28],0x0
 366f949:	40 88 6c 24 29       	mov    BYTE PTR [rsp+0x29],bpl
 366f94e:	49 8d 76 40          	lea    rsi,[r14+0x40]
 366f952:	c6 44 24 50 00       	mov    BYTE PTR [rsp+0x50],0x0
 366f957:	40 88 6c 24 51       	mov    BYTE PTR [rsp+0x51],bpl
 366f95c:	48 8d 7c 24 38       	lea    rdi,[rsp+0x38]
 366f961:	48 8d 54 24 50       	lea    rdx,[rsp+0x50]
 366f966:	ff 15 54 93 e7 02    	call   QWORD PTR [rip+0x2e79354]        # 64e8cc0 <__register_atfork@plt+0xf7130>
 366f96c:	0f b6 44 24 48       	movzx  eax,BYTE PTR [rsp+0x48]
 366f971:	85 c0                	test   eax,eax
 366f973:	74 13                	je     366f988 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d8aa8>
 366f975:	83 f8 01             	cmp    eax,0x1
 366f978:	0f 85 6d 01 00 00    	jne    366faeb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d8945>
 366f97e:	4c 89 7c 24 18       	mov    QWORD PTR [rsp+0x18],r15
 366f983:	45 31 e4             	xor    r12d,r12d
 366f986:	eb 0b                	jmp    366f993 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d8a9d>
 366f988:	4c 89 7c 24 18       	mov    QWORD PTR [rsp+0x18],r15
 366f98d:	44 0f b6 64 24 49    	movzx  r12d,BYTE PTR [rsp+0x49]
 366f993:	f2 0f 10 44 24 40    	movsd  xmm0,QWORD PTR [rsp+0x40]
 366f999:	c6 44 24 08 00       	mov    BYTE PTR [rsp+0x8],0x0
 366f99e:	40 88 6c 24 09       	mov    BYTE PTR [rsp+0x9],bpl
 366f9a3:	4d 8b 3e             	mov    r15,QWORD PTR [r14]
 366f9a6:	4c 89 f8             	mov    rax,r15
 366f9a9:	48 f7 d8             	neg    rax
 366f9ac:	f2 0f 11 44 24 20    	movsd  QWORD PTR [rsp+0x20],xmm0
 366f9b2:	71 50                	jno    366fa04 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d8a2c>
 366f9b4:	49 8b 76 08          	mov    rsi,QWORD PTR [r14+0x8]
 366f9b8:	48 85 f6             	test   rsi,rsi
 366f9bb:	0f 84 31 01 00 00    	je     366faf2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d893e>
 366f9c1:	49 8b 56 10          	mov    rdx,QWORD PTR [r14+0x10]
 366f9c5:	48 8d 7c 24 50       	lea    rdi,[rsp+0x50]
 366f9ca:	48 8d 4c 24 08       	lea    rcx,[rsp+0x8]
 366f9cf:	e8 5c f6 f4 ff       	call   35bf030 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2789400>
 366f9d4:	83 7c 24 50 01       	cmp    DWORD PTR [rsp+0x50],0x1
 366f9d9:	0f 84 13 01 00 00    	je     366faf2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d893e>
 366f9df:	48 8b 44 24 58       	mov    rax,QWORD PTR [rsp+0x58]
 366f9e4:	48 6b 4c 24 68 38    	imul   rcx,QWORD PTR [rsp+0x68],0x38
 366f9ea:	48 01 c8             	add    rax,rcx
 366f9ed:	48 05 b8 00 00 00    	add    rax,0xb8
 366f9f3:	41 0f b7 cd          	movzx  ecx,r13w
 366f9f7:	81 f9 a2 01 00 00    	cmp    ecx,0x1a2
 366f9fd:	74 54                	je     366fa53 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d89dd>
 366f9ff:	e9 ee 00 00 00       	jmp    366faf2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d893e>
 366fa04:	48 8d 74 24 08       	lea    rsi,[rsp+0x8]
 366fa09:	4c 89 f7             	mov    rdi,r14
 366fa0c:	e8 ff 8c ee 00       	call   4558710 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x17efd20>
 366fa11:	a8 01                	test   al,0x1
 366fa13:	0f 85 d9 00 00 00    	jne    366faf2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d893e>
 366fa19:	49 3b 56 18          	cmp    rdx,QWORD PTR [r14+0x18]
 366fa1d:	0f 83 cf 00 00 00    	jae    366faf2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d893e>
 366fa23:	49 03 56 10          	add    rdx,QWORD PTR [r14+0x10]
 366fa27:	31 c0                	xor    eax,eax
 366fa29:	4c 39 fa             	cmp    rdx,r15
 366fa2c:	49 0f 43 c7          	cmovae rax,r15
 366fa30:	48 29 c2             	sub    rdx,rax
 366fa33:	49 8b 46 08          	mov    rax,QWORD PTR [r14+0x8]
 366fa37:	48 8d 0c d2          	lea    rcx,[rdx+rdx*8]
 366fa3b:	48 8d 04 c8          	lea    rax,[rax+rcx*8]
 366fa3f:	48 83 c0 10          	add    rax,0x10
 366fa43:	41 0f b7 cd          	movzx  ecx,r13w
 366fa47:	81 f9 a2 01 00 00    	cmp    ecx,0x1a2
 366fa4d:	0f 85 9f 00 00 00    	jne    366faf2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d893e>
 366fa53:	48 8b 40 30          	mov    rax,QWORD PTR [rax+0x30]
 366fa57:	48 85 c0             	test   rax,rax
 366fa5a:	0f 84 92 00 00 00    	je     366faf2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d893e>
 366fa60:	48 8b 54 24 18       	mov    rdx,QWORD PTR [rsp+0x18]
 366fa65:	48 39 c2             	cmp    rdx,rax
 366fa68:	48 89 c1             	mov    rcx,rax
 366fa6b:	48 0f 42 ca          	cmovb  rcx,rdx
 366fa6f:	66 0f 57 c0          	xorpd  xmm0,xmm0
 366fa73:	48 0f 47 c2          	cmova  rax,rdx
 366fa77:	f2 0f 10 64 24 20    	movsd  xmm4,QWORD PTR [rsp+0x20]
 366fa7d:	f2 0f 5f e0          	maxsd  xmm4,xmm0
 366fa81:	66 48 0f 6e c0       	movq   xmm0,rax
 366fa86:	f3 0f 7e 0d 82 17 de 	movq   xmm1,QWORD PTR [rip+0xfffffffffcde1782]        # 451210 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f7220>
 366fa8d:	fc 
 366fa8e:	66 0f 62 c1          	punpckldq xmm0,xmm1
 366fa92:	66 0f 28 15 d6 06 de 	movapd xmm2,XMMWORD PTR [rip+0xfffffffffcde06d6]        # 450170 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f82c0>
 366fa99:	fc 
 366fa9a:	66 0f 5c c2          	subpd  xmm0,xmm2
 366fa9e:	66 0f 28 d8          	movapd xmm3,xmm0
 366faa2:	66 0f 15 d8          	unpckhpd xmm3,xmm0
 366faa6:	f2 0f 58 d8          	addsd  xmm3,xmm0
 366faaa:	66 48 0f 6e c1       	movq   xmm0,rcx
 366faaf:	66 0f 62 c1          	punpckldq xmm0,xmm1
 366fab3:	66 0f 5c c2          	subpd  xmm0,xmm2
 366fab7:	66 0f 28 c8          	movapd xmm1,xmm0
 366fabb:	66 0f 15 c8          	unpckhpd xmm1,xmm0
 366fabf:	f2 0f 58 c8          	addsd  xmm1,xmm0
 366fac3:	f2 0f 5e d9          	divsd  xmm3,xmm1
 366fac7:	f2 0f 58 1d f9 92 de 	addsd  xmm3,QWORD PTR [rip+0xfffffffffcde92f9]        # 458dc8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ef668>
 366face:	fc 
 366facf:	66 0f 2e e3          	ucomisd xmm4,xmm3
 366fad3:	76 1d                	jbe    366faf2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d893e>
 366fad5:	49 83 c6 78          	add    r14,0x78
 366fad9:	48 8d 7c 24 50       	lea    rdi,[rsp+0x50]
 366fade:	48 8d 54 24 28       	lea    rdx,[rsp+0x28]
 366fae3:	4c 89 f6             	mov    rsi,r14
 366fae6:	e8 65 7b 67 00       	call   3ce7650 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2060de0>
 366faeb:	31 c0                	xor    eax,eax
 366faed:	e9 e0 00 00 00       	jmp    366fbd2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d885e>
 366faf2:	49 83 c6 78          	add    r14,0x78
 366faf6:	c6 44 24 08 00       	mov    BYTE PTR [rsp+0x8],0x0
 366fafb:	40 88 6c 24 09       	mov    BYTE PTR [rsp+0x9],bpl
 366fb00:	4c 8d 7c 24 50       	lea    r15,[rsp+0x50]
 366fb05:	48 8d 54 24 08       	lea    rdx,[rsp+0x8]
 366fb0a:	4c 89 ff             	mov    rdi,r15
 366fb0d:	4c 89 f6             	mov    rsi,r14
 366fb10:	e8 ab 88 65 00       	call   3cc83c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2080070>
 366fb15:	4c 89 ff             	mov    rdi,r15
 366fb18:	e8 f3 60 8a 00       	call   3f15c10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1e32820>
 366fb1d:	49 89 c6             	mov    r14,rax
 366fb20:	48 8d 70 08          	lea    rsi,[rax+0x8]
 366fb24:	83 78 08 00          	cmp    DWORD PTR [rax+0x8],0x0
 366fb28:	75 0c                	jne    366fb36 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d88fa>
 366fb2a:	8b 43 08             	mov    eax,DWORD PTR [rbx+0x8]
 366fb2d:	89 46 08             	mov    DWORD PTR [rsi+0x8],eax
 366fb30:	48 8b 03             	mov    rax,QWORD PTR [rbx]
 366fb33:	48 89 06             	mov    QWORD PTR [rsi],rax
 366fb36:	8b 43 08             	mov    eax,DWORD PTR [rbx+0x8]
 366fb39:	41 89 46 1c          	mov    DWORD PTR [r14+0x1c],eax
 366fb3d:	48 8b 03             	mov    rax,QWORD PTR [rbx]
 366fb40:	49 89 46 14          	mov    QWORD PTR [r14+0x14],rax
 366fb44:	48 89 df             	mov    rdi,rbx
 366fb47:	ff 15 73 14 e7 02    	call   QWORD PTR [rip+0x2e71473]        # 64e0fc0 <__register_atfork@plt+0xef430>
 366fb4d:	48 85 c0             	test   rax,rax
 366fb50:	0f 98 c1             	sets   cl
 366fb53:	85 d2                	test   edx,edx
 366fb55:	40 0f 9f c6          	setg   sil
 366fb59:	40 20 ce             	and    sil,cl
 366fb5c:	40 0f b6 ce          	movzx  ecx,sil
 366fb60:	48 01 c8             	add    rax,rcx
 366fb63:	8d b2 00 36 65 c4    	lea    esi,[rdx-0x3b9aca00]
 366fb69:	84 c9                	test   cl,cl
 366fb6b:	0f 44 f2             	cmove  esi,edx
 366fb6e:	0f 57 c0             	xorps  xmm0,xmm0
 366fb71:	f2 48 0f 2a c0       	cvtsi2sd xmm0,rax
 366fb76:	0f 57 c9             	xorps  xmm1,xmm1
 366fb79:	f2 0f 2a ce          	cvtsi2sd xmm1,esi
 366fb7d:	f2 0f 5e 0d cb 91 de 	divsd  xmm1,QWORD PTR [rip+0xfffffffffcde91cb]        # 458d50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ef6e0>
 366fb84:	fc 
 366fb85:	f2 0f 58 c8          	addsd  xmm1,xmm0
 366fb89:	66 0f 57 c0          	xorpd  xmm0,xmm0
 366fb8d:	f2 0f 5f c8          	maxsd  xmm1,xmm0
 366fb91:	66 0f 2e 0d 77 94 de 	ucomisd xmm1,QWORD PTR [rip+0xfffffffffcde9477]        # 459010 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ef420>
 366fb98:	fc 
 366fb99:	74 04                	je     366fb9f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d8891>
 366fb9b:	66 0f 28 c1          	movapd xmm0,xmm1
 366fb9f:	f2 41 0f 10 0e       	movsd  xmm1,QWORD PTR [r14]
 366fba4:	66 0f 2e c1          	ucomisd xmm0,xmm1
 366fba8:	0f 96 c0             	setbe  al
 366fbab:	44 20 e0             	and    al,r12b
 366fbae:	66 0f 2e c1          	ucomisd xmm0,xmm1
 366fbb2:	76 1e                	jbe    366fbd2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d885e>
 366fbb4:	41 80 f4 01          	xor    r12b,0x1
 366fbb8:	41 f6 c4 01          	test   r12b,0x1
 366fbbc:	75 14                	jne    366fbd2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x26d885e>
 366fbbe:	48 8d 35 5b 8f df 02 	lea    rsi,[rip+0x2df8f5b]        # 6468b20 <__register_atfork@plt+0x76f90>
 366fbc5:	bf 08 00 00 00       	mov    edi,0x8
 366fbca:	ff 15 d8 52 e7 02    	call   QWORD PTR [rip+0x2e752d8]        # 64e4ea8 <__register_atfork@plt+0xf3318>
 366fbd0:	b0 01                	mov    al,0x1
 366fbd2:	48 81 c4 c8 00 00 00 	add    rsp,0xc8
 366fbd9:	5b                   	pop    rbx
 366fbda:	41 5c                	pop    r12
 366fbdc:	41 5d                	pop    r13
 366fbde:	41 5e                	pop    r14
 366fbe0:	41 5f                	pop    r15
 366fbe2:	5d                   	pop    rbp
 366fbe3:	c3                   	ret
