
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000003c098e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213eb50>:
 3c098e0:	55                   	push   rbp
 3c098e1:	41 57                	push   r15
 3c098e3:	41 56                	push   r14
 3c098e5:	41 55                	push   r13
 3c098e7:	41 54                	push   r12
 3c098e9:	53                   	push   rbx
 3c098ea:	48 81 ec 98 00 00 00 	sub    rsp,0x98
 3c098f1:	49 89 f5             	mov    r13,rsi
 3c098f4:	48 89 7c 24 08       	mov    QWORD PTR [rsp+0x8],rdi
 3c098f9:	48 8b 42 08          	mov    rax,QWORD PTR [rdx+0x8]
 3c098fd:	48 89 44 24 20       	mov    QWORD PTR [rsp+0x20],rax
 3c09902:	4c 8b 62 10          	mov    r12,QWORD PTR [rdx+0x10]
 3c09906:	48 8b 42 20          	mov    rax,QWORD PTR [rdx+0x20]
 3c0990a:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
 3c0990f:	48 8b 42 28          	mov    rax,QWORD PTR [rdx+0x28]
 3c09913:	48 89 44 24 10       	mov    QWORD PTR [rsp+0x10],rax
 3c09918:	48 8b 9e e0 00 00 00 	mov    rbx,QWORD PTR [rsi+0xe0]
 3c0991f:	4c 8b b6 e8 00 00 00 	mov    r14,QWORD PTR [rsi+0xe8]
 3c09926:	49 6b d6 78          	imul   rdx,r14,0x78
 3c0992a:	48 01 da             	add    rdx,rbx
 3c0992d:	48 8d 7c 24 38       	lea    rdi,[rsp+0x38]
 3c09932:	48 89 de             	mov    rsi,rbx
 3c09935:	e8 e6 55 91 00       	call   451ef20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1829510>
 3c0993a:	48 8b 44 24 38       	mov    rax,QWORD PTR [rsp+0x38]
 3c0993f:	48 8b 4c 24 40       	mov    rcx,QWORD PTR [rsp+0x40]
 3c09944:	31 d2                	xor    edx,edx
 3c09946:	48 89 c6             	mov    rsi,rax
 3c09949:	48 85 c0             	test   rax,rax
 3c0994c:	0f 95 c2             	setne  dl
 3c0994f:	74 05                	je     3c09956 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213eada>
 3c09951:	48 8b 74 24 48       	mov    rsi,QWORD PTR [rsp+0x48]
 3c09956:	49 8d bd d8 00 00 00 	lea    rdi,[r13+0xd8]
 3c0995d:	48 89 7c 24 30       	mov    QWORD PTR [rsp+0x30],rdi
 3c09962:	48 89 54 24 50       	mov    QWORD PTR [rsp+0x50],rdx
 3c09967:	48 c7 44 24 58 00 00 00 00 	mov    QWORD PTR [rsp+0x58],0x0
 3c09970:	48 89 44 24 60       	mov    QWORD PTR [rsp+0x60],rax
 3c09975:	48 89 4c 24 68       	mov    QWORD PTR [rsp+0x68],rcx
 3c0997a:	48 89 54 24 70       	mov    QWORD PTR [rsp+0x70],rdx
 3c0997f:	48 c7 44 24 78 00 00 00 00 	mov    QWORD PTR [rsp+0x78],0x0
 3c09988:	48 89 84 24 80 00 00 00 	mov    QWORD PTR [rsp+0x80],rax
 3c09990:	48 89 8c 24 88 00 00 00 	mov    QWORD PTR [rsp+0x88],rcx
 3c09998:	48 89 b4 24 90 00 00 00 	mov    QWORD PTR [rsp+0x90],rsi
 3c099a0:	49 8b 85 10 01 00 00 	mov    rax,QWORD PTR [r13+0x110]
 3c099a7:	48 89 44 24 28       	mov    QWORD PTR [rsp+0x28],rax
 3c099ac:	49 8b ad 18 01 00 00 	mov    rbp,QWORD PTR [r13+0x118]
 3c099b3:	4c 8d 6c 24 50       	lea    r13,[rsp+0x50]
 3c099b8:	0f 1f 84 00 00 00 00 00 	nop    DWORD PTR [rax+rax*1+0x0]
 3c099c0:	4c 89 ef             	mov    rdi,r13
 3c099c3:	e8 d8 b0 bb ff       	call   37c4aa0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2583990>
 3c099c8:	49 89 c7             	mov    r15,rax
 3c099cb:	48 85 c0             	test   rax,rax
 3c099ce:	0f 84 bb 00 00 00    	je     3c09a8f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213e9a1>
 3c099d4:	4d 85 f6             	test   r14,r14
 3c099d7:	74 e7                	je     3c099c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213ea70>
 3c099d9:	49 83 fe 01          	cmp    r14,0x1
 3c099dd:	75 11                	jne    3c099f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213ea40>
 3c099df:	49 8b 07             	mov    rax,QWORD PTR [r15]
 3c099e2:	48 3b 43 70          	cmp    rax,QWORD PTR [rbx+0x70]
 3c099e6:	75 d8                	jne    3c099c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213ea70>
 3c099e8:	31 d2                	xor    edx,edx
 3c099ea:	eb 31                	jmp    3c09a1d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213ea13>
 3c099ec:	0f 1f 40 00          	nop    DWORD PTR [rax+0x0]
 3c099f0:	49 8b 17             	mov    rdx,QWORD PTR [r15]
 3c099f3:	48 8b 7c 24 28       	mov    rdi,QWORD PTR [rsp+0x28]
 3c099f8:	48 89 ee             	mov    rsi,rbp
 3c099fb:	e8 c0 d8 b0 00       	call   47172c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1631170>
 3c09a00:	48 8b 7c 24 30       	mov    rdi,QWORD PTR [rsp+0x30]
 3c09a05:	48 89 c6             	mov    rsi,rax
 3c09a08:	4c 89 fa             	mov    rdx,r15
 3c09a0b:	e8 00 91 2c 00       	call   3ed2b10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1e75920>
 3c09a10:	a8 01                	test   al,0x1
 3c09a12:	74 ac                	je     3c099c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213ea70>
 3c09a14:	4c 39 f2             	cmp    rdx,r14
 3c09a17:	0f 83 9b 00 00 00    	jae    3c09ab8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213e978>
 3c09a1d:	4c 6b fa 78          	imul   r15,rdx,0x78
 3c09a21:	4e 39 64 3b 10       	cmp    QWORD PTR [rbx+r15*1+0x10],r12
 3c09a26:	75 98                	jne    3c099c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213ea70>
 3c09a28:	49 01 df             	add    r15,rbx
 3c09a2b:	49 8b 7f 08          	mov    rdi,QWORD PTR [r15+0x8]
 3c09a2f:	48 8b 74 24 20       	mov    rsi,QWORD PTR [rsp+0x20]
 3c09a34:	4c 89 e2             	mov    rdx,r12
 3c09a37:	ff 15 bb 5f 8d 02    	call   QWORD PTR [rip+0x28d5fbb]        # 64df9f8 <__register_atfork@plt+0xede68>
 3c09a3d:	85 c0                	test   eax,eax
 3c09a3f:	0f 85 7b ff ff ff    	jne    3c099c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213ea70>
 3c09a45:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 3c09a4a:	49 39 47 28          	cmp    QWORD PTR [r15+0x28],rax
 3c09a4e:	0f 85 6c ff ff ff    	jne    3c099c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213ea70>
 3c09a54:	49 8b 7f 20          	mov    rdi,QWORD PTR [r15+0x20]
 3c09a58:	48 8b 74 24 18       	mov    rsi,QWORD PTR [rsp+0x18]
 3c09a5d:	48 8b 54 24 10       	mov    rdx,QWORD PTR [rsp+0x10]
 3c09a62:	ff 15 90 5f 8d 02    	call   QWORD PTR [rip+0x28d5f90]        # 64df9f8 <__register_atfork@plt+0xede68>
 3c09a68:	85 c0                	test   eax,eax
 3c09a6a:	0f 85 50 ff ff ff    	jne    3c099c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213ea70>
 3c09a70:	48 8b 5c 24 08       	mov    rbx,QWORD PTR [rsp+0x8]
 3c09a75:	66 c7 03 91 01       	mov    WORD PTR [rbx],0x191
 3c09a7a:	48 8d 05 f9 18 bb fc 	lea    rax,[rip+0xfffffffffcbb18f9]        # 7bb37a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x558d0b6>
 3c09a81:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 3c09a85:	48 c7 43 10 12 00 00 00 	mov    QWORD PTR [rbx+0x10],0x12
 3c09a8d:	eb 0a                	jmp    3c09a99 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213e997>
 3c09a8f:	48 8b 5c 24 08       	mov    rbx,QWORD PTR [rsp+0x8]
 3c09a94:	66 c7 03 a2 01       	mov    WORD PTR [rbx],0x1a2
 3c09a99:	48 8d 7c 24 38       	lea    rdi,[rsp+0x38]
 3c09a9e:	e8 3d 5e d2 ff       	call   392f8e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2418b50>
 3c09aa3:	48 89 d8             	mov    rax,rbx
 3c09aa6:	48 81 c4 98 00 00 00 	add    rsp,0x98
 3c09aad:	5b                   	pop    rbx
 3c09aae:	41 5c                	pop    r12
 3c09ab0:	41 5d                	pop    r13
 3c09ab2:	41 5e                	pop    r14
 3c09ab4:	41 5f                	pop    r15
 3c09ab6:	5d                   	pop    rbp
 3c09ab7:	c3                   	ret
 3c09ab8:	48 8d 05 71 a0 88 02 	lea    rax,[rip+0x288a071]        # 6493b30 <__register_atfork@plt+0xa1fa0>
 3c09abf:	48 89 d7             	mov    rdi,rdx
 3c09ac2:	4c 89 f6             	mov    rsi,r14
 3c09ac5:	48 89 c2             	mov    rdx,rax
 3c09ac8:	ff 15 52 5b 8d 02    	call   QWORD PTR [rip+0x28d5b52]        # 64df620 <__register_atfork@plt+0xeda90>
 3c09ace:	0f 0b                	ud2
 3c09ad0:	eb 00                	jmp    3c09ad2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x213e95e>
 3c09ad2:	48 89 c3             	mov    rbx,rax
 3c09ad5:	48 8d 7c 24 38       	lea    rdi,[rsp+0x38]
 3c09ada:	e8 01 5e d2 ff       	call   392f8e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2418b50>
 3c09adf:	48 89 df             	mov    rdi,rbx
 3c09ae2:	e8 69 6f 7e 02       	call   63f0a50 <_Unwind_Resume@plt>
 3c09ae7:	ff 15 d3 59 8d 02    	call   QWORD PTR [rip+0x28d59d3]        # 64df4c0 <__register_atfork@plt+0xed930>
