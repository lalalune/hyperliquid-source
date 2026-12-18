
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000003d5e820 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fe9c10>:
 3d5e820:	41 56                	push   r14
 3d5e822:	53                   	push   rbx
 3d5e823:	48 81 ec 18 0f 00 00 	sub    rsp,0xf18
 3d5e82a:	48 89 fb             	mov    rbx,rdi
 3d5e82d:	bf 98 07 00 00       	mov    edi,0x798
 3d5e832:	ff 15 48 0c 78 02    	call   QWORD PTR [rip+0x2780c48]        # 64df480 <__register_atfork@plt+0xed8f0>
 3d5e838:	48 85 c0             	test   rax,rax
 3d5e83b:	0f 84 de 00 00 00    	je     3d5e91f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1fe9b11>
 3d5e841:	49 89 c6             	mov    r14,rax
 3d5e844:	ff 15 3e 0c 78 02    	call   QWORD PTR [rip+0x2780c3e]        # 64df488 <__register_atfork@plt+0xed8f8>
 3d5e84a:	0f 57 c0             	xorps  xmm0,xmm0
 3d5e84d:	0f 29 84 24 b0 07 00 	movaps XMMWORD PTR [rsp+0x7b0],xmm0
 3d5e854:	00 
 3d5e855:	0f 29 84 24 a0 07 00 	movaps XMMWORD PTR [rsp+0x7a0],xmm0
 3d5e85c:	00 
 3d5e85d:	0f 29 84 24 90 07 00 	movaps XMMWORD PTR [rsp+0x790],xmm0
 3d5e864:	00 
 3d5e865:	0f 29 84 24 80 07 00 	movaps XMMWORD PTR [rsp+0x780],xmm0
 3d5e86c:	00 
 3d5e86d:	0f 10 0d 6c 92 6f fc 	movups xmm1,XMMWORD PTR [rip+0xfffffffffc6f926c]        # 457ae0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f0950>
 3d5e874:	0f 29 8c 24 c0 07 00 	movaps XMMWORD PTR [rsp+0x7c0],xmm1
 3d5e87b:	00 
 3d5e87c:	0f 10 15 6d 92 6f fc 	movups xmm2,XMMWORD PTR [rip+0xfffffffffc6f926d]        # 457af0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f0940>
 3d5e883:	0f 29 94 24 d0 07 00 	movaps XMMWORD PTR [rsp+0x7d0],xmm2
 3d5e88a:	00 
 3d5e88b:	0f 29 4c 24 70       	movaps XMMWORD PTR [rsp+0x70],xmm1
 3d5e890:	0f 29 94 24 80 00 00 	movaps XMMWORD PTR [rsp+0x80],xmm2
 3d5e897:	00 
 3d5e898:	0f 29 04 24          	movaps XMMWORD PTR [rsp],xmm0
 3d5e89c:	0f 29 44 24 10       	movaps XMMWORD PTR [rsp+0x10],xmm0
 3d5e8a1:	0f 29 44 24 20       	movaps XMMWORD PTR [rsp+0x20],xmm0
 3d5e8a6:	0f 29 44 24 30       	movaps XMMWORD PTR [rsp+0x30],xmm0
 3d5e8ab:	0f 29 4c 24 40       	movaps XMMWORD PTR [rsp+0x40],xmm1
 3d5e8b0:	0f 29 54 24 50       	movaps XMMWORD PTR [rsp+0x50],xmm2
 3d5e8b5:	c7 44 24 67 00 00 00 	mov    DWORD PTR [rsp+0x67],0x0
 3d5e8bc:	00 
 3d5e8bd:	48 c7 44 24 60 00 00 	mov    QWORD PTR [rsp+0x60],0x0
 3d5e8c4:	00 00 
 3d5e8c6:	88 44 24 6b          	mov    BYTE PTR [rsp+0x6b],al
 3d5e8ca:	c7 84 24 90 00 00 00 	mov    DWORD PTR [rsp+0x90],0x0
 3d5e8d1:	00 00 00 00 
 3d5e8d5:	48 8d bc 24 80 07 00 	lea    rdi,[rsp+0x780]
 3d5e8dc:	00 
 3d5e8dd:	48 89 e2             	mov    rdx,rsp
 3d5e8e0:	be 00 80 00 00       	mov    esi,0x8000
 3d5e8e5:	e8 46 c4 6b fd       	call   141ad30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x492d700>
 3d5e8ea:	48 8d b4 24 80 07 00 	lea    rsi,[rsp+0x780]
 3d5e8f1:	00 
 3d5e8f2:	ba 98 07 00 00       	mov    edx,0x798
 3d5e8f7:	4c 89 f7             	mov    rdi,r14
 3d5e8fa:	ff 15 08 0c 78 02    	call   QWORD PTR [rip+0x2780c08]        # 64df508 <__register_atfork@plt+0xed978>
 3d5e900:	4c 89 73 08          	mov    QWORD PTR [rbx+0x8],r14
 3d5e904:	48 b8 00 00 00 00 00 	movabs rax,0x8000000000000000
 3d5e90b:	00 00 80 
 3d5e90e:	48 89 03             	mov    QWORD PTR [rbx],rax
 3d5e911:	48 89 d8             	mov    rax,rbx
 3d5e914:	48 81 c4 18 0f 00 00 	add    rsp,0xf18
 3d5e91b:	5b                   	pop    rbx
 3d5e91c:	41 5e                	pop    r14
 3d5e91e:	c3                   	ret
 3d5e91f:	bf 08 00 00 00       	mov    edi,0x8
 3d5e924:	be 98 07 00 00       	mov    esi,0x798
 3d5e929:	ff 15 61 0b 78 02    	call   QWORD PTR [rip+0x2780b61]        # 64df490 <__register_atfork@plt+0xed900>
 3d5e92f:	48 89 c3             	mov    rbx,rax
 3d5e932:	be 98 07 00 00       	mov    esi,0x798
 3d5e937:	4c 89 f7             	mov    rdi,r14
 3d5e93a:	31 d2                	xor    edx,edx
 3d5e93c:	ff 15 5e 0b 78 02    	call   QWORD PTR [rip+0x2780b5e]        # 64df4a0 <__register_atfork@plt+0xed910>
 3d5e942:	48 89 df             	mov    rdi,rbx
 3d5e945:	e8 06 21 69 02       	call   63f0a50 <_Unwind_Resume@plt>
