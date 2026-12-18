
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000024c4810 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3883c20>:
 24c4810:	48 8b 57 18          	mov    rdx,QWORD PTR [rdi+0x18]
 24c4814:	48 85 d2             	test   rdx,rdx
 24c4817:	74 34                	je     24c484d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3883be3>
 24c4819:	48 8b 0f             	mov    rcx,QWORD PTR [rdi]
 24c481c:	4c 8b 47 10          	mov    r8,QWORD PTR [rdi+0x10]
 24c4820:	31 c0                	xor    eax,eax
 24c4822:	49 39 c8             	cmp    r8,rcx
 24c4825:	48 0f 43 c1          	cmovae rax,rcx
 24c4829:	49 29 c0             	sub    r8,rax
 24c482c:	4c 29 c1             	sub    rcx,r8
 24c482f:	48 89 d0             	mov    rax,rdx
 24c4832:	48 29 c8             	sub    rax,rcx
 24c4835:	76 1d                	jbe    24c4854 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3883bdc>
 24c4837:	48 8b 57 08          	mov    rdx,QWORD PTR [rdi+0x8]
 24c483b:	48 8b 3e             	mov    rdi,QWORD PTR [rsi]
 24c483e:	48 39 3a             	cmp    QWORD PTR [rdx],rdi
 24c4841:	73 71                	jae    24c48b4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3883b7c>
 24c4843:	48 83 f8 02          	cmp    rax,0x2
 24c4847:	73 7e                	jae    24c48c7 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3883b69>
 24c4849:	48 01 c8             	add    rax,rcx
 24c484c:	c3                   	ret
 24c484d:	31 c9                	xor    ecx,ecx
 24c484f:	45 31 c0             	xor    r8d,r8d
 24c4852:	eb 06                	jmp    24c485a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3883bd6>
 24c4854:	4c 01 c2             	add    rdx,r8
 24c4857:	48 89 d1             	mov    rcx,rdx
 24c485a:	4b 8d 14 40          	lea    rdx,[r8+r8*2]
 24c485e:	48 c1 e2 05          	shl    rdx,0x5
 24c4862:	48 03 57 08          	add    rdx,QWORD PTR [rdi+0x8]
 24c4866:	4c 29 c1             	sub    rcx,r8
 24c4869:	48 85 c9             	test   rcx,rcx
 24c486c:	74 56                	je     24c48c4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3883b6c>
 24c486e:	48 8b 36             	mov    rsi,QWORD PTR [rsi]
 24c4871:	31 c0                	xor    eax,eax
 24c4873:	48 83 f9 01          	cmp    rcx,0x1
 24c4877:	74 2a                	je     24c48a3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3883b8d>
 24c4879:	0f 1f 80 00 00 00 00 	nop    DWORD PTR [rax+0x0]
 24c4880:	48 89 cf             	mov    rdi,rcx
 24c4883:	48 d1 ef             	shr    rdi,1
 24c4886:	4c 8d 04 07          	lea    r8,[rdi+rax*1]
 24c488a:	4f 8d 0c 40          	lea    r9,[r8+r8*2]
 24c488e:	49 c1 e1 05          	shl    r9,0x5
 24c4892:	4a 39 34 0a          	cmp    QWORD PTR [rdx+r9*1],rsi
 24c4896:	49 0f 42 c0          	cmovb  rax,r8
 24c489a:	48 29 f9             	sub    rcx,rdi
 24c489d:	48 83 f9 01          	cmp    rcx,0x1
 24c48a1:	77 dd                	ja     24c4880 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3883bb0>
 24c48a3:	48 8d 0c 40          	lea    rcx,[rax+rax*2]
 24c48a7:	48 c1 e1 05          	shl    rcx,0x5
 24c48ab:	48 39 34 0a          	cmp    QWORD PTR [rdx+rcx*1],rsi
 24c48af:	48 83 d0 00          	adc    rax,0x0
 24c48b3:	c3                   	ret
 24c48b4:	4b 8d 04 40          	lea    rax,[r8+r8*2]
 24c48b8:	48 c1 e0 05          	shl    rax,0x5
 24c48bc:	48 01 c2             	add    rdx,rax
 24c48bf:	48 85 c9             	test   rcx,rcx
 24c48c2:	75 aa                	jne    24c486e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3883bc2>
 24c48c4:	31 c0                	xor    eax,eax
 24c48c6:	c3                   	ret
 24c48c7:	31 f6                	xor    esi,esi
 24c48c9:	0f 1f 80 00 00 00 00 	nop    DWORD PTR [rax+0x0]
 24c48d0:	49 89 c0             	mov    r8,rax
 24c48d3:	49 d1 e8             	shr    r8,1
 24c48d6:	4d 8d 0c 30          	lea    r9,[r8+rsi*1]
 24c48da:	4f 8d 14 49          	lea    r10,[r9+r9*2]
 24c48de:	49 c1 e2 05          	shl    r10,0x5
 24c48e2:	4a 39 3c 12          	cmp    QWORD PTR [rdx+r10*1],rdi
 24c48e6:	49 0f 42 f1          	cmovb  rsi,r9
 24c48ea:	4c 29 c0             	sub    rax,r8
 24c48ed:	48 83 f8 01          	cmp    rax,0x1
 24c48f1:	77 dd                	ja     24c48d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3883b60>
 24c48f3:	48 8d 04 76          	lea    rax,[rsi+rsi*2]
 24c48f7:	48 c1 e0 05          	shl    rax,0x5
 24c48fb:	48 39 3c 02          	cmp    QWORD PTR [rdx+rax*1],rdi
 24c48ff:	48 83 d6 00          	adc    rsi,0x0
 24c4903:	48 89 f0             	mov    rax,rsi
 24c4906:	48 01 c8             	add    rax,rcx
 24c4909:	c3                   	ret
