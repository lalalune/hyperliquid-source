
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000004d95850 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2be0>:
 4d95850:	55                   	push   rbp
 4d95851:	41 57                	push   r15
 4d95853:	41 56                	push   r14
 4d95855:	41 55                	push   r13
 4d95857:	41 54                	push   r12
 4d95859:	53                   	push   rbx
 4d9585a:	48 83 ec 58          	sub    rsp,0x58
 4d9585e:	49 89 f6             	mov    r14,rsi
 4d95861:	4c 8b 66 30          	mov    r12,QWORD PTR [rsi+0x30]
 4d95865:	48 8b 6e 38          	mov    rbp,QWORD PTR [rsi+0x38]
 4d95869:	31 c0                	xor    eax,eax
 4d9586b:	48 85 ed             	test   rbp,rbp
 4d9586e:	0f 95 c0             	setne  al
 4d95871:	49 83 fc 01          	cmp    r12,0x1
 4d95875:	83 d8 ff             	sbb    eax,0xffffffff
 4d95878:	48 8b 4e 40          	mov    rcx,QWORD PTR [rsi+0x40]
 4d9587c:	48 89 4c 24 50       	mov    QWORD PTR [rsp+0x50],rcx
 4d95881:	48 83 f9 01          	cmp    rcx,0x1
 4d95885:	83 d8 ff             	sbb    eax,0xffffffff
 4d95888:	48 8b 4e 48          	mov    rcx,QWORD PTR [rsi+0x48]
 4d9588c:	48 89 4c 24 30       	mov    QWORD PTR [rsp+0x30],rcx
 4d95891:	48 83 f9 01          	cmp    rcx,0x1
 4d95895:	83 d8 ff             	sbb    eax,0xffffffff
 4d95898:	48 8b 4e 58          	mov    rcx,QWORD PTR [rsi+0x58]
 4d9589c:	48 0b 4e 50          	or     rcx,QWORD PTR [rsi+0x50]
 4d958a0:	48 8b 76 68          	mov    rsi,QWORD PTR [rsi+0x68]
 4d958a4:	49 0b 76 60          	or     rsi,QWORD PTR [r14+0x60]
 4d958a8:	48 09 ce             	or     rsi,rcx
 4d958ab:	0f 94 44 24 07       	sete   BYTE PTR [rsp+0x7]
 4d958b0:	4d 8b 46 70          	mov    r8,QWORD PTR [r14+0x70]
 4d958b4:	31 c9                	xor    ecx,ecx
 4d958b6:	4c 89 44 24 48       	mov    QWORD PTR [rsp+0x48],r8
 4d958bb:	4c 09 c6             	or     rsi,r8
 4d958be:	0f 95 c1             	setne  cl
 4d958c1:	01 c1                	add    ecx,eax
 4d958c3:	49 8b 86 80 00 00 00 	mov    rax,QWORD PTR [r14+0x80]
 4d958ca:	49 0b 46 78          	or     rax,QWORD PTR [r14+0x78]
 4d958ce:	49 8b b6 90 00 00 00 	mov    rsi,QWORD PTR [r14+0x90]
 4d958d5:	49 0b b6 88 00 00 00 	or     rsi,QWORD PTR [r14+0x88]
 4d958dc:	48 09 c6             	or     rsi,rax
 4d958df:	0f 94 44 24 06       	sete   BYTE PTR [rsp+0x6]
 4d958e4:	49 8b 86 98 00 00 00 	mov    rax,QWORD PTR [r14+0x98]
 4d958eb:	45 31 c0             	xor    r8d,r8d
 4d958ee:	48 89 44 24 40       	mov    QWORD PTR [rsp+0x40],rax
 4d958f3:	48 09 c6             	or     rsi,rax
 4d958f6:	41 0f 95 c0          	setne  r8b
 4d958fa:	49 8b 86 a8 00 00 00 	mov    rax,QWORD PTR [r14+0xa8]
 4d95901:	49 0b 86 a0 00 00 00 	or     rax,QWORD PTR [r14+0xa0]
 4d95908:	49 8b b6 b8 00 00 00 	mov    rsi,QWORD PTR [r14+0xb8]
 4d9590f:	49 0b b6 b0 00 00 00 	or     rsi,QWORD PTR [r14+0xb0]
 4d95916:	48 09 c6             	or     rsi,rax
 4d95919:	0f 94 44 24 05       	sete   BYTE PTR [rsp+0x5]
 4d9591e:	4d 8b 8e c0 00 00 00 	mov    r9,QWORD PTR [r14+0xc0]
 4d95925:	31 c0                	xor    eax,eax
 4d95927:	4c 89 4c 24 38       	mov    QWORD PTR [rsp+0x38],r9
 4d9592c:	4c 09 ce             	or     rsi,r9
 4d9592f:	0f 95 c0             	setne  al
 4d95932:	44 01 c0             	add    eax,r8d
 4d95935:	01 c8                	add    eax,ecx
 4d95937:	49 83 3e 00          	cmp    QWORD PTR [r14],0x0
 4d9593b:	0f 94 c1             	sete   cl
 4d9593e:	41 81 7e 08 1a 40 f6 	cmp    DWORD PTR [r14+0x8],0xf6401a
 4d95945:	00
 4d95946:	40 0f 94 c6          	sete   sil
 4d9594a:	40 20 ce             	and    sil,cl
 4d9594d:	41 83 7e 0c 00       	cmp    DWORD PTR [r14+0xc],0x0
 4d95952:	0f 94 c3             	sete   bl
 4d95955:	40 20 f3             	and    bl,sil
 4d95958:	41 8b 4e 10          	mov    ecx,DWORD PTR [r14+0x10]
 4d9595c:	89 4c 24 2c          	mov    DWORD PTR [rsp+0x2c],ecx
 4d95960:	85 c9                	test   ecx,ecx
 4d95962:	0f 95 c1             	setne  cl
 4d95965:	89 de                	mov    esi,ebx
 4d95967:	40 80 f6 01          	xor    sil,0x1
 4d9596b:	40 08 ce             	or     sil,cl
 4d9596e:	49 83 7e 18 00       	cmp    QWORD PTR [r14+0x18],0x0
 4d95973:	49 89 d7             	mov    r15,rdx
 4d95976:	0f 94 c1             	sete   cl
 4d95979:	41 81 7e 20 1a 40 f6 	cmp    DWORD PTR [r14+0x20],0xf6401a
 4d95980:	00
 4d95981:	0f 94 c2             	sete   dl
 4d95984:	20 ca                	and    dl,cl
 4d95986:	41 83 7e 24 00       	cmp    DWORD PTR [r14+0x24],0x0
 4d9598b:	48 89 7c 24 20       	mov    QWORD PTR [rsp+0x20],rdi
 4d95990:	41 0f 94 c5          	sete   r13b
 4d95994:	41 20 d5             	and    r13b,dl
 4d95997:	41 8b 4e 28          	mov    ecx,DWORD PTR [r14+0x28]
 4d9599b:	89 4c 24 28          	mov    DWORD PTR [rsp+0x28],ecx
 4d9599f:	85 c9                	test   ecx,ecx
 4d959a1:	0f 95 c1             	setne  cl
 4d959a4:	44 89 ea             	mov    edx,r13d
 4d959a7:	80 f2 01             	xor    dl,0x1
 4d959aa:	08 ca                	or     dl,cl
 4d959ac:	40 0f b6 ce          	movzx  ecx,sil
 4d959b0:	0f b6 d2             	movzx  edx,dl
 4d959b3:	01 ca                	add    edx,ecx
 4d959b5:	01 c2                	add    edx,eax
 4d959b7:	41 80 7f 0b 00       	cmp    BYTE PTR [r15+0xb],0x0
 4d959bc:	74 3c                	je     4d959fa <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2a36>
 4d959be:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d959c3:	4c 89 fe             	mov    rsi,r15
 4d959c6:	e8 35 87 a3 00       	call   57ce100 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x57a330>
 4d959cb:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 4d959d0:	48 83 f8 02          	cmp    rax,0x2
 4d959d4:	74 3c                	je     4d95a12 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2a1e>
 4d959d6:	48 8b 4c 24 10       	mov    rcx,QWORD PTR [rsp+0x10]
 4d959db:	48 8b 5c 24 20       	mov    rbx,QWORD PTR [rsp+0x20]
 4d959e0:	48 ba 00 00 00 00 00 	movabs rdx,0x8000000000000000
 4d959e7:	00 00 80
 4d959ea:	48 89 13             	mov    QWORD PTR [rbx],rdx
 4d959ed:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 4d959f1:	48 89 4b 10          	mov    QWORD PTR [rbx+0x10],rcx
 4d959f5:	e9 b9 02 00 00       	jmp    4d95cb3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb277d>
 4d959fa:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d959ff:	4c 89 fe             	mov    rsi,r15
 4d95a02:	e8 99 91 a3 00       	call   57ceba0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x579890>
 4d95a07:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 4d95a0c:	48 83 f8 02          	cmp    rax,0x2
 4d95a10:	75 c4                	jne    4d959d6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2a5a>
 4d95a12:	4d 85 e4             	test   r12,r12
 4d95a15:	74 44                	je     4d95a5b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb29d5>
 4d95a17:	41 80 7f 0b 01       	cmp    BYTE PTR [r15+0xb],0x1
 4d95a1c:	75 1e                	jne    4d95a3c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb29f4>
 4d95a1e:	48 8d 35 95 0c b8 fb 	lea    rsi,[rip+0xfffffffffbb80c95]        # 9166ba <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5431d76>
 4d95a25:	ba 01 00 00 00       	mov    edx,0x1
 4d95a2a:	4c 89 ff             	mov    rdi,r15
 4d95a2d:	e8 2e 9e a3 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 4d95a32:	48 83 f8 02          	cmp    rax,0x2
 4d95a36:	0f 85 5d 02 00 00    	jne    4d95c99 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2797>
 4d95a3c:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d95a41:	4c 89 fe             	mov    rsi,r15
 4d95a44:	4c 89 e2             	mov    rdx,r12
 4d95a47:	e8 64 a6 a3 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 4d95a4c:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 4d95a51:	48 83 f8 02          	cmp    rax,0x2
 4d95a55:	0f 85 39 02 00 00    	jne    4d95c94 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb279c>
 4d95a5b:	48 85 ed             	test   rbp,rbp
 4d95a5e:	49 bc 00 00 00 00 00 	movabs r12,0x8000000000000000
 4d95a65:	00 00 80
 4d95a68:	74 44                	je     4d95aae <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2982>
 4d95a6a:	41 80 7f 0b 01       	cmp    BYTE PTR [r15+0xb],0x1
 4d95a6f:	75 1e                	jne    4d95a8f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb29a1>
 4d95a71:	48 8d 35 9c 0d b8 fb 	lea    rsi,[rip+0xfffffffffbb80d9c]        # 916814 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5431c1c>
 4d95a78:	ba 01 00 00 00       	mov    edx,0x1
 4d95a7d:	4c 89 ff             	mov    rdi,r15
 4d95a80:	e8 db 9d a3 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 4d95a85:	48 83 f8 02          	cmp    rax,0x2
 4d95a89:	0f 85 fb 01 00 00    	jne    4d95c8a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb27a6>
 4d95a8f:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d95a94:	4c 89 fe             	mov    rsi,r15
 4d95a97:	48 89 ea             	mov    rdx,rbp
 4d95a9a:	e8 11 a6 a3 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 4d95a9f:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 4d95aa4:	48 83 f8 02          	cmp    rax,0x2
 4d95aa8:	0f 85 d7 01 00 00    	jne    4d95c85 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb27ab>
 4d95aae:	48 8b 6c 24 50       	mov    rbp,QWORD PTR [rsp+0x50]
 4d95ab3:	48 85 ed             	test   rbp,rbp
 4d95ab6:	74 44                	je     4d95afc <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2934>
 4d95ab8:	41 80 7f 0b 01       	cmp    BYTE PTR [r15+0xb],0x1
 4d95abd:	75 1e                	jne    4d95add <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2953>
 4d95abf:	48 8d 35 1e 06 b8 fb 	lea    rsi,[rip+0xfffffffffbb8061e]        # 9160e4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x543234c>
 4d95ac6:	ba 01 00 00 00       	mov    edx,0x1
 4d95acb:	4c 89 ff             	mov    rdi,r15
 4d95ace:	e8 8d 9d a3 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 4d95ad3:	48 83 f8 02          	cmp    rax,0x2
 4d95ad7:	0f 85 ad 01 00 00    	jne    4d95c8a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb27a6>
 4d95add:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d95ae2:	4c 89 fe             	mov    rsi,r15
 4d95ae5:	48 89 ea             	mov    rdx,rbp
 4d95ae8:	e8 c3 a5 a3 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 4d95aed:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 4d95af2:	48 83 f8 02          	cmp    rax,0x2
 4d95af6:	0f 85 89 01 00 00    	jne    4d95c85 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb27ab>
 4d95afc:	48 83 7c 24 30 00    	cmp    QWORD PTR [rsp+0x30],0x0
 4d95b02:	74 46                	je     4d95b4a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb28e6>
 4d95b04:	41 80 7f 0b 01       	cmp    BYTE PTR [r15+0xb],0x1
 4d95b09:	75 1e                	jne    4d95b29 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2907>
 4d95b0b:	48 8d 35 03 0d b8 fb 	lea    rsi,[rip+0xfffffffffbb80d03]        # 916815 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5431c1b>
 4d95b12:	ba 01 00 00 00       	mov    edx,0x1
 4d95b17:	4c 89 ff             	mov    rdi,r15
 4d95b1a:	e8 41 9d a3 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 4d95b1f:	48 83 f8 02          	cmp    rax,0x2
 4d95b23:	0f 85 61 01 00 00    	jne    4d95c8a <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb27a6>
 4d95b29:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d95b2e:	4c 89 fe             	mov    rsi,r15
 4d95b31:	48 8b 54 24 30       	mov    rdx,QWORD PTR [rsp+0x30]
 4d95b36:	e8 75 a5 a3 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 4d95b3b:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 4d95b40:	48 83 f8 02          	cmp    rax,0x2
 4d95b44:	0f 85 3b 01 00 00    	jne    4d95c85 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb27ab>
 4d95b4a:	48 83 7c 24 48 00    	cmp    QWORD PTR [rsp+0x48],0x0
 4d95b50:	0f 94 c0             	sete   al
 4d95b53:	84 44 24 07          	test   BYTE PTR [rsp+0x7],al
 4d95b57:	75 28                	jne    4d95b81 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb28af>
 4d95b59:	49 8d 4e 50          	lea    rcx,[r14+0x50]
 4d95b5d:	48 8d 15 b2 0c b8 fb 	lea    rdx,[rip+0xfffffffffbb80cb2]        # 916816 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5431c1a>
 4d95b64:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d95b69:	4c 89 fe             	mov    rsi,r15
 4d95b6c:	e8 cf 5f 07 00       	call   4e0bb40 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3c8f0>
 4d95b71:	49 8d 44 24 04       	lea    rax,[r12+0x4]
 4d95b76:	48 39 44 24 08       	cmp    QWORD PTR [rsp+0x8],rax
 4d95b7b:	0f 85 44 01 00 00    	jne    4d95cc5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb276b>
 4d95b81:	48 83 7c 24 40 00    	cmp    QWORD PTR [rsp+0x40],0x0
 4d95b87:	0f 94 c0             	sete   al
 4d95b8a:	84 44 24 06          	test   BYTE PTR [rsp+0x6],al
 4d95b8e:	75 28                	jne    4d95bb8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2878>
 4d95b90:	49 8d 4e 78          	lea    rcx,[r14+0x78]
 4d95b94:	48 8d 15 7c 0c b8 fb 	lea    rdx,[rip+0xfffffffffbb80c7c]        # 916817 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5431c19>
 4d95b9b:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d95ba0:	4c 89 fe             	mov    rsi,r15
 4d95ba3:	e8 98 5f 07 00       	call   4e0bb40 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3c8f0>
 4d95ba8:	49 8d 44 24 04       	lea    rax,[r12+0x4]
 4d95bad:	48 39 44 24 08       	cmp    QWORD PTR [rsp+0x8],rax
 4d95bb2:	0f 85 0d 01 00 00    	jne    4d95cc5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb276b>
 4d95bb8:	48 83 7c 24 38 00    	cmp    QWORD PTR [rsp+0x38],0x0
 4d95bbe:	0f 94 c0             	sete   al
 4d95bc1:	84 44 24 05          	test   BYTE PTR [rsp+0x5],al
 4d95bc5:	75 2b                	jne    4d95bf2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb283e>
 4d95bc7:	49 8d 8e a0 00 00 00 	lea    rcx,[r14+0xa0]
 4d95bce:	48 8d 15 e2 0a b8 fb 	lea    rdx,[rip+0xfffffffffbb80ae2]        # 9166b7 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5431d79>
 4d95bd5:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d95bda:	4c 89 fe             	mov    rsi,r15
 4d95bdd:	e8 5e 5f 07 00       	call   4e0bb40 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3c8f0>
 4d95be2:	49 8d 44 24 04       	lea    rax,[r12+0x4]
 4d95be7:	48 39 44 24 08       	cmp    QWORD PTR [rsp+0x8],rax
 4d95bec:	0f 85 d3 00 00 00    	jne    4d95cc5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb276b>
 4d95bf2:	83 7c 24 2c 00       	cmp    DWORD PTR [rsp+0x2c],0x0
 4d95bf7:	0f 94 c0             	sete   al
 4d95bfa:	84 c3                	test   bl,al
 4d95bfc:	48 8b 5c 24 20       	mov    rbx,QWORD PTR [rsp+0x20]
 4d95c01:	75 45                	jne    4d95c48 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb27e8>
 4d95c03:	41 80 7f 0b 01       	cmp    BYTE PTR [r15+0xb],0x1
 4d95c08:	75 1e                	jne    4d95c28 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2808>
 4d95c0a:	48 8d 35 cf 04 b8 fb 	lea    rsi,[rip+0xfffffffffbb804cf]        # 9160e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5432350>
 4d95c11:	ba 01 00 00 00       	mov    edx,0x1
 4d95c16:	4c 89 ff             	mov    rdi,r15
 4d95c19:	e8 42 9c a3 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 4d95c1e:	48 83 f8 02          	cmp    rax,0x2
 4d95c22:	0f 85 bc 00 00 00    	jne    4d95ce4 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb274c>
 4d95c28:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d95c2d:	4c 89 f6             	mov    rsi,r14
 4d95c30:	4c 89 fa             	mov    rdx,r15
 4d95c33:	e8 f8 ed 3e 00       	call   5184a30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xbc3a00>
 4d95c38:	49 8d 44 24 04       	lea    rax,[r12+0x4]
 4d95c3d:	48 39 44 24 08       	cmp    QWORD PTR [rsp+0x8],rax
 4d95c42:	0f 85 ab 00 00 00    	jne    4d95cf3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb273d>
 4d95c48:	83 7c 24 28 00       	cmp    DWORD PTR [rsp+0x28],0x0
 4d95c4d:	0f 94 c0             	sete   al
 4d95c50:	41 84 c5             	test   r13b,al
 4d95c53:	75 27                	jne    4d95c7c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb27b4>
 4d95c55:	49 83 c6 18          	add    r14,0x18
 4d95c59:	48 8d 15 b8 0b b8 fb 	lea    rdx,[rip+0xfffffffffbb80bb8]        # 916818 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5431c18>
 4d95c60:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 4d95c65:	4c 89 fe             	mov    rsi,r15
 4d95c68:	4c 89 f1             	mov    rcx,r14
 4d95c6b:	e8 80 7f 07 00       	call   4e0dbf0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3a840>
 4d95c70:	49 8d 44 24 04       	lea    rax,[r12+0x4]
 4d95c75:	48 39 44 24 08       	cmp    QWORD PTR [rsp+0x8],rax
 4d95c7a:	75 61                	jne    4d95cdd <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2753>
 4d95c7c:	49 83 c4 04          	add    r12,0x4
 4d95c80:	4c 89 23             	mov    QWORD PTR [rbx],r12
 4d95c83:	eb 2e                	jmp    4d95cb3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb277d>
 4d95c85:	48 8b 54 24 10       	mov    rdx,QWORD PTR [rsp+0x10]
 4d95c8a:	48 8b 5c 24 20       	mov    rbx,QWORD PTR [rsp+0x20]
 4d95c8f:	4c 89 23             	mov    QWORD PTR [rbx],r12
 4d95c92:	eb 17                	jmp    4d95cab <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2785>
 4d95c94:	48 8b 54 24 10       	mov    rdx,QWORD PTR [rsp+0x10]
 4d95c99:	48 8b 5c 24 20       	mov    rbx,QWORD PTR [rsp+0x20]
 4d95c9e:	48 b9 00 00 00 00 00 	movabs rcx,0x8000000000000000
 4d95ca5:	00 00 80
 4d95ca8:	48 89 0b             	mov    QWORD PTR [rbx],rcx
 4d95cab:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 4d95caf:	48 89 53 10          	mov    QWORD PTR [rbx+0x10],rdx
 4d95cb3:	48 89 d8             	mov    rax,rbx
 4d95cb6:	48 83 c4 58          	add    rsp,0x58
 4d95cba:	5b                   	pop    rbx
 4d95cbb:	41 5c                	pop    r12
 4d95cbd:	41 5d                	pop    r13
 4d95cbf:	41 5e                	pop    r14
 4d95cc1:	41 5f                	pop    r15
 4d95cc3:	5d                   	pop    rbp
 4d95cc4:	c3                   	ret
 4d95cc5:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 4d95cca:	48 8b 5c 24 20       	mov    rbx,QWORD PTR [rsp+0x20]
 4d95ccf:	48 89 43 10          	mov    QWORD PTR [rbx+0x10],rax
 4d95cd3:	0f 10 44 24 08       	movups xmm0,XMMWORD PTR [rsp+0x8]
 4d95cd8:	0f 11 03             	movups XMMWORD PTR [rbx],xmm0
 4d95cdb:	eb d6                	jmp    4d95cb3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb277d>
 4d95cdd:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 4d95ce2:	eb eb                	jmp    4d95ccf <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb2761>
 4d95ce4:	4c 89 64 24 08       	mov    QWORD PTR [rsp+0x8],r12
 4d95ce9:	48 89 44 24 10       	mov    QWORD PTR [rsp+0x10],rax
 4d95cee:	48 89 54 24 18       	mov    QWORD PTR [rsp+0x18],rdx
 4d95cf3:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 4d95cf8:	48 89 43 10          	mov    QWORD PTR [rbx+0x10],rax
 4d95cfc:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
 4d95d01:	48 89 03             	mov    QWORD PTR [rbx],rax
 4d95d04:	48 8b 44 24 10       	mov    rax,QWORD PTR [rsp+0x10]
 4d95d09:	48 89 43 08          	mov    QWORD PTR [rbx+0x8],rax
 4d95d0d:	eb a4                	jmp    4d95cb3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xfb277d>
