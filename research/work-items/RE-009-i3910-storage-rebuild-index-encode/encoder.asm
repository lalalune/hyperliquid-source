
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000061680c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x41fc90>:
 61680c0:	f3 0f 1e fa          	endbr64
 61680c4:	41 55                	push   r13
 61680c6:	41 54                	push   r12
 61680c8:	41 89 d4             	mov    r12d,edx
 61680cb:	55                   	push   rbp
 61680cc:	48 89 fd             	mov    rbp,rdi
 61680cf:	53                   	push   rbx
 61680d0:	48 89 f3             	mov    rbx,rsi
 61680d3:	48 83 ec 28          	sub    rsp,0x28
 61680d7:	64 48 8b 04 25 28 00 	mov    rax,QWORD PTR fs:0x28
 61680de:	00 00 
 61680e0:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
 61680e5:	31 c0                	xor    eax,eax
 61680e7:	48 85 c9             	test   rcx,rcx
 61680ea:	0f 84 00 01 00 00    	je     61681f0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x41fdc0>
 61680f0:	48 8b 57 08          	mov    rdx,QWORD PTR [rdi+0x8]
 61680f4:	48 2b 51 08          	sub    rdx,QWORD PTR [rcx+0x8]
 61680f8:	48 8d 74 24 0e       	lea    rsi,[rsp+0xe]
 61680fd:	48 8d 04 12          	lea    rax,[rdx+rdx*1]
 6168101:	48 c1 fa 3f          	sar    rdx,0x3f
 6168105:	48 31 d0             	xor    rax,rdx
 6168108:	48 89 f2             	mov    rdx,rsi
 616810b:	48 83 f8 7f          	cmp    rax,0x7f
 616810f:	76 1d                	jbe    616812e <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x41fcfe>
 6168111:	0f 1f 80 00 00 00 00 	nop    DWORD PTR [rax+0x0]
 6168118:	89 c1                	mov    ecx,eax
 616811a:	48 83 c2 01          	add    rdx,0x1
 616811e:	48 c1 e8 07          	shr    rax,0x7
 6168122:	83 c9 80             	or     ecx,0xffffff80
 6168125:	88 4a ff             	mov    BYTE PTR [rdx-0x1],cl
 6168128:	48 83 f8 7f          	cmp    rax,0x7f
 616812c:	77 ea                	ja     6168118 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x41fce8>
 616812e:	88 02                	mov    BYTE PTR [rdx],al
 6168130:	48 83 c2 01          	add    rdx,0x1
 6168134:	48 b8 ff ff ff ff ff 	movabs rax,0x3fffffffffffffff
 616813b:	ff ff 3f 
 616813e:	48 2b 43 08          	sub    rax,QWORD PTR [rbx+0x8]
 6168142:	48 29 f2             	sub    rdx,rsi
 6168145:	48 39 d0             	cmp    rax,rdx
 6168148:	0f 82 ac 00 00 00    	jb     61681fa <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x41fdca>
 616814e:	48 89 df             	mov    rdi,rbx
 6168151:	e8 ea 8d 28 00       	call   63f0f40 <_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_appendEPKcm@plt>
 6168156:	45 84 e4             	test   r12b,r12b
 6168159:	75 25                	jne    6168180 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x41fd50>
 616815b:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 6168160:	64 48 2b 04 25 28 00 	sub    rax,QWORD PTR fs:0x28
 6168167:	00 00 
 6168169:	0f 85 a7 00 00 00    	jne    6168216 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x41fde6>
 616816f:	48 83 c4 28          	add    rsp,0x28
 6168173:	5b                   	pop    rbx
 6168174:	5d                   	pop    rbp
 6168175:	41 5c                	pop    r12
 6168177:	41 5d                	pop    r13
 6168179:	c3                   	ret
 616817a:	66 0f 1f 44 00 00    	nop    WORD PTR [rax+rax*1+0x0]
 6168180:	4c 8d 6c 24 09       	lea    r13,[rsp+0x9]
 6168185:	8b 75 18             	mov    esi,DWORD PTR [rbp+0x18]
 6168188:	49 bc ff ff ff ff ff 	movabs r12,0x3fffffffffffffff
 616818f:	ff ff 3f 
 6168192:	4c 89 ef             	mov    rdi,r13
 6168195:	e8 76 52 05 00       	call   61bd410 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x474fe0>
 616819a:	4c 29 e8             	sub    rax,r13
 616819d:	48 89 c2             	mov    rdx,rax
 61681a0:	4c 89 e0             	mov    rax,r12
 61681a3:	48 2b 43 08          	sub    rax,QWORD PTR [rbx+0x8]
 61681a7:	48 39 d0             	cmp    rax,rdx
 61681aa:	72 4e                	jb     61681fa <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x41fdca>
 61681ac:	4c 89 ee             	mov    rsi,r13
 61681af:	48 89 df             	mov    rdi,rbx
 61681b2:	e8 89 8d 28 00       	call   63f0f40 <_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_appendEPKcm@plt>
 61681b7:	48 8b 55 18          	mov    rdx,QWORD PTR [rbp+0x18]
 61681bb:	4c 2b 63 08          	sub    r12,QWORD PTR [rbx+0x8]
 61681bf:	48 8b 75 10          	mov    rsi,QWORD PTR [rbp+0x10]
 61681c3:	49 39 d4             	cmp    r12,rdx
 61681c6:	72 32                	jb     61681fa <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x41fdca>
 61681c8:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 61681cd:	64 48 2b 04 25 28 00 	sub    rax,QWORD PTR fs:0x28
 61681d4:	00 00 
 61681d6:	75 3e                	jne    6168216 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x41fde6>
 61681d8:	48 83 c4 28          	add    rsp,0x28
 61681dc:	48 89 df             	mov    rdi,rbx
 61681df:	5b                   	pop    rbx
 61681e0:	5d                   	pop    rbp
 61681e1:	41 5c                	pop    r12
 61681e3:	41 5d                	pop    r13
 61681e5:	e9 56 8d 28 00       	jmp    63f0f40 <_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_appendEPKcm@plt>
 61681ea:	66 0f 1f 44 00 00    	nop    WORD PTR [rax+rax*1+0x0]
 61681f0:	e8 0b fb ff ff       	call   6167d00 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x41f8d0>
 61681f5:	e9 5c ff ff ff       	jmp    6168156 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x41fd26>
 61681fa:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 61681ff:	64 48 2b 04 25 28 00 	sub    rax,QWORD PTR fs:0x28
 6168206:	00 00 
 6168208:	75 0c                	jne    6168216 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x41fde6>
 616820a:	48 8d 3d c1 f2 2d fa 	lea    rdi,[rip+0xfffffffffa2df2c1]        # 4474d2 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5900f5e>
 6168211:	e8 ca 8b 28 00       	call   63f0de0 <_ZSt20__throw_length_errorPKc@plt>
 6168216:	e8 55 8b 28 00       	call   63f0d70 <__stack_chk_fail@plt>
