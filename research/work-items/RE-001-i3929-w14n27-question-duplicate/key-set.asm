
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

000000000451ef20 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1829510>:
 451ef20:	41 57                	push   r15
 451ef22:	41 56                	push   r14
 451ef24:	53                   	push   rbx
 451ef25:	48 83 ec 40          	sub    rsp,0x40
 451ef29:	48 89 fb             	mov    rbx,rdi
 451ef2c:	48 8d 7c 24 08       	lea    rdi,[rsp+0x8]
 451ef31:	e8 9a 32 8a ff       	call   3dc21d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1f86260>
 451ef36:	4c 8b 7c 24 18       	mov    r15,QWORD PTR [rsp+0x18]
 451ef3b:	4d 85 ff             	test   r15,r15
 451ef3e:	74 3c                	je     451ef7c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x18294b4>
 451ef40:	4c 8b 74 24 10       	mov    r14,QWORD PTR [rsp+0x10]
 451ef45:	b8 01 00 00 00       	mov    eax,0x1
 451ef4a:	49 83 ff 01          	cmp    r15,0x1
 451ef4e:	75 63                	jne    451efb3 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x182947d>
 451ef50:	48 8b 4c 24 08       	mov    rcx,QWORD PTR [rsp+0x8]
 451ef55:	49 8d 04 c6          	lea    rax,[r14+rax*8]
 451ef59:	4c 89 74 24 20       	mov    QWORD PTR [rsp+0x20],r14
 451ef5e:	4c 89 74 24 28       	mov    QWORD PTR [rsp+0x28],r14
 451ef63:	48 89 4c 24 30       	mov    QWORD PTR [rsp+0x30],rcx
 451ef68:	48 89 44 24 38       	mov    QWORD PTR [rsp+0x38],rax
 451ef6d:	48 8d 74 24 20       	lea    rsi,[rsp+0x20]
 451ef72:	48 89 df             	mov    rdi,rbx
 451ef75:	e8 56 15 3e ff       	call   39004d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x2447f60>
 451ef7a:	eb 2a                	jmp    451efa6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x182948a>
 451ef7c:	48 c7 03 00 00 00 00 	mov    QWORD PTR [rbx],0x0
 451ef83:	48 c7 43 10 00 00 00 00 	mov    QWORD PTR [rbx+0x10],0x0
 451ef8b:	48 8b 74 24 08       	mov    rsi,QWORD PTR [rsp+0x8]
 451ef90:	48 85 f6             	test   rsi,rsi
 451ef93:	74 11                	je     451efa6 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x182948a>
 451ef95:	48 8b 7c 24 10       	mov    rdi,QWORD PTR [rsp+0x10]
 451ef9a:	48 c1 e6 03          	shl    rsi,0x3
 451ef9e:	31 d2                	xor    edx,edx
 451efa0:	ff 15 fa 04 fc 01    	call   QWORD PTR [rip+0x1fc04fa]        # 64df4a0 <__register_atfork@plt+0xed910>
 451efa6:	48 89 d8             	mov    rax,rbx
 451efa9:	48 83 c4 40          	add    rsp,0x40
 451efad:	5b                   	pop    rbx
 451efae:	41 5e                	pop    r14
 451efb0:	41 5f                	pop    r15
 451efb2:	c3                   	ret
 451efb3:	49 83 ff 15          	cmp    r15,0x15
 451efb7:	73 5d                	jae    451f016 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x182941a>
 451efb9:	4b 8d 04 fe          	lea    rax,[r14+r15*8]
 451efbd:	49 8d 4e 08          	lea    rcx,[r14+0x8]
 451efc1:	ba 08 00 00 00       	mov    edx,0x8
 451efc6:	eb 13                	jmp    451efdb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1829455>
 451efc8:	4c 89 f7             	mov    rdi,r14
 451efcb:	48 89 37             	mov    QWORD PTR [rdi],rsi
 451efce:	48 83 c1 08          	add    rcx,0x8
 451efd2:	48 83 c2 08          	add    rdx,0x8
 451efd6:	48 39 c1             	cmp    rcx,rax
 451efd9:	74 2c                	je     451f007 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1829429>
 451efdb:	4c 8b 41 f8          	mov    r8,QWORD PTR [rcx-0x8]
 451efdf:	48 8b 31             	mov    rsi,QWORD PTR [rcx]
 451efe2:	4c 39 c6             	cmp    rsi,r8
 451efe5:	73 e7                	jae    451efce <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1829462>
 451efe7:	48 89 d7             	mov    rdi,rdx
 451efea:	4d 89 04 3e          	mov    QWORD PTR [r14+rdi*1],r8
 451efee:	48 83 ff 08          	cmp    rdi,0x8
 451eff2:	74 d4                	je     451efc8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1829468>
 451eff4:	4d 8b 44 3e f0       	mov    r8,QWORD PTR [r14+rdi*1-0x10]
 451eff9:	48 83 c7 f8          	add    rdi,0xfffffffffffffff8
 451effd:	4c 39 c6             	cmp    rsi,r8
 451f000:	72 e8                	jb     451efea <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1829446>
 451f002:	4c 01 f7             	add    rdi,r14
 451f005:	eb c4                	jmp    451efcb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x1829465>
 451f007:	4c 8b 74 24 10       	mov    r14,QWORD PTR [rsp+0x10]
 451f00c:	48 8b 44 24 18       	mov    rax,QWORD PTR [rsp+0x18]
 451f011:	e9 3a ff ff ff       	jmp    451ef50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x18294e0>
 451f016:	48 8d 54 24 07       	lea    rdx,[rsp+0x7]
 451f01b:	4c 89 f7             	mov    rdi,r14
 451f01e:	4c 89 fe             	mov    rsi,r15
 451f021:	ff 15 c1 a2 fc 01    	call   QWORD PTR [rip+0x1fca2c1]        # 64e92e8 <__register_atfork@plt+0xf7758>
 451f027:	4c 89 f8             	mov    rax,r15
 451f02a:	e9 21 ff ff ff       	jmp    451ef50 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x18294e0>
 451f02f:	48 89 c3             	mov    rbx,rax
 451f032:	48 8b 74 24 08       	mov    rsi,QWORD PTR [rsp+0x8]
 451f037:	48 85 f6             	test   rsi,rsi
 451f03a:	74 0f                	je     451f04b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x18293e5>
 451f03c:	48 c1 e6 03          	shl    rsi,0x3
 451f040:	4c 89 f7             	mov    rdi,r14
 451f043:	31 d2                	xor    edx,edx
 451f045:	ff 15 55 04 fc 01    	call   QWORD PTR [rip+0x1fc0455]        # 64df4a0 <__register_atfork@plt+0xed910>
 451f04b:	48 89 df             	mov    rdi,rbx
 451f04e:	e8 fd 19 ed 01       	call   63f0a50 <_Unwind_Resume@plt>
