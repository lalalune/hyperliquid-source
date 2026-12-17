
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

0000000004e0e2d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3a160>:
 4e0e2d0:	80 7e 1b 01          	cmp    BYTE PTR [rsi+0x1b],0x1
 4e0e2d4:	0f 85 56 c8 46 00    	jne    527ab30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xacd900>
 4e0e2da:	41 57                	push   r15
 4e0e2dc:	41 56                	push   r14
 4e0e2de:	53                   	push   rbx
 4e0e2df:	48 8b 0e             	mov    rcx,QWORD PTR [rsi]
 4e0e2e2:	48 8b 46 10          	mov    rax,QWORD PTR [rsi+0x10]
 4e0e2e6:	48 39 c1             	cmp    rcx,rax
 4e0e2e9:	74 33                	je     4e0e31e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3a112>
 4e0e2eb:	4c 8b 46 08          	mov    r8,QWORD PTR [rsi+0x8]
 4e0e2ef:	41 c6 04 00 a4       	mov    BYTE PTR [r8+rax*1],0xa4
 4e0e2f4:	48 ff c0             	inc    rax
 4e0e2f7:	48 89 46 10          	mov    QWORD PTR [rsi+0x10],rax
 4e0e2fb:	48 29 c1             	sub    rcx,rax
 4e0e2fe:	48 83 f9 03          	cmp    rcx,0x3
 4e0e302:	76 50                	jbe    4e0e354 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3a0dc>
 4e0e304:	41 c7 04 00 64 61 74 	mov    DWORD PTR [r8+rax*1],0x61746164
 4e0e30b:	61 
 4e0e30c:	48 83 c0 04          	add    rax,0x4
 4e0e310:	48 89 46 10          	mov    QWORD PTR [rsi+0x10],rax
 4e0e314:	5b                   	pop    rbx
 4e0e315:	41 5e                	pop    r14
 4e0e317:	41 5f                	pop    r15
 4e0e319:	e9 12 c8 46 00       	jmp    527ab30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xacd900>
 4e0e31e:	48 89 d3             	mov    rbx,rdx
 4e0e321:	ba 01 00 00 00       	mov    edx,0x1
 4e0e326:	b9 01 00 00 00       	mov    ecx,0x1
 4e0e32b:	41 b8 01 00 00 00    	mov    r8d,0x1
 4e0e331:	49 89 fe             	mov    r14,rdi
 4e0e334:	48 89 f7             	mov    rdi,rsi
 4e0e337:	49 89 f7             	mov    r15,rsi
 4e0e33a:	48 89 c6             	mov    rsi,rax
 4e0e33d:	e8 ce 56 b5 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4e0e342:	4c 89 f7             	mov    rdi,r14
 4e0e345:	4c 89 fe             	mov    rsi,r15
 4e0e348:	48 89 da             	mov    rdx,rbx
 4e0e34b:	49 8b 0f             	mov    rcx,QWORD PTR [r15]
 4e0e34e:	49 8b 47 10          	mov    rax,QWORD PTR [r15+0x10]
 4e0e352:	eb 97                	jmp    4e0e2eb <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3a145>
 4e0e354:	48 89 d3             	mov    rbx,rdx
 4e0e357:	ba 04 00 00 00       	mov    edx,0x4
 4e0e35c:	b9 01 00 00 00       	mov    ecx,0x1
 4e0e361:	41 b8 01 00 00 00    	mov    r8d,0x1
 4e0e367:	49 89 fe             	mov    r14,rdi
 4e0e36a:	48 89 f7             	mov    rdi,rsi
 4e0e36d:	49 89 f7             	mov    r15,rsi
 4e0e370:	48 89 c6             	mov    rsi,rax
 4e0e373:	e8 98 56 b5 00       	call   5963a10 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3e4a20>
 4e0e378:	4c 89 f7             	mov    rdi,r14
 4e0e37b:	4c 89 fe             	mov    rsi,r15
 4e0e37e:	48 89 da             	mov    rdx,rbx
 4e0e381:	4d 8b 47 08          	mov    r8,QWORD PTR [r15+0x8]
 4e0e385:	49 8b 47 10          	mov    rax,QWORD PTR [r15+0x10]
 4e0e389:	e9 76 ff ff ff       	jmp    4e0e304 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0xf3a12c>
