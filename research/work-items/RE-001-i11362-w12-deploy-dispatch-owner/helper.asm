
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000055bd0d0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x78b360>:
 55bd0d0:	53                   	push   rbx
 55bd0d1:	48 81 ec 90 00 00 00 	sub    rsp,0x90
 55bd0d8:	48 89 fb             	mov    rbx,rdi
 55bd0db:	66 0f ef c0          	pxor   xmm0,xmm0
 55bd0df:	66 0f 7f 44 24 20    	movdqa XMMWORD PTR [rsp+0x20],xmm0
 55bd0e5:	c7 44 24 30 00 00 00 	mov    DWORD PTR [rsp+0x30],0x0
 55bd0ec:	00
 55bd0ed:	f3 0f 6f 0a          	movdqu xmm1,XMMWORD PTR [rdx]
 55bd0f1:	66 0f 6e 52 10       	movd   xmm2,DWORD PTR [rdx+0x10]
 55bd0f6:	66 0f 74 d0          	pcmpeqb xmm2,xmm0
 55bd0fa:	66 0f 74 c8          	pcmpeqb xmm1,xmm0
 55bd0fe:	66 0f db ca          	pand   xmm1,xmm2
 55bd102:	66 0f d7 c1          	pmovmskb eax,xmm1
 55bd106:	3d ff ff 00 00       	cmp    eax,0xffff
 55bd10b:	74 2b                	je     55bd138 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x78b2f8>
 55bd10d:	f3 0f 6f 02          	movdqu xmm0,XMMWORD PTR [rdx]
 55bd111:	66 0f 7f 04 24       	movdqa XMMWORD PTR [rsp],xmm0
 55bd116:	8b 42 10             	mov    eax,DWORD PTR [rdx+0x10]
 55bd119:	89 44 24 10          	mov    DWORD PTR [rsp+0x10],eax
 55bd11d:	48 8d 7c 24 20       	lea    rdi,[rsp+0x20]
 55bd122:	48 89 e2             	mov    rdx,rsp
 55bd125:	b9 04 00 00 00       	mov    ecx,0x4
 55bd12a:	e8 01 29 01 00       	call   55cfa30 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x778a00>
 55bd12f:	66 81 7c 24 20 a2 01 	cmp    WORD PTR [rsp+0x20],0x1a2
 55bd136:	75 0e                	jne    55bd146 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x78b2ea>
 55bd138:	66 c7 03 a2 01       	mov    WORD PTR [rbx],0x1a2
 55bd13d:	48 81 c4 90 00 00 00 	add    rsp,0x90
 55bd144:	5b                   	pop    rbx
 55bd145:	c3                   	ret
 55bd146:	0f 28 84 24 80 00 00 	movaps xmm0,XMMWORD PTR [rsp+0x80]
 55bd14d:	00
 55bd14e:	0f 29 43 60          	movaps XMMWORD PTR [rbx+0x60],xmm0
 55bd152:	0f 28 44 24 70       	movaps xmm0,XMMWORD PTR [rsp+0x70]
 55bd157:	0f 29 43 50          	movaps XMMWORD PTR [rbx+0x50],xmm0
 55bd15b:	0f 28 44 24 60       	movaps xmm0,XMMWORD PTR [rsp+0x60]
 55bd160:	0f 29 43 40          	movaps XMMWORD PTR [rbx+0x40],xmm0
 55bd164:	0f 28 44 24 20       	movaps xmm0,XMMWORD PTR [rsp+0x20]
 55bd169:	0f 28 4c 24 30       	movaps xmm1,XMMWORD PTR [rsp+0x30]
 55bd16e:	0f 28 54 24 40       	movaps xmm2,XMMWORD PTR [rsp+0x40]
 55bd173:	0f 28 5c 24 50       	movaps xmm3,XMMWORD PTR [rsp+0x50]
 55bd178:	0f 29 5b 30          	movaps XMMWORD PTR [rbx+0x30],xmm3
 55bd17c:	0f 29 53 20          	movaps XMMWORD PTR [rbx+0x20],xmm2
 55bd180:	0f 29 4b 10          	movaps XMMWORD PTR [rbx+0x10],xmm1
 55bd184:	0f 29 03             	movaps XMMWORD PTR [rbx],xmm0
 55bd187:	48 81 c4 90 00 00 00 	add    rsp,0x90
 55bd18e:	5b                   	pop    rbx
 55bd18f:	c3                   	ret
