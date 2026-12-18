 2c4b76a:	48 8d 7c 24 70       	lea    rdi,[rsp+0x70]
 2c4b76f:	e8 ec d2 04 00       	call   2c98a60 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x30af9d0>
 2c4b774:	66 bb f0 00          	mov    bx,0xf0
 2c4b778:	e9 94 00 00 00       	jmp    2c4b811 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x30fcc1f>
 2c4b77d:	0f 10 84 24 d0 00 00 	movups xmm0,XMMWORD PTR [rsp+0xd0]
 2c4b784:	00 
 2c4b785:	0f 29 84 24 50 01 00 	movaps XMMWORD PTR [rsp+0x150],xmm0
 2c4b78c:	00 
 2c4b78d:	0f 10 84 24 c0 00 00 	movups xmm0,XMMWORD PTR [rsp+0xc0]
 2c4b794:	00 
 2c4b795:	0f 29 84 24 40 01 00 	movaps XMMWORD PTR [rsp+0x140],xmm0
 2c4b79c:	00 
 2c4b79d:	0f 10 84 24 b0 00 00 	movups xmm0,XMMWORD PTR [rsp+0xb0]
 2c4b7a4:	00 
 2c4b7a5:	0f 29 84 24 30 01 00 	movaps XMMWORD PTR [rsp+0x130],xmm0
 2c4b7ac:	00 
 2c4b7ad:	f3 0f 6f 44 24 70    	movdqu xmm0,XMMWORD PTR [rsp+0x70]
 2c4b7b3:	f3 0f 6f 8c 24 80 00 	movdqu xmm1,XMMWORD PTR [rsp+0x80]
 2c4b7ba:	00 00 
 2c4b7bc:	f3 0f 6f 94 24 90 00 	movdqu xmm2,XMMWORD PTR [rsp+0x90]
 2c4b7c3:	00 00 
 2c4b7c5:	0f 10 9c 24 a0 00 00 	movups xmm3,XMMWORD PTR [rsp+0xa0]
 2c4b7cc:	00 
 2c4b7cd:	0f 29 9c 24 20 01 00 	movaps XMMWORD PTR [rsp+0x120],xmm3
 2c4b7d4:	00 
 2c4b7d5:	66 0f 7f 94 24 10 01 	movdqa XMMWORD PTR [rsp+0x110],xmm2
 2c4b7dc:	00 00 
 2c4b7de:	66 0f 7f 8c 24 00 01 	movdqa XMMWORD PTR [rsp+0x100],xmm1
 2c4b7e5:	00 00 
 2c4b7e7:	66 0f 7f 84 24 f0 00 	movdqa XMMWORD PTR [rsp+0xf0],xmm0
 2c4b7ee:	00 00 
 2c4b7f0:	48 8d bc 24 00 02 00 	lea    rdi,[rsp+0x200]
 2c4b7f7:	00 
 2c4b7f8:	48 8d b4 24 90 01 00 	lea    rsi,[rsp+0x190]
 2c4b7ff:	00 
 2c4b800:	48 8d 94 24 f0 00 00 	lea    rdx,[rsp+0xf0]
 2c4b807:	00 
 2c4b808:	e8 03 58 7d ff       	call   2421010 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3927420>
 2c4b80d:	66 bb a2 01          	mov    bx,0x1a2
 2c4b811:	66 49 0f 6e c7       	movq   xmm0,r15
 2c4b816:	66 0f c6 05 b1 92 80 	shufpd xmm0,XMMWORD PTR [rip+0xfffffffffd8092b1],0x2        # 454ad0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f3960>
 2c4b81d:	fd 02 
 2c4b81f:	66 0f 29 44 24 50    	movapd XMMWORD PTR [rsp+0x50],xmm0
 2c4b825:	41 be 2c 00 00 00    	mov    r14d,0x2c
 2c4b82b:	e9 16 ee ff ff       	jmp    2c4a646 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x30fddea>
