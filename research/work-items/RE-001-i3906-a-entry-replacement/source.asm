
work/foundation-a/foundation-a-sequenced-target/x86_64-unknown-linux-gnu/release/entry-probe:     file format elf64-x86-64


Disassembly of section .text:

000000000002ce60 <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E>:
   2ce60:	55                   	push   rbp
   2ce61:	41 57                	push   r15
   2ce63:	41 56                	push   r14
   2ce65:	41 55                	push   r13
   2ce67:	41 54                	push   r12
   2ce69:	53                   	push   rbx
   2ce6a:	48 83 ec 78          	sub    rsp,0x78
   2ce6e:	49 89 d6             	mov    r14,rdx
   2ce71:	48 89 fb             	mov    rbx,rdi
   2ce74:	48 8b 6e 08          	mov    rbp,QWORD PTR [rsi+0x8]
   2ce78:	4c 8b 66 10          	mov    r12,QWORD PTR [rsi+0x10]
   2ce7c:	4c 8b 7e 18          	mov    r15,QWORD PTR [rsi+0x18]
   2ce80:	4c 8b 6e 20          	mov    r13,QWORD PTR [rsi+0x20]
   2ce84:	83 3e 01             	cmp    DWORD PTR [rsi],0x1
   2ce87:	75 0e                	jne    2ce97 <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E+0x37>
   2ce89:	48 85 ed             	test   rbp,rbp
   2ce8c:	74 41                	je     2cecf <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E+0x6f>
   2ce8e:	49 6b c7 70          	imul   rax,r15,0x70
   2ce92:	48 01 e8             	add    rax,rbp
   2ce95:	eb 6b                	jmp    2cf02 <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E+0xa2>
   2ce97:	48 85 ed             	test   rbp,rbp
   2ce9a:	0f 84 f5 00 00 00    	je     2cf95 <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E+0x135>
   2cea0:	48 8b 46 28          	mov    rax,QWORD PTR [rsi+0x28]
   2cea4:	48 89 2c 24          	mov    QWORD PTR [rsp],rbp
   2cea8:	4c 89 64 24 08       	mov    QWORD PTR [rsp+0x8],r12
   2cead:	4c 89 7c 24 10       	mov    QWORD PTR [rsp+0x10],r15
   2ceb2:	4c 89 6c 24 18       	mov    QWORD PTR [rsp+0x18],r13
   2ceb7:	48 89 44 24 20       	mov    QWORD PTR [rsp+0x20],rax
   2cebc:	48 89 e6             	mov    rsi,rsp
   2cebf:	48 89 df             	mov    rdi,rbx
   2cec2:	4c 89 f2             	mov    rdx,r14
   2cec5:	e8 b6 fd ff ff       	call   2cc80 <_ZN5alloc11collections5btree3map5entry28VacantEntry$LT$K$C$V$C$A$GT$12insert_entry17h69c28191fa6fb025E>
   2ceca:	e9 2c 01 00 00       	jmp    2cffb <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E+0x19b>
   2cecf:	4d 3b 7c 24 18       	cmp    r15,QWORD PTR [r12+0x18]
   2ced4:	0f 83 33 01 00 00    	jae    2d00d <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E+0x1ad>
   2ceda:	49 8b 44 24 10       	mov    rax,QWORD PTR [r12+0x10]
   2cedf:	4c 01 f8             	add    rax,r15
   2cee2:	49 8b 0c 24          	mov    rcx,QWORD PTR [r12]
   2cee6:	31 d2                	xor    edx,edx
   2cee8:	48 39 c8             	cmp    rax,rcx
   2ceeb:	48 0f 43 d1          	cmovae rdx,rcx
   2ceef:	49 8b 4c 24 08       	mov    rcx,QWORD PTR [r12+0x8]
   2cef4:	48 29 d0             	sub    rax,rdx
   2cef7:	48 6b c0 78          	imul   rax,rax,0x78
   2cefb:	48 01 c8             	add    rax,rcx
   2cefe:	48 83 c0 08          	add    rax,0x8
   2cf02:	0f 10 40 60          	movups xmm0,XMMWORD PTR [rax+0x60]
   2cf06:	0f 29 44 24 60       	movaps XMMWORD PTR [rsp+0x60],xmm0
   2cf0b:	0f 10 40 50          	movups xmm0,XMMWORD PTR [rax+0x50]
   2cf0f:	0f 29 44 24 50       	movaps XMMWORD PTR [rsp+0x50],xmm0
   2cf14:	0f 10 40 40          	movups xmm0,XMMWORD PTR [rax+0x40]
   2cf18:	0f 29 44 24 40       	movaps XMMWORD PTR [rsp+0x40],xmm0
   2cf1d:	0f 10 00             	movups xmm0,XMMWORD PTR [rax]
   2cf20:	0f 10 48 10          	movups xmm1,XMMWORD PTR [rax+0x10]
   2cf24:	0f 10 50 20          	movups xmm2,XMMWORD PTR [rax+0x20]
   2cf28:	0f 10 58 30          	movups xmm3,XMMWORD PTR [rax+0x30]
   2cf2c:	0f 29 5c 24 30       	movaps XMMWORD PTR [rsp+0x30],xmm3
   2cf31:	0f 29 54 24 20       	movaps XMMWORD PTR [rsp+0x20],xmm2
   2cf36:	0f 29 4c 24 10       	movaps XMMWORD PTR [rsp+0x10],xmm1
   2cf3b:	0f 29 04 24          	movaps XMMWORD PTR [rsp],xmm0
   2cf3f:	41 0f 10 06          	movups xmm0,XMMWORD PTR [r14]
   2cf43:	41 0f 10 4e 10       	movups xmm1,XMMWORD PTR [r14+0x10]
   2cf48:	41 0f 10 56 20       	movups xmm2,XMMWORD PTR [r14+0x20]
   2cf4d:	41 0f 10 5e 30       	movups xmm3,XMMWORD PTR [r14+0x30]
   2cf52:	0f 11 00             	movups XMMWORD PTR [rax],xmm0
   2cf55:	0f 11 48 10          	movups XMMWORD PTR [rax+0x10],xmm1
   2cf59:	0f 11 50 20          	movups XMMWORD PTR [rax+0x20],xmm2
   2cf5d:	0f 11 58 30          	movups XMMWORD PTR [rax+0x30],xmm3
   2cf61:	41 0f 10 46 40       	movups xmm0,XMMWORD PTR [r14+0x40]
   2cf66:	0f 11 40 40          	movups XMMWORD PTR [rax+0x40],xmm0
   2cf6a:	41 0f 10 46 50       	movups xmm0,XMMWORD PTR [r14+0x50]
   2cf6f:	0f 11 40 50          	movups XMMWORD PTR [rax+0x50],xmm0
   2cf73:	41 0f 10 46 60       	movups xmm0,XMMWORD PTR [r14+0x60]
   2cf78:	0f 11 40 60          	movups XMMWORD PTR [rax+0x60],xmm0
   2cf7c:	48 89 e7             	mov    rdi,rsp
   2cf7f:	e8 bc 00 00 00       	call   2d040 <_ZN4core3ptr185drop_in_place$LT$$LP$alloc..string..String$C$alloc..string..String$C$core..option..Option$LT$alloc..string..String$GT$$C$alloc..vec..Vec$LT$alloc..string..String$GT$$C$u64$C$u64$RP$$GT$17hb1b7f0138798614cE>
   2cf84:	48 89 2b             	mov    QWORD PTR [rbx],rbp
   2cf87:	4c 89 63 08          	mov    QWORD PTR [rbx+0x8],r12
   2cf8b:	4c 89 7b 10          	mov    QWORD PTR [rbx+0x10],r15
   2cf8f:	4c 89 6b 18          	mov    QWORD PTR [rbx+0x18],r13
   2cf93:	eb 66                	jmp    2cffb <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E+0x19b>
   2cf95:	4c 89 2c 24          	mov    QWORD PTR [rsp],r13
   2cf99:	41 0f 10 06          	movups xmm0,XMMWORD PTR [r14]
   2cf9d:	41 0f 10 4e 10       	movups xmm1,XMMWORD PTR [r14+0x10]
   2cfa2:	41 0f 10 56 20       	movups xmm2,XMMWORD PTR [r14+0x20]
   2cfa7:	41 0f 10 5e 30       	movups xmm3,XMMWORD PTR [r14+0x30]
   2cfac:	0f 11 44 24 08       	movups XMMWORD PTR [rsp+0x8],xmm0
   2cfb1:	0f 11 4c 24 18       	movups XMMWORD PTR [rsp+0x18],xmm1
   2cfb6:	0f 11 54 24 28       	movups XMMWORD PTR [rsp+0x28],xmm2
   2cfbb:	0f 11 5c 24 38       	movups XMMWORD PTR [rsp+0x38],xmm3
   2cfc0:	41 0f 10 46 40       	movups xmm0,XMMWORD PTR [r14+0x40]
   2cfc5:	0f 11 44 24 48       	movups XMMWORD PTR [rsp+0x48],xmm0
   2cfca:	41 0f 10 46 50       	movups xmm0,XMMWORD PTR [r14+0x50]
   2cfcf:	0f 11 44 24 58       	movups XMMWORD PTR [rsp+0x58],xmm0
   2cfd4:	41 0f 10 46 60       	movups xmm0,XMMWORD PTR [r14+0x60]
   2cfd9:	0f 11 44 24 68       	movups XMMWORD PTR [rsp+0x68],xmm0
   2cfde:	48 89 e2             	mov    rdx,rsp
   2cfe1:	4c 89 e7             	mov    rdi,r12
   2cfe4:	4c 89 fe             	mov    rsi,r15
   2cfe7:	e8 a4 f5 ff ff       	call   2c590 <_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$10insert_mut17hd604abc91b4d53a9E>
   2cfec:	4c 89 63 08          	mov    QWORD PTR [rbx+0x8],r12
   2cff0:	4c 89 7b 10          	mov    QWORD PTR [rbx+0x10],r15
   2cff4:	48 c7 03 00 00 00 00 	mov    QWORD PTR [rbx],0x0
   2cffb:	48 89 d8             	mov    rax,rbx
   2cffe:	48 83 c4 78          	add    rsp,0x78
   2d002:	5b                   	pop    rbx
   2d003:	41 5c                	pop    r12
   2d005:	41 5d                	pop    r13
   2d007:	41 5e                	pop    r14
   2d009:	41 5f                	pop    r15
   2d00b:	5d                   	pop    rbp
   2d00c:	c3                   	ret
   2d00d:	48 8d 3d f4 f9 fe ff 	lea    rdi,[rip+0xfffffffffffef9f4]        # 1ca08 <anon.79cdc5cba50273abfbc3d2de2ad3c174.0.llvm.972332061224336070+0x13>
   2d014:	48 8d 15 bd 56 08 00 	lea    rdx,[rip+0x856bd]        # b26d8 <anon.79cdc5cba50273abfbc3d2de2ad3c174.2.llvm.972332061224336070+0x18>
   2d01b:	be 14 00 00 00       	mov    esi,0x14
   2d020:	ff 15 82 be 08 00    	call   QWORD PTR [rip+0x8be82]        # b8ea8 <_DYNAMIC+0x348>
   2d026:	0f 0b                	ud2
   2d028:	48 89 c3             	mov    rbx,rax
   2d02b:	4c 89 f7             	mov    rdi,r14
   2d02e:	e8 0d 00 00 00       	call   2d040 <_ZN4core3ptr185drop_in_place$LT$$LP$alloc..string..String$C$alloc..string..String$C$core..option..Option$LT$alloc..string..String$GT$$C$alloc..vec..Vec$LT$alloc..string..String$GT$$C$u64$C$u64$RP$$GT$17hb1b7f0138798614cE>
   2d033:	48 89 df             	mov    rdi,rbx
   2d036:	e8 15 36 08 00       	call   b0650 <_Unwind_Resume@plt>
