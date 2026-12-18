
CANDIDATE_OBJECT:     file format elf64-x86-64


Disassembly of section .text.next_row:

0000000000000000 <next_row>:
   0:	50                   	push   %rax
   1:	48 8b 07             	mov    (%rdi),%rax
   4:	48 85 c0             	test   %rax,%rax
   7:	0f 84 ff 00 00 00    	je     10c <next_row+0x10c>
   d:	83 f8 01             	cmp    $0x1,%eax
  10:	75 3b                	jne    4d <next_row+0x4d>
  12:	48 8d 4f 08          	lea    0x8(%rdi),%rcx
  16:	48 8b 47 08          	mov    0x8(%rdi),%rax
  1a:	48 8b 57 10          	mov    0x10(%rdi),%rdx
  1e:	48 39 d0             	cmp    %rdx,%rax
  21:	75 1d                	jne    40 <next_row+0x40>
  23:	0f 10 47 18          	movups 0x18(%rdi),%xmm0
  27:	0f 11 01             	movups %xmm0,(%rcx)
  2a:	48 89 47 18          	mov    %rax,0x18(%rdi)
  2e:	48 89 57 20          	mov    %rdx,0x20(%rdi)
  32:	48 8b 47 08          	mov    0x8(%rdi),%rax
  36:	48 3b 47 10          	cmp    0x10(%rdi),%rax
  3a:	0f 84 d0 00 00 00    	je     110 <next_row+0x110>
  40:	48 8d 50 18          	lea    0x18(%rax),%rdx
  44:	48 89 11             	mov    %rdx,(%rcx)
  47:	48 8d 50 08          	lea    0x8(%rax),%rdx
  4b:	59                   	pop    %rcx
  4c:	c3                   	ret
  4d:	48 8b 77 08          	mov    0x8(%rdi),%rsi
  51:	48 8b 4f 20          	mov    0x20(%rdi),%rcx
  55:	48 85 f6             	test   %rsi,%rsi
  58:	0f 84 a5 00 00 00    	je     103 <next_row+0x103>
  5e:	48 8b 47 18          	mov    0x18(%rdi),%rax
  62:	48 39 ce             	cmp    %rcx,%rsi
  65:	75 0a                	jne    71 <next_row+0x71>
  67:	48 3b 47 30          	cmp    0x30(%rdi),%rax
  6b:	0f 84 9b 00 00 00    	je     10c <next_row+0x10c>
  71:	48 8b 57 10          	mov    0x10(%rdi),%rdx
  75:	0f b7 8e 12 01 00 00 	movzwl 0x112(%rsi),%ecx
  7c:	48 39 c8             	cmp    %rcx,%rax
  7f:	73 0f                	jae    90 <next_row+0x90>
  81:	48 89 f1             	mov    %rsi,%rcx
  84:	eb 30                	jmp    b6 <next_row+0xb6>
  86:	66 2e 0f 1f 84 00 00 	cs nopw 0x0(%rax,%rax,1)
  8d:	00 00 00
  90:	48 8b 8e b0 00 00 00 	mov    0xb0(%rsi),%rcx
  97:	48 85 c9             	test   %rcx,%rcx
  9a:	0f 84 f7 00 00 00    	je     197 <next_row+0x197>
  a0:	48 ff c2             	inc    %rdx
  a3:	0f b7 86 10 01 00 00 	movzwl 0x110(%rsi),%eax
  aa:	48 89 ce             	mov    %rcx,%rsi
  ad:	66 3b 81 12 01 00 00 	cmp    0x112(%rcx),%ax
  b4:	73 da                	jae    90 <next_row+0x90>
  b6:	48 85 d2             	test   %rdx,%rdx
  b9:	74 5d                	je     118 <next_row+0x118>
  bb:	4c 8d 04 c1          	lea    (%rcx,%rax,8),%r8
  bf:	49 81 c0 20 01 00 00 	add    $0x120,%r8
  c6:	49 89 d1             	mov    %rdx,%r9
  c9:	49 83 e1 07          	and    $0x7,%r9
  cd:	74 52                	je     121 <next_row+0x121>
  cf:	45 31 db             	xor    %r11d,%r11d
  d2:	66 66 66 66 66 2e 0f 	data16 data16 data16 data16 cs nopw 0x0(%rax,%rax,1)
  d9:	1f 84 00 00 00 00 00
  e0:	49 8b 30             	mov    (%r8),%rsi
  e3:	4c 8d 86 18 01 00 00 	lea    0x118(%rsi),%r8
  ea:	49 ff c3             	inc    %r11
  ed:	4d 39 d9             	cmp    %r11,%r9
  f0:	75 ee                	jne    e0 <next_row+0xe0>
  f2:	49 89 d2             	mov    %rdx,%r10
  f5:	4d 29 da             	sub    %r11,%r10
  f8:	45 31 c9             	xor    %r9d,%r9d
  fb:	48 83 fa 08          	cmp    $0x8,%rdx
  ff:	73 2f                	jae    130 <next_row+0x130>
 101:	eb 6e                	jmp    171 <next_row+0x171>
 103:	48 85 c9             	test   %rcx,%rcx
 106:	0f 85 9a 00 00 00    	jne    1a6 <next_row+0x1a6>
 10c:	31 c0                	xor    %eax,%eax
 10e:	59                   	pop    %rcx
 10f:	c3                   	ret
 110:	31 c0                	xor    %eax,%eax
 112:	48 8d 50 08          	lea    0x8(%rax),%rdx
 116:	59                   	pop    %rcx
 117:	c3                   	ret
 118:	4c 8d 48 01          	lea    0x1(%rax),%r9
 11c:	48 89 ce             	mov    %rcx,%rsi
 11f:	eb 50                	jmp    171 <next_row+0x171>
 121:	49 89 d2             	mov    %rdx,%r10
 124:	45 31 c9             	xor    %r9d,%r9d
 127:	48 83 fa 08          	cmp    $0x8,%rdx
 12b:	72 44                	jb     171 <next_row+0x171>
 12d:	0f 1f 00             	nopl   (%rax)
 130:	49 8b 10             	mov    (%r8),%rdx
 133:	48 8b 92 18 01 00 00 	mov    0x118(%rdx),%rdx
 13a:	48 8b 92 18 01 00 00 	mov    0x118(%rdx),%rdx
 141:	48 8b 92 18 01 00 00 	mov    0x118(%rdx),%rdx
 148:	48 8b 92 18 01 00 00 	mov    0x118(%rdx),%rdx
 14f:	48 8b 92 18 01 00 00 	mov    0x118(%rdx),%rdx
 156:	48 8b 92 18 01 00 00 	mov    0x118(%rdx),%rdx
 15d:	48 8b b2 18 01 00 00 	mov    0x118(%rdx),%rsi
 164:	4c 8d 86 18 01 00 00 	lea    0x118(%rsi),%r8
 16b:	49 83 c2 f8          	add    $0xfffffffffffffff8,%r10
 16f:	75 bf                	jne    130 <next_row+0x130>
 171:	48 89 c2             	mov    %rax,%rdx
 174:	48 c1 e2 04          	shl    $0x4,%rdx
 178:	48 01 ca             	add    %rcx,%rdx
 17b:	48 8d 04 c1          	lea    (%rcx,%rax,8),%rax
 17f:	48 05 b8 00 00 00    	add    $0xb8,%rax
 185:	48 89 77 08          	mov    %rsi,0x8(%rdi)
 189:	48 c7 47 10 00 00 00 	movq   $0x0,0x10(%rdi)
 190:	00
 191:	4c 89 4f 18          	mov    %r9,0x18(%rdi)
 195:	59                   	pop    %rcx
 196:	c3                   	ret
 197:	48 8d 3d 00 00 00 00 	lea    0x0(%rip),%rdi        # 19e <next_row+0x19e>
			19a: R_X86_64_PC32	.data.rel.ro..Lanon.60b17891e43fe0a30e7bf1f98c700426.2-0x4
 19e:	ff 15 00 00 00 00    	call   *0x0(%rip)        # 1a4 <next_row+0x1a4>
			1a0: R_X86_64_GOTPCREL	_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed-0x4
 1a4:	0f 0b                	ud2
 1a6:	48 8d 3d 00 00 00 00 	lea    0x0(%rip),%rdi        # 1ad <next_row+0x1ad>
			1a9: R_X86_64_PC32	.data.rel.ro..Lanon.60b17891e43fe0a30e7bf1f98c700426.1-0x4
 1ad:	ff 15 00 00 00 00    	call   *0x0(%rip)        # 1b3 <next_row+0x1b3>
			1af: R_X86_64_GOTPCREL	_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed-0x4
 1b3:	0f 0b                	ud2
