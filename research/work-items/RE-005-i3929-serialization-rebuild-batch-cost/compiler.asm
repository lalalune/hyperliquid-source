
candidate.o:     file format elf64-x86-64


Disassembly of section .text._RNvCscYzpDp9YfwG_9candidate10release_io:

Disassembly of section .text._RNvCscYzpDp9YfwG_9candidate12encode_batch:

Disassembly of section .text.batch_cost:

0000000000000000 <batch_cost>:
   0:	48 83 ec 48          	sub    rsp,0x48
   4:	48 c7 04 24 00 00 00 	mov    QWORD PTR [rsp],0x0
   b:	00
   c:	48 89 7c 24 08       	mov    QWORD PTR [rsp+0x8],rdi
  11:	48 89 e0             	mov    rax,rsp
  14:	48 89 44 24 20       	mov    QWORD PTR [rsp+0x20],rax
  19:	48 c7 44 24 10 00 00 	mov    QWORD PTR [rsp+0x10],0x0
  20:	00 00
  22:	48 8d 7c 24 28       	lea    rdi,[rsp+0x28]
  27:	48 8d 74 24 08       	lea    rsi,[rsp+0x8]
  2c:	48 8d 54 24 10       	lea    rdx,[rsp+0x10]
  31:	e8 00 00 00 00       	call   36 <batch_cost+0x36>
			32: R_X86_64_PLT32	.text._RNvCscYzpDp9YfwG_9candidate12encode_batch-0x4
  36:	48 8b 4c 24 28       	mov    rcx,QWORD PTR [rsp+0x28]
  3b:	48 83 f9 08          	cmp    rcx,0x8
  3f:	74 1a                	je     5b <batch_cost+0x5b>
  41:	48 8b 44 24 30       	mov    rax,QWORD PTR [rsp+0x30]
  46:	48 8b 7c 24 38       	mov    rdi,QWORD PTR [rsp+0x38]
  4b:	48 8d 15 00 00 00 00 	lea    rdx,[rip+0x0]        # 52 <batch_cost+0x52>
			4e: R_X86_64_PC32	.rodata.batch_cost-0x4
  52:	48 63 0c 8a          	movsxd rcx,DWORD PTR [rdx+rcx*4]
  56:	48 01 d1             	add    rcx,rdx
  59:	ff e1                	jmp    rcx
  5b:	48 8b 04 24          	mov    rax,QWORD PTR [rsp]
  5f:	48 83 c4 48          	add    rsp,0x48
  63:	c3                   	ret
  64:	be 10 00 00 00       	mov    esi,0x10
  69:	48 89 c7             	mov    rdi,rax
  6c:	eb 08                	jmp    76 <batch_cost+0x76>
  6e:	48 85 c0             	test   rax,rax
  71:	74 e8                	je     5b <batch_cost+0x5b>
  73:	48 89 c6             	mov    rsi,rax
  76:	31 d2                	xor    edx,edx
  78:	ff 15 00 00 00 00    	call   QWORD PTR [rip+0x0]        # 7e <batch_cost+0x7e>
			7a: R_X86_64_GOTPCREL	release_storage-0x4
  7e:	48 8b 04 24          	mov    rax,QWORD PTR [rsp]
  82:	48 83 c4 48          	add    rsp,0x48
  86:	c3                   	ret
  87:	e8 00 00 00 00       	call   8c <batch_cost+0x8c>
			88: R_X86_64_PLT32	.text._RNvCscYzpDp9YfwG_9candidate10release_io-0x4
  8c:	48 8b 04 24          	mov    rax,QWORD PTR [rsp]
  90:	48 83 c4 48          	add    rsp,0x48
  94:	c3                   	ret
