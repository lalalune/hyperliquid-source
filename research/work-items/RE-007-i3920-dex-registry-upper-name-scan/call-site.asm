
artifacts/node/115/hl-node:	file format elf64-x86-64

Disassembly of section .text:

0000000001419300 <.text>:
 3c48ed0: 8b 46 20                     	movl	0x20(%rsi), %eax
 3c48ed3: 48 69 ca 58 01 00 00         	imulq	$0x158, %rdx, %rcx      # imm = 0x158
 3c48eda: 48 01 c1                     	addq	%rax, %rcx
 3c48edd: 48 89 84 24 a0 00 00 00      	movq	%rax, 0xa0(%rsp)
 3c48ee5: 48 89 8c 24 a8 00 00 00      	movq	%rcx, 0xa8(%rsp)
 3c48eed: 48 8b 74 24 18               	movq	0x18(%rsp), %rsi
 3c48ef2: 48 89 54 24 08               	movq	%rdx, 0x8(%rsp)
 3c48ef7: 48 8b 54 24 20               	movq	0x20(%rsp), %rdx
 3c48efc: 48 8d bc 24 a0 00 00 00      	leaq	0xa0(%rsp), %rdi
 3c48f04: e8 a7 17 0e 00               	callq	0x3d2a6b0 <.text+0x29113b0>
 3c48f09: 48 8b 54 24 08               	movq	0x8(%rsp), %rdx
 3c48f0e: 84 c0                        	testb	%al, %al
 3c48f10: 74 11                        	je	0x3c48f23 <.text+0x282fc23>
 3c48f12: 66 c7 03 ee 00               	movw	$0xee, (%rbx)
 3c48f17: 48 8d 05 e8 31 b7 fc         	leaq	-0x348ce18(%rip), %rax  # 0x7bc106
 3c48f1e: e9 6c fd ff ff               	jmp	0x3c48c8f <.text+0x282f98f>
