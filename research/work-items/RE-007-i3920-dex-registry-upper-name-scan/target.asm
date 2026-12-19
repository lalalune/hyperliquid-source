
artifacts/node/115/hl-node:	file format elf64-x86-64

Disassembly of section .text:

0000000001419300 <.text>:
 3d2a6b0: 55                           	pushq	%rbp
 3d2a6b1: 41 57                        	pushq	%r15
 3d2a6b3: 41 56                        	pushq	%r14
 3d2a6b5: 41 55                        	pushq	%r13
 3d2a6b7: 41 54                        	pushq	%r12
 3d2a6b9: 53                           	pushq	%rbx
 3d2a6ba: 50                           	pushq	%rax
 3d2a6bb: 48 8b 07                     	movq	(%rdi), %rax
 3d2a6be: 4c 8b 6f 08                  	movq	0x8(%rdi), %r13
 3d2a6c2: 4c 39 e8                     	cmpq	%r13, %rax
 3d2a6c5: 74 52                        	je	0x3d2a719 <.text+0x2911419>
 3d2a6c7: 49 89 d6                     	movq	%rdx, %r14
 3d2a6ca: 49 89 f7                     	movq	%rsi, %r15
 3d2a6cd: 48 89 fb                     	movq	%rdi, %rbx
 3d2a6d0: 48 8b 2d 21 53 7b 02         	movq	0x27b5321(%rip), %rbp   # 0x64df9f8
 3d2a6d7: eb 14                        	jmp	0x3d2a6ed <.text+0x29113ed>
 3d2a6d9: 0f 1f 80 00 00 00 00         	nopl	(%rax)
 3d2a6e0: 49 8d 84 24 58 01 00 00      	leaq	0x158(%r12), %rax
 3d2a6e8: 4c 39 e8                     	cmpq	%r13, %rax
 3d2a6eb: 74 1e                        	je	0x3d2a70b <.text+0x291140b>
 3d2a6ed: 49 89 c4                     	movq	%rax, %r12
 3d2a6f0: 4c 39 70 40                  	cmpq	%r14, 0x40(%rax)
 3d2a6f4: 75 ea                        	jne	0x3d2a6e0 <.text+0x29113e0>
 3d2a6f6: 49 8b 7c 24 38               	movq	0x38(%r12), %rdi
 3d2a6fb: 4c 89 fe                     	movq	%r15, %rsi
 3d2a6fe: 4c 89 f2                     	movq	%r14, %rdx
 3d2a701: ff d5                        	callq	*%rbp
 3d2a703: 85 c0                        	testl	%eax, %eax
 3d2a705: 75 d9                        	jne	0x3d2a6e0 <.text+0x29113e0>
 3d2a707: b0 01                        	movb	$0x1, %al
 3d2a709: eb 02                        	jmp	0x3d2a70d <.text+0x291140d>
 3d2a70b: 31 c0                        	xorl	%eax, %eax
 3d2a70d: 49 81 c4 58 01 00 00         	addq	$0x158, %r12            # imm = 0x158
 3d2a714: 4c 89 23                     	movq	%r12, (%rbx)
 3d2a717: eb 02                        	jmp	0x3d2a71b <.text+0x291141b>
 3d2a719: 31 c0                        	xorl	%eax, %eax
 3d2a71b: 48 83 c4 08                  	addq	$0x8, %rsp
 3d2a71f: 5b                           	popq	%rbx
 3d2a720: 41 5c                        	popq	%r12
 3d2a722: 41 5d                        	popq	%r13
 3d2a724: 41 5e                        	popq	%r14
 3d2a726: 41 5f                        	popq	%r15
 3d2a728: 5d                           	popq	%rbp
 3d2a729: c3                           	retq
