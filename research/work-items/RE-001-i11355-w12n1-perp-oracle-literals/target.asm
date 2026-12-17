
artifacts/node/115/hl-node:     file format elf64-x86-64


Disassembly of section .text:

00000000053a7140 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a12f0>:
 53a7140:	41 57                	push   %r15
 53a7142:	41 56                	push   %r14
 53a7144:	41 55                	push   %r13
 53a7146:	41 54                	push   %r12
 53a7148:	53                   	push   %rbx
 53a7149:	48 83 ec 20          	sub    $0x20,%rsp
 53a714d:	49 89 d6             	mov    %rdx,%r14
 53a7150:	49 89 f7             	mov    %rsi,%r15
 53a7153:	48 89 fb             	mov    %rdi,%rbx
 53a7156:	49 bd 00 00 00 00 00 	movabs $0x8000000000000000,%r13
 53a715d:	00 00 80
 53a7160:	80 7a 0b 00          	cmpb   $0x0,0xb(%rdx)
 53a7164:	74 32                	je     53a7198 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a1298>
 53a7166:	48 8d 7c 24 08       	lea    0x8(%rsp),%rdi
 53a716b:	4c 89 f6             	mov    %r14,%rsi
 53a716e:	ba 05 00 00 00       	mov    $0x5,%edx
 53a7173:	e8 88 6f 42 00       	call   57ce100 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x57a330>
 53a7178:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 53a717d:	48 83 f8 02          	cmp    $0x2,%rax
 53a7181:	74 32                	je     53a71b5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a127b>
 53a7183:	48 8b 4c 24 10       	mov    0x10(%rsp),%rcx
 53a7188:	4c 89 2b             	mov    %r13,(%rbx)
 53a718b:	48 89 43 08          	mov    %rax,0x8(%rbx)
 53a718f:	48 89 4b 10          	mov    %rcx,0x10(%rbx)
 53a7193:	e9 76 01 00 00       	jmp    53a730e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a1122>
 53a7198:	48 8d 7c 24 08       	lea    0x8(%rsp),%rdi
 53a719d:	4c 89 f6             	mov    %r14,%rsi
 53a71a0:	ba 05 00 00 00       	mov    $0x5,%edx
 53a71a5:	e8 f6 79 42 00       	call   57ceba0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x579890>
 53a71aa:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 53a71af:	48 83 f8 02          	cmp    $0x2,%rax
 53a71b3:	75 ce                	jne    53a7183 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a12ad>
 53a71b5:	41 80 7e 0b 01       	cmpb   $0x1,0xb(%r14)
 53a71ba:	75 1e                	jne    53a71da <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a1256>
 53a71bc:	48 8d 35 fd 2c 0b fb 	lea    -0x4f4d303(%rip),%rsi        # 459ec0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee570>
 53a71c3:	ba 04 00 00 00       	mov    $0x4,%edx
 53a71c8:	4c 89 f7             	mov    %r14,%rdi
 53a71cb:	e8 90 86 42 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 53a71d0:	48 83 f8 02          	cmp    $0x2,%rax
 53a71d4:	0f 85 29 01 00 00    	jne    53a7303 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a112d>
 53a71da:	49 8b 77 08          	mov    0x8(%r15),%rsi
 53a71de:	49 8b 57 10          	mov    0x10(%r15),%rdx
 53a71e2:	4c 89 f7             	mov    %r14,%rdi
 53a71e5:	e8 76 86 42 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 53a71ea:	48 83 f8 02          	cmp    $0x2,%rax
 53a71ee:	0f 85 0f 01 00 00    	jne    53a7303 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a112d>
 53a71f4:	45 0f b6 67 35       	movzbl 0x35(%r15),%r12d
 53a71f9:	41 80 7e 0b 01       	cmpb   $0x1,0xb(%r14)
 53a71fe:	75 1e                	jne    53a721e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a1212>
 53a7200:	48 8d 35 1a d9 57 fb 	lea    -0x4a826e6(%rip),%rsi        # 924b21 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x542390f>
 53a7207:	ba 0a 00 00 00       	mov    $0xa,%edx
 53a720c:	4c 89 f7             	mov    %r14,%rdi
 53a720f:	e8 4c 86 42 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 53a7214:	48 83 f8 02          	cmp    $0x2,%rax
 53a7218:	0f 85 e5 00 00 00    	jne    53a7303 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a112d>
 53a721e:	48 8d 7c 24 08       	lea    0x8(%rsp),%rdi
 53a7223:	4c 89 f6             	mov    %r14,%rsi
 53a7226:	4c 89 e2             	mov    %r12,%rdx
 53a7229:	e8 82 8e 42 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 53a722e:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 53a7233:	48 83 f8 02          	cmp    $0x2,%rax
 53a7237:	0f 85 c1 00 00 00    	jne    53a72fe <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a1132>
 53a723d:	41 80 7e 0b 01       	cmpb   $0x1,0xb(%r14)
 53a7242:	75 1e                	jne    53a7262 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a11ce>
 53a7244:	48 8d 35 9d 29 0b fb 	lea    -0x4f4d663(%rip),%rsi        # 459be8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58ee848>
 53a724b:	ba 08 00 00 00       	mov    $0x8,%edx
 53a7250:	4c 89 f7             	mov    %r14,%rdi
 53a7253:	e8 08 86 42 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 53a7258:	48 83 f8 02          	cmp    $0x2,%rax
 53a725c:	0f 85 a1 00 00 00    	jne    53a7303 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a112d>
 53a7262:	49 8b 77 20          	mov    0x20(%r15),%rsi
 53a7266:	49 8b 57 28          	mov    0x28(%r15),%rdx
 53a726a:	4c 89 f7             	mov    %r14,%rdi
 53a726d:	e8 ee 85 42 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 53a7272:	48 83 f8 02          	cmp    $0x2,%rax
 53a7276:	0f 85 87 00 00 00    	jne    53a7303 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a112d>
 53a727c:	41 80 7e 0b 01       	cmpb   $0x1,0xb(%r14)
 53a7281:	75 1a                	jne    53a729d <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a1193>
 53a7283:	48 8d 35 a1 d8 57 fb 	lea    -0x4a8275f(%rip),%rsi        # 924b2b <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x5423905>
 53a728a:	ba 0d 00 00 00       	mov    $0xd,%edx
 53a728f:	4c 89 f7             	mov    %r14,%rdi
 53a7292:	e8 c9 85 42 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 53a7297:	48 83 f8 02          	cmp    $0x2,%rax
 53a729b:	75 66                	jne    53a7303 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a112d>
 53a729d:	41 8b 57 30          	mov    0x30(%r15),%edx
 53a72a1:	48 8d 7c 24 08       	lea    0x8(%rsp),%rdi
 53a72a6:	4c 89 f6             	mov    %r14,%rsi
 53a72a9:	e8 02 8e 42 00       	call   57d00b0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578380>
 53a72ae:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 53a72b3:	48 83 f8 02          	cmp    $0x2,%rax
 53a72b7:	75 45                	jne    53a72fe <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a1132>
 53a72b9:	41 80 7e 0b 01       	cmpb   $0x1,0xb(%r14)
 53a72be:	75 1a                	jne    53a72da <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a1156>
 53a72c0:	48 8d 35 97 d8 57 fb 	lea    -0x4a82769(%rip),%rsi        # 924b5e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x54238d2>
 53a72c7:	ba 0a 00 00 00       	mov    $0xa,%edx
 53a72cc:	4c 89 f7             	mov    %r14,%rdi
 53a72cf:	e8 8c 85 42 00       	call   57cf860 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x578bd0>
 53a72d4:	48 83 f8 02          	cmp    $0x2,%rax
 53a72d8:	75 45                	jne    53a731f <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a1111>
 53a72da:	49 83 c7 34          	add    $0x34,%r15
 53a72de:	48 8d 7c 24 08       	lea    0x8(%rsp),%rdi
 53a72e3:	4c 89 fe             	mov    %r15,%rsi
 53a72e6:	4c 89 f2             	mov    %r14,%rdx
 53a72e9:	e8 f2 01 68 00       	call   5a274e0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x320f50>
 53a72ee:	49 83 c5 04          	add    $0x4,%r13
 53a72f2:	4c 39 6c 24 08       	cmp    %r13,0x8(%rsp)
 53a72f7:	75 35                	jne    53a732e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a1102>
 53a72f9:	4c 89 2b             	mov    %r13,(%rbx)
 53a72fc:	eb 10                	jmp    53a730e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a1122>
 53a72fe:	48 8b 54 24 10       	mov    0x10(%rsp),%rdx
 53a7303:	4c 89 2b             	mov    %r13,(%rbx)
 53a7306:	48 89 43 08          	mov    %rax,0x8(%rbx)
 53a730a:	48 89 53 10          	mov    %rdx,0x10(%rbx)
 53a730e:	48 89 d8             	mov    %rbx,%rax
 53a7311:	48 83 c4 20          	add    $0x20,%rsp
 53a7315:	5b                   	pop    %rbx
 53a7316:	41 5c                	pop    %r12
 53a7318:	41 5d                	pop    %r13
 53a731a:	41 5e                	pop    %r14
 53a731c:	41 5f                	pop    %r15
 53a731e:	c3                   	ret
 53a731f:	4c 89 6c 24 08       	mov    %r13,0x8(%rsp)
 53a7324:	48 89 44 24 10       	mov    %rax,0x10(%rsp)
 53a7329:	48 89 54 24 18       	mov    %rdx,0x18(%rsp)
 53a732e:	48 8b 44 24 18       	mov    0x18(%rsp),%rax
 53a7333:	48 89 43 10          	mov    %rax,0x10(%rbx)
 53a7337:	48 8b 44 24 08       	mov    0x8(%rsp),%rax
 53a733c:	48 89 03             	mov    %rax,(%rbx)
 53a733f:	48 8b 44 24 10       	mov    0x10(%rsp),%rax
 53a7344:	48 89 43 08          	mov    %rax,0x8(%rbx)
 53a7348:	eb c4                	jmp    53a730e <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x9a1122>
