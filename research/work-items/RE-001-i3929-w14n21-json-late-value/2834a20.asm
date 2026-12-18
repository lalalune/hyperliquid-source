0x2834a20: 55  push rbp
0x2834a21: 4157  push r15
0x2834a23: 4156  push r14
0x2834a25: 4155  push r13
0x2834a27: 4154  push r12
0x2834a29: 53  push rbx
0x2834a2a: 4883ec58  sub rsp, 0x58
0x2834a2e: 4c8b6718  mov r12, qword ptr [rdi + 0x18]
0x2834a32: 4983fcff  cmp r12, -1
0x2834a36: 0f84b8030000  je 0x2834df4
0x2834a3c: 4989fe  mov r14, rdi
0x2834a3f: 48894c2410  mov qword ptr [rsp + 0x10], rcx
0x2834a44: 488b1f  mov rbx, qword ptr [rdi]
0x2834a47: 4d8d6c2401  lea r13, [r12 + 1]
0x2834a4c: 4c896f18  mov qword ptr [rdi + 0x18], r13
0x2834a50: c6472000  mov byte ptr [rdi + 0x20], 0
0x2834a54: 488b6b10  mov rbp, qword ptr [rbx + 0x10]
0x2834a58: 48392b  cmp qword ptr [rbx], rbp
0x2834a5b: 0f846c020000  je 0x2834ccd
0x2834a61: 488b4308  mov rax, qword ptr [rbx + 8]
0x2834a65: c604287b  mov byte ptr [rax + rbp], 0x7b
0x2834a69: 48ffc5  inc rbp
0x2834a6c: 48896b10  mov qword ptr [rbx + 0x10], rbp
0x2834a70: 48392b  cmp qword ptr [rbx], rbp
0x2834a73: 0f848e020000  je 0x2834d07
0x2834a79: 488b4308  mov rax, qword ptr [rbx + 8]
0x2834a7d: c604280a  mov byte ptr [rax + rbp], 0xa
0x2834a81: 48ffc5  inc rbp
0x2834a84: 48896b10  mov qword ptr [rbx + 0x10], rbp
0x2834a88: 498b4608  mov rax, qword ptr [r14 + 8]
0x2834a8c: 4889442418  mov qword ptr [rsp + 0x18], rax
0x2834a91: 4d8b7e10  mov r15, qword ptr [r14 + 0x10]
0x2834a95: 4d85ff  test r15, r15
0x2834a98: 0f84bb010000  je 0x2834c59
0x2834a9e: 4c89742408  mov qword ptr [rsp + 8], r14
0x2834aa3: 4889742428  mov qword ptr [rsp + 0x28], rsi
0x2834aa8: 4889542420  mov qword ptr [rsp + 0x20], rdx
0x2834aad: 4c8b3554aaca03  mov r14, qword ptr [rip + 0x3caaa54]
0x2834ab4: 6666662e0f1f840000000000  nop word ptr cs:[rax + rax]
0x2834ac0: 488b03  mov rax, qword ptr [rbx]
0x2834ac3: 4829e8  sub rax, rbp
0x2834ac6: 4939c7  cmp r15, rax
0x2834ac9: 7720  ja 0x2834aeb
0x2834acb: 488b7b08  mov rdi, qword ptr [rbx + 8]
0x2834acf: 4801ef  add rdi, rbp
0x2834ad2: 488b742418  mov rsi, qword ptr [rsp + 0x18]
0x2834ad7: 4c89fa  mov rdx, r15
0x2834ada: 41ffd6  call r14
0x2834add: 4c01fd  add rbp, r15
0x2834ae0: 48896b10  mov qword ptr [rbx + 0x10], rbp
0x2834ae4: 49ffcd  dec r13
0x2834ae7: 75d7  jne 0x2834ac0
0x2834ae9: eb1f  jmp 0x2834b0a
0x2834aeb: b901000000  mov ecx, 1
0x2834af0: 41b801000000  mov r8d, 1
0x2834af6: 4889df  mov rdi, rbx
0x2834af9: 4889ee  mov rsi, rbp
0x2834afc: 4c89fa  mov rdx, r15
0x2834aff: e84c95aeff  call 0x231e050
0x2834b04: 488b6b10  mov rbp, qword ptr [rbx + 0x10]
0x2834b08: ebc1  jmp 0x2834acb
0x2834b0a: 488b03  mov rax, qword ptr [rbx]
0x2834b0d: 488b542420  mov rdx, qword ptr [rsp + 0x20]
0x2834b12: 488b742428  mov rsi, qword ptr [rsp + 0x28]
0x2834b17: 4c8b742408  mov r14, qword ptr [rsp + 8]
0x2834b1c: 4839e8  cmp rax, rbp
0x2834b1f: 0f8444010000  je 0x2834c69
0x2834b25: 488b4308  mov rax, qword ptr [rbx + 8]
0x2834b29: c6042822  mov byte ptr [rax + rbp], 0x22
0x2834b2d: 48ffc5  inc rbp
0x2834b30: 48896b10  mov qword ptr [rbx + 0x10], rbp
0x2834b34: 4889df  mov rdi, rbx
0x2834b37: e8f4a7d8ff  call 0x25bf330
0x2834b3c: 488b7310  mov rsi, qword ptr [rbx + 0x10]
0x2834b40: 483933  cmp qword ptr [rbx], rsi
0x2834b43: 0f84f8010000  je 0x2834d41
0x2834b49: 488b4308  mov rax, qword ptr [rbx + 8]
0x2834b4d: c6043022  mov byte ptr [rax + rsi], 0x22
0x2834b51: 48ffc6  inc rsi
0x2834b54: 48897310  mov qword ptr [rbx + 0x10], rsi
0x2834b58: 488b03  mov rax, qword ptr [rbx]
0x2834b5b: 4829f0  sub rax, rsi
0x2834b5e: 4883f801  cmp rax, 1
0x2834b62: 0f86fa010000  jbe 0x2834d62
0x2834b68: 488b4308  mov rax, qword ptr [rbx + 8]
0x2834b6c: 66c704303a20  mov word ptr [rax + rsi], 0x203a
0x2834b72: 4883c602  add rsi, 2
0x2834b76: 48897310  mov qword ptr [rbx + 0x10], rsi
0x2834b7a: 488b442410  mov rax, qword ptr [rsp + 0x10]
0x2834b7f: 488b38  mov rdi, qword ptr [rax]
0x2834b82: 488d742430  lea rsi, [rsp + 0x30]
0x2834b87: e8b46edcff  call 0x25fba40
0x2834b8c: 4889d5  mov rbp, rdx
0x2834b8f: 488b33  mov rsi, qword ptr [rbx]
0x2834b92: 4c8b6b10  mov r13, qword ptr [rbx + 0x10]
0x2834b96: 4889f1  mov rcx, rsi
0x2834b99: 4c29e9  sub rcx, r13
0x2834b9c: 4839ca  cmp rdx, rcx
0x2834b9f: 0f87de010000  ja 0x2834d83
0x2834ba5: 4885ed  test rbp, rbp
0x2834ba8: 7416  je 0x2834bc0
0x2834baa: 488b7b08  mov rdi, qword ptr [rbx + 8]
0x2834bae: 4c01ef  add rdi, r13
0x2834bb1: 4889c6  mov rsi, rax
0x2834bb4: 4889ea  mov rdx, rbp
0x2834bb7: ff154ba9ca03  call qword ptr [rip + 0x3caa94b]
0x2834bbd: 488b33  mov rsi, qword ptr [rbx]
0x2834bc0: 4901ed  add r13, rbp
0x2834bc3: 4c896b10  mov qword ptr [rbx + 0x10], r13
0x2834bc7: 41c6462001  mov byte ptr [r14 + 0x20], 1
0x2834bcc: 4d896618  mov qword ptr [r14 + 0x18], r12
0x2834bd0: 4c39ee  cmp rsi, r13
0x2834bd3: 0f84d6010000  je 0x2834daf
0x2834bd9: 488b4308  mov rax, qword ptr [rbx + 8]
0x2834bdd: 42c604280a  mov byte ptr [rax + r13], 0xa
0x2834be2: 49ffc5  inc r13
0x2834be5: 4c896b10  mov qword ptr [rbx + 0x10], r13
0x2834be9: 4d85e4  test r12, r12
0x2834bec: 0f84b1000000  je 0x2834ca3
0x2834bf2: 4d85ff  test r15, r15
0x2834bf5: 0f84a4000000  je 0x2834c9f
0x2834bfb: 488b2d06a9ca03  mov rbp, qword ptr [rip + 0x3caa906]
0x2834c02: 66666666662e0f1f840000000000  nop word ptr cs:[rax + rax]
0x2834c10: 488b03  mov rax, qword ptr [rbx]
0x2834c13: 4c29e8  sub rax, r13
0x2834c16: 4939c7  cmp r15, rax
0x2834c19: 771f  ja 0x2834c3a
0x2834c1b: 488b7b08  mov rdi, qword ptr [rbx + 8]
0x2834c1f: 4c01ef  add rdi, r13
0x2834c22: 488b742418  mov rsi, qword ptr [rsp + 0x18]
0x2834c27: 4c89fa  mov rdx, r15
0x2834c2a: ffd5  call rbp
0x2834c2c: 4d01fd  add r13, r15
0x2834c2f: 4c896b10  mov qword ptr [rbx + 0x10], r13
0x2834c33: 49ffcc  dec r12
0x2834c36: 75d8  jne 0x2834c10
0x2834c38: eb69  jmp 0x2834ca3
0x2834c3a: b901000000  mov ecx, 1
0x2834c3f: 41b801000000  mov r8d, 1
0x2834c45: 4889df  mov rdi, rbx
0x2834c48: 4c89ee  mov rsi, r13
0x2834c4b: 4c89fa  mov rdx, r15
0x2834c4e: e8fd93aeff  call 0x231e050
0x2834c53: 4c8b6b10  mov r13, qword ptr [rbx + 0x10]
0x2834c57: ebc2  jmp 0x2834c1b
0x2834c59: 488b03  mov rax, qword ptr [rbx]
0x2834c5c: 48896b10  mov qword ptr [rbx + 0x10], rbp
0x2834c60: 4839e8  cmp rax, rbp
0x2834c63: 0f85bcfeffff  jne 0x2834b25
0x2834c69: 4c89f5  mov rbp, r14
0x2834c6c: 4989d6  mov r14, rdx
0x2834c6f: ba01000000  mov edx, 1
0x2834c74: b901000000  mov ecx, 1
0x2834c79: 41b801000000  mov r8d, 1
0x2834c7f: 4889df  mov rdi, rbx
0x2834c82: 4989f5  mov r13, rsi
0x2834c85: 4889c6  mov rsi, rax
0x2834c88: e8c393aeff  call 0x231e050
0x2834c8d: 4c89ee  mov rsi, r13
0x2834c90: 4c89f2  mov rdx, r14
0x2834c93: 4989ee  mov r14, rbp
0x2834c96: 488b6b10  mov rbp, qword ptr [rbx + 0x10]
0x2834c9a: e986feffff  jmp 0x2834b25
0x2834c9f: 4c896b10  mov qword ptr [rbx + 0x10], r13
0x2834ca3: 4c392b  cmp qword ptr [rbx], r13
0x2834ca6: 0f8424010000  je 0x2834dd0
0x2834cac: 488b4308  mov rax, qword ptr [rbx + 8]
0x2834cb0: 42c604287d  mov byte ptr [rax + r13], 0x7d
0x2834cb5: 49ffc5  inc r13
0x2834cb8: 4c896b10  mov qword ptr [rbx + 0x10], r13
0x2834cbc: 31c0  xor eax, eax
0x2834cbe: 4883c458  add rsp, 0x58
0x2834cc2: 5b  pop rbx
0x2834cc3: 415c  pop r12
0x2834cc5: 415d  pop r13
0x2834cc7: 415e  pop r14
0x2834cc9: 415f  pop r15
0x2834ccb: 5d  pop rbp
0x2834ccc: c3  ret
0x2834ccd: 4c89742408  mov qword ptr [rsp + 8], r14
0x2834cd2: 4989d6  mov r14, rdx
0x2834cd5: ba01000000  mov edx, 1
0x2834cda: b901000000  mov ecx, 1
0x2834cdf: 41b801000000  mov r8d, 1
0x2834ce5: 4889df  mov rdi, rbx
0x2834ce8: 4989f7  mov r15, rsi
0x2834ceb: 4889ee  mov rsi, rbp
0x2834cee: e85d93aeff  call 0x231e050
0x2834cf3: 4c89fe  mov rsi, r15
0x2834cf6: 4c89f2  mov rdx, r14
0x2834cf9: 4c8b742408  mov r14, qword ptr [rsp + 8]
0x2834cfe: 488b6b10  mov rbp, qword ptr [rbx + 0x10]
0x2834d02: e95afdffff  jmp 0x2834a61
0x2834d07: 4c89742408  mov qword ptr [rsp + 8], r14
0x2834d0c: 4989d6  mov r14, rdx
0x2834d0f: ba01000000  mov edx, 1
0x2834d14: b901000000  mov ecx, 1
0x2834d19: 41b801000000  mov r8d, 1
0x2834d1f: 4889df  mov rdi, rbx
0x2834d22: 4989f7  mov r15, rsi
0x2834d25: 4889ee  mov rsi, rbp
0x2834d28: e82393aeff  call 0x231e050
0x2834d2d: 4c89fe  mov rsi, r15
0x2834d30: 4c89f2  mov rdx, r14
0x2834d33: 4c8b742408  mov r14, qword ptr [rsp + 8]
0x2834d38: 488b6b10  mov rbp, qword ptr [rbx + 0x10]
0x2834d3c: e938fdffff  jmp 0x2834a79
0x2834d41: ba01000000  mov edx, 1
0x2834d46: b901000000  mov ecx, 1
0x2834d4b: 41b801000000  mov r8d, 1
0x2834d51: 4889df  mov rdi, rbx
0x2834d54: e8f792aeff  call 0x231e050
0x2834d59: 488b7310  mov rsi, qword ptr [rbx + 0x10]
0x2834d5d: e9e7fdffff  jmp 0x2834b49
0x2834d62: ba02000000  mov edx, 2
0x2834d67: b901000000  mov ecx, 1
0x2834d6c: 41b801000000  mov r8d, 1
0x2834d72: 4889df  mov rdi, rbx
0x2834d75: e8d692aeff  call 0x231e050
0x2834d7a: 488b7310  mov rsi, qword ptr [rbx + 0x10]
0x2834d7e: e9e5fdffff  jmp 0x2834b68
0x2834d83: 4889442410  mov qword ptr [rsp + 0x10], rax
0x2834d88: b901000000  mov ecx, 1
0x2834d8d: 41b801000000  mov r8d, 1
0x2834d93: 4889df  mov rdi, rbx
0x2834d96: 4c89ee  mov rsi, r13
0x2834d99: 4889ea  mov rdx, rbp
0x2834d9c: e8af92aeff  call 0x231e050
0x2834da1: 488b442410  mov rax, qword ptr [rsp + 0x10]
0x2834da6: 4c8b6b10  mov r13, qword ptr [rbx + 0x10]
0x2834daa: e9fbfdffff  jmp 0x2834baa
0x2834daf: ba01000000  mov edx, 1
0x2834db4: b901000000  mov ecx, 1
0x2834db9: 41b801000000  mov r8d, 1
0x2834dbf: 4889df  mov rdi, rbx
0x2834dc2: e88992aeff  call 0x231e050
0x2834dc7: 4c8b6b10  mov r13, qword ptr [rbx + 0x10]
0x2834dcb: e909feffff  jmp 0x2834bd9
0x2834dd0: ba01000000  mov edx, 1
0x2834dd5: b901000000  mov ecx, 1
0x2834dda: 41b801000000  mov r8d, 1
0x2834de0: 4889df  mov rdi, rbx
0x2834de3: 4c89ee  mov rsi, r13
0x2834de6: e86592aeff  call 0x231e050
0x2834deb: 4c8b6b10  mov r13, qword ptr [rbx + 0x10]
0x2834def: e9b8feffff  jmp 0x2834cac
0x2834df4: 488d3d25bec003  lea rdi, [rip + 0x3c0be25]
0x2834dfb: ff151fa7ca03  call qword ptr [rip + 0x3caa71f]
