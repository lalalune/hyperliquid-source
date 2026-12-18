60f4c60: 0fb74508 movzx eax, word ptr [rbp + 8]
60f4c64: 488b7500 mov rsi, qword ptr [rbp]
60f4c68: 488d4c2406 lea rcx, [rsp + 6]
60f4c6d: 488d7b40 lea rdi, [rbx + 0x40]
60f4c71: 8d50fc lea edx, [rax - 4]
60f4c74: 0fb7d2 movzx edx, dx
60f4c77: e8b4810300 call 0x612ce30
60f4c7c: 8b7334 mov esi, dword ptr [rbx + 0x34]
60f4c7f: 0fb7442406 movzx eax, word ptr [rsp + 6]
60f4c84: 8d14b500000000 lea edx, [rsi*4]
60f4c8b: 29d0 sub eax, edx
60f4c8d: 894330 mov dword ptr [rbx + 0x30], eax
60f4c90: 0f824ffeffff jb 0x60f4ae5
60fc4b1: 488d4c2430 lea rcx, [rsp + 0x30]
60fc4b6: 4889542430 mov qword ptr [rsp + 0x30], rdx
60fc4bb: 8b5738 mov edx, dword ptr [rdi + 0x38]
60fc4be: 48894c2408 mov qword ptr [rsp + 8], rcx
60fc4c3: 4883e808 sub rax, 8
60fc4c7: 4889442438 mov qword ptr [rsp + 0x38], rax
60fc4cc: 8b4740 mov eax, dword ptr [rdi + 0x40]
60fc4cf: 488bbf70010000 mov rdi, qword ptr [rdi + 0x170]
60fc4d6: 8d1490 lea edx, [rax + rdx*4]
60fc4d9: e872090300 call 0x612ce50
60fc4de: 3cfe cmp al, 0xfe
60fc4e0: 0f84fd010000 je 0x60fc6e3
60fc4e6: 458b542438 mov r10d, dword ptr [r12 + 0x38]
60fc4eb: 3cff cmp al, 0xff
60fc4ed: 458b4c2440 mov r9d, dword ptr [r12 + 0x40]
60fc4f2: 49c744245800000000 mov qword ptr [r12 + 0x58], 0
60fc4fb: 498b7c2430 mov rdi, qword ptr [r12 + 0x30]
60fc500: 418d52ff lea edx, [r10 - 1]
60fc504: 4489cd mov ebp, r9d
60fc507: 0f44c2 cmove eax, edx
60fc50a: 4c89ca mov rdx, r9
60fc50d: 0fb6c8 movzx ecx, al
60fc510: 0fb6c0 movzx eax, al
60fc513: 498d0481 lea rax, [r9 + rax*4]
60fc517: 41894c243c mov dword ptr [r12 + 0x3c], ecx
6129ac0: f20f10542408 movsd xmm2, qword ptr [rsp + 8]
6129ac6: 660fefc9 pxor xmm1, xmm1
6129aca: f20f10058ef732fa movsd xmm0, qword ptr [rip - 0x5cd0872]
6129ad2: 660f2fca comisd xmm1, xmm2
6129ad6: 730c jae 0x6129ae4
6129ad8: f20f1005d0f732fa movsd xmm0, qword ptr [rip - 0x5cd0830]
6129ae0: f20f5ec2 divsd xmm0, xmm2
6129ae4: c6838000000001 mov byte ptr [rbx + 0x80], 1
6129aeb: 48c7434008000000 mov qword ptr [rbx + 0x40], 8
6129af3: f20f114370 movsd qword ptr [rbx + 0x70], xmm0
6129d00: f20f104b70 movsd xmm1, qword ptr [rbx + 0x70]
6129d05: 660fefc0 pxor xmm0, xmm0
6129d09: 660f2fc8 comisd xmm1, xmm0
6129d0d: 768e jbe 0x6129c9d
6129d0f: f20f2c5378 cvttsd2si edx, qword ptr [rbx + 0x78]
6129d14: 488b4b40 mov rcx, qword ptr [rbx + 0x40]
6129d18: 83ca01 or edx, 1
6129d1b: 0fb7d2 movzx edx, dx
6129d1e: 488d541102 lea rdx, [rcx + rdx + 2]
6129d23: 4881fa00000100 cmp rdx, 0x10000
6129d2a: 0f876dffffff ja 0x6129c9d
6129d30: 488d7b70 lea rdi, [rbx + 0x70]
6129d34: 4c89e6 mov rsi, r12
6129d37: 8944240c mov dword ptr [rsp + 0xc], eax
6129d3b: e8402f0000 call 0x612cc80
612a2f1: 488b0b mov rcx, qword ptr [rbx]
612a2f4: 488d742430 lea rsi, [rsp + 0x30]
612a2f9: 498d7d70 lea rdi, [r13 + 0x70]
612a2fd: 488b4308 mov rax, qword ptr [rbx + 8]
612a301: 492b5528 sub rdx, qword ptr [r13 + 0x28]
612a305: 48c1fa02 sar rdx, 2
612a309: 48894c2430 mov qword ptr [rsp + 0x30], rcx
612a30e: 4883e808 sub rax, 8
612a312: 4883ea01 sub rdx, 1
612a316: 4889442438 mov qword ptr [rsp + 0x38], rax
612a31b: e860270000 call 0x612ca80
612a320: 488b4c2410 mov rcx, qword ptr [rsp + 0x10]
612ca95: 4881fafd000000 cmp rdx, 0xfd
612ca9c: 761a jbe 0x612cab8
612ca9e: c6471000 mov byte ptr [rdi + 0x10], 0
612caa2: 4883c418 add rsp, 0x18
612caa6: 5b pop rbx
612caa7: 5d pop rbp
612caa8: 415c pop r12
612caaa: 415d pop r13
612caac: 415e pop r14
612caae: 415f pop r15
612cab0: c3 ret
612cab1: 0f1f8000000000 nop dword ptr [rax]
612cab8: 488b4608 mov rax, qword ptr [rsi + 8]
612cabc: 488b3e mov rdi, qword ptr [rsi]
612cabf: 4889d5 mov rbp, rdx
612cac2: ba8d010000 mov edx, 0x18d
612cac7: 4889c6 mov rsi, rax
612caca: e8d1690900 call 0x61c34a0
612cacf: 4c8b6320 mov r12, qword ptr [rbx + 0x20]
612cad3: 488b7328 mov rsi, qword ptr [rbx + 0x28]
612cad7: 4189c5 mov r13d, eax
612cada: 4939f4 cmp r12, rsi
612cadd: 7431 je 0x612cb10
612cadf: 41890424 mov dword ptr [r12], eax
612cae3: 4983c408 add r12, 8
612cae7: 41886c24fc mov byte ptr [r12 - 4], bpl
612caec: 4c896320 mov qword ptr [rbx + 0x20], r12
612caf0: f20f104308 movsd xmm0, qword ptr [rbx + 8]
612caf5: f20f5803 addsd xmm0, qword ptr [rbx]
612caf9: f20f114308 movsd qword ptr [rbx + 8], xmm0
612ccad: f20f2c4708 cvttsd2si eax, qword ptr [rdi + 8]
612ccb2: 6685c0 test ax, ax
612ccb5: 0f44c2 cmove eax, edx
612ccb8: 83c801 or eax, 1
612ccbb: 440fb7f0 movzx r14d, ax
612ccbf: 4c89f7 mov rdi, r14
612ccc2: 66448974240e mov word ptr [rsp + 0xe], r14w
612ccc8: 4d89f7 mov r15, r14
612cccb: 4c893424 mov qword ptr [rsp], r14
612ccea: 4c8b4320 mov r8, qword ptr [rbx + 0x20]
612ccee: 488b4b18 mov rcx, qword ptr [rbx + 0x18]
612ccf2: 410fb7f7 movzx esi, r15w
612ccf6: 4939c8 cmp r8, rcx
612ccf9: 7516 jne 0x612cd11
612ccfb: eb36 jmp 0x612cd33
612ccfd: 0f1f00 nop dword ptr [rax]
612cd00: 4038f8 cmp al, dil
612cd03: 7403 je 0x612cd08
612cd05: c602fe mov byte ptr [rdx], 0xfe
612cd08: 4883c108 add rcx, 8
612cd0c: 4939c8 cmp r8, rcx
612cd0f: 7422 je 0x612cd33
612cd11: 8b01 mov eax, dword ptr [rcx]
612cd13: 31d2 xor edx, edx
612cd15: 0fb67904 movzx edi, byte ptr [rcx + 4]
612cd19: f7f6 div esi
612cd1b: 89d2 mov edx, edx
612cd1d: 4c01ea add rdx, r13
612cd20: 0fb602 movzx eax, byte ptr [rdx]
612cd23: 3cff cmp al, 0xff
612cd25: 75d9 jne 0x612cd00
612cd27: 4883c108 add rcx, 8
612cd2b: 40883a mov byte ptr [rdx], dil
612cd2e: 4939c8 cmp r8, rcx
612cd31: 75de jne 0x612cd11
612cd6b: 0fb744240e movzx eax, word ptr [rsp + 0xe]
612cd70: 6689442416 mov word ptr [rsp + 0x16], ax
612cd75: 48b8ffffffffffffff3f movabs rax, 0x3fffffffffffffff
612cd7f: 482b4508 sub rax, qword ptr [rbp + 8]
612cd83: 4883f801 cmp rax, 1
612cd87: 765b jbe 0x612cde4
612cd89: ba02000000 mov edx, 2
612cd8e: 4c89e6 mov rsi, r12
612cd91: 4889ef mov rdi, rbp
612cd94: e8a7412c00 call 0x63f0f40
612ce10: f30f1efa endbr64
612ce14: 48c7470800000000 mov qword ptr [rdi + 8], 0
612ce1c: 488b4718 mov rax, qword ptr [rdi + 0x18]
612ce20: c6471001 mov byte ptr [rdi + 0x10], 1
612ce24: 483b4720 cmp rax, qword ptr [rdi + 0x20]
612ce28: 7404 je 0x612ce2e
612ce2a: 48894720 mov qword ptr [rdi + 0x20], rax
612ce2e: c3 ret
612ce30: f30f1efa endbr64
612ce34: 0fb7c2 movzx eax, dx
612ce37: 83ea02 sub edx, 2
612ce3a: 0fb74430fe movzx eax, word ptr [rax + rsi - 2]
612ce3f: 29c2 sub edx, eax
612ce41: 668907 mov word ptr [rdi], ax
612ce44: 668911 mov word ptr [rcx], dx
612ce47: c3 ret
612ce50: f30f1efa endbr64
612ce54: 4154 push r12
612ce56: 4989fc mov r12, rdi
612ce59: 55 push rbp
612ce5a: 4889f5 mov rbp, rsi
612ce5d: 53 push rbx
612ce5e: 488b7108 mov rsi, qword ptr [rcx + 8]
612ce62: 89d3 mov ebx, edx
612ce64: ba8d010000 mov edx, 0x18d
612ce69: 488b39 mov rdi, qword ptr [rcx]
612ce6c: e82f660900 call 0x61c34a0
612ce71: 410fb70c24 movzx ecx, word ptr [r12]
612ce76: 31d2 xor edx, edx
612ce78: f7f1 div ecx
612ce7a: 89d2 mov edx, edx
612ce7c: 4801d5 add rbp, rdx
612ce7f: 0fb6441d00 movzx eax, byte ptr [rbp + rbx]
612ce84: 5b pop rbx
612ce85: 5d pop rbp
612ce86: 415c pop r12
612ce88: c3 ret
61c34a0: f30f1efa endbr64
61c34a4: 69c693a7a4c6 imul eax, esi, 0xc6a4a793
61c34aa: 4c8d0437 lea r8, [rdi + rsi]
61c34ae: 4c8d4f04 lea r9, [rdi + 4]
61c34b2: 31d0 xor eax, edx
61c34b4: 4d39c8 cmp r8, r9
61c34b7: 722c jb 0x61c34e5
61c34b9: 4c89ca mov rdx, r9
61c34bc: 0f1f4000 nop dword ptr [rax]
61c34c0: 0342fc add eax, dword ptr [rdx - 4]
61c34c3: 4883c204 add rdx, 4
61c34c7: 69c893a7a4c6 imul ecx, eax, 0xc6a4a793
61c34cd: 89c8 mov eax, ecx
61c34cf: c1e810 shr eax, 0x10
61c34d2: 31c8 xor eax, ecx
61c34d4: 4939d0 cmp r8, rdx
61c34d7: 73e7 jae 0x61c34c0
61c34d9: 4883ee04 sub rsi, 4
61c34dd: 4883e6fc and rsi, 0xfffffffffffffffc
61c34e1: 498d3c31 lea rdi, [r9 + rsi]
61c34e5: 4929f8 sub r8, rdi
61c34e8: 4983f802 cmp r8, 2
61c34ec: 741b je 0x61c3509
61c34ee: 4983f803 cmp r8, 3
61c34f2: 740c je 0x61c3500
61c34f4: 4983f801 cmp r8, 1
61c34f8: 7418 je 0x61c3512
61c34fa: c3 ret
61c34fb: 0f1f440000 nop dword ptr [rax + rax]
61c3500: 0fbe5702 movsx edx, byte ptr [rdi + 2]
61c3504: c1e210 shl edx, 0x10
61c3507: 01d0 add eax, edx
61c3509: 0fbe5701 movsx edx, byte ptr [rdi + 1]
61c350d: c1e208 shl edx, 8
61c3510: 01d0 add eax, edx
61c3512: 0fbe17 movsx edx, byte ptr [rdi]
61c3515: 01c2 add edx, eax
61c3517: 69d293a7a4c6 imul edx, edx, 0xc6a4a793
61c351d: 89d0 mov eax, edx
61c351f: c1e818 shr eax, 0x18
61c3522: 31d0 xor eax, edx
61c3524: c3 ret
