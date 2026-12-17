612a500: f30f1efa endbr64
612a504: 4157 push r15
612a506: 4156 push r14
612a508: 4155 push r13
612a50a: 4989fd mov r13, rdi
612a50d: 4154 push r12
612a50f: 55 push rbp
612a510: 53 push rbx
612a511: 4889f3 mov rbx, rsi
612a514: 4883ec78 sub rsp, 0x78
612a518: 4c8b7710 mov r14, qword ptr [rdi + 0x10]
612a51c: 4889542410 mov qword ptr [rsp + 0x10], rdx
612a521: 488b11 mov rdx, qword ptr [rcx]
612a524: 4c89442418 mov qword ptr [rsp + 0x18], r8
612a529: 64488b042528000000 mov rax, qword ptr fs:[0x28]
612a532: 4889442468 mov qword ptr [rsp + 0x68], rax
612a537: 31c0 xor eax, eax
612a539: 488b4108 mov rax, qword ptr [rcx + 8]
612a53d: 8b0f mov ecx, dword ptr [rdi]
612a53f: 394f48 cmp dword ptr [rdi + 0x48], ecx
612a542: 0f8d28020000 jge 0x612a770
612a548: 807f0400 cmp byte ptr [rdi + 4], 0
612a54c: 488b6e08 mov rbp, qword ptr [rsi + 8]
612a550: 0f855a010000 jne 0x612a6b0
612a556: 31f6 xor esi, esi
612a558: 4531e4 xor r12d, r12d
612a55b: 41807d0500 cmp byte ptr [r13 + 5], 0
612a560: 0f848f010000 je 0x612a6f5
612a566: 4c8d54244f lea r10, [rsp + 0x4f]
612a56b: 498d4508 lea rax, [r13 + 8]
612a56f: 4c89d7 mov rdi, r10
612a572: 4c89542420 mov qword ptr [rsp + 0x20], r10
612a577: 4889442408 mov qword ptr [rsp + 8], rax
612a57c: e88f2e0900 call 0x61bd410
612a581: 89ee mov esi, ebp
612a583: 4889c7 mov rdi, rax
612a586: e8852e0900 call 0x61bd410
612a58b: 4c8b542420 mov r10, qword ptr [rsp + 0x20]
612a590: 4c29d0 sub rax, r10
612a593: 4889c2 mov rdx, rax
612a596: 48b8ffffffffffffff3f movabs rax, 0x3fffffffffffffff
612a5a0: 492b4510 sub rax, qword ptr [r13 + 0x10]
612a5a4: 4839d0 cmp rax, rdx
612a5a7: 0f82a7010000 jb 0x612a754
612a5ad: 488b7c2408 mov rdi, qword ptr [rsp + 8]
612a5b2: 4c89d6 mov rsi, r10
612a5b5: 49bfffffffffffffff3f movabs r15, 0x3fffffffffffffff
612a5bf: e87c692c00 call 0x63f0f40
612a5c4: 488b33 mov rsi, qword ptr [rbx]
612a5c7: 4c89f8 mov rax, r15
612a5ca: 492b4510 sub rax, qword ptr [r13 + 0x10]
612a5ce: 4c01e6 add rsi, r12
612a5d1: 4839e8 cmp rax, rbp
612a5d4: 0f827a010000 jb 0x612a754
612a5da: 488b7c2408 mov rdi, qword ptr [rsp + 8]
612a5df: 4889ea mov rdx, rbp
612a5e2: e859692c00 call 0x63f0f40
612a5e7: 4d85e4 test r12, r12
612a5ea: 740b je 0x612a5f7
612a5ec: 41807d0500 cmp byte ptr [r13 + 5], 0
612a5f1: 0f85b1010000 jne 0x612a7a8
612a5f7: 488b442410 mov rax, qword ptr [rsp + 0x10]
612a5fc: 488b5008 mov rdx, qword ptr [rax + 8]
612a600: 488b30 mov rsi, qword ptr [rax]
612a603: 48b8ffffffffffffff3f movabs rax, 0x3fffffffffffffff
612a60d: 492b4510 sub rax, qword ptr [r13 + 0x10]
612a611: 4839d0 cmp rax, rdx
612a614: 0f823a010000 jb 0x612a754
612a61a: 488b7c2408 mov rdi, qword ptr [rsp + 8]
612a61f: e81c692c00 call 0x63f0f40
612a624: 4180bd8000000000 cmp byte ptr [r13 + 0x80], 0
612a62c: 7443 je 0x612a671
612a62e: f2410f104d70 movsd xmm1, qword ptr [r13 + 0x70]
612a634: 660fefc0 pxor xmm0, xmm0
612a638: 660f2fc8 comisd xmm1, xmm0
612a63c: 7633 jbe 0x612a671
612a63e: 498b5530 mov rdx, qword ptr [r13 + 0x30]
612a642: 488b0b mov rcx, qword ptr [rbx]
612a645: 488d742430 lea rsi, [rsp + 0x30]
612a64a: 498d7d70 lea rdi, [r13 + 0x70]
612a64e: 488b4308 mov rax, qword ptr [rbx + 8]
612a652: 492b5528 sub rdx, qword ptr [r13 + 0x28]
612a656: 48c1fa02 sar rdx, 2
612a65a: 48894c2430 mov qword ptr [rsp + 0x30], rcx
612a65f: 4883e808 sub rax, 8
612a663: 4883ea01 sub rdx, 1
612a667: 4889442438 mov qword ptr [rsp + 0x38], rax
612a66c: e80f240000 call 0x612ca80
612a671: 498b4540 mov rax, qword ptr [r13 + 0x40]
612a675: 49034510 add rax, qword ptr [r13 + 0x10]
612a679: 4c29f0 sub rax, r14
612a67c: 4183454801 add dword ptr [r13 + 0x48], 1
612a681: 49894540 mov qword ptr [r13 + 0x40], rax
612a685: 488b442468 mov rax, qword ptr [rsp + 0x68]
612a68a: 64482b042528000000 sub rax, qword ptr fs:[0x28]
612a693: 0f8549010000 jne 0x612a7e2
612a699: 4883c478 add rsp, 0x78
612a69d: 5b pop rbx
612a69e: 5d pop rbp
612a69f: 415c pop r12
612a6a1: 415d pop r13
612a6a3: 415e pop r14
612a6a5: 415f pop r15
612a6a7: c3 ret
612a6a8: 0f1f840000000000 nop dword ptr [rax + rax]
612a6b0: 4839e8 cmp rax, rbp
612a6b3: 480f47c5 cmova rax, rbp
612a6b7: 4c39f0 cmp rax, r14
612a6ba: 490f47c6 cmova rax, r14
612a6be: 4885c0 test rax, rax
612a6c1: 0f8411010000 je 0x612a7d8
612a6c7: 488b36 mov rsi, qword ptr [rsi]
612a6ca: 4531e4 xor r12d, r12d
612a6cd: eb0a jmp 0x612a6d9
612a6cf: 90 nop
612a6d0: 4983c401 add r12, 1
612a6d4: 4c39e0 cmp rax, r12
612a6d7: 740b je 0x612a6e4
612a6d9: 420fb60c22 movzx ecx, byte ptr [rdx + r12]
612a6de: 42380c26 cmp byte ptr [rsi + r12], cl
612a6e2: 74ec je 0x612a6d0
612a6e4: 4c29e5 sub rbp, r12
612a6e7: 41807d0500 cmp byte ptr [r13 + 5], 0
612a6ec: 4489e6 mov esi, r12d
612a6ef: 0f8571feffff jne 0x612a566
612a6f5: 488b442410 mov rax, qword ptr [rsp + 0x10]
612a6fa: 4c8d542459 lea r10, [rsp + 0x59]
612a6ff: 4c89d7 mov rdi, r10
612a702: 4c89542428 mov qword ptr [rsp + 0x28], r10
612a707: 8b4008 mov eax, dword ptr [rax + 8]
612a70a: 89442420 mov dword ptr [rsp + 0x20], eax
612a70e: 498d4508 lea rax, [r13 + 8]
612a712: 4889442408 mov qword ptr [rsp + 8], rax
612a717: e8f42c0900 call 0x61bd410
612a71c: 89ee mov esi, ebp
612a71e: 4889c7 mov rdi, rax
612a721: e8ea2c0900 call 0x61bd410
612a726: 8b742420 mov esi, dword ptr [rsp + 0x20]
612a72a: 4889c7 mov rdi, rax
612a72d: e8de2c0900 call 0x61bd410
612a732: 4c8b542428 mov r10, qword ptr [rsp + 0x28]
612a737: 4889c2 mov rdx, rax
612a73a: 48b8ffffffffffffff3f movabs rax, 0x3fffffffffffffff
612a744: 492b4510 sub rax, qword ptr [r13 + 0x10]
612a748: 4c29d2 sub rdx, r10
612a74b: 4839d0 cmp rax, rdx
612a74e: 0f8359feffff jae 0x612a5ad
612a754: 488b442468 mov rax, qword ptr [rsp + 0x68]
612a759: 64482b042528000000 sub rax, qword ptr fs:[0x28]
612a762: 757e jne 0x612a7e2
612a764: 488d3d67cd31fa lea rdi, [rip - 0x5ce3299]
612a76b: e870662c00 call 0x63f0de0
612a770: 4489742430 mov dword ptr [rsp + 0x30], r14d
612a775: 488b7730 mov rsi, qword ptr [rdi + 0x30]
612a779: 483b7738 cmp rsi, qword ptr [rdi + 0x38]
612a77d: 7449 je 0x612a7c8
612a77f: 448936 mov dword ptr [rsi], r14d
612a782: 4883c604 add rsi, 4
612a786: 48897730 mov qword ptr [rdi + 0x30], rsi
612a78a: 4983454004 add qword ptr [r13 + 0x40], 4
612a78f: 31f6 xor esi, esi
612a791: 488b6b08 mov rbp, qword ptr [rbx + 8]
612a795: 4531e4 xor r12d, r12d
612a798: 41c7454800000000 mov dword ptr [r13 + 0x48], 0
612a7a0: e9b6fdffff jmp 0x612a55b
612a7a5: 0f1f00 nop dword ptr [rax]
612a7a8: 488b442418 mov rax, qword ptr [rsp + 0x18]
612a7ad: 4d2b7d10 sub r15, qword ptr [r13 + 0x10]
612a7b1: 488b5008 mov rdx, qword ptr [rax + 8]
612a7b5: 488b30 mov rsi, qword ptr [rax]
612a7b8: 4939d7 cmp r15, rdx
612a7bb: 0f8359feffff jae 0x612a61a
612a7c1: eb91 jmp 0x612a754
612a7c3: 0f1f440000 nop dword ptr [rax + rax]
612a7c8: 488d542430 lea rdx, [rsp + 0x30]
612a7cd: 488d7f28 lea rdi, [rdi + 0x28]
612a7d1: e84af8ffff call 0x612a020
612a7d6: ebb2 jmp 0x612a78a
612a7d8: 4531e4 xor r12d, r12d
612a7db: 31f6 xor esi, esi
612a7dd: e979fdffff jmp 0x612a55b
612a7e2: e889652c00 call 0x63f0d70
