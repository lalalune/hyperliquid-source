6129a14: 8937 mov dword ptr [rdi], esi
6129a16: 885704 mov byte ptr [rdi + 4], dl
6129a19: 884f05 mov byte ptr [rdi + 5], cl
6129a1c: 48894708 mov qword ptr [rdi + 8], rax
6129a20: 48c7471000000000 mov qword ptr [rdi + 0x10], 0
6129a28: c6471800 mov byte ptr [rdi + 0x18], 0
6129a5c: c70000000000 mov dword ptr [rax], 0
6129a62: 488d4360 lea rax, [rbx + 0x60]
6129a66: 0f114370 movups xmmword ptr [rbx + 0x70], xmm0
6129a6a: 660fefc0 pxor xmm0, xmm0
6129a6e: 48895338 mov qword ptr [rbx + 0x38], rdx
6129a72: 48895330 mov qword ptr [rbx + 0x30], rdx
6129a76: c7434800000000 mov dword ptr [rbx + 0x48], 0
6129a7d: c6434c00 mov byte ptr [rbx + 0x4c], 0
6129a81: 48894350 mov qword ptr [rbx + 0x50], rax
6129a85: 48c7435800000000 mov qword ptr [rbx + 0x58], 0
6129a8d: c6436000 mov byte ptr [rbx + 0x60], 0
6129a91: c6838000000000 mov byte ptr [rbx + 0x80], 0
6129a98: 48c7839800000000000000 mov qword ptr [rbx + 0x98], 0
6129aa3: 0f118388000000 movups xmmword ptr [rbx + 0x88], xmm0
6129aaa: 4080fd01 cmp bpl, 1
6129aae: 7410 je 0x6129ac0
6129ab0: 48c7434008000000 mov qword ptr [rbx + 0x40], 8
612a1f1: 394f48 cmp dword ptr [rdi + 0x48], ecx
612a1f4: 0f8d36020000 jge 0x612a430
612a1fa: 807f0400 cmp byte ptr [rdi + 4], 0
612a1fe: 4c8b6608 mov r12, qword ptr [rsi + 8]
612a202: 0f8568010000 jne 0x612a370
612a208: 31f6 xor esi, esi
612a20a: 4531f6 xor r14d, r14d
612a20d: 41807d0500 cmp byte ptr [r13 + 5], 0
612a212: 0f849d010000 je 0x612a3b5
612a218: 4c8d54244f lea r10, [rsp + 0x4f]
612a21d: 498d4508 lea rax, [r13 + 8]
612a221: 4c89d7 mov rdi, r10
612a224: 4c89542420 mov qword ptr [rsp + 0x20], r10
612a229: 4889442408 mov qword ptr [rsp + 8], rax
612a22e: e8dd310900 call 0x61bd410
612a233: 4489e6 mov esi, r12d
612a236: 4889c7 mov rdi, rax
612a239: e8d2310900 call 0x61bd410
612a23e: 4c8b542420 mov r10, qword ptr [rsp + 0x20]
612a29a: 4d85f6 test r14, r14
612a29d: 740b je 0x612a2aa
612a29f: 41807d0500 cmp byte ptr [r13 + 5], 0
612a2a4: 0f85fe010000 jne 0x612a4a8
612a2aa: 488b5508 mov rdx, qword ptr [rbp + 8]
612a2ae: 488b7500 mov rsi, qword ptr [rbp]
612a32d: 4183454801 add dword ptr [r13 + 0x48], 1
612a332: 4829c8 sub rax, rcx
612a335: 41807d0400 cmp byte ptr [r13 + 4], 0
612a33a: 49894540 mov qword ptr [r13 + 0x40], rax
612a370: 4c39e0 cmp rax, r12
612a373: 490f47c4 cmova rax, r12
612a377: 4885c0 test rax, rax
612a37a: 0f8463010000 je 0x612a4e3
612a380: 488b36 mov rsi, qword ptr [rsi]
612a383: 4531f6 xor r14d, r14d
612a386: eb11 jmp 0x612a399
612a388: 0f1f840000000000 nop dword ptr [rax + rax]
612a390: 4983c601 add r14, 1
612a394: 4c39f0 cmp rax, r14
612a397: 740b je 0x612a3a4
612a399: 420fb60c32 movzx ecx, byte ptr [rdx + r14]
612a39e: 42380c36 cmp byte ptr [rsi + r14], cl
612a3a2: 74ec je 0x612a390
612a3a4: 4d29f4 sub r12, r14
612a3a7: 41807d0500 cmp byte ptr [r13 + 5], 0
612a3ac: 4489f6 mov esi, r14d
612a3af: 0f8563feffff jne 0x612a218
612a3b5: 8b4508 mov eax, dword ptr [rbp + 8]
612a3b8: 4c8d542459 lea r10, [rsp + 0x59]
612a3bd: 4c89d7 mov rdi, r10
612a3c0: 4c89542428 mov qword ptr [rsp + 0x28], r10
612a3c5: 89442420 mov dword ptr [rsp + 0x20], eax
612a3c9: 498d4508 lea rax, [r13 + 8]
612a3cd: 4889442408 mov qword ptr [rsp + 8], rax
612a3d2: e839300900 call 0x61bd410
612a3d7: 4489e6 mov esi, r12d
612a3da: 4889c7 mov rdi, rax
612a3dd: e82e300900 call 0x61bd410
612a3e2: 8b742420 mov esi, dword ptr [rsp + 0x20]
612a3e6: 4889c7 mov rdi, rax
612a3e9: e822300900 call 0x61bd410
612a430: 488b442410 mov rax, qword ptr [rsp + 0x10]
612a435: 498b7530 mov rsi, qword ptr [r13 + 0x30]
612a439: 89442430 mov dword ptr [rsp + 0x30], eax
612a43d: 493b7538 cmp rsi, qword ptr [r13 + 0x38]
612a441: 0f8489000000 je 0x612a4d0
612a447: 8906 mov dword ptr [rsi], eax
612a449: 4883c604 add rsi, 4
612a44d: 49897530 mov qword ptr [r13 + 0x30], rsi
612a451: 4983454004 add qword ptr [r13 + 0x40], 4
612a456: 31f6 xor esi, esi
612a458: 4c8b6308 mov r12, qword ptr [rbx + 8]
612a45c: 4531f6 xor r14d, r14d
612a45f: 41c7454800000000 mov dword ptr [r13 + 0x48], 0
612a480: 488b0b mov rcx, qword ptr [rbx]
612a483: 498b5558 mov rdx, qword ptr [r13 + 0x58]
612a487: 498d7d50 lea rdi, [r13 + 0x50]
612a48b: 31f6 xor esi, esi
612a48d: 4c8b4308 mov r8, qword ptr [rbx + 8]
612a4a8: 488b442418 mov rax, qword ptr [rsp + 0x18]
612a4ad: 4d2b7d10 sub r15, qword ptr [r13 + 0x10]
612a4b1: 488b5008 mov rdx, qword ptr [rax + 8]
612a4b5: 488b30 mov rsi, qword ptr [rax]
6129c50: 8b04aa mov eax, dword ptr [rdx + rbp*4]
6129c53: 89442410 mov dword ptr [rsp + 0x10], eax
6129c57: 4c89e8 mov rax, r13
6129c5a: 482b4310 sub rax, qword ptr [rbx + 0x10]
6129c5e: 4883f803 cmp rax, 3
6129c62: 0f86ff000000 jbe 0x6129d67
6129c68: ba04000000 mov edx, 4
6129c6d: 488d742410 lea rsi, [rsp + 0x10]
6129c72: 4c89e7 mov rdi, r12
6129c75: 4883c501 add rbp, 1
6129c79: e8c2722c00 call 0x63f0f40
6129c7e: 488b5328 mov rdx, qword ptr [rbx + 0x28]
6129c82: 488b4330 mov rax, qword ptr [rbx + 0x30]
6129c86: 4829d0 sub rax, rdx
6129c89: 48c1f802 sar rax, 2
6129c8d: 4839c5 cmp rbp, rax
6129c90: 72be jb 0x6129c50
6129c92: 31ff xor edi, edi
6129c94: 80bb8000000000 cmp byte ptr [rbx + 0x80], 0
6129c9b: 7563 jne 0x6129d00
6129c9d: 89c6 mov esi, eax
6129c9f: e8ec310000 call 0x612ce90
6129ca4: 89442414 mov dword ptr [rsp + 0x14], eax
6129cc0: ba04000000 mov edx, 4
6129cc5: 488d742414 lea rsi, [rsp + 0x14]
6129cca: 4c89e7 mov rdi, r12
6129ccd: e86e722c00 call 0x63f0f40
6129cd2: c6434c01 mov byte ptr [rbx + 0x4c], 1
6129cd6: 488b5310 mov rdx, qword ptr [rbx + 0x10]
6129cda: 488b4308 mov rax, qword ptr [rbx + 8]
612ce90: f30f1efa endbr64
612ce94: 89f2 mov edx, esi
612ce96: 89f0 mov eax, esi
612ce98: 81ca00000080 or edx, 0x80000000
612ce9e: 4080ff01 cmp dil, 1
612cea2: 0f44c2 cmove eax, edx
612cea5: c3 ret
61bd417: 83fe7f cmp esi, 0x7f
61bd41a: 7714 ja 0x61bd430
61bd41c: 408837 mov byte ptr [rdi], sil
61bd41f: 488d5701 lea rdx, [rdi + 1]
61bd435: 4183c880 or r8d, 0xffffff80
61bd439: c1e907 shr ecx, 7
61bd43c: 81feff3f0000 cmp esi, 0x3fff
61bd45a: 83c980 or ecx, 0xffffff80
61bd45d: c1ef0e shr edi, 0xe
61bd460: 81feffff1f00 cmp esi, 0x1fffff
61bd466: 7648 jbe 0x61bd4b0
61bd468: 4189f9 mov r9d, edi
61bd46b: 89f7 mov edi, esi
61bd46d: 4183c980 or r9d, 0xffffff80
61bd471: c1ef15 shr edi, 0x15
61bd474: 81feffffff0f cmp esi, 0xfffffff
61bd4c8: 83cf80 or edi, 0xffffff80
61bd4cb: c1ee1c shr esi, 0x1c
61bd4ce: 448800 mov byte ptr [rax], r8b
61bd4d1: 488d5005 lea rdx, [rax + 5]
61bd4d5: 884801 mov byte ptr [rax + 1], cl
61bd4d8: 44884802 mov byte ptr [rax + 2], r9b
61bd4dc: 40887803 mov byte ptr [rax + 3], dil
61bd4e0: 40887004 mov byte ptr [rax + 4], sil
