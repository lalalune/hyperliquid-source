581d360: 4157                   push r15
581d362: 4156                   push r14
581d364: 4155                   push r13
581d366: 4154                   push r12
581d368: 53                     push rbx
581d369: 4881ec10010000         sub rsp, 0x110
581d370: 4989d6                 mov r14, rdx
581d373: 4989f7                 mov r15, rsi
581d376: 4889fb                 mov rbx, rdi
581d379: 49bc0000000000000080   movabs r12, 0x8000000000000000
581d383: 488b06                 mov rax, qword ptr [rsi]
581d386: 4a8d0c20               lea rcx, [rax + r12]
581d38a: 48ffc1                 inc rcx
581d38d: 48c1f83f               sar rax, 0x3f
581d391: 4821c8                 and rax, rcx
581d394: 488d0d418711fb         lea rcx, [rip - 0x4ee78bf]
581d39b: 48630481               movsxd rax, dword ptr [rcx + rax*4]
581d39f: 4801c8                 add rax, rcx
581d3a2: ffe0                   jmp rax
581d3a4: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581d3a8: 49397610               cmp qword ptr [r14 + 0x10], rsi
581d3ac: 0f845e070000           je 0x581db10
581d3b2: 498b4618               mov rax, qword ptr [r14 + 0x18]
581d3b6: c6043000               mov byte ptr [rax + rsi], 0
581d3ba: 48ffc6                 inc rsi
581d3bd: 49897620               mov qword ptr [r14 + 0x20], rsi
581d3c1: 498d8770010000         lea rax, [r15 + 0x170]
581d3c8: 410f108730010000       movups xmm0, xmmword ptr [r15 + 0x130]
581d3d0: 410f108f40010000       movups xmm1, xmmword ptr [r15 + 0x140]
581d3d8: 0f294c2410             movaps xmmword ptr [rsp + 0x10], xmm1
581d3dd: 0f290424               movaps xmmword ptr [rsp], xmm0
581d3e1: 410f108750010000       movups xmm0, xmmword ptr [r15 + 0x150]
581d3e9: 410f108f60010000       movups xmm1, xmmword ptr [r15 + 0x160]
581d3f1: 0f29442420             movaps xmmword ptr [rsp + 0x20], xmm0
581d3f6: 0f294c2430             movaps xmmword ptr [rsp + 0x30], xmm1
581d3fb: 4889442440             mov qword ptr [rsp + 0x40], rax
581d400: 488d7c2450             lea rdi, [rsp + 0x50]
581d405: 4889e6                 mov rsi, rsp
581d408: 4c89f2                 mov rdx, r14
581d40b: e8c0ad1400             call 0x59681d0
581d410: 488b442450             mov rax, qword ptr [rsp + 0x50]
581d415: 4883f808               cmp rax, 8
581d419: 0f8520050000           jne 0x581d93f
581d41f: 4889e7                 mov rdi, rsp
581d422: 4c89fe                 mov rsi, r15
581d425: 4c89f2                 mov rdx, r14
581d428: e8339c1400             call 0x5967060
581d42d: 488b0424               mov rax, qword ptr [rsp]
581d431: 4883f808               cmp rax, 8
581d435: 0f8400060000           je 0x581da3b
581d43b: 488b4c2418             mov rcx, qword ptr [rsp + 0x18]
581d440: 48898c2480000000       mov qword ptr [rsp + 0x80], rcx
581d448: 0f10442408             movups xmm0, xmmword ptr [rsp + 8]
581d44d: e9ff040000             jmp 0x581d951
581d452: 498d7610               lea rsi, [r14 + 0x10]
581d456: 498b4620               mov rax, qword ptr [r14 + 0x20]
581d45a: 49394610               cmp qword ptr [r14 + 0x10], rax
581d45e: 0f841d060000           je 0x581da81
581d464: 498b4e18               mov rcx, qword ptr [r14 + 0x18]
581d468: c6040104               mov byte ptr [rcx + rax], 4
581d46c: 48ffc0                 inc rax
581d46f: 49894620               mov qword ptr [r14 + 0x20], rax
581d473: 498b9790000000         mov rdx, qword ptr [r15 + 0x90]
581d47a: 4889e7                 mov rdi, rsp
581d47d: e88e540000             call 0x5822910
581d482: 488b0424               mov rax, qword ptr [rsp]
581d486: 4883f808               cmp rax, 8
581d48a: 0f85b4050000           jne 0x581da44
581d490: 498d7708               lea rsi, [r15 + 8]
581d494: 4889e7                 mov rdi, rsp
581d497: 4c89f2                 mov rdx, r14
581d49a: e891951400             call 0x5966a30
581d49f: 488b0424               mov rax, qword ptr [rsp]
581d4a3: 4883f808               cmp rax, 8
581d4a7: 0f8597050000           jne 0x581da44
581d4ad: 4d396770               cmp qword ptr [r15 + 0x70], r12
581d4b1: 0f8568050000           jne 0x581da1f
581d4b7: 4983c778               add r15, 0x78
581d4bb: 4889e7                 mov rdi, rsp
581d4be: 4c89fe                 mov rsi, r15
581d4c1: 4c89f2                 mov rdx, r14
581d4c4: e817299eff             call 0x51ffde0
581d4c9: e963050000             jmp 0x581da31
581d4ce: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581d4d2: 49397610               cmp qword ptr [r14 + 0x10], rsi
581d4d6: 0f84cf050000           je 0x581daab
581d4dc: 498b4618               mov rax, qword ptr [r14 + 0x18]
581d4e0: c6043002               mov byte ptr [rax + rsi], 2
581d4e4: 48ffc6                 inc rsi
581d4e7: 49897620               mov qword ptr [r14 + 0x20], rsi
581d4eb: 498d87a8000000         lea rax, [r15 + 0xa8]
581d4f2: 410f104768             movups xmm0, xmmword ptr [r15 + 0x68]
581d4f7: 410f104f78             movups xmm1, xmmword ptr [r15 + 0x78]
581d4fc: 0f294c2410             movaps xmmword ptr [rsp + 0x10], xmm1
581d501: 0f290424               movaps xmmword ptr [rsp], xmm0
581d505: 410f108788000000       movups xmm0, xmmword ptr [r15 + 0x88]
581d50d: 410f108f98000000       movups xmm1, xmmword ptr [r15 + 0x98]
581d515: 0f29442420             movaps xmmword ptr [rsp + 0x20], xmm0
581d51a: 0f294c2430             movaps xmmword ptr [rsp + 0x30], xmm1
581d51f: 4889442440             mov qword ptr [rsp + 0x40], rax
581d524: 488d7c2450             lea rdi, [rsp + 0x50]
581d529: 4889e6                 mov rsi, rsp
581d52c: 4c89f2                 mov rdx, r14
581d52f: e89cac1400             call 0x59681d0
581d534: 488b442450             mov rax, qword ptr [rsp + 0x50]
581d539: 4883f808               cmp rax, 8
581d53d: 0f85af030000           jne 0x581d8f2
581d543: 498d7708               lea rsi, [r15 + 8]
581d547: 4889e7                 mov rdi, rsp
581d54a: 4c89f2                 mov rdx, r14
581d54d: e83e961400             call 0x5966b90
581d552: 488b0424               mov rax, qword ptr [rsp]
581d556: 4883f808               cmp rax, 8
581d55a: 0f8559040000           jne 0x581d9b9
581d560: 4981c7b0000000         add r15, 0xb0
581d567: e9c0020000             jmp 0x581d82c
581d56c: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581d570: 49397610               cmp qword ptr [r14 + 0x10], rsi
581d574: 0f8453050000           je 0x581dacd
581d57a: 498b4618               mov rax, qword ptr [r14 + 0x18]
581d57e: c6043003               mov byte ptr [rax + rsi], 3
581d582: 48ffc6                 inc rsi
581d585: 49897620               mov qword ptr [r14 + 0x20], rsi
581d589: 498d87e0000000         lea rax, [r15 + 0xe0]
581d590: 410f1087a0000000       movups xmm0, xmmword ptr [r15 + 0xa0]
581d598: 410f108fb0000000       movups xmm1, xmmword ptr [r15 + 0xb0]
581d5a0: 0f294c2410             movaps xmmword ptr [rsp + 0x10], xmm1
581d5a5: 0f290424               movaps xmmword ptr [rsp], xmm0
581d5a9: 410f1087c0000000       movups xmm0, xmmword ptr [r15 + 0xc0]
581d5b1: 410f108fd0000000       movups xmm1, xmmword ptr [r15 + 0xd0]
581d5b9: 0f29442420             movaps xmmword ptr [rsp + 0x20], xmm0
581d5be: 0f294c2430             movaps xmmword ptr [rsp + 0x30], xmm1
581d5c3: 4889442440             mov qword ptr [rsp + 0x40], rax
581d5c8: 488d7c2450             lea rdi, [rsp + 0x50]
581d5cd: 4889e6                 mov rsi, rsp
581d5d0: 4c89f2                 mov rdx, r14
581d5d3: e8f8ab1400             call 0x59681d0
581d5d8: 488b442450             mov rax, qword ptr [rsp + 0x50]
581d5dd: 4883f808               cmp rax, 8
581d5e1: 0f8522030000           jne 0x581d909
581d5e7: 4983c708               add r15, 8
581d5eb: 4889e7                 mov rdi, rsp
581d5ee: 4c89fe                 mov rsi, r15
581d5f1: 4c89f2                 mov rdx, r14
581d5f4: e8c7a01400             call 0x59676c0
581d5f9: 488b0424               mov rax, qword ptr [rsp]
581d5fd: 4883f808               cmp rax, 8
581d601: 0f8434040000           je 0x581da3b
581d607: 488b4c2418             mov rcx, qword ptr [rsp + 0x18]
581d60c: 48898c24c0000000       mov qword ptr [rsp + 0xc0], rcx
581d614: 0f10442408             movups xmm0, xmmword ptr [rsp + 8]
581d619: e9fd020000             jmp 0x581d91b
581d61e: 4d8d6610               lea r12, [r14 + 0x10]
581d622: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581d626: 49397610               cmp qword ptr [r14 + 0x10], rsi
581d62a: 0f84bf040000           je 0x581daef
581d630: 498b4618               mov rax, qword ptr [r14 + 0x18]
581d634: c6043007               mov byte ptr [rax + rsi], 7
581d638: 48ffc6                 inc rsi
581d63b: 49897620               mov qword ptr [r14 + 0x20], rsi
581d63f: 4d8b6f08               mov r13, qword ptr [r15 + 8]
581d643: 4d8b7d20               mov r15, qword ptr [r13 + 0x20]
581d647: 4889e7                 mov rdi, rsp
581d64a: 4c89e6                 mov rsi, r12
581d64d: 4c89fa                 mov rdx, r15
581d650: e8bb520000             call 0x5822910
581d655: 488b0424               mov rax, qword ptr [rsp]
581d659: 4883f808               cmp rax, 8
581d65d: 0f8575020000           jne 0x581d8d8
581d663: 498b7518               mov rsi, qword ptr [r13 + 0x18]
581d667: 498b4610               mov rax, qword ptr [r14 + 0x10]
581d66b: 4d8b6e20               mov r13, qword ptr [r14 + 0x20]
581d66f: 4c29e8                 sub rax, r13
581d672: 4939c7                 cmp r15, rax
581d675: 0f873e050000           ja 0x581dbb9
581d67b: 4d85ff                 test r15, r15
581d67e: 7410                   je 0x581d690
581d680: 498b7e18               mov rdi, qword ptr [r14 + 0x18]
581d684: 4c01ef                 add rdi, r13
581d687: 4c89fa                 mov rdx, r15
581d68a: ff15781ecc00           call qword ptr [rip + 0xcc1e78]
581d690: 4d01fd                 add r13, r15
581d693: 4d896e20               mov qword ptr [r14 + 0x20], r13
581d697: e99f030000             jmp 0x581da3b
581d69c: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581d6a0: 49397610               cmp qword ptr [r14 + 0x10], rsi
581d6a4: 0f8488040000           je 0x581db32
581d6aa: 498b4618               mov rax, qword ptr [r14 + 0x18]
581d6ae: c6043001               mov byte ptr [rax + rsi], 1
581d6b2: 48ffc6                 inc rsi
581d6b5: 49897620               mov qword ptr [r14 + 0x20], rsi
581d6b9: 4983c708               add r15, 8
581d6bd: 4889e7                 mov rdi, rsp
581d6c0: 4c89fe                 mov rsi, r15
581d6c3: 4c89f2                 mov rdx, r14
581d6c6: e8258f79ff             call 0x4fb65f0
581d6cb: 833c2408               cmp dword ptr [rsp], 8
581d6cf: 0f8466030000           je 0x581da3b
581d6d5: 0f100424               movups xmm0, xmmword ptr [rsp]
581d6d9: 0f104c2410             movups xmm1, xmmword ptr [rsp + 0x10]
581d6de: 0f114b10               movups xmmword ptr [rbx + 0x10], xmm1
581d6e2: 0f1103                 movups xmmword ptr [rbx], xmm0
581d6e5: e983030000             jmp 0x581da6d
581d6ea: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581d6ee: 49397610               cmp qword ptr [r14 + 0x10], rsi
581d6f2: 0f845c040000           je 0x581db54
581d6f8: 498b4618               mov rax, qword ptr [r14 + 0x18]
581d6fc: c6043005               mov byte ptr [rax + rsi], 5
581d700: 48ffc6                 inc rsi
581d703: 49897620               mov qword ptr [r14 + 0x20], rsi
581d707: 498d87f0000000         lea rax, [r15 + 0xf0]
581d70e: 410f1087b0000000       movups xmm0, xmmword ptr [r15 + 0xb0]
581d716: 410f108fc0000000       movups xmm1, xmmword ptr [r15 + 0xc0]
581d71e: 0f294c2410             movaps xmmword ptr [rsp + 0x10], xmm1
581d723: 0f290424               movaps xmmword ptr [rsp], xmm0
581d727: 410f1087d0000000       movups xmm0, xmmword ptr [r15 + 0xd0]
581d72f: 410f108fe0000000       movups xmm1, xmmword ptr [r15 + 0xe0]
581d737: 0f29442420             movaps xmmword ptr [rsp + 0x20], xmm0
581d73c: 0f294c2430             movaps xmmword ptr [rsp + 0x30], xmm1
581d741: 4889442440             mov qword ptr [rsp + 0x40], rax
581d746: 488d7c2450             lea rdi, [rsp + 0x50]
581d74b: 4889e6                 mov rsi, rsp
581d74e: 4c89f2                 mov rdx, r14
581d751: e87aaa1400             call 0x59681d0
581d756: 488b442450             mov rax, qword ptr [rsp + 0x50]
581d75b: 4883f808               cmp rax, 8
581d75f: 0f850a020000           jne 0x581d96f
581d765: 4983c708               add r15, 8
581d769: 4889e7                 mov rdi, rsp
581d76c: 4c89fe                 mov rsi, r15
581d76f: 4c89f2                 mov rdx, r14
581d772: e8698a3300             call 0x5b561e0
581d777: 488b0424               mov rax, qword ptr [rsp]
581d77b: 4883f808               cmp rax, 8
581d77f: 0f84b6020000           je 0x581da3b
581d785: 488b4c2418             mov rcx, qword ptr [rsp + 0x18]
581d78a: 48898c24e0000000       mov qword ptr [rsp + 0xe0], rcx
581d792: 0f10442408             movups xmm0, xmmword ptr [rsp + 8]
581d797: e9e5010000             jmp 0x581d981
581d79c: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581d7a0: 49397610               cmp qword ptr [r14 + 0x10], rsi
581d7a4: 0f84cc030000           je 0x581db76
581d7aa: 498b4618               mov rax, qword ptr [r14 + 0x18]
581d7ae: c6043006               mov byte ptr [rax + rsi], 6
581d7b2: 48ffc6                 inc rsi
581d7b5: 49897620               mov qword ptr [r14 + 0x20], rsi
581d7b9: 498d4748               lea rax, [r15 + 0x48]
581d7bd: 410f104728             movups xmm0, xmmword ptr [r15 + 0x28]
581d7c2: 410f104f38             movups xmm1, xmmword ptr [r15 + 0x38]
581d7c7: 0f294c2430             movaps xmmword ptr [rsp + 0x30], xmm1
581d7cc: 0f29442420             movaps xmmword ptr [rsp + 0x20], xmm0
581d7d1: 410f104708             movups xmm0, xmmword ptr [r15 + 8]
581d7d6: 410f104f18             movups xmm1, xmmword ptr [r15 + 0x18]
581d7db: 0f290424               movaps xmmword ptr [rsp], xmm0
581d7df: 0f294c2410             movaps xmmword ptr [rsp + 0x10], xmm1
581d7e4: 4889442440             mov qword ptr [rsp + 0x40], rax
581d7e9: 488d7c2450             lea rdi, [rsp + 0x50]
581d7ee: 4889e6                 mov rsi, rsp
581d7f1: 4c89f2                 mov rdx, r14
581d7f4: e8d7a91400             call 0x59681d0
581d7f9: 488b442450             mov rax, qword ptr [rsp + 0x50]
581d7fe: 4883f808               cmp rax, 8
581d802: 0f859d010000           jne 0x581d9a5
581d808: 498d7750               lea rsi, [r15 + 0x50]
581d80c: 4889e7                 mov rdi, rsp
581d80f: 4c89f2                 mov rdx, r14
581d812: e849db3300             call 0x5b5b360
581d817: 488b0424               mov rax, qword ptr [rsp]
581d81b: 4883f808               cmp rax, 8
581d81f: 0f85c7010000           jne 0x581d9ec
581d825: 4981c788000000         add r15, 0x88
581d82c: 498b4610               mov rax, qword ptr [r14 + 0x10]
581d830: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581d834: 4829f0                 sub rax, rsi
581d837: 4883f813               cmp rax, 0x13
581d83b: 0f86c1030000           jbe 0x581dc02
581d841: 498b4618               mov rax, qword ptr [r14 + 0x18]
581d845: 418b4f10               mov ecx, dword ptr [r15 + 0x10]
581d849: 894c3010               mov dword ptr [rax + rsi + 0x10], ecx
581d84d: 410f1007               movups xmm0, xmmword ptr [r15]
581d851: 0f110430               movups xmmword ptr [rax + rsi], xmm0
581d855: 4883c614               add rsi, 0x14
581d859: 49897620               mov qword ptr [r14 + 0x20], rsi
581d85d: e9d9010000             jmp 0x581da3b
581d862: 4d8d6610               lea r12, [r14 + 0x10]
581d866: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581d86a: 49397610               cmp qword ptr [r14 + 0x10], rsi
581d86e: 0f8424030000           je 0x581db98
581d874: 498b4618               mov rax, qword ptr [r14 + 0x18]
581d878: c6043008               mov byte ptr [rax + rsi], 8
581d87c: 48ffc6                 inc rsi
581d87f: 49897620               mov qword ptr [r14 + 0x20], rsi
581d883: 498b5728               mov rdx, qword ptr [r15 + 0x28]
581d887: 4889e7                 mov rdi, rsp
581d88a: 4c89e6                 mov rsi, r12
581d88d: e87e500000             call 0x5822910
581d892: 488b0424               mov rax, qword ptr [rsp]
581d896: 4883f808               cmp rax, 8
581d89a: 753c                   jne 0x581d8d8
581d89c: 4983c708               add r15, 8
581d8a0: 498b4610               mov rax, qword ptr [r14 + 0x10]
581d8a4: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581d8a8: 4829f0                 sub rax, rsi
581d8ab: 4883f81f               cmp rax, 0x1f
581d8af: 0f862c030000           jbe 0x581dbe1
581d8b5: 498b4618               mov rax, qword ptr [r14 + 0x18]
581d8b9: 410f1007               movups xmm0, xmmword ptr [r15]
581d8bd: 410f104f10             movups xmm1, xmmword ptr [r15 + 0x10]
581d8c2: 0f114c3010             movups xmmword ptr [rax + rsi + 0x10], xmm1
581d8c7: 0f110430               movups xmmword ptr [rax + rsi], xmm0
581d8cb: 4883c620               add rsi, 0x20
581d8cf: 49897620               mov qword ptr [r14 + 0x20], rsi
581d8d3: e963010000             jmp 0x581da3b
581d8d8: 488b4c2418             mov rcx, qword ptr [rsp + 0x18]
581d8dd: 48894b18               mov qword ptr [rbx + 0x18], rcx
581d8e1: 0f10442408             movups xmm0, xmmword ptr [rsp + 8]
581d8e6: 0f114308               movups xmmword ptr [rbx + 8], xmm0
581d8ea: 488903                 mov qword ptr [rbx], rax
581d8ed: e97b010000             jmp 0x581da6d
581d8f2: 488b4c2468             mov rcx, qword ptr [rsp + 0x68]
581d8f7: 48898c24a0000000       mov qword ptr [rsp + 0xa0], rcx
581d8ff: 0f10442458             movups xmm0, xmmword ptr [rsp + 0x58]
581d904: e9c2000000             jmp 0x581d9cb
581d909: 488b4c2468             mov rcx, qword ptr [rsp + 0x68]
581d90e: 48898c24c0000000       mov qword ptr [rsp + 0xc0], rcx
581d916: 0f10442458             movups xmm0, xmmword ptr [rsp + 0x58]
581d91b: 0f298424b0000000       movaps xmmword ptr [rsp + 0xb0], xmm0
581d923: 488903                 mov qword ptr [rbx], rax
581d926: 0f288424b0000000       movaps xmm0, xmmword ptr [rsp + 0xb0]
581d92e: 0f114308               movups xmmword ptr [rbx + 8], xmm0
581d932: 488b8424c0000000       mov rax, qword ptr [rsp + 0xc0]
581d93a: e92a010000             jmp 0x581da69
581d93f: 488b4c2468             mov rcx, qword ptr [rsp + 0x68]
581d944: 48898c2480000000       mov qword ptr [rsp + 0x80], rcx
581d94c: 0f10442458             movups xmm0, xmmword ptr [rsp + 0x58]
581d951: 0f29442470             movaps xmmword ptr [rsp + 0x70], xmm0
581d956: 488903                 mov qword ptr [rbx], rax
581d959: 0f28442470             movaps xmm0, xmmword ptr [rsp + 0x70]
581d95e: 0f114308               movups xmmword ptr [rbx + 8], xmm0
581d962: 488b842480000000       mov rax, qword ptr [rsp + 0x80]
581d96a: e9fa000000             jmp 0x581da69
581d96f: 488b4c2468             mov rcx, qword ptr [rsp + 0x68]
581d974: 48898c24e0000000       mov qword ptr [rsp + 0xe0], rcx
581d97c: 0f10442458             movups xmm0, xmmword ptr [rsp + 0x58]
581d981: 0f298424d0000000       movaps xmmword ptr [rsp + 0xd0], xmm0
581d989: 488903                 mov qword ptr [rbx], rax
581d98c: 0f288424d0000000       movaps xmm0, xmmword ptr [rsp + 0xd0]
581d994: 0f114308               movups xmmword ptr [rbx + 8], xmm0
581d998: 488b8424e0000000       mov rax, qword ptr [rsp + 0xe0]
581d9a0: e9c4000000             jmp 0x581da69
581d9a5: 488b4c2468             mov rcx, qword ptr [rsp + 0x68]
581d9aa: 48898c2400010000       mov qword ptr [rsp + 0x100], rcx
581d9b2: 0f10442458             movups xmm0, xmmword ptr [rsp + 0x58]
581d9b7: eb45                   jmp 0x581d9fe
581d9b9: 488b4c2418             mov rcx, qword ptr [rsp + 0x18]
581d9be: 48898c24a0000000       mov qword ptr [rsp + 0xa0], rcx
581d9c6: 0f10442408             movups xmm0, xmmword ptr [rsp + 8]
581d9cb: 0f29842490000000       movaps xmmword ptr [rsp + 0x90], xmm0
581d9d3: 488903                 mov qword ptr [rbx], rax
581d9d6: 0f28842490000000       movaps xmm0, xmmword ptr [rsp + 0x90]
581d9de: 0f114308               movups xmmword ptr [rbx + 8], xmm0
581d9e2: 488b8424a0000000       mov rax, qword ptr [rsp + 0xa0]
581d9ea: eb7d                   jmp 0x581da69
581d9ec: 488b4c2418             mov rcx, qword ptr [rsp + 0x18]
581d9f1: 48898c2400010000       mov qword ptr [rsp + 0x100], rcx
581d9f9: 0f10442408             movups xmm0, xmmword ptr [rsp + 8]
581d9fe: 0f298424f0000000       movaps xmmword ptr [rsp + 0xf0], xmm0
581da06: 488903                 mov qword ptr [rbx], rax
581da09: 0f288424f0000000       movaps xmm0, xmmword ptr [rsp + 0xf0]
581da11: 0f114308               movups xmmword ptr [rbx + 8], xmm0
581da15: 488b842400010000       mov rax, qword ptr [rsp + 0x100]
581da1d: eb4a                   jmp 0x581da69
581da1f: 4983c770               add r15, 0x70
581da23: 4889e7                 mov rdi, rsp
581da26: 4c89fe                 mov rsi, r15
581da29: 4c89f2                 mov rdx, r14
581da2c: e88f890000             call 0x58263c0
581da31: 488b0424               mov rax, qword ptr [rsp]
581da35: 4883f808               cmp rax, 8
581da39: 7509                   jne 0x581da44
581da3b: 48c70308000000         mov qword ptr [rbx], 8
581da42: eb29                   jmp 0x581da6d
581da44: 488b4c2418             mov rcx, qword ptr [rsp + 0x18]
581da49: 48894c2460             mov qword ptr [rsp + 0x60], rcx
581da4e: 0f10442408             movups xmm0, xmmword ptr [rsp + 8]
581da53: 0f29442450             movaps xmmword ptr [rsp + 0x50], xmm0
581da58: 488903                 mov qword ptr [rbx], rax
581da5b: 0f28442450             movaps xmm0, xmmword ptr [rsp + 0x50]
581da60: 0f114308               movups xmmword ptr [rbx + 8], xmm0
581da64: 488b442460             mov rax, qword ptr [rsp + 0x60]
581da69: 48894318               mov qword ptr [rbx + 0x18], rax
581da6d: 4889d8                 mov rax, rbx
581da70: 4881c410010000         add rsp, 0x110
581da77: 5b                     pop rbx
581da78: 415c                   pop r12
581da7a: 415d                   pop r13
581da7c: 415e                   pop r14
581da7e: 415f                   pop r15
581da80: c3                     ret
581da81: ba01000000             mov edx, 1
581da86: b901000000             mov ecx, 1
581da8b: 41b801000000           mov r8d, 1
581da91: 4889f7                 mov rdi, rsi
581da94: 4989f5                 mov r13, rsi
581da97: 4889c6                 mov rsi, rax
581da9a: e8715f1400             call 0x5963a10
581da9f: 4c89ee                 mov rsi, r13
581daa2: 498b4620               mov rax, qword ptr [r14 + 0x20]
581daa6: e9b9f9ffff             jmp 0x581d464
581daab: 498d7e10               lea rdi, [r14 + 0x10]
581daaf: ba01000000             mov edx, 1
581dab4: b901000000             mov ecx, 1
581dab9: 41b801000000           mov r8d, 1
581dabf: e84c5f1400             call 0x5963a10
581dac4: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581dac8: e90ffaffff             jmp 0x581d4dc
581dacd: 498d7e10               lea rdi, [r14 + 0x10]
581dad1: ba01000000             mov edx, 1
581dad6: b901000000             mov ecx, 1
581dadb: 41b801000000           mov r8d, 1
581dae1: e82a5f1400             call 0x5963a10
581dae6: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581daea: e98bfaffff             jmp 0x581d57a
581daef: ba01000000             mov edx, 1
581daf4: b901000000             mov ecx, 1
581daf9: 41b801000000           mov r8d, 1
581daff: 4c89e7                 mov rdi, r12
581db02: e8095f1400             call 0x5963a10
581db07: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581db0b: e920fbffff             jmp 0x581d630
581db10: 498d7e10               lea rdi, [r14 + 0x10]
581db14: ba01000000             mov edx, 1
581db19: b901000000             mov ecx, 1
581db1e: 41b801000000           mov r8d, 1
581db24: e8e75e1400             call 0x5963a10
581db29: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581db2d: e980f8ffff             jmp 0x581d3b2
581db32: 498d7e10               lea rdi, [r14 + 0x10]
581db36: ba01000000             mov edx, 1
581db3b: b901000000             mov ecx, 1
581db40: 41b801000000           mov r8d, 1
581db46: e8c55e1400             call 0x5963a10
581db4b: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581db4f: e956fbffff             jmp 0x581d6aa
581db54: 498d7e10               lea rdi, [r14 + 0x10]
581db58: ba01000000             mov edx, 1
581db5d: b901000000             mov ecx, 1
581db62: 41b801000000           mov r8d, 1
581db68: e8a35e1400             call 0x5963a10
581db6d: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581db71: e982fbffff             jmp 0x581d6f8
581db76: 498d7e10               lea rdi, [r14 + 0x10]
581db7a: ba01000000             mov edx, 1
581db7f: b901000000             mov ecx, 1
581db84: 41b801000000           mov r8d, 1
581db8a: e8815e1400             call 0x5963a10
581db8f: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581db93: e912fcffff             jmp 0x581d7aa
581db98: ba01000000             mov edx, 1
581db9d: b901000000             mov ecx, 1
581dba2: 41b801000000           mov r8d, 1
581dba8: 4c89e7                 mov rdi, r12
581dbab: e8605e1400             call 0x5963a10
581dbb0: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581dbb4: e9bbfcffff             jmp 0x581d874
581dbb9: b901000000             mov ecx, 1
581dbbe: 41b801000000           mov r8d, 1
581dbc4: 4c89e7                 mov rdi, r12
581dbc7: 4989f4                 mov r12, rsi
581dbca: 4c89ee                 mov rsi, r13
581dbcd: 4c89fa                 mov rdx, r15
581dbd0: e83b5e1400             call 0x5963a10
581dbd5: 4c89e6                 mov rsi, r12
581dbd8: 4d8b6e20               mov r13, qword ptr [r14 + 0x20]
581dbdc: e99ffaffff             jmp 0x581d680
581dbe1: ba20000000             mov edx, 0x20
581dbe6: b901000000             mov ecx, 1
581dbeb: 41b801000000           mov r8d, 1
581dbf1: 4c89e7                 mov rdi, r12
581dbf4: e8175e1400             call 0x5963a10
581dbf9: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581dbfd: e9b3fcffff             jmp 0x581d8b5
581dc02: 498d7e10               lea rdi, [r14 + 0x10]
581dc06: ba14000000             mov edx, 0x14
581dc0b: b901000000             mov ecx, 1
581dc10: 41b801000000           mov r8d, 1
581dc16: e8f55d1400             call 0x5963a10
581dc1b: 498b7620               mov rsi, qword ptr [r14 + 0x20]
581dc1f: e91dfcffff             jmp 0x581d841
