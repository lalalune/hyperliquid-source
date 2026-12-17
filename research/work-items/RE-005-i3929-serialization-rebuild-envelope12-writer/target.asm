542cc40: 4157                   push r15
542cc42: 4156                   push r14
542cc44: 4155                   push r13
542cc46: 4154                   push r12
542cc48: 53                     push rbx
542cc49: 4883ec40               sub rsp, 0x40
542cc4d: 4989d6                 mov r14, rdx
542cc50: 4889fb                 mov rbx, rdi
542cc53: 4c8b3e                 mov r15, qword ptr [rsi]
542cc56: 498b07                 mov rax, qword ptr [r15]
542cc59: 488d0dc0744ffb         lea rcx, [rip - 0x4b08b40]
542cc60: 48630481               movsxd rax, dword ptr [rcx + rax*4]
542cc64: 4801c8                 add rax, rcx
542cc67: ffe0                   jmp rax
542cc69: 488d35fcd102fb         lea rsi, [rip - 0x4fd2e04]
542cc70: 4889e7                 mov rdi, rsp
542cc73: 4c89f2                 mov rdx, r14
542cc76: e8b5523f00             call 0x5821f30
542cc7b: 833c2408               cmp dword ptr [rsp], 8
542cc7f: 0f8589020000           jne 0x542cf0e
542cc85: 498b7708               mov rsi, qword ptr [r15 + 8]
542cc89: 4889e7                 mov rdi, rsp
542cc8c: 4c89f2                 mov rdx, r14
542cc8f: e8cc243f00             call 0x581f160
542cc94: 833c2408               cmp dword ptr [rsp], 8
542cc98: 0f8570020000           jne 0x542cf0e
542cc9e: e995020000             jmp 0x542cf38
542cca3: 488d353ad402fb         lea rsi, [rip - 0x4fd2bc6]
542ccaa: 4889e7                 mov rdi, rsp
542ccad: 4c89f2                 mov rdx, r14
542ccb0: e87b523f00             call 0x5821f30
542ccb5: 833c2408               cmp dword ptr [rsp], 8
542ccb9: 0f854f020000           jne 0x542cf0e
542ccbf: f2410f104708           movsd xmm0, qword ptr [r15 + 8]
542ccc5: 498b4610               mov rax, qword ptr [r14 + 0x10]
542ccc9: 498b7620               mov rsi, qword ptr [r14 + 0x20]
542cccd: 4829f0                 sub rax, rsi
542ccd0: 4883f807               cmp rax, 7
542ccd4: 0f868d020000           jbe 0x542cf67
542ccda: 498b4618               mov rax, qword ptr [r14 + 0x18]
542ccde: f20f110430             movsd qword ptr [rax + rsi], xmm0
542cce3: 4883c608               add rsi, 8
542cce7: 49897620               mov qword ptr [r14 + 0x20], rsi
542cceb: e948020000             jmp 0x542cf38
542ccf0: 488d3579d102fb         lea rsi, [rip - 0x4fd2e87]
542ccf7: 4889e7                 mov rdi, rsp
542ccfa: 4c89f2                 mov rdx, r14
542ccfd: e82e523f00             call 0x5821f30
542cd02: 833c2408               cmp dword ptr [rsp], 8
542cd06: 0f8502020000           jne 0x542cf0e
542cd0c: 498b7708               mov rsi, qword ptr [r15 + 8]
542cd10: 4889e7                 mov rdi, rsp
542cd13: 4c89f2                 mov rdx, r14
542cd16: e8c5d29dff             call 0x4e09fe0
542cd1b: 833c2408               cmp dword ptr [rsp], 8
542cd1f: 0f85e9010000           jne 0x542cf0e
542cd25: e90e020000             jmp 0x542cf38
542cd2a: 488d3513d102fb         lea rsi, [rip - 0x4fd2eed]
542cd31: e99c010000             jmp 0x542ced2
542cd36: 488d357fd202fb         lea rsi, [rip - 0x4fd2d81]
542cd3d: 4889e7                 mov rdi, rsp
542cd40: 4c89f2                 mov rdx, r14
542cd43: e8e8513f00             call 0x5821f30
542cd48: 833c2408               cmp dword ptr [rsp], 8
542cd4c: 0f85bc010000           jne 0x542cf0e
542cd52: 498d7610               lea rsi, [r14 + 0x10]
542cd56: 498b5728               mov rdx, qword ptr [r15 + 0x28]
542cd5a: 4889e7                 mov rdi, rsp
542cd5d: e8ae5b3f00             call 0x5822910
542cd62: 488b0424               mov rax, qword ptr [rsp]
542cd66: 4883f808               cmp rax, 8
542cd6a: 0f8591000000           jne 0x542ce01
542cd70: 498d7708               lea rsi, [r15 + 8]
542cd74: 4889e7                 mov rdi, rsp
542cd77: 4c89f2                 mov rdx, r14
542cd7a: e8e1543f00             call 0x5822260
542cd7f: 488b0424               mov rax, qword ptr [rsp]
542cd83: 4883f808               cmp rax, 8
542cd87: 7578                   jne 0x542ce01
542cd89: 498b7730               mov rsi, qword ptr [r15 + 0x30]
542cd8d: 498b5738               mov rdx, qword ptr [r15 + 0x38]
542cd91: 4889e7                 mov rdi, rsp
542cd94: 4c89f1                 mov rcx, r14
542cd97: e81492b8ff             call 0x4fb5fb0
542cd9c: 833c2408               cmp dword ptr [rsp], 8
542cda0: 0f8568010000           jne 0x542cf0e
542cda6: e98d010000             jmp 0x542cf38
542cdab: 488d3512d202fb         lea rsi, [rip - 0x4fd2dee]
542cdb2: 4889e7                 mov rdi, rsp
542cdb5: 4c89f2                 mov rdx, r14
542cdb8: e873513f00             call 0x5821f30
542cdbd: 833c2408               cmp dword ptr [rsp], 8
542cdc1: 0f8547010000           jne 0x542cf0e
542cdc7: 498d7610               lea rsi, [r14 + 0x10]
542cdcb: 498b5728               mov rdx, qword ptr [r15 + 0x28]
542cdcf: 4889e7                 mov rdi, rsp
542cdd2: e8395b3f00             call 0x5822910
542cdd7: 488b0424               mov rax, qword ptr [rsp]
542cddb: 4883f808               cmp rax, 8
542cddf: 7520                   jne 0x542ce01
542cde1: 4983c708               add r15, 8
542cde5: 4889e7                 mov rdi, rsp
542cde8: 4c89fe                 mov rsi, r15
542cdeb: 4c89f2                 mov rdx, r14
542cdee: e86d543f00             call 0x5822260
542cdf3: 488b0424               mov rax, qword ptr [rsp]
542cdf7: 4883f808               cmp rax, 8
542cdfb: 0f8437010000           je 0x542cf38
542ce01: 488b4c2418             mov rcx, qword ptr [rsp + 0x18]
542ce06: 48894c2430             mov qword ptr [rsp + 0x30], rcx
542ce0b: 0f10442408             movups xmm0, xmmword ptr [rsp + 8]
542ce10: 0f29442420             movaps xmmword ptr [rsp + 0x20], xmm0
542ce15: 488903                 mov qword ptr [rbx], rax
542ce18: 0f28442420             movaps xmm0, xmmword ptr [rsp + 0x20]
542ce1d: 0f114308               movups xmmword ptr [rbx + 8], xmm0
542ce21: 488b442430             mov rax, qword ptr [rsp + 0x30]
542ce26: 48894318               mov qword ptr [rbx + 0x18], rax
542ce2a: e910010000             jmp 0x542cf3f
542ce2f: 488d353ed002fb         lea rsi, [rip - 0x4fd2fc2]
542ce36: e9ec000000             jmp 0x542cf27
542ce3b: 488d351ad202fb         lea rsi, [rip - 0x4fd2de6]
542ce42: 4889e7                 mov rdi, rsp
542ce45: 4c89f2                 mov rdx, r14
542ce48: e8e3503f00             call 0x5821f30
542ce4d: 833c2408               cmp dword ptr [rsp], 8
542ce51: 0f85b7000000           jne 0x542cf0e
542ce57: 498b4708               mov rax, qword ptr [r15 + 8]
542ce5b: 4c8b28                 mov r13, qword ptr [rax]
542ce5e: 4d8b7d20               mov r15, qword ptr [r13 + 0x20]
542ce62: 4d8d6610               lea r12, [r14 + 0x10]
542ce66: 4889e7                 mov rdi, rsp
542ce69: 4c89e6                 mov rsi, r12
542ce6c: 4c89fa                 mov rdx, r15
542ce6f: e89c5a3f00             call 0x5822910
542ce74: 488b0424               mov rax, qword ptr [rsp]
542ce78: 4883f808               cmp rax, 8
542ce7c: 0f85ce000000           jne 0x542cf50
542ce82: 498b7518               mov rsi, qword ptr [r13 + 0x18]
542ce86: 498b4610               mov rax, qword ptr [r14 + 0x10]
542ce8a: 498b7e20               mov rdi, qword ptr [r14 + 0x20]
542ce8e: 4829f8                 sub rax, rdi
542ce91: 4939c7                 cmp r15, rax
542ce94: 0f87fb000000           ja 0x542cf95
542ce9a: 4d85ff                 test r15, r15
542ce9d: 7411                   je 0x542ceb0
542ce9f: 49037e18               add rdi, qword ptr [r14 + 0x18]
542cea3: 4c89fa                 mov rdx, r15
542cea6: ff155c260b01           call qword ptr [rip + 0x10b265c]
542ceac: 498b7e20               mov rdi, qword ptr [r14 + 0x20]
542ceb0: 4c01ff                 add rdi, r15
542ceb3: 49897e20               mov qword ptr [r14 + 0x20], rdi
542ceb7: eb7f                   jmp 0x542cf38
542ceb9: 488d359ccf02fb         lea rsi, [rip - 0x4fd3064]
542cec0: eb65                   jmp 0x542cf27
542cec2: 488d353fd102fb         lea rsi, [rip - 0x4fd2ec1]
542cec9: eb5c                   jmp 0x542cf27
542cecb: 488d354ed202fb         lea rsi, [rip - 0x4fd2db2]
542ced2: 4889e7                 mov rdi, rsp
542ced5: 4c89f2                 mov rdx, r14
542ced8: e853503f00             call 0x5821f30
542cedd: 833c2408               cmp dword ptr [rsp], 8
542cee1: 752b                   jne 0x542cf0e
542cee3: 498d7610               lea rsi, [r14 + 0x10]
542cee7: 498b5708               mov rdx, qword ptr [r15 + 8]
542ceeb: 4889e7                 mov rdi, rsp
542ceee: e81d5a3f00             call 0x5822910
542cef3: 833c2408               cmp dword ptr [rsp], 8
542cef7: 7515                   jne 0x542cf0e
542cef9: 498b7710               mov rsi, qword ptr [r15 + 0x10]
542cefd: 4889e7                 mov rdi, rsp
542cf00: 4c89f2                 mov rdx, r14
542cf03: e858533f00             call 0x5822260
542cf08: 833c2408               cmp dword ptr [rsp], 8
542cf0c: 742a                   je 0x542cf38
542cf0e: 0f100424               movups xmm0, xmmword ptr [rsp]
542cf12: 0f104c2410             movups xmm1, xmmword ptr [rsp + 0x10]
542cf17: 0f114b10               movups xmmword ptr [rbx + 0x10], xmm1
542cf1b: 0f1103                 movups xmmword ptr [rbx], xmm0
542cf1e: eb1f                   jmp 0x542cf3f
542cf20: 488d35a1d102fb         lea rsi, [rip - 0x4fd2e5f]
542cf27: 4889e7                 mov rdi, rsp
542cf2a: 4c89f2                 mov rdx, r14
542cf2d: e8fe4f3f00             call 0x5821f30
542cf32: 833c2408               cmp dword ptr [rsp], 8
542cf36: 75d6                   jne 0x542cf0e
542cf38: 48c70308000000         mov qword ptr [rbx], 8
542cf3f: 4889d8                 mov rax, rbx
542cf42: 4883c440               add rsp, 0x40
542cf46: 5b                     pop rbx
542cf47: 415c                   pop r12
542cf49: 415d                   pop r13
542cf4b: 415e                   pop r14
542cf4d: 415f                   pop r15
542cf4f: c3                     ret
542cf50: 488b4c2418             mov rcx, qword ptr [rsp + 0x18]
542cf55: 48894b18               mov qword ptr [rbx + 0x18], rcx
542cf59: 0f10442408             movups xmm0, xmmword ptr [rsp + 8]
542cf5e: 0f114308               movups xmmword ptr [rbx + 8], xmm0
542cf62: 488903                 mov qword ptr [rbx], rax
542cf65: ebd8                   jmp 0x542cf3f
542cf67: 498d7e10               lea rdi, [r14 + 0x10]
542cf6b: ba08000000             mov edx, 8
542cf70: b901000000             mov ecx, 1
542cf75: 41b801000000           mov r8d, 1
542cf7b: f20f11442438           movsd qword ptr [rsp + 0x38], xmm0
542cf81: e88a6a5300             call 0x5963a10
542cf86: f20f10442438           movsd xmm0, qword ptr [rsp + 0x38]
542cf8c: 498b7620               mov rsi, qword ptr [r14 + 0x20]
542cf90: e945fdffff             jmp 0x542ccda
542cf95: b901000000             mov ecx, 1
542cf9a: 41b801000000           mov r8d, 1
542cfa0: 4889f8                 mov rax, rdi
542cfa3: 4c89e7                 mov rdi, r12
542cfa6: 4989f4                 mov r12, rsi
542cfa9: 4889c6                 mov rsi, rax
542cfac: 4c89fa                 mov rdx, r15
542cfaf: e85c6a5300             call 0x5963a10
542cfb4: 4c89e6                 mov rsi, r12
542cfb7: 498b7e20               mov rdi, qword ptr [r14 + 0x20]
542cfbb: e9dffeffff             jmp 0x542ce9f
