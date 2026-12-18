5861e30: 4883ec48                 sub rsp, 0x48
5861e34: 48c7042400000000         mov qword ptr [rsp], 0
5861e3c: 48897c2408               mov qword ptr [rsp + 8], rdi
5861e41: 4889e0                   mov rax, rsp
5861e44: 4889442420               mov qword ptr [rsp + 0x20], rax
5861e49: 48c744241000000000       mov qword ptr [rsp + 0x10], 0
5861e52: 488d7c2428               lea rdi, [rsp + 0x28]
5861e57: 488d742408               lea rsi, [rsp + 8]
5861e5c: 488d542410               lea rdx, [rsp + 0x10]
5861e61: e84a4b2f00               call 0x5b569b0
5861e66: 488b4c2428               mov rcx, qword ptr [rsp + 0x28]
5861e6b: 4883f908                 cmp rcx, 8
5861e6f: 741a                     je 0x5861e8b
5861e71: 488b442430               mov rax, qword ptr [rsp + 0x30]
5861e76: 488b7c2438               mov rdi, qword ptr [rsp + 0x38]
5861e7b: 488d159e3f0dfb           lea rdx, [rip - 0x4f2c062]
5861e82: 48630c8a                 movsxd rcx, dword ptr [rdx + rcx*4]
5861e86: 4801d1                   add rcx, rdx
5861e89: ffe1                     jmp rcx
5861e8b: 488b0424                 mov rax, qword ptr [rsp]
5861e8f: 4883c448                 add rsp, 0x48
5861e93: c3                       ret
5861e94: be10000000               mov esi, 0x10
5861e99: 4889c7                   mov rdi, rax
5861e9c: eb08                     jmp 0x5861ea6
5861e9e: 4885c0                   test rax, rax
5861ea1: 74e8                     je 0x5861e8b
5861ea3: 4889c6                   mov rsi, rax
5861ea6: 31d2                     xor edx, edx
5861ea8: ff15f2d5c700             call qword ptr [rip + 0xc7d5f2]
5861eae: 488b0424                 mov rax, qword ptr [rsp]
5861eb2: 4883c448                 add rsp, 0x48
5861eb6: c3                       ret
5861eb7: e8b4faf7ff               call 0x57e1970
5861ebc: 488b0424                 mov rax, qword ptr [rsp]
5861ec0: 4883c448                 add rsp, 0x48
5861ec4: c3                       ret
