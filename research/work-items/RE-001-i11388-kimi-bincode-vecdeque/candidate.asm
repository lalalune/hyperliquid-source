## direct_static/main
; symbol _ZN18vecdeque_candidate23encode_vecdeque_element17h9950c15bb031c8dbE
0x00000000: 55                       push     rbp
0x00000001: 4157                     push     r15
0x00000003: 4156                     push     r14
0x00000005: 4155                     push     r13
0x00000007: 4154                     push     r12
0x00000009: 53                       push     rbx
0x0000000a: 4883ec48                 sub      rsp, 0x48
0x0000000e: 4989d6                   mov      r14, rdx
0x00000011: 4989f4                   mov      r12, rsi
0x00000014: 4889fb                   mov      rbx, rdi
0x00000017: 488d7210                 lea      rsi, [rdx + 0x10]
0x0000001b: 4d8b6c2418               mov      r13, qword ptr [r12 + 0x18]
0x00000020: 488d7c2410               lea      rdi, [rsp + 0x10]
0x00000025: 31d2                     xor      edx, edx
0x00000027: 4c89e9                   mov      rcx, r13
0x0000002a: e800000000               call     0x2f
; relocation +0x2b R_X86_64_PLT32 _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE addend=-4
0x0000002f: 837c241008               cmp      dword ptr [rsp + 0x10], 8
0x00000034: 7537                     jne      0x6d
0x00000036: 4d85ed                   test     r13, r13
0x00000039: 48895c2408               mov      qword ptr [rsp + 8], rbx
0x0000003e: 7443                     je       0x83
0x00000040: 498b0c24                 mov      rcx, qword ptr [r12]
0x00000044: 498b442410               mov      rax, qword ptr [r12 + 0x10]
0x00000049: 31d2                     xor      edx, edx
0x0000004b: 4839c8                   cmp      rax, rcx
0x0000004e: 480f43d1                 cmovae   rdx, rcx
0x00000052: 4829d0                   sub      rax, rdx
0x00000055: 4889ce                   mov      rsi, rcx
0x00000058: 4829c6                   sub      rsi, rax
0x0000005b: 4c89ea                   mov      rdx, r13
0x0000005e: 4829f2                   sub      rdx, rsi
0x00000061: 7726                     ja       0x89
0x00000063: 4901c5                   add      r13, rax
0x00000066: 31d2                     xor      edx, edx
0x00000068: 4c89e9                   mov      rcx, r13
0x0000006b: eb1c                     jmp      0x89
0x0000006d: 0f10442410               movups   xmm0, xmmword ptr [rsp + 0x10]
0x00000072: 0f104c2420               movups   xmm1, xmmword ptr [rsp + 0x20]
0x00000077: 0f114b10                 movups   xmmword ptr [rbx + 0x10], xmm1
0x0000007b: 0f1103                   movups   xmmword ptr [rbx], xmm0
0x0000007e: e901010000               jmp      0x184
0x00000083: 31c0                     xor      eax, eax
0x00000085: 31c9                     xor      ecx, ecx
0x00000087: 31d2                     xor      edx, edx
0x00000089: 498d7610                 lea      rsi, [r14 + 0x10]
0x0000008d: 4d8b7c2408               mov      r15, qword ptr [r12 + 8]
0x00000092: 4c8d2c40                 lea      r13, [rax + rax*2]
0x00000096: 49c1e505                 shl      r13, 5
0x0000009a: 4d01fd                   add      r13, r15
0x0000009d: 488d1c49                 lea      rbx, [rcx + rcx*2]
0x000000a1: 48c1e305                 shl      rbx, 5
0x000000a5: 4c01fb                   add      rbx, r15
0x000000a8: 488d0452                 lea      rax, [rdx + rdx*2]
0x000000ac: 48c1e005                 shl      rax, 5
0x000000b0: 4c01f8                   add      rax, r15
0x000000b3: 4c8d642410               lea      r12, [rsp + 0x10]
0x000000b8: 4939dd                   cmp      r13, rbx
0x000000bb: 7413                     je       0xd0
0x000000bd: 0f1f00                   nop      dword ptr [rax]
0x000000c0: 4c89ed                   mov      rbp, r13
0x000000c3: 4989c5                   mov      r13, rax
0x000000c6: eb1a                     jmp      0xe2
0x000000c8: 0f1f840000000000         nop      dword ptr [rax + rax]
0x000000d0: 4889c3                   mov      rbx, rax
0x000000d3: 4939c7                   cmp      r15, rax
0x000000d6: 4c89fd                   mov      rbp, r15
0x000000d9: 4d89ef                   mov      r15, r13
0x000000dc: 0f84b4000000             je       0x196
0x000000e2: 488b06                   mov      rax, qword ptr [rsi]
0x000000e5: 4883f8ec                 cmp      rax, -0x14
0x000000e9: 0f83b5000000             jae      0x1a4
0x000000ef: 4883c014                 add      rax, 0x14
0x000000f3: 49894610                 mov      qword ptr [r14 + 0x10], rax
0x000000f7: 488d7518                 lea      rsi, [rbp + 0x18]
0x000000fb: 4c89e7                   mov      rdi, r12
0x000000fe: 4c89f2                   mov      rdx, r14
0x00000101: e800000000               call     0x106
; relocation +0x102 R_X86_64_PLT32 _ZN63_$LT$$u5b$T$u3b$$u20$N$u5d$$u20$as$u20$bincode_fork..Encode$GT$6encode17heeb576097f1ed0cbE addend=-4
0x00000106: 488b442410               mov      rax, qword ptr [rsp + 0x10]
0x0000010b: 4883f808                 cmp      rax, 8
0x0000010f: 7545                     jne      0x156
0x00000111: 488d7538                 lea      rsi, [rbp + 0x38]
0x00000115: 4c89e7                   mov      rdi, r12
0x00000118: 4c89f2                   mov      rdx, r14
0x0000011b: e800000000               call     0x120
; relocation +0x11c R_X86_64_PLT32 _ZN63_$LT$$u5b$T$u3b$$u20$N$u5d$$u20$as$u20$bincode_fork..Encode$GT$6encode17heeb576097f1ed0cbE addend=-4
0x00000120: 488b442410               mov      rax, qword ptr [rsp + 0x10]
0x00000125: 4883f808                 cmp      rax, 8
0x00000129: 752b                     jne      0x156
0x0000012b: 498d7610                 lea      rsi, [r14 + 0x10]
0x0000012f: 488b06                   mov      rax, qword ptr [rsi]
0x00000132: 4883f8ff                 cmp      rax, -1
0x00000136: 746c                     je       0x1a4
0x00000138: 4883c560                 add      rbp, 0x60
0x0000013c: 48ffc0                   inc      rax
0x0000013f: 488906                   mov      qword ptr [rsi], rax
0x00000142: 4c89e8                   mov      rax, r13
0x00000145: 4989ed                   mov      r13, rbp
0x00000148: 4939dd                   cmp      r13, rbx
0x0000014b: 0f856fffffff             jne      0xc0
0x00000151: e97affffff               jmp      0xd0
0x00000156: 488b4c2428               mov      rcx, qword ptr [rsp + 0x28]
0x0000015b: 48894c2440               mov      qword ptr [rsp + 0x40], rcx
0x00000160: 0f10442418               movups   xmm0, xmmword ptr [rsp + 0x18]
0x00000165: 0f29442430               movaps   xmmword ptr [rsp + 0x30], xmm0
0x0000016a: 488b5c2408               mov      rbx, qword ptr [rsp + 8]
0x0000016f: 488903                   mov      qword ptr [rbx], rax
0x00000172: 0f28442430               movaps   xmm0, xmmword ptr [rsp + 0x30]
0x00000177: 0f114308                 movups   xmmword ptr [rbx + 8], xmm0
0x0000017b: 488b442440               mov      rax, qword ptr [rsp + 0x40]
0x00000180: 48894318                 mov      qword ptr [rbx + 0x18], rax
0x00000184: 4889d8                   mov      rax, rbx
0x00000187: 4883c448                 add      rsp, 0x48
0x0000018b: 5b                       pop      rbx
0x0000018c: 415c                     pop      r12
0x0000018e: 415d                     pop      r13
0x00000190: 415e                     pop      r14
0x00000192: 415f                     pop      r15
0x00000194: 5d                       pop      rbp
0x00000195: c3                       ret
0x00000196: 488b5c2408               mov      rbx, qword ptr [rsp + 8]
0x0000019b: 48c70308000000           mov      qword ptr [rbx], 8
0x000001a2: ebe0                     jmp      0x184
0x000001a4: bf00000000               mov      edi, 0
; relocation +0x1a5 R_X86_64_GOTPCRELX  addend=0
0x000001a9: e800000000               call     0x1ae
; relocation +0x1aa R_X86_64_PLT32 _RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow addend=-4

## direct_static/array
; symbol _ZN63_$LT$$u5b$T$u3b$$u20$N$u5d$$u20$as$u20$bincode_fork..Encode$GT$6encode17heeb576097f1ed0cbE
0x00000000: 4157                     push     r15
0x00000002: 4156                     push     r14
0x00000004: 53                       push     rbx
0x00000005: 4883ec20                 sub      rsp, 0x20
0x00000009: 4989d6                   mov      r14, rdx
0x0000000c: 4989f7                   mov      r15, rsi
0x0000000f: 4889fb                   mov      rbx, rdi
0x00000012: 4983c610                 add      r14, 0x10
0x00000016: 488b0e                   mov      rcx, qword ptr [rsi]
0x00000019: 4889e7                   mov      rdi, rsp
0x0000001c: 4c89f6                   mov      rsi, r14
0x0000001f: 31d2                     xor      edx, edx
0x00000021: e800000000               call     0x26
; relocation +0x22 R_X86_64_PLT32 _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE addend=-4
0x00000026: 833c2408                 cmp      dword ptr [rsp], 8
0x0000002a: 754e                     jne      0x7a
0x0000002c: 498b4f08                 mov      rcx, qword ptr [r15 + 8]
0x00000030: 4889e7                   mov      rdi, rsp
0x00000033: 4c89f6                   mov      rsi, r14
0x00000036: 31d2                     xor      edx, edx
0x00000038: e800000000               call     0x3d
; relocation +0x39 R_X86_64_PLT32 _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE addend=-4
0x0000003d: 833c2408                 cmp      dword ptr [rsp], 8
0x00000041: 7537                     jne      0x7a
0x00000043: 498b4f10                 mov      rcx, qword ptr [r15 + 0x10]
0x00000047: 4889e7                   mov      rdi, rsp
0x0000004a: 4c89f6                   mov      rsi, r14
0x0000004d: 31d2                     xor      edx, edx
0x0000004f: e800000000               call     0x54
; relocation +0x50 R_X86_64_PLT32 _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE addend=-4
0x00000054: 833c2408                 cmp      dword ptr [rsp], 8
0x00000058: 7520                     jne      0x7a
0x0000005a: 498b4f18                 mov      rcx, qword ptr [r15 + 0x18]
0x0000005e: 4889e7                   mov      rdi, rsp
0x00000061: 4c89f6                   mov      rsi, r14
0x00000064: 31d2                     xor      edx, edx
0x00000066: e800000000               call     0x6b
; relocation +0x67 R_X86_64_PLT32 _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE addend=-4
0x0000006b: 833c2408                 cmp      dword ptr [rsp], 8
0x0000006f: 7509                     jne      0x7a
0x00000071: 48c70308000000           mov      qword ptr [rbx], 8
0x00000078: eb10                     jmp      0x8a
0x0000007a: 0f100424                 movups   xmm0, xmmword ptr [rsp]
0x0000007e: 0f104c2410               movups   xmm1, xmmword ptr [rsp + 0x10]
0x00000083: 0f114b10                 movups   xmmword ptr [rbx + 0x10], xmm1
0x00000087: 0f1103                   movups   xmmword ptr [rbx], xmm0
0x0000008a: 4889d8                   mov      rax, rbx
0x0000008d: 4883c420                 add      rsp, 0x20
0x00000091: 5b                       pop      rbx
0x00000092: 415e                     pop      r14
0x00000094: 415f                     pop      r15
0x00000096: c3                       ret

## direct_static/varint
; symbol _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE
0x00000000: 50                       push     rax
0x00000001: 4881f9fb000000           cmp      rcx, 0xfb
0x00000008: 730e                     jae      0x18
0x0000000a: 488b06                   mov      rax, qword ptr [rsi]
0x0000000d: 4883f8ff                 cmp      rax, -1
0x00000011: 746a                     je       0x7d
0x00000013: 48ffc0                   inc      rax
0x00000016: eb56                     jmp      0x6e
0x00000018: 4881f900000100           cmp      rcx, 0x10000
0x0000001f: 7316                     jae      0x37
0x00000021: 488b06                   mov      rax, qword ptr [rsi]
0x00000024: 4883f8ff                 cmp      rax, -1
0x00000028: 7453                     je       0x7d
0x0000002a: 488d4801                 lea      rcx, [rax + 1]
0x0000002e: 48890e                   mov      qword ptr [rsi], rcx
0x00000031: 4883c003                 add      rax, 3
0x00000035: eb30                     jmp      0x67
0x00000037: 48c1e920                 shr      rcx, 0x20
0x0000003b: 7516                     jne      0x53
0x0000003d: 488b06                   mov      rax, qword ptr [rsi]
0x00000040: 4883f8ff                 cmp      rax, -1
0x00000044: 7437                     je       0x7d
0x00000046: 488d4801                 lea      rcx, [rax + 1]
0x0000004a: 48890e                   mov      qword ptr [rsi], rcx
0x0000004d: 4883c005                 add      rax, 5
0x00000051: eb14                     jmp      0x67
0x00000053: 488b06                   mov      rax, qword ptr [rsi]
0x00000056: 4883f8ff                 cmp      rax, -1
0x0000005a: 7421                     je       0x7d
0x0000005c: 488d4801                 lea      rcx, [rax + 1]
0x00000060: 48890e                   mov      qword ptr [rsi], rcx
0x00000063: 4883c009                 add      rax, 9
0x00000067: 84d2                     test     dl, dl
0x00000069: 4839c8                   cmp      rax, rcx
0x0000006c: 720f                     jb       0x7d
0x0000006e: 488906                   mov      qword ptr [rsi], rax
0x00000071: 48c70708000000           mov      qword ptr [rdi], 8
0x00000078: 4889f8                   mov      rax, rdi
0x0000007b: 59                       pop      rcx
0x0000007c: c3                       ret
0x0000007d: bf00000000               mov      edi, 0
; relocation +0x7e R_X86_64_GOTPCRELX  addend=0
0x00000082: e800000000               call     0x87
; relocation +0x83 R_X86_64_PLT32 _RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow addend=-4

## direct_pic/main
; symbol _ZN18vecdeque_candidate23encode_vecdeque_element17h9950c15bb031c8dbE
0x00000000: 55                       push     rbp
0x00000001: 4157                     push     r15
0x00000003: 4156                     push     r14
0x00000005: 4155                     push     r13
0x00000007: 4154                     push     r12
0x00000009: 53                       push     rbx
0x0000000a: 4883ec58                 sub      rsp, 0x58
0x0000000e: 4989d6                   mov      r14, rdx
0x00000011: 4989f4                   mov      r12, rsi
0x00000014: 4889fb                   mov      rbx, rdi
0x00000017: 488d7210                 lea      rsi, [rdx + 0x10]
0x0000001b: 4d8b6c2418               mov      r13, qword ptr [r12 + 0x18]
0x00000020: 488d7c2420               lea      rdi, [rsp + 0x20]
0x00000025: 31d2                     xor      edx, edx
0x00000027: 4c89e9                   mov      rcx, r13
0x0000002a: ff1500000000             call     qword ptr [rip]
0x00000030: 837c242008               cmp      dword ptr [rsp + 0x20], 8
0x00000035: 7537                     jne      0x6e
0x00000037: 4d85ed                   test     r13, r13
0x0000003a: 48895c2408               mov      qword ptr [rsp + 8], rbx
0x0000003f: 7443                     je       0x84
0x00000041: 498b0c24                 mov      rcx, qword ptr [r12]
0x00000045: 498b442410               mov      rax, qword ptr [r12 + 0x10]
0x0000004a: 31d2                     xor      edx, edx
0x0000004c: 4839c8                   cmp      rax, rcx
0x0000004f: 480f43d1                 cmovae   rdx, rcx
0x00000053: 4829d0                   sub      rax, rdx
0x00000056: 4889ce                   mov      rsi, rcx
0x00000059: 4829c6                   sub      rsi, rax
0x0000005c: 4c89ea                   mov      rdx, r13
0x0000005f: 4829f2                   sub      rdx, rsi
0x00000062: 7726                     ja       0x8a
0x00000064: 4901c5                   add      r13, rax
0x00000067: 31d2                     xor      edx, edx
0x00000069: 4c89e9                   mov      rcx, r13
0x0000006c: eb1c                     jmp      0x8a
0x0000006e: 0f10442420               movups   xmm0, xmmword ptr [rsp + 0x20]
0x00000073: 0f104c2430               movups   xmm1, xmmword ptr [rsp + 0x30]
0x00000078: 0f114b10                 movups   xmmword ptr [rbx + 0x10], xmm1
0x0000007c: 0f1103                   movups   xmmword ptr [rbx], xmm0
0x0000007f: e930010000               jmp      0x1b4
0x00000084: 31c0                     xor      eax, eax
0x00000086: 31c9                     xor      ecx, ecx
0x00000088: 31d2                     xor      edx, edx
0x0000008a: 498d7610                 lea      rsi, [r14 + 0x10]
0x0000008e: 498b7c2408               mov      rdi, qword ptr [r12 + 8]
0x00000093: 4c8d2c40                 lea      r13, [rax + rax*2]
0x00000097: 49c1e505                 shl      r13, 5
0x0000009b: 4901fd                   add      r13, rdi
0x0000009e: 488d0449                 lea      rax, [rcx + rcx*2]
0x000000a2: 48c1e005                 shl      rax, 5
0x000000a6: 4801f8                   add      rax, rdi
0x000000a9: 4889442418               mov      qword ptr [rsp + 0x18], rax
0x000000ae: 488d0452                 lea      rax, [rdx + rdx*2]
0x000000b2: 48c1e005                 shl      rax, 5
0x000000b6: 48897c2410               mov      qword ptr [rsp + 0x10], rdi
0x000000bb: 4801f8                   add      rax, rdi
0x000000be: 4c8d7c2420               lea      r15, [rsp + 0x20]
0x000000c3: 4c8b2500000000           mov      r12, qword ptr [rip]
0x000000ca: 4c3b6c2418               cmp      r13, qword ptr [rsp + 0x18]
0x000000cf: 741f                     je       0xf0
0x000000d1: 6666666666662e0f1f840000000000 nop      word ptr cs:[rax + rax]
0x000000e0: 4c89ed                   mov      rbp, r13
0x000000e3: 4989c5                   mov      r13, rax
0x000000e6: eb20                     jmp      0x108
0x000000e8: 0f1f840000000000         nop      dword ptr [rax + rax]
0x000000f0: 4889442418               mov      qword ptr [rsp + 0x18], rax
0x000000f5: 488b6c2410               mov      rbp, qword ptr [rsp + 0x10]
0x000000fa: 4839c5                   cmp      rbp, rax
0x000000fd: 4c896c2410               mov      qword ptr [rsp + 0x10], r13
0x00000102: 0f84be000000             je       0x1c6
0x00000108: 488b06                   mov      rax, qword ptr [rsi]
0x0000010b: 4883f8ec                 cmp      rax, -0x14
0x0000010f: 0f83bf000000             jae      0x1d4
0x00000115: 4883c014                 add      rax, 0x14
0x00000119: 49894610                 mov      qword ptr [r14 + 0x10], rax
0x0000011d: 488d7518                 lea      rsi, [rbp + 0x18]
0x00000121: 4c89ff                   mov      rdi, r15
0x00000124: 4c89f2                   mov      rdx, r14
0x00000127: 41ffd4                   call     r12
0x0000012a: 488b442420               mov      rax, qword ptr [rsp + 0x20]
0x0000012f: 4883f808                 cmp      rax, 8
0x00000133: 7551                     jne      0x186
0x00000135: 488d7538                 lea      rsi, [rbp + 0x38]
0x00000139: 4c89fb                   mov      rbx, r15
0x0000013c: 4c89ff                   mov      rdi, r15
0x0000013f: 4c89f2                   mov      rdx, r14
0x00000142: 4d89e7                   mov      r15, r12
0x00000145: 41ffd4                   call     r12
0x00000148: 488b442420               mov      rax, qword ptr [rsp + 0x20]
0x0000014d: 4883f808                 cmp      rax, 8
0x00000151: 7533                     jne      0x186
0x00000153: 498d7610                 lea      rsi, [r14 + 0x10]
0x00000157: 488b06                   mov      rax, qword ptr [rsi]
0x0000015a: 4883f8ff                 cmp      rax, -1
0x0000015e: 7474                     je       0x1d4
0x00000160: 4883c560                 add      rbp, 0x60
0x00000164: 48ffc0                   inc      rax
0x00000167: 488906                   mov      qword ptr [rsi], rax
0x0000016a: 4c89e8                   mov      rax, r13
0x0000016d: 4989ed                   mov      r13, rbp
0x00000170: 4d89fc                   mov      r12, r15
0x00000173: 4989df                   mov      r15, rbx
0x00000176: 4c3b6c2418               cmp      r13, qword ptr [rsp + 0x18]
0x0000017b: 0f855fffffff             jne      0xe0
0x00000181: e96affffff               jmp      0xf0
0x00000186: 488b4c2438               mov      rcx, qword ptr [rsp + 0x38]
0x0000018b: 48894c2450               mov      qword ptr [rsp + 0x50], rcx
0x00000190: 0f10442428               movups   xmm0, xmmword ptr [rsp + 0x28]
0x00000195: 0f29442440               movaps   xmmword ptr [rsp + 0x40], xmm0
0x0000019a: 488b5c2408               mov      rbx, qword ptr [rsp + 8]
0x0000019f: 488903                   mov      qword ptr [rbx], rax
0x000001a2: 0f28442440               movaps   xmm0, xmmword ptr [rsp + 0x40]
0x000001a7: 0f114308                 movups   xmmword ptr [rbx + 8], xmm0
0x000001ab: 488b442450               mov      rax, qword ptr [rsp + 0x50]
0x000001b0: 48894318                 mov      qword ptr [rbx + 0x18], rax
0x000001b4: 4889d8                   mov      rax, rbx
0x000001b7: 4883c458                 add      rsp, 0x58
0x000001bb: 5b                       pop      rbx
0x000001bc: 415c                     pop      r12
0x000001be: 415d                     pop      r13
0x000001c0: 415e                     pop      r14
0x000001c2: 415f                     pop      r15
0x000001c4: 5d                       pop      rbp
0x000001c5: c3                       ret
0x000001c6: 488b5c2408               mov      rbx, qword ptr [rsp + 8]
0x000001cb: 48c70308000000           mov      qword ptr [rbx], 8
0x000001d2: ebe0                     jmp      0x1b4
0x000001d4: 488d3d00000000           lea      rdi, [rip]
0x000001db: ff1500000000             call     qword ptr [rip]

## direct_pic/array
; symbol _ZN63_$LT$$u5b$T$u3b$$u20$N$u5d$$u20$as$u20$bincode_fork..Encode$GT$6encode17heeb576097f1ed0cbE
0x00000000: 4157                     push     r15
0x00000002: 4156                     push     r14
0x00000004: 53                       push     rbx
0x00000005: 4883ec20                 sub      rsp, 0x20
0x00000009: 4989d6                   mov      r14, rdx
0x0000000c: 4989f7                   mov      r15, rsi
0x0000000f: 4889fb                   mov      rbx, rdi
0x00000012: 4983c610                 add      r14, 0x10
0x00000016: 488b0e                   mov      rcx, qword ptr [rsi]
0x00000019: 4889e7                   mov      rdi, rsp
0x0000001c: 4c89f6                   mov      rsi, r14
0x0000001f: 31d2                     xor      edx, edx
0x00000021: ff1500000000             call     qword ptr [rip]
0x00000027: 833c2408                 cmp      dword ptr [rsp], 8
0x0000002b: 7551                     jne      0x7e
0x0000002d: 498b4f08                 mov      rcx, qword ptr [r15 + 8]
0x00000031: 4889e7                   mov      rdi, rsp
0x00000034: 4c89f6                   mov      rsi, r14
0x00000037: 31d2                     xor      edx, edx
0x00000039: ff1500000000             call     qword ptr [rip]
0x0000003f: 833c2408                 cmp      dword ptr [rsp], 8
0x00000043: 7539                     jne      0x7e
0x00000045: 498b4f10                 mov      rcx, qword ptr [r15 + 0x10]
0x00000049: 4889e7                   mov      rdi, rsp
0x0000004c: 4c89f6                   mov      rsi, r14
0x0000004f: 31d2                     xor      edx, edx
0x00000051: ff1500000000             call     qword ptr [rip]
0x00000057: 833c2408                 cmp      dword ptr [rsp], 8
0x0000005b: 7521                     jne      0x7e
0x0000005d: 498b4f18                 mov      rcx, qword ptr [r15 + 0x18]
0x00000061: 4889e7                   mov      rdi, rsp
0x00000064: 4c89f6                   mov      rsi, r14
0x00000067: 31d2                     xor      edx, edx
0x00000069: ff1500000000             call     qword ptr [rip]
0x0000006f: 833c2408                 cmp      dword ptr [rsp], 8
0x00000073: 7509                     jne      0x7e
0x00000075: 48c70308000000           mov      qword ptr [rbx], 8
0x0000007c: eb10                     jmp      0x8e
0x0000007e: 0f100424                 movups   xmm0, xmmword ptr [rsp]
0x00000082: 0f104c2410               movups   xmm1, xmmword ptr [rsp + 0x10]
0x00000087: 0f114b10                 movups   xmmword ptr [rbx + 0x10], xmm1
0x0000008b: 0f1103                   movups   xmmword ptr [rbx], xmm0
0x0000008e: 4889d8                   mov      rax, rbx
0x00000091: 4883c420                 add      rsp, 0x20
0x00000095: 5b                       pop      rbx
0x00000096: 415e                     pop      r14
0x00000098: 415f                     pop      r15
0x0000009a: c3                       ret

## direct_pic/varint
; symbol _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE
0x00000000: 50                       push     rax
0x00000001: 4881f9fb000000           cmp      rcx, 0xfb
0x00000008: 730e                     jae      0x18
0x0000000a: 488b06                   mov      rax, qword ptr [rsi]
0x0000000d: 4883f8ff                 cmp      rax, -1
0x00000011: 746a                     je       0x7d
0x00000013: 48ffc0                   inc      rax
0x00000016: eb56                     jmp      0x6e
0x00000018: 4881f900000100           cmp      rcx, 0x10000
0x0000001f: 7316                     jae      0x37
0x00000021: 488b06                   mov      rax, qword ptr [rsi]
0x00000024: 4883f8ff                 cmp      rax, -1
0x00000028: 7453                     je       0x7d
0x0000002a: 488d4801                 lea      rcx, [rax + 1]
0x0000002e: 48890e                   mov      qword ptr [rsi], rcx
0x00000031: 4883c003                 add      rax, 3
0x00000035: eb30                     jmp      0x67
0x00000037: 48c1e920                 shr      rcx, 0x20
0x0000003b: 7516                     jne      0x53
0x0000003d: 488b06                   mov      rax, qword ptr [rsi]
0x00000040: 4883f8ff                 cmp      rax, -1
0x00000044: 7437                     je       0x7d
0x00000046: 488d4801                 lea      rcx, [rax + 1]
0x0000004a: 48890e                   mov      qword ptr [rsi], rcx
0x0000004d: 4883c005                 add      rax, 5
0x00000051: eb14                     jmp      0x67
0x00000053: 488b06                   mov      rax, qword ptr [rsi]
0x00000056: 4883f8ff                 cmp      rax, -1
0x0000005a: 7421                     je       0x7d
0x0000005c: 488d4801                 lea      rcx, [rax + 1]
0x00000060: 48890e                   mov      qword ptr [rsi], rcx
0x00000063: 4883c009                 add      rax, 9
0x00000067: 84d2                     test     dl, dl
0x00000069: 4839c8                   cmp      rax, rcx
0x0000006c: 720f                     jb       0x7d
0x0000006e: 488906                   mov      qword ptr [rsi], rax
0x00000071: 48c70708000000           mov      qword ptr [rdi], 8
0x00000078: 4889f8                   mov      rax, rdi
0x0000007b: 59                       pop      rcx
0x0000007c: c3                       ret
0x0000007d: 488d3d00000000           lea      rdi, [rip]
0x00000084: ff1500000000             call     qword ptr [rip]

## iterator_copied_pic/main
; symbol _ZN18vecdeque_candidate23encode_vecdeque_element17h9950c15bb031c8dbE
0x00000000: 55                       push     rbp
0x00000001: 4157                     push     r15
0x00000003: 4156                     push     r14
0x00000005: 4155                     push     r13
0x00000007: 4154                     push     r12
0x00000009: 53                       push     rbx
0x0000000a: 4881ec28010000           sub      rsp, 0x128
0x00000011: 4889d5                   mov      rbp, rdx
0x00000014: 4989f4                   mov      r12, rsi
0x00000017: 4889fb                   mov      rbx, rdi
0x0000001a: 488d7210                 lea      rsi, [rdx + 0x10]
0x0000001e: 4d8b6c2418               mov      r13, qword ptr [r12 + 0x18]
0x00000023: 488d7c2460               lea      rdi, [rsp + 0x60]
0x00000028: 31d2                     xor      edx, edx
0x0000002a: 4c89e9                   mov      rcx, r13
0x0000002d: ff1500000000             call     qword ptr [rip]
0x00000033: 837c246008               cmp      dword ptr [rsp + 0x60], 8
0x00000038: 7537                     jne      0x71
0x0000003a: 4d85ed                   test     r13, r13
0x0000003d: 48895c2408               mov      qword ptr [rsp + 8], rbx
0x00000042: 7443                     je       0x87
0x00000044: 498b0c24                 mov      rcx, qword ptr [r12]
0x00000048: 498b442410               mov      rax, qword ptr [r12 + 0x10]
0x0000004d: 31d2                     xor      edx, edx
0x0000004f: 4839c8                   cmp      rax, rcx
0x00000052: 480f43d1                 cmovae   rdx, rcx
0x00000056: 4829d0                   sub      rax, rdx
0x00000059: 4889ce                   mov      rsi, rcx
0x0000005c: 4829c6                   sub      rsi, rax
0x0000005f: 4c89ea                   mov      rdx, r13
0x00000062: 4829f2                   sub      rdx, rsi
0x00000065: 7726                     ja       0x8d
0x00000067: 4901c5                   add      r13, rax
0x0000006a: 31d2                     xor      edx, edx
0x0000006c: 4c89e9                   mov      rcx, r13
0x0000006f: eb1c                     jmp      0x8d
0x00000071: 0f10442460               movups   xmm0, xmmword ptr [rsp + 0x60]
0x00000076: 0f104c2470               movups   xmm1, xmmword ptr [rsp + 0x70]
0x0000007b: 0f114b10                 movups   xmmword ptr [rbx + 0x10], xmm1
0x0000007f: 0f1103                   movups   xmmword ptr [rbx], xmm0
0x00000082: e9ab010000               jmp      0x232
0x00000087: 31c0                     xor      eax, eax
0x00000089: 31c9                     xor      ecx, ecx
0x0000008b: 31d2                     xor      edx, edx
0x0000008d: 488d7510                 lea      rsi, [rbp + 0x10]
0x00000091: 498b7c2408               mov      rdi, qword ptr [r12 + 8]
0x00000096: 4c8d2c40                 lea      r13, [rax + rax*2]
0x0000009a: 49c1e505                 shl      r13, 5
0x0000009e: 4901fd                   add      r13, rdi
0x000000a1: 488d0449                 lea      rax, [rcx + rcx*2]
0x000000a5: 48c1e005                 shl      rax, 5
0x000000a9: 4801f8                   add      rax, rdi
0x000000ac: 4889442418               mov      qword ptr [rsp + 0x18], rax
0x000000b1: 488d0452                 lea      rax, [rdx + rdx*2]
0x000000b5: 48c1e005                 shl      rax, 5
0x000000b9: 48897c2410               mov      qword ptr [rsp + 0x10], rdi
0x000000be: 4801f8                   add      rax, rdi
0x000000c1: 4c8d7c2440               lea      r15, [rsp + 0x40]
0x000000c6: 488b0d00000000           mov      rcx, qword ptr [rip]
0x000000cd: 4c3b6c2418               cmp      r13, qword ptr [rsp + 0x18]
0x000000d2: 741c                     je       0xf0
0x000000d4: 6666662e0f1f840000000000 nop      word ptr cs:[rax + rax]
0x000000e0: 4c89eb                   mov      rbx, r13
0x000000e3: 4989c5                   mov      r13, rax
0x000000e6: eb20                     jmp      0x108
0x000000e8: 0f1f840000000000         nop      dword ptr [rax + rax]
0x000000f0: 4889442418               mov      qword ptr [rsp + 0x18], rax
0x000000f5: 488b5c2410               mov      rbx, qword ptr [rsp + 0x10]
0x000000fa: 4839c3                   cmp      rbx, rax
0x000000fd: 4c896c2410               mov      qword ptr [rsp + 0x10], r13
0x00000102: 0f843f010000             je       0x247
0x00000108: 0f1003                   movups   xmm0, xmmword ptr [rbx]
0x0000010b: 0f104b10                 movups   xmm1, xmmword ptr [rbx + 0x10]
0x0000010f: 0f105320                 movups   xmm2, xmmword ptr [rbx + 0x20]
0x00000113: 0f105b30                 movups   xmm3, xmmword ptr [rbx + 0x30]
0x00000117: 0f106340                 movups   xmm4, xmmword ptr [rbx + 0x40]
0x0000011b: 0f106b50                 movups   xmm5, xmmword ptr [rbx + 0x50]
0x0000011f: 0f29ac2410010000         movaps   xmmword ptr [rsp + 0x110], xmm5
0x00000127: 0f29a42400010000         movaps   xmmword ptr [rsp + 0x100], xmm4
0x0000012f: 0f299c24f0000000         movaps   xmmword ptr [rsp + 0xf0], xmm3
0x00000137: 0f299424e0000000         movaps   xmmword ptr [rsp + 0xe0], xmm2
0x0000013f: 0f298c24d0000000         movaps   xmmword ptr [rsp + 0xd0], xmm1
0x00000147: 0f298424c0000000         movaps   xmmword ptr [rsp + 0xc0], xmm0
0x0000014f: 0f29ac24b0000000         movaps   xmmword ptr [rsp + 0xb0], xmm5
0x00000157: 0f29a424a0000000         movaps   xmmword ptr [rsp + 0xa0], xmm4
0x0000015f: 0f299c2490000000         movaps   xmmword ptr [rsp + 0x90], xmm3
0x00000167: 0f29942480000000         movaps   xmmword ptr [rsp + 0x80], xmm2
0x0000016f: 0f294c2470               movaps   xmmword ptr [rsp + 0x70], xmm1
0x00000174: 0f29442460               movaps   xmmword ptr [rsp + 0x60], xmm0
0x00000179: 488b06                   mov      rax, qword ptr [rsi]
0x0000017c: 4883f8ec                 cmp      rax, -0x14
0x00000180: 0f83cf000000             jae      0x255
0x00000186: 4883c014                 add      rax, 0x14
0x0000018a: 48894510                 mov      qword ptr [rbp + 0x10], rax
0x0000018e: 4c89ff                   mov      rdi, r15
0x00000191: 488d742478               lea      rsi, [rsp + 0x78]
0x00000196: 4889ea                   mov      rdx, rbp
0x00000199: 4989ec                   mov      r12, rbp
0x0000019c: 4889cd                   mov      rbp, rcx
0x0000019f: ffd1                     call     rcx
0x000001a1: 488b442440               mov      rax, qword ptr [rsp + 0x40]
0x000001a6: 4883f808                 cmp      rax, 8
0x000001aa: 7558                     jne      0x204
0x000001ac: 4d89fe                   mov      r14, r15
0x000001af: 4c89ff                   mov      rdi, r15
0x000001b2: 488db42498000000         lea      rsi, [rsp + 0x98]
0x000001ba: 4c89e2                   mov      rdx, r12
0x000001bd: 4989ef                   mov      r15, rbp
0x000001c0: ffd5                     call     rbp
0x000001c2: 488b442440               mov      rax, qword ptr [rsp + 0x40]
0x000001c7: 4883f808                 cmp      rax, 8
0x000001cb: 7537                     jne      0x204
0x000001cd: 498d742410               lea      rsi, [r12 + 0x10]
0x000001d2: 488b06                   mov      rax, qword ptr [rsi]
0x000001d5: 4883f8ff                 cmp      rax, -1
0x000001d9: 747a                     je       0x255
0x000001db: 4c89e5                   mov      rbp, r12
0x000001de: 4883c360                 add      rbx, 0x60
0x000001e2: 48ffc0                   inc      rax
0x000001e5: 488906                   mov      qword ptr [rsi], rax
0x000001e8: 4c89e8                   mov      rax, r13
0x000001eb: 4989dd                   mov      r13, rbx
0x000001ee: 4c89f9                   mov      rcx, r15
0x000001f1: 4d89f7                   mov      r15, r14
0x000001f4: 4c3b6c2418               cmp      r13, qword ptr [rsp + 0x18]
0x000001f9: 0f85e1feffff             jne      0xe0
0x000001ff: e9ecfeffff               jmp      0xf0
0x00000204: 488b4c2458               mov      rcx, qword ptr [rsp + 0x58]
0x00000209: 48894c2430               mov      qword ptr [rsp + 0x30], rcx
0x0000020e: 0f10442448               movups   xmm0, xmmword ptr [rsp + 0x48]
0x00000213: 0f29442420               movaps   xmmword ptr [rsp + 0x20], xmm0
0x00000218: 488b5c2408               mov      rbx, qword ptr [rsp + 8]
0x0000021d: 488903                   mov      qword ptr [rbx], rax
0x00000220: 0f28442420               movaps   xmm0, xmmword ptr [rsp + 0x20]
0x00000225: 0f114308                 movups   xmmword ptr [rbx + 8], xmm0
0x00000229: 488b442430               mov      rax, qword ptr [rsp + 0x30]
0x0000022e: 48894318                 mov      qword ptr [rbx + 0x18], rax
0x00000232: 4889d8                   mov      rax, rbx
0x00000235: 4881c428010000           add      rsp, 0x128
0x0000023c: 5b                       pop      rbx
0x0000023d: 415c                     pop      r12
0x0000023f: 415d                     pop      r13
0x00000241: 415e                     pop      r14
0x00000243: 415f                     pop      r15
0x00000245: 5d                       pop      rbp
0x00000246: c3                       ret
0x00000247: 488b5c2408               mov      rbx, qword ptr [rsp + 8]
0x0000024c: 48c70308000000           mov      qword ptr [rbx], 8
0x00000253: ebdd                     jmp      0x232
0x00000255: 488d3d00000000           lea      rdi, [rip]
0x0000025c: ff1500000000             call     qword ptr [rip]

## iterator_copied_pic/array
; symbol _ZN63_$LT$$u5b$T$u3b$$u20$N$u5d$$u20$as$u20$bincode_fork..Encode$GT$6encode17heeb576097f1ed0cbE
0x00000000: 4157                     push     r15
0x00000002: 4156                     push     r14
0x00000004: 53                       push     rbx
0x00000005: 4883ec20                 sub      rsp, 0x20
0x00000009: 4989d6                   mov      r14, rdx
0x0000000c: 4989f7                   mov      r15, rsi
0x0000000f: 4889fb                   mov      rbx, rdi
0x00000012: 4983c610                 add      r14, 0x10
0x00000016: 488b0e                   mov      rcx, qword ptr [rsi]
0x00000019: 4889e7                   mov      rdi, rsp
0x0000001c: 4c89f6                   mov      rsi, r14
0x0000001f: 31d2                     xor      edx, edx
0x00000021: ff1500000000             call     qword ptr [rip]
0x00000027: 833c2408                 cmp      dword ptr [rsp], 8
0x0000002b: 7551                     jne      0x7e
0x0000002d: 498b4f08                 mov      rcx, qword ptr [r15 + 8]
0x00000031: 4889e7                   mov      rdi, rsp
0x00000034: 4c89f6                   mov      rsi, r14
0x00000037: 31d2                     xor      edx, edx
0x00000039: ff1500000000             call     qword ptr [rip]
0x0000003f: 833c2408                 cmp      dword ptr [rsp], 8
0x00000043: 7539                     jne      0x7e
0x00000045: 498b4f10                 mov      rcx, qword ptr [r15 + 0x10]
0x00000049: 4889e7                   mov      rdi, rsp
0x0000004c: 4c89f6                   mov      rsi, r14
0x0000004f: 31d2                     xor      edx, edx
0x00000051: ff1500000000             call     qword ptr [rip]
0x00000057: 833c2408                 cmp      dword ptr [rsp], 8
0x0000005b: 7521                     jne      0x7e
0x0000005d: 498b4f18                 mov      rcx, qword ptr [r15 + 0x18]
0x00000061: 4889e7                   mov      rdi, rsp
0x00000064: 4c89f6                   mov      rsi, r14
0x00000067: 31d2                     xor      edx, edx
0x00000069: ff1500000000             call     qword ptr [rip]
0x0000006f: 833c2408                 cmp      dword ptr [rsp], 8
0x00000073: 7509                     jne      0x7e
0x00000075: 48c70308000000           mov      qword ptr [rbx], 8
0x0000007c: eb10                     jmp      0x8e
0x0000007e: 0f100424                 movups   xmm0, xmmword ptr [rsp]
0x00000082: 0f104c2410               movups   xmm1, xmmword ptr [rsp + 0x10]
0x00000087: 0f114b10                 movups   xmmword ptr [rbx + 0x10], xmm1
0x0000008b: 0f1103                   movups   xmmword ptr [rbx], xmm0
0x0000008e: 4889d8                   mov      rax, rbx
0x00000091: 4883c420                 add      rsp, 0x20
0x00000095: 5b                       pop      rbx
0x00000096: 415e                     pop      r14
0x00000098: 415f                     pop      r15
0x0000009a: c3                       ret

## iterator_copied_pic/varint
; symbol _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE
0x00000000: 50                       push     rax
0x00000001: 4881f9fb000000           cmp      rcx, 0xfb
0x00000008: 730e                     jae      0x18
0x0000000a: 488b06                   mov      rax, qword ptr [rsi]
0x0000000d: 4883f8ff                 cmp      rax, -1
0x00000011: 746a                     je       0x7d
0x00000013: 48ffc0                   inc      rax
0x00000016: eb56                     jmp      0x6e
0x00000018: 4881f900000100           cmp      rcx, 0x10000
0x0000001f: 7316                     jae      0x37
0x00000021: 488b06                   mov      rax, qword ptr [rsi]
0x00000024: 4883f8ff                 cmp      rax, -1
0x00000028: 7453                     je       0x7d
0x0000002a: 488d4801                 lea      rcx, [rax + 1]
0x0000002e: 48890e                   mov      qword ptr [rsi], rcx
0x00000031: 4883c003                 add      rax, 3
0x00000035: eb30                     jmp      0x67
0x00000037: 48c1e920                 shr      rcx, 0x20
0x0000003b: 7516                     jne      0x53
0x0000003d: 488b06                   mov      rax, qword ptr [rsi]
0x00000040: 4883f8ff                 cmp      rax, -1
0x00000044: 7437                     je       0x7d
0x00000046: 488d4801                 lea      rcx, [rax + 1]
0x0000004a: 48890e                   mov      qword ptr [rsi], rcx
0x0000004d: 4883c005                 add      rax, 5
0x00000051: eb14                     jmp      0x67
0x00000053: 488b06                   mov      rax, qword ptr [rsi]
0x00000056: 4883f8ff                 cmp      rax, -1
0x0000005a: 7421                     je       0x7d
0x0000005c: 488d4801                 lea      rcx, [rax + 1]
0x00000060: 48890e                   mov      qword ptr [rsi], rcx
0x00000063: 4883c009                 add      rax, 9
0x00000067: 84d2                     test     dl, dl
0x00000069: 4839c8                   cmp      rax, rcx
0x0000006c: 720f                     jb       0x7d
0x0000006e: 488906                   mov      qword ptr [rsi], rax
0x00000071: 48c70708000000           mov      qword ptr [rdi], 8
0x00000078: 4889f8                   mov      rax, rdi
0x0000007b: 59                       pop      rcx
0x0000007c: c3                       ret
0x0000007d: 488d3d00000000           lea      rdi, [rip]
0x00000084: ff1500000000             call     qword ptr [rip]

## whole_element_copy_pic/main
; symbol _ZN18vecdeque_candidate23encode_vecdeque_element17h9950c15bb031c8dbE
0x00000000: 55                       push     rbp
0x00000001: 4157                     push     r15
0x00000003: 4156                     push     r14
0x00000005: 4155                     push     r13
0x00000007: 4154                     push     r12
0x00000009: 53                       push     rbx
0x0000000a: 4881ecc8000000           sub      rsp, 0xc8
0x00000011: 4889d5                   mov      rbp, rdx
0x00000014: 4989f4                   mov      r12, rsi
0x00000017: 4889fb                   mov      rbx, rdi
0x0000001a: 488d7210                 lea      rsi, [rdx + 0x10]
0x0000001e: 4d8b6c2418               mov      r13, qword ptr [r12 + 0x18]
0x00000023: 488d7c2460               lea      rdi, [rsp + 0x60]
0x00000028: 31d2                     xor      edx, edx
0x0000002a: 4c89e9                   mov      rcx, r13
0x0000002d: ff1500000000             call     qword ptr [rip]
0x00000033: 837c246008               cmp      dword ptr [rsp + 0x60], 8
0x00000038: 7537                     jne      0x71
0x0000003a: 4d85ed                   test     r13, r13
0x0000003d: 48895c2408               mov      qword ptr [rsp + 8], rbx
0x00000042: 7443                     je       0x87
0x00000044: 498b0c24                 mov      rcx, qword ptr [r12]
0x00000048: 498b442410               mov      rax, qword ptr [r12 + 0x10]
0x0000004d: 31d2                     xor      edx, edx
0x0000004f: 4839c8                   cmp      rax, rcx
0x00000052: 480f43d1                 cmovae   rdx, rcx
0x00000056: 4829d0                   sub      rax, rdx
0x00000059: 4889ce                   mov      rsi, rcx
0x0000005c: 4829c6                   sub      rsi, rax
0x0000005f: 4c89ea                   mov      rdx, r13
0x00000062: 4829f2                   sub      rdx, rsi
0x00000065: 7726                     ja       0x8d
0x00000067: 4901c5                   add      r13, rax
0x0000006a: 31d2                     xor      edx, edx
0x0000006c: 4c89e9                   mov      rcx, r13
0x0000006f: eb1c                     jmp      0x8d
0x00000071: 0f10442460               movups   xmm0, xmmword ptr [rsp + 0x60]
0x00000076: 0f104c2470               movups   xmm1, xmmword ptr [rsp + 0x70]
0x0000007b: 0f114b10                 movups   xmmword ptr [rbx + 0x10], xmm1
0x0000007f: 0f1103                   movups   xmmword ptr [rbx], xmm0
0x00000082: e97b010000               jmp      0x202
0x00000087: 31c0                     xor      eax, eax
0x00000089: 31c9                     xor      ecx, ecx
0x0000008b: 31d2                     xor      edx, edx
0x0000008d: 488d7510                 lea      rsi, [rbp + 0x10]
0x00000091: 498b7c2408               mov      rdi, qword ptr [r12 + 8]
0x00000096: 4c8d2c40                 lea      r13, [rax + rax*2]
0x0000009a: 49c1e505                 shl      r13, 5
0x0000009e: 4901fd                   add      r13, rdi
0x000000a1: 488d0449                 lea      rax, [rcx + rcx*2]
0x000000a5: 48c1e005                 shl      rax, 5
0x000000a9: 4801f8                   add      rax, rdi
0x000000ac: 4889442418               mov      qword ptr [rsp + 0x18], rax
0x000000b1: 488d0452                 lea      rax, [rdx + rdx*2]
0x000000b5: 48c1e005                 shl      rax, 5
0x000000b9: 48897c2410               mov      qword ptr [rsp + 0x10], rdi
0x000000be: 4801f8                   add      rax, rdi
0x000000c1: 4c8d7c2440               lea      r15, [rsp + 0x40]
0x000000c6: 488b0d00000000           mov      rcx, qword ptr [rip]
0x000000cd: 4c3b6c2418               cmp      r13, qword ptr [rsp + 0x18]
0x000000d2: 741c                     je       0xf0
0x000000d4: 6666662e0f1f840000000000 nop      word ptr cs:[rax + rax]
0x000000e0: 4c89eb                   mov      rbx, r13
0x000000e3: 4989c5                   mov      r13, rax
0x000000e6: eb20                     jmp      0x108
0x000000e8: 0f1f840000000000         nop      dword ptr [rax + rax]
0x000000f0: 4889442418               mov      qword ptr [rsp + 0x18], rax
0x000000f5: 488b5c2410               mov      rbx, qword ptr [rsp + 0x10]
0x000000fa: 4839c3                   cmp      rbx, rax
0x000000fd: 4c896c2410               mov      qword ptr [rsp + 0x10], r13
0x00000102: 0f840f010000             je       0x217
0x00000108: 0f104350                 movups   xmm0, xmmword ptr [rbx + 0x50]
0x0000010c: 0f298424b0000000         movaps   xmmword ptr [rsp + 0xb0], xmm0
0x00000114: 0f104340                 movups   xmm0, xmmword ptr [rbx + 0x40]
0x00000118: 0f298424a0000000         movaps   xmmword ptr [rsp + 0xa0], xmm0
0x00000120: 0f1003                   movups   xmm0, xmmword ptr [rbx]
0x00000123: 0f104b10                 movups   xmm1, xmmword ptr [rbx + 0x10]
0x00000127: 0f105320                 movups   xmm2, xmmword ptr [rbx + 0x20]
0x0000012b: 0f105b30                 movups   xmm3, xmmword ptr [rbx + 0x30]
0x0000012f: 0f299c2490000000         movaps   xmmword ptr [rsp + 0x90], xmm3
0x00000137: 0f29942480000000         movaps   xmmword ptr [rsp + 0x80], xmm2
0x0000013f: 0f294c2470               movaps   xmmword ptr [rsp + 0x70], xmm1
0x00000144: 0f29442460               movaps   xmmword ptr [rsp + 0x60], xmm0
0x00000149: 488b06                   mov      rax, qword ptr [rsi]
0x0000014c: 4883f8ec                 cmp      rax, -0x14
0x00000150: 0f83cf000000             jae      0x225
0x00000156: 4883c014                 add      rax, 0x14
0x0000015a: 48894510                 mov      qword ptr [rbp + 0x10], rax
0x0000015e: 4c89ff                   mov      rdi, r15
0x00000161: 488d742478               lea      rsi, [rsp + 0x78]
0x00000166: 4889ea                   mov      rdx, rbp
0x00000169: 4989ec                   mov      r12, rbp
0x0000016c: 4889cd                   mov      rbp, rcx
0x0000016f: ffd1                     call     rcx
0x00000171: 488b442440               mov      rax, qword ptr [rsp + 0x40]
0x00000176: 4883f808                 cmp      rax, 8
0x0000017a: 7558                     jne      0x1d4
0x0000017c: 4d89fe                   mov      r14, r15
0x0000017f: 4c89ff                   mov      rdi, r15
0x00000182: 488db42498000000         lea      rsi, [rsp + 0x98]
0x0000018a: 4c89e2                   mov      rdx, r12
0x0000018d: 4989ef                   mov      r15, rbp
0x00000190: ffd5                     call     rbp
0x00000192: 488b442440               mov      rax, qword ptr [rsp + 0x40]
0x00000197: 4883f808                 cmp      rax, 8
0x0000019b: 7537                     jne      0x1d4
0x0000019d: 498d742410               lea      rsi, [r12 + 0x10]
0x000001a2: 488b06                   mov      rax, qword ptr [rsi]
0x000001a5: 4883f8ff                 cmp      rax, -1
0x000001a9: 747a                     je       0x225
0x000001ab: 4c89e5                   mov      rbp, r12
0x000001ae: 4883c360                 add      rbx, 0x60
0x000001b2: 48ffc0                   inc      rax
0x000001b5: 488906                   mov      qword ptr [rsi], rax
0x000001b8: 4c89e8                   mov      rax, r13
0x000001bb: 4989dd                   mov      r13, rbx
0x000001be: 4c89f9                   mov      rcx, r15
0x000001c1: 4d89f7                   mov      r15, r14
0x000001c4: 4c3b6c2418               cmp      r13, qword ptr [rsp + 0x18]
0x000001c9: 0f8511ffffff             jne      0xe0
0x000001cf: e91cffffff               jmp      0xf0
0x000001d4: 488b4c2458               mov      rcx, qword ptr [rsp + 0x58]
0x000001d9: 48894c2430               mov      qword ptr [rsp + 0x30], rcx
0x000001de: 0f10442448               movups   xmm0, xmmword ptr [rsp + 0x48]
0x000001e3: 0f29442420               movaps   xmmword ptr [rsp + 0x20], xmm0
0x000001e8: 488b5c2408               mov      rbx, qword ptr [rsp + 8]
0x000001ed: 488903                   mov      qword ptr [rbx], rax
0x000001f0: 0f28442420               movaps   xmm0, xmmword ptr [rsp + 0x20]
0x000001f5: 0f114308                 movups   xmmword ptr [rbx + 8], xmm0
0x000001f9: 488b442430               mov      rax, qword ptr [rsp + 0x30]
0x000001fe: 48894318                 mov      qword ptr [rbx + 0x18], rax
0x00000202: 4889d8                   mov      rax, rbx
0x00000205: 4881c4c8000000           add      rsp, 0xc8
0x0000020c: 5b                       pop      rbx
0x0000020d: 415c                     pop      r12
0x0000020f: 415d                     pop      r13
0x00000211: 415e                     pop      r14
0x00000213: 415f                     pop      r15
0x00000215: 5d                       pop      rbp
0x00000216: c3                       ret
0x00000217: 488b5c2408               mov      rbx, qword ptr [rsp + 8]
0x0000021c: 48c70308000000           mov      qword ptr [rbx], 8
0x00000223: ebdd                     jmp      0x202
0x00000225: 488d3d00000000           lea      rdi, [rip]
0x0000022c: ff1500000000             call     qword ptr [rip]

## whole_element_copy_pic/array
; symbol _ZN63_$LT$$u5b$T$u3b$$u20$N$u5d$$u20$as$u20$bincode_fork..Encode$GT$6encode17heeb576097f1ed0cbE
0x00000000: 4157                     push     r15
0x00000002: 4156                     push     r14
0x00000004: 53                       push     rbx
0x00000005: 4883ec20                 sub      rsp, 0x20
0x00000009: 4989d6                   mov      r14, rdx
0x0000000c: 4989f7                   mov      r15, rsi
0x0000000f: 4889fb                   mov      rbx, rdi
0x00000012: 4983c610                 add      r14, 0x10
0x00000016: 488b0e                   mov      rcx, qword ptr [rsi]
0x00000019: 4889e7                   mov      rdi, rsp
0x0000001c: 4c89f6                   mov      rsi, r14
0x0000001f: 31d2                     xor      edx, edx
0x00000021: ff1500000000             call     qword ptr [rip]
0x00000027: 833c2408                 cmp      dword ptr [rsp], 8
0x0000002b: 7551                     jne      0x7e
0x0000002d: 498b4f08                 mov      rcx, qword ptr [r15 + 8]
0x00000031: 4889e7                   mov      rdi, rsp
0x00000034: 4c89f6                   mov      rsi, r14
0x00000037: 31d2                     xor      edx, edx
0x00000039: ff1500000000             call     qword ptr [rip]
0x0000003f: 833c2408                 cmp      dword ptr [rsp], 8
0x00000043: 7539                     jne      0x7e
0x00000045: 498b4f10                 mov      rcx, qword ptr [r15 + 0x10]
0x00000049: 4889e7                   mov      rdi, rsp
0x0000004c: 4c89f6                   mov      rsi, r14
0x0000004f: 31d2                     xor      edx, edx
0x00000051: ff1500000000             call     qword ptr [rip]
0x00000057: 833c2408                 cmp      dword ptr [rsp], 8
0x0000005b: 7521                     jne      0x7e
0x0000005d: 498b4f18                 mov      rcx, qword ptr [r15 + 0x18]
0x00000061: 4889e7                   mov      rdi, rsp
0x00000064: 4c89f6                   mov      rsi, r14
0x00000067: 31d2                     xor      edx, edx
0x00000069: ff1500000000             call     qword ptr [rip]
0x0000006f: 833c2408                 cmp      dword ptr [rsp], 8
0x00000073: 7509                     jne      0x7e
0x00000075: 48c70308000000           mov      qword ptr [rbx], 8
0x0000007c: eb10                     jmp      0x8e
0x0000007e: 0f100424                 movups   xmm0, xmmword ptr [rsp]
0x00000082: 0f104c2410               movups   xmm1, xmmword ptr [rsp + 0x10]
0x00000087: 0f114b10                 movups   xmmword ptr [rbx + 0x10], xmm1
0x0000008b: 0f1103                   movups   xmmword ptr [rbx], xmm0
0x0000008e: 4889d8                   mov      rax, rbx
0x00000091: 4883c420                 add      rsp, 0x20
0x00000095: 5b                       pop      rbx
0x00000096: 415e                     pop      r14
0x00000098: 415f                     pop      r15
0x0000009a: c3                       ret

## whole_element_copy_pic/varint
; symbol _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE
0x00000000: 50                       push     rax
0x00000001: 4881f9fb000000           cmp      rcx, 0xfb
0x00000008: 730e                     jae      0x18
0x0000000a: 488b06                   mov      rax, qword ptr [rsi]
0x0000000d: 4883f8ff                 cmp      rax, -1
0x00000011: 746a                     je       0x7d
0x00000013: 48ffc0                   inc      rax
0x00000016: eb56                     jmp      0x6e
0x00000018: 4881f900000100           cmp      rcx, 0x10000
0x0000001f: 7316                     jae      0x37
0x00000021: 488b06                   mov      rax, qword ptr [rsi]
0x00000024: 4883f8ff                 cmp      rax, -1
0x00000028: 7453                     je       0x7d
0x0000002a: 488d4801                 lea      rcx, [rax + 1]
0x0000002e: 48890e                   mov      qword ptr [rsi], rcx
0x00000031: 4883c003                 add      rax, 3
0x00000035: eb30                     jmp      0x67
0x00000037: 48c1e920                 shr      rcx, 0x20
0x0000003b: 7516                     jne      0x53
0x0000003d: 488b06                   mov      rax, qword ptr [rsi]
0x00000040: 4883f8ff                 cmp      rax, -1
0x00000044: 7437                     je       0x7d
0x00000046: 488d4801                 lea      rcx, [rax + 1]
0x0000004a: 48890e                   mov      qword ptr [rsi], rcx
0x0000004d: 4883c005                 add      rax, 5
0x00000051: eb14                     jmp      0x67
0x00000053: 488b06                   mov      rax, qword ptr [rsi]
0x00000056: 4883f8ff                 cmp      rax, -1
0x0000005a: 7421                     je       0x7d
0x0000005c: 488d4801                 lea      rcx, [rax + 1]
0x00000060: 48890e                   mov      qword ptr [rsi], rcx
0x00000063: 4883c009                 add      rax, 9
0x00000067: 84d2                     test     dl, dl
0x00000069: 4839c8                   cmp      rax, rcx
0x0000006c: 720f                     jb       0x7d
0x0000006e: 488906                   mov      qword ptr [rsi], rax
0x00000071: 48c70708000000           mov      qword ptr [rdi], 8
0x00000078: 4889f8                   mov      rax, rdi
0x0000007b: 59                       pop      rcx
0x0000007c: c3                       ret
0x0000007d: 488d3d00000000           lea      rdi, [rip]
0x00000084: ff1500000000             call     qword ptr [rip]

## opaque_temporary_static/main
; symbol _ZN18vecdeque_candidate23encode_vecdeque_element17h9950c15bb031c8dbE
0x00000000: 55                       push     rbp
0x00000001: 4157                     push     r15
0x00000003: 4156                     push     r14
0x00000005: 4155                     push     r13
0x00000007: 4154                     push     r12
0x00000009: 53                       push     rbx
0x0000000a: 4881eca8000000           sub      rsp, 0xa8
0x00000011: 4989f4                   mov      r12, rsi
0x00000014: 4889fb                   mov      rbx, rdi
0x00000017: 4989d6                   mov      r14, rdx
0x0000001a: 488d7210                 lea      rsi, [rdx + 0x10]
0x0000001e: 4d8b6c2418               mov      r13, qword ptr [r12 + 0x18]
0x00000023: 488d7c2408               lea      rdi, [rsp + 8]
0x00000028: 31d2                     xor      edx, edx
0x0000002a: 4c89e9                   mov      rcx, r13
0x0000002d: e800000000               call     0x32
; relocation +0x2e R_X86_64_PLT32 _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE addend=-4
0x00000032: 837c240808               cmp      dword ptr [rsp + 8], 8
0x00000037: 7537                     jne      0x70
0x00000039: 4d85ed                   test     r13, r13
0x0000003c: 48895c2428               mov      qword ptr [rsp + 0x28], rbx
0x00000041: 7443                     je       0x86
0x00000043: 498b0c24                 mov      rcx, qword ptr [r12]
0x00000047: 498b442410               mov      rax, qword ptr [r12 + 0x10]
0x0000004c: 31d2                     xor      edx, edx
0x0000004e: 4839c8                   cmp      rax, rcx
0x00000051: 480f43d1                 cmovae   rdx, rcx
0x00000055: 4829d0                   sub      rax, rdx
0x00000058: 4889ce                   mov      rsi, rcx
0x0000005b: 4829c6                   sub      rsi, rax
0x0000005e: 4c89ea                   mov      rdx, r13
0x00000061: 4829f2                   sub      rdx, rsi
0x00000064: 7726                     ja       0x8c
0x00000066: 4901c5                   add      r13, rax
0x00000069: 31d2                     xor      edx, edx
0x0000006b: 4c89e9                   mov      rcx, r13
0x0000006e: eb1c                     jmp      0x8c
0x00000070: 0f10442408               movups   xmm0, xmmword ptr [rsp + 8]
0x00000075: 0f104c2418               movups   xmm1, xmmword ptr [rsp + 0x18]
0x0000007a: 0f114b10                 movups   xmmword ptr [rbx + 0x10], xmm1
0x0000007e: 0f1103                   movups   xmmword ptr [rbx], xmm0
0x00000081: e968010000               jmp      0x1ee
0x00000086: 31c0                     xor      eax, eax
0x00000088: 31c9                     xor      ecx, ecx
0x0000008a: 31d2                     xor      edx, edx
0x0000008c: 4d8d4610                 lea      r8, [r14 + 0x10]
0x00000090: 498b742408               mov      rsi, qword ptr [r12 + 8]
0x00000095: 4c8d3c40                 lea      r15, [rax + rax*2]
0x00000099: 49c1e705                 shl      r15, 5
0x0000009d: 4901f7                   add      r15, rsi
0x000000a0: 488d0449                 lea      rax, [rcx + rcx*2]
0x000000a4: 48c1e005                 shl      rax, 5
0x000000a8: 4801f0                   add      rax, rsi
0x000000ab: 4889442438               mov      qword ptr [rsp + 0x38], rax
0x000000b0: 488d0452                 lea      rax, [rdx + rdx*2]
0x000000b4: 48c1e005                 shl      rax, 5
0x000000b8: 4889742430               mov      qword ptr [rsp + 0x30], rsi
0x000000bd: 4801f0                   add      rax, rsi
0x000000c0: 488db42480000000         lea      rsi, [rsp + 0x80]
0x000000c8: 4c8d642408               lea      r12, [rsp + 8]
0x000000cd: 4d89f5                   mov      r13, r14
0x000000d0: 4c3b7c2438               cmp      r15, qword ptr [rsp + 0x38]
0x000000d5: 7419                     je       0xf0
0x000000d7: 660f1f840000000000       nop      word ptr [rax + rax]
0x000000e0: 4c89fb                   mov      rbx, r15
0x000000e3: 4989c7                   mov      r15, rax
0x000000e6: eb20                     jmp      0x108
0x000000e8: 0f1f840000000000         nop      dword ptr [rax + rax]
0x000000f0: 4889442438               mov      qword ptr [rsp + 0x38], rax
0x000000f5: 488b5c2430               mov      rbx, qword ptr [rsp + 0x30]
0x000000fa: 4839c3                   cmp      rbx, rax
0x000000fd: 4c897c2430               mov      qword ptr [rsp + 0x30], r15
0x00000102: 0f84fb000000             je       0x203
0x00000108: 0f104318                 movups   xmm0, xmmword ptr [rbx + 0x18]
0x0000010c: 0f104b28                 movups   xmm1, xmmword ptr [rbx + 0x28]
0x00000110: 0f298c2490000000         movaps   xmmword ptr [rsp + 0x90], xmm1
0x00000118: 0f29842480000000         movaps   xmmword ptr [rsp + 0x80], xmm0
0x00000120: 0f104338                 movups   xmm0, xmmword ptr [rbx + 0x38]
0x00000124: 0f104b48                 movups   xmm1, xmmword ptr [rbx + 0x48]
0x00000128: 0f294c2470               movaps   xmmword ptr [rsp + 0x70], xmm1
0x0000012d: 0f29442460               movaps   xmmword ptr [rsp + 0x60], xmm0
0x00000132: 4889742408               mov      qword ptr [rsp + 8], rsi
0x00000137: 488d442460               lea      rax, [rsp + 0x60]
0x0000013c: 4889442410               mov      qword ptr [rsp + 0x10], rax
0x00000141: 498b00                   mov      rax, qword ptr [r8]
0x00000144: 4883f8ec                 cmp      rax, -0x14
0x00000148: 0f83c3000000             jae      0x211
0x0000014e: 4883c014                 add      rax, 0x14
0x00000152: 49894510                 mov      qword ptr [r13 + 0x10], rax
0x00000156: 4c89e7                   mov      rdi, r12
0x00000159: 4889f5                   mov      rbp, rsi
0x0000015c: 4c89ea                   mov      rdx, r13
0x0000015f: e800000000               call     0x164
; relocation +0x160 R_X86_64_PLT32 _ZN63_$LT$$u5b$T$u3b$$u20$N$u5d$$u20$as$u20$bincode_fork..Encode$GT$6encode17heeb576097f1ed0cbE addend=-4
0x00000164: 488b442408               mov      rax, qword ptr [rsp + 8]
0x00000169: 4883f808                 cmp      rax, 8
0x0000016d: 7551                     jne      0x1c0
0x0000016f: 4d89e6                   mov      r14, r12
0x00000172: 4c89e7                   mov      rdi, r12
0x00000175: 488d742460               lea      rsi, [rsp + 0x60]
0x0000017a: 4c89ea                   mov      rdx, r13
0x0000017d: e800000000               call     0x182
; relocation +0x17e R_X86_64_PLT32 _ZN63_$LT$$u5b$T$u3b$$u20$N$u5d$$u20$as$u20$bincode_fork..Encode$GT$6encode17heeb576097f1ed0cbE addend=-4
0x00000182: 488b442408               mov      rax, qword ptr [rsp + 8]
0x00000187: 4883f808                 cmp      rax, 8
0x0000018b: 7533                     jne      0x1c0
0x0000018d: 4d8d4510                 lea      r8, [r13 + 0x10]
0x00000191: 498b00                   mov      rax, qword ptr [r8]
0x00000194: 4883f8ff                 cmp      rax, -1
0x00000198: 7477                     je       0x211
0x0000019a: 4883c360                 add      rbx, 0x60
0x0000019e: 48ffc0                   inc      rax
0x000001a1: 498900                   mov      qword ptr [r8], rax
0x000001a4: 4c89f8                   mov      rax, r15
0x000001a7: 4989df                   mov      r15, rbx
0x000001aa: 4889ee                   mov      rsi, rbp
0x000001ad: 4d89f4                   mov      r12, r14
0x000001b0: 4c3b7c2438               cmp      r15, qword ptr [rsp + 0x38]
0x000001b5: 0f8525ffffff             jne      0xe0
0x000001bb: e930ffffff               jmp      0xf0
0x000001c0: 488b4c2420               mov      rcx, qword ptr [rsp + 0x20]
0x000001c5: 48894c2450               mov      qword ptr [rsp + 0x50], rcx
0x000001ca: 0f10442410               movups   xmm0, xmmword ptr [rsp + 0x10]
0x000001cf: 0f29442440               movaps   xmmword ptr [rsp + 0x40], xmm0
0x000001d4: 488b5c2428               mov      rbx, qword ptr [rsp + 0x28]
0x000001d9: 488903                   mov      qword ptr [rbx], rax
0x000001dc: 0f28442440               movaps   xmm0, xmmword ptr [rsp + 0x40]
0x000001e1: 0f114308                 movups   xmmword ptr [rbx + 8], xmm0
0x000001e5: 488b442450               mov      rax, qword ptr [rsp + 0x50]
0x000001ea: 48894318                 mov      qword ptr [rbx + 0x18], rax
0x000001ee: 4889d8                   mov      rax, rbx
0x000001f1: 4881c4a8000000           add      rsp, 0xa8
0x000001f8: 5b                       pop      rbx
0x000001f9: 415c                     pop      r12
0x000001fb: 415d                     pop      r13
0x000001fd: 415e                     pop      r14
0x000001ff: 415f                     pop      r15
0x00000201: 5d                       pop      rbp
0x00000202: c3                       ret
0x00000203: 488b5c2428               mov      rbx, qword ptr [rsp + 0x28]
0x00000208: 48c70308000000           mov      qword ptr [rbx], 8
0x0000020f: ebdd                     jmp      0x1ee
0x00000211: bf00000000               mov      edi, 0
; relocation +0x212 R_X86_64_GOTPCRELX  addend=0
0x00000216: e800000000               call     0x21b
; relocation +0x217 R_X86_64_PLT32 _RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow addend=-4

## opaque_temporary_static/array
; symbol _ZN63_$LT$$u5b$T$u3b$$u20$N$u5d$$u20$as$u20$bincode_fork..Encode$GT$6encode17heeb576097f1ed0cbE
0x00000000: 4157                     push     r15
0x00000002: 4156                     push     r14
0x00000004: 53                       push     rbx
0x00000005: 4883ec20                 sub      rsp, 0x20
0x00000009: 4989d6                   mov      r14, rdx
0x0000000c: 4989f7                   mov      r15, rsi
0x0000000f: 4889fb                   mov      rbx, rdi
0x00000012: 4983c610                 add      r14, 0x10
0x00000016: 488b0e                   mov      rcx, qword ptr [rsi]
0x00000019: 4889e7                   mov      rdi, rsp
0x0000001c: 4c89f6                   mov      rsi, r14
0x0000001f: 31d2                     xor      edx, edx
0x00000021: e800000000               call     0x26
; relocation +0x22 R_X86_64_PLT32 _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE addend=-4
0x00000026: 833c2408                 cmp      dword ptr [rsp], 8
0x0000002a: 754e                     jne      0x7a
0x0000002c: 498b4f08                 mov      rcx, qword ptr [r15 + 8]
0x00000030: 4889e7                   mov      rdi, rsp
0x00000033: 4c89f6                   mov      rsi, r14
0x00000036: 31d2                     xor      edx, edx
0x00000038: e800000000               call     0x3d
; relocation +0x39 R_X86_64_PLT32 _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE addend=-4
0x0000003d: 833c2408                 cmp      dword ptr [rsp], 8
0x00000041: 7537                     jne      0x7a
0x00000043: 498b4f10                 mov      rcx, qword ptr [r15 + 0x10]
0x00000047: 4889e7                   mov      rdi, rsp
0x0000004a: 4c89f6                   mov      rsi, r14
0x0000004d: 31d2                     xor      edx, edx
0x0000004f: e800000000               call     0x54
; relocation +0x50 R_X86_64_PLT32 _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE addend=-4
0x00000054: 833c2408                 cmp      dword ptr [rsp], 8
0x00000058: 7520                     jne      0x7a
0x0000005a: 498b4f18                 mov      rcx, qword ptr [r15 + 0x18]
0x0000005e: 4889e7                   mov      rdi, rsp
0x00000061: 4c89f6                   mov      rsi, r14
0x00000064: 31d2                     xor      edx, edx
0x00000066: e800000000               call     0x6b
; relocation +0x67 R_X86_64_PLT32 _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE addend=-4
0x0000006b: 833c2408                 cmp      dword ptr [rsp], 8
0x0000006f: 7509                     jne      0x7a
0x00000071: 48c70308000000           mov      qword ptr [rbx], 8
0x00000078: eb10                     jmp      0x8a
0x0000007a: 0f100424                 movups   xmm0, xmmword ptr [rsp]
0x0000007e: 0f104c2410               movups   xmm1, xmmword ptr [rsp + 0x10]
0x00000083: 0f114b10                 movups   xmmword ptr [rbx + 0x10], xmm1
0x00000087: 0f1103                   movups   xmmword ptr [rbx], xmm0
0x0000008a: 4889d8                   mov      rax, rbx
0x0000008d: 4883c420                 add      rsp, 0x20
0x00000091: 5b                       pop      rbx
0x00000092: 415e                     pop      r14
0x00000094: 415f                     pop      r15
0x00000096: c3                       ret

## opaque_temporary_static/varint
; symbol _ZN12bincode_fork17varint_encode_u6417h3ccfd26c23edea7fE
0x00000000: 50                       push     rax
0x00000001: 4881f9fb000000           cmp      rcx, 0xfb
0x00000008: 730e                     jae      0x18
0x0000000a: 488b06                   mov      rax, qword ptr [rsi]
0x0000000d: 4883f8ff                 cmp      rax, -1
0x00000011: 746a                     je       0x7d
0x00000013: 48ffc0                   inc      rax
0x00000016: eb56                     jmp      0x6e
0x00000018: 4881f900000100           cmp      rcx, 0x10000
0x0000001f: 7316                     jae      0x37
0x00000021: 488b06                   mov      rax, qword ptr [rsi]
0x00000024: 4883f8ff                 cmp      rax, -1
0x00000028: 7453                     je       0x7d
0x0000002a: 488d4801                 lea      rcx, [rax + 1]
0x0000002e: 48890e                   mov      qword ptr [rsi], rcx
0x00000031: 4883c003                 add      rax, 3
0x00000035: eb30                     jmp      0x67
0x00000037: 48c1e920                 shr      rcx, 0x20
0x0000003b: 7516                     jne      0x53
0x0000003d: 488b06                   mov      rax, qword ptr [rsi]
0x00000040: 4883f8ff                 cmp      rax, -1
0x00000044: 7437                     je       0x7d
0x00000046: 488d4801                 lea      rcx, [rax + 1]
0x0000004a: 48890e                   mov      qword ptr [rsi], rcx
0x0000004d: 4883c005                 add      rax, 5
0x00000051: eb14                     jmp      0x67
0x00000053: 488b06                   mov      rax, qword ptr [rsi]
0x00000056: 4883f8ff                 cmp      rax, -1
0x0000005a: 7421                     je       0x7d
0x0000005c: 488d4801                 lea      rcx, [rax + 1]
0x00000060: 48890e                   mov      qword ptr [rsi], rcx
0x00000063: 4883c009                 add      rax, 9
0x00000067: 84d2                     test     dl, dl
0x00000069: 4839c8                   cmp      rax, rcx
0x0000006c: 720f                     jb       0x7d
0x0000006e: 488906                   mov      qword ptr [rsi], rax
0x00000071: 48c70708000000           mov      qword ptr [rdi], 8
0x00000078: 4889f8                   mov      rax, rdi
0x0000007b: 59                       pop      rcx
0x0000007c: c3                       ret
0x0000007d: bf00000000               mov      edi, 0
; relocation +0x7e R_X86_64_GOTPCRELX  addend=0
0x00000082: e800000000               call     0x87
; relocation +0x83 R_X86_64_PLT32 _RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow addend=-4
