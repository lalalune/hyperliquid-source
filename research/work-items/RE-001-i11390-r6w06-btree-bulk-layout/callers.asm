0x23b0fb0 4157 push r15
0x23b0fb2 4156 push r14
0x23b0fb4 4154 push r12
0x23b0fb6 53 push rbx
0x23b0fb7 4881ecd8000000 sub rsp, 0xd8
0x23b0fbe 4889fb mov rbx, rdi
0x23b0fc1 0f1006 movups xmm0, xmmword ptr [rsi]
0x23b0fc4 0f104e10 movups xmm1, xmmword ptr [rsi + 0x10]
0x23b0fc8 0f294c2450 movaps xmmword ptr [rsp + 0x50], xmm1
0x23b0fcd 0f29442440 movaps xmmword ptr [rsp + 0x40], xmm0
0x23b0fd2 488d7c2410 lea rdi, [rsp + 0x10]
0x23b0fd7 488d742440 lea rsi, [rsp + 0x40]
0x23b0fdc e83fbdfbff call 0x236cd20
0x23b0fe1 488b742420 mov rsi, qword ptr [rsp + 0x20]
0x23b0fe6 4885f6 test rsi, rsi
0x23b0fe9 0f84c0000000 je 0x23b10af
0x23b0fef 488b7c2418 mov rdi, qword ptr [rsp + 0x18]
0x23b0ff4 488d44240f lea rax, [rsp + 0xf]
0x23b0ff9 4889442440 mov qword ptr [rsp + 0x40], rax
0x23b0ffe 4883fe01 cmp rsi, 1
0x23b1002 0f85e3000000 jne 0x23b10eb
0x23b1008 4c8b742410 mov r14, qword ptr [rsp + 0x10]
0x23b100d 4c8b7c2418 mov r15, qword ptr [rsp + 0x18]
0x23b1012 4c8b642420 mov r12, qword ptr [rsp + 0x20]
0x23b1017 bfb0040000 mov edi, 0x4b0
0x23b101c ff155ee41204 call qword ptr [rip + 0x412e45e]
0x23b1022 4885c0 test rax, rax
0x23b1025 0f84da000000 je 0x23b1105
0x23b102b 48c70000000000 mov qword ptr [rax], 0
0x23b1032 66c780ae0400000000 mov word ptr [rax + 0x4ae], 0
0x23b103b 48c744243800000000 mov qword ptr [rsp + 0x38], 0
0x23b1044 4889442430 mov qword ptr [rsp + 0x30], rax
0x23b1049 48c744242800000000 mov qword ptr [rsp + 0x28], 0
0x23b1052 496bc470 imul rax, r12, 0x70
0x23b1056 4c01f8 add rax, r15
0x23b1059 48b90100000000000080 movabs rcx, 0x8000000000000001
0x23b1063 48894c2458 mov qword ptr [rsp + 0x58], rcx
0x23b1068 4c89bc24b0000000 mov qword ptr [rsp + 0xb0], r15
0x23b1070 4c89bc24b8000000 mov qword ptr [rsp + 0xb8], r15
0x23b1078 4c89b424c0000000 mov qword ptr [rsp + 0xc0], r14
0x23b1080 48898424c8000000 mov qword ptr [rsp + 0xc8], rax
0x23b1088 488d7c2430 lea rdi, [rsp + 0x30]
0x23b108d 488d742440 lea rsi, [rsp + 0x40]
0x23b1092 488d542428 lea rdx, [rsp + 0x28]
0x23b1097 e8646c95ff call 0x1d07d00
0x23b109c 0f10442430 movups xmm0, xmmword ptr [rsp + 0x30]
0x23b10a1 488b442428 mov rax, qword ptr [rsp + 0x28]
0x23b10a6 0f1103 movups xmmword ptr [rbx], xmm0
0x23b10a9 48894310 mov qword ptr [rbx + 0x10], rax
0x23b10ad eb2a jmp 0x23b10d9
0x23b10af 48c70300000000 mov qword ptr [rbx], 0
0x23b10b6 48c7431000000000 mov qword ptr [rbx + 0x10], 0
0x23b10be 488b442410 mov rax, qword ptr [rsp + 0x10]
0x23b10c3 4885c0 test rax, rax
0x23b10c6 7411 je 0x23b10d9
0x23b10c8 488b7c2418 mov rdi, qword ptr [rsp + 0x18]
0x23b10cd 486bf070 imul rsi, rax, 0x70
0x23b10d1 31d2 xor edx, edx
0x23b10d3 ff15c7e31204 call qword ptr [rip + 0x412e3c7]
0x23b10d9 4889d8 mov rax, rbx
0x23b10dc 4881c4d8000000 add rsp, 0xd8
0x23b10e3 5b pop rbx
0x23b10e4 415c pop r12
0x23b10e6 415e pop r14
0x23b10e8 415f pop r15
0x23b10ea c3 ret
0x23b10eb 4883fe15 cmp rsi, 0x15
0x23b10ef 7326 jae 0x23b1117
0x23b10f1 488d4c2440 lea rcx, [rsp + 0x40]
0x23b10f6 ba01000000 mov edx, 1
0x23b10fb e8c0b83100 call 0x26cc9c0
0x23b1100 e903ffffff jmp 0x23b1008
0x23b1105 bf08000000 mov edi, 8
0x23b110a beb0040000 mov esi, 0x4b0
0x23b110f ff157be31204 call qword ptr [rip + 0x412e37b]
0x23b1115 0f0b ud2
0x23b1117 488d542440 lea rdx, [rsp + 0x40]
0x23b111c ff15e6451304 call qword ptr [rip + 0x41345e6]
0x23b1122 e9e1feffff jmp 0x23b1008
0x23b1127 4889c3 mov rbx, rax
0x23b112a 488d7c2410 lea rdi, [rsp + 0x10]
0x23b112f e8ccaa0700 call 0x242bc00
0x23b1134 eb13 jmp 0x23b1149
0x23b1136 ff1584e31204 call qword ptr [rip + 0x412e384]
0x23b113c 4889c3 mov rbx, rax
0x23b113f 488d7c2410 lea rdi, [rsp + 0x10]
0x23b1144 e8b7aa0700 call 0x242bc00
0x23b1149 4889df mov rdi, rbx
0x23b114c e8fff80304 call 0x63f0a50
0x23b1151 ff1569e31204 call qword ptr [rip + 0x412e369]
0x23b9d30 4157 push r15
0x23b9d32 4156 push r14
0x23b9d34 4154 push r12
0x23b9d36 53 push rbx
0x23b9d37 4881ecc8000000 sub rsp, 0xc8
0x23b9d3e 4889fb mov rbx, rdi
0x23b9d41 488d7c2408 lea rdi, [rsp + 8]
0x23b9d46 e8454cf1ff call 0x22ce990
0x23b9d4b 488b742418 mov rsi, qword ptr [rsp + 0x18]
0x23b9d50 4885f6 test rsi, rsi
0x23b9d53 0f84c0000000 je 0x23b9e19
0x23b9d59 488b7c2410 mov rdi, qword ptr [rsp + 0x10]
0x23b9d5e 488d442407 lea rax, [rsp + 7]
0x23b9d63 4889442438 mov qword ptr [rsp + 0x38], rax
0x23b9d68 4883fe01 cmp rsi, 1
0x23b9d6c 0f85e3000000 jne 0x23b9e55
0x23b9d72 4c8b742408 mov r14, qword ptr [rsp + 8]
0x23b9d77 4c8b7c2410 mov r15, qword ptr [rsp + 0x10]
0x23b9d7c 4c8b642418 mov r12, qword ptr [rsp + 0x18]
0x23b9d81 bfb0040000 mov edi, 0x4b0
0x23b9d86 ff15f4561204 call qword ptr [rip + 0x41256f4]
0x23b9d8c 4885c0 test rax, rax
0x23b9d8f 0f84da000000 je 0x23b9e6f
0x23b9d95 48c70000000000 mov qword ptr [rax], 0
0x23b9d9c 66c780ae0400000000 mov word ptr [rax + 0x4ae], 0
0x23b9da5 48c744243000000000 mov qword ptr [rsp + 0x30], 0
0x23b9dae 4889442428 mov qword ptr [rsp + 0x28], rax
0x23b9db3 48c744242000000000 mov qword ptr [rsp + 0x20], 0
0x23b9dbc 496bc470 imul rax, r12, 0x70
0x23b9dc0 4c01f8 add rax, r15
0x23b9dc3 48b90100000000000080 movabs rcx, 0x8000000000000001
0x23b9dcd 48894c2450 mov qword ptr [rsp + 0x50], rcx
0x23b9dd2 4c89bc24a8000000 mov qword ptr [rsp + 0xa8], r15
0x23b9dda 4c89bc24b0000000 mov qword ptr [rsp + 0xb0], r15
0x23b9de2 4c89b424b8000000 mov qword ptr [rsp + 0xb8], r14
0x23b9dea 48898424c0000000 mov qword ptr [rsp + 0xc0], rax
0x23b9df2 488d7c2428 lea rdi, [rsp + 0x28]
0x23b9df7 488d742438 lea rsi, [rsp + 0x38]
0x23b9dfc 488d542420 lea rdx, [rsp + 0x20]
0x23b9e01 e8fade94ff call 0x1d07d00
0x23b9e06 0f10442428 movups xmm0, xmmword ptr [rsp + 0x28]
0x23b9e0b 488b442420 mov rax, qword ptr [rsp + 0x20]
0x23b9e10 0f1103 movups xmmword ptr [rbx], xmm0
0x23b9e13 48894310 mov qword ptr [rbx + 0x10], rax
0x23b9e17 eb2a jmp 0x23b9e43
0x23b9e19 48c70300000000 mov qword ptr [rbx], 0
0x23b9e20 48c7431000000000 mov qword ptr [rbx + 0x10], 0
0x23b9e28 488b442408 mov rax, qword ptr [rsp + 8]
0x23b9e2d 4885c0 test rax, rax
0x23b9e30 7411 je 0x23b9e43
0x23b9e32 488b7c2410 mov rdi, qword ptr [rsp + 0x10]
0x23b9e37 486bf070 imul rsi, rax, 0x70
0x23b9e3b 31d2 xor edx, edx
0x23b9e3d ff155d561204 call qword ptr [rip + 0x412565d]
0x23b9e43 4889d8 mov rax, rbx
0x23b9e46 4881c4c8000000 add rsp, 0xc8
0x23b9e4d 5b pop rbx
0x23b9e4e 415c pop r12
0x23b9e50 415e pop r14
0x23b9e52 415f pop r15
0x23b9e54 c3 ret
0x23b9e55 4883fe15 cmp rsi, 0x15
0x23b9e59 7326 jae 0x23b9e81
0x23b9e5b 488d4c2438 lea rcx, [rsp + 0x38]
0x23b9e60 ba01000000 mov edx, 1
0x23b9e65 e8562b3100 call 0x26cc9c0
0x23b9e6a e903ffffff jmp 0x23b9d72
0x23b9e6f bf08000000 mov edi, 8
0x23b9e74 beb0040000 mov esi, 0x4b0
0x23b9e79 ff1511561204 call qword ptr [rip + 0x4125611]
0x23b9e7f 0f0b ud2
0x23b9e81 488d542438 lea rdx, [rsp + 0x38]
0x23b9e86 ff1534bb1204 call qword ptr [rip + 0x412bb34]
0x23b9e8c e9e1feffff jmp 0x23b9d72
0x23b9e91 4889c3 mov rbx, rax
0x23b9e94 488d7c2408 lea rdi, [rsp + 8]
0x23b9e99 e8621d0700 call 0x242bc00
0x23b9e9e eb13 jmp 0x23b9eb3
0x23b9ea0 ff151a561204 call qword ptr [rip + 0x412561a]
0x23b9ea6 4889c3 mov rbx, rax
0x23b9ea9 488d7c2408 lea rdi, [rsp + 8]
0x23b9eae e84d1d0700 call 0x242bc00
0x23b9eb3 4889df mov rdi, rbx
0x23b9eb6 e8956b0304 call 0x63f0a50
0x23b9ebb ff15ff551204 call qword ptr [rip + 0x41255ff]
