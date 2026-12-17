3c48c4c 498b7628 mov rsi, qword ptr [r14 + 0x28]
3c48c50 4885f6 test rsi, rsi
3c48c53 744b je 0x3c48ca0
3c48c55 0fb6442428 movzx eax, byte ptr [rsp + 0x28]
3c48c5a 3c05 cmp al, 5
3c48c5c 761d jbe 0x3c48c7b
3c48c5e 66c703ee00 mov word ptr [rbx], 0xee
3c48c63 488d053135b7fc lea rax, [rip - 0x348cacf]
3c48c6a 48894308 mov qword ptr [rbx + 8], rax
3c48c6e 48c7431014000000 mov qword ptr [rbx + 0x10], 0x14
3c48c76 e9c9020000 jmp 0x3c48f44
3c48c7b 0405 add al, 5
3c48c7d 38442429 cmp byte ptr [rsp + 0x29], al
3c48c81 731d jae 0x3c48ca0
3c48c83 66c703ee00 mov word ptr [rbx], 0xee
3c48c88 488d05e134b7fc lea rax, [rip - 0x348cb1f]
3c48c8f 48894308 mov qword ptr [rbx + 8], rax
3c48c93 48c743102b000000 mov qword ptr [rbx + 0x10], 0x2b
3c48c9b e9a4020000 jmp 0x3c48f44
3c48ca0 488b442418 mov rax, qword ptr [rsp + 0x18]
3c48ca5 488b542420 mov rdx, qword ptr [rsp + 0x20]
3c48caa 4883fa04 cmp rdx, 4
3c48cae 752b jne 0x3c48cdb
3c48cb0 813848595045 cmp dword ptr [rax], 0x45505948
3c48cb6 0f94c1 sete cl
3c48cb9 4084e9 test cl, bpl
3c48cbc 741f je 0x3c48cdd
3c48cbe 66c703ee00 mov word ptr [rbx], 0xee
3c48cc3 488d05fc33b7fc lea rax, [rip - 0x348cc04]
3c48cca 48894308 mov qword ptr [rbx + 8], rax
3c48cce 48c7431013000000 mov qword ptr [rbx + 0x10], 0x13
3c48cd6 e969020000 jmp 0x3c48f44
3c48cdb 31c9 xor ecx, ecx
3c48cdd 4983c45d add r12, 0x5d
3c48ce1 4885f6 test rsi, rsi
3c48ce4 7439 je 0x3c48d1f
3c48ce6 4883fe01 cmp rsi, 1
3c48cea 0f85c1000000 jne 0x3c48db1
3c48cf0 4883fa04 cmp rdx, 4
3c48cf4 750c jne 0x3c48d02
3c48cf6 813850555252 cmp dword ptr [rax], 0x52525550
3c48cfc 0f84bf010000 je 0x3c48ec1
3c48d02 66c703ee00 mov word ptr [rbx], 0xee
3c48d07 488d05e133b7fc lea rax, [rip - 0x348cc1f]
3c48d0e 48894308 mov qword ptr [rbx + 8], rax
3c48d12 48c7431017000000 mov qword ptr [rbx + 0x10], 0x17
3c48d1a e925020000 jmp 0x3c48f44
3c48d1f 488dbc24a0000000 lea rdi, [rsp + 0xa0]
3c48d27 ff153b098a02 call qword ptr [rip + 0x28a093b]
3c48d2d 488bb424a0000000 mov rsi, qword ptr [rsp + 0xa0]
3c48d35 488b8424a8000000 mov rax, qword ptr [rsp + 0xa8]
3c48d3d 807c242808 cmp byte ptr [rsp + 0x28], 8
3c48d42 7540 jne 0x3c48d84
3c48d44 807c242908 cmp byte ptr [rsp + 0x29], 8
3c48d49 7539 jne 0x3c48d84
3c48d4b 488b9424b0000000 mov rdx, qword ptr [rsp + 0xb0]
3c48d53 4839542420 cmp qword ptr [rsp + 0x20], rdx
3c48d58 752a jne 0x3c48d84
3c48d5a 488b7c2418 mov rdi, qword ptr [rsp + 0x18]
3c48d5f 4889742408 mov qword ptr [rsp + 8], rsi
3c48d64 4889c6 mov rsi, rax
3c48d67 4889442430 mov qword ptr [rsp + 0x30], rax
3c48d6c ff15866c8902 call qword ptr [rip + 0x2896c86]
3c48d72 488b742408 mov rsi, qword ptr [rsp + 8]
3c48d77 85c0 test eax, eax
3c48d79 488b442430 mov rax, qword ptr [rsp + 0x30]
3c48d7e 0f842d010000 je 0x3c48eb1
3c48d84 4885f6 test rsi, rsi
3c48d87 740b je 0x3c48d94
3c48d89 4889c7 mov rdi, rax
3c48d8c 31d2 xor edx, edx
3c48d8e ff150c678902 call qword ptr [rip + 0x289670c]
3c48d94 66c703ee00 mov word ptr [rbx], 0xee
3c48d99 488d053933b7fc lea rax, [rip - 0x348ccc7]
3c48da0 48894308 mov qword ptr [rbx + 8], rax
3c48da4 48c7431016000000 mov qword ptr [rbx + 0x10], 0x16
3c48dac e993010000 jmp 0x3c48f44
3c48db1 4883fa04 cmp rdx, 4
3c48db5 7522 jne 0x3c48dd9
3c48db7 813850555252 cmp dword ptr [rax], 0x52525550
3c48dbd 7470 je 0x3c48e2f
3c48dbf 813855534443 cmp dword ptr [rax], 0x43445355
3c48dc5 7468 je 0x3c48e2f
3c48dc7 813855534454 cmp dword ptr [rax], 0x54445355
3c48dcd 7460 je 0x3c48e2f
3c48dcf 813855534448 cmp dword ptr [rax], 0x48445355
3c48dd5 7529 jne 0x3c48e00
3c48dd7 eb56 jmp 0x3c48e2f
3c48dd9 4883fa03 cmp rdx, 3
3c48ddd 7517 jne 0x3c48df6
3c48ddf 0fb730 movzx esi, word ptr [rax]
3c48de2 81f655530000 xor esi, 0x5355
3c48de8 0fb67802 movzx edi, byte ptr [rax + 2]
3c48dec 83f744 xor edi, 0x44
3c48def 6609f7 or di, si
3c48df2 750c jne 0x3c48e00
3c48df4 eb39 jmp 0x3c48e2f
3c48df6 4883fa02 cmp rdx, 2
3c48dfa 0f82c1000000 jb 0x3c48ec1
3c48e00 668138484c cmp word ptr [rax], 0x4c48
3c48e05 7428 je 0x3c48e2f
3c48e07 4883fa03 cmp rdx, 3
3c48e0b 0f82b0000000 jb 0x3c48ec1
3c48e11 0fb710 movzx edx, word ptr [rax]
3c48e14 81f248590000 xor edx, 0x5948
3c48e1a 0fb64002 movzx eax, byte ptr [rax + 2]
3c48e1e 83f050 xor eax, 0x50
3c48e21 6609d0 or ax, dx
3c48e24 0f95c0 setne al
3c48e27 08c1 or cl, al
3c48e29 0f8592000000 jne 0x3c48ec1
3c48e2f 498dbea8020000 lea rdi, [r14 + 0x2a8]
3c48e36 488d742410 lea rsi, [rsp + 0x10]
3c48e3b e840d90700 call 0x3cc6780
3c48e40 4885c0 test rax, rax
3c48e43 744f je 0x3c48e94
3c48e45 8b4810 mov ecx, dword ptr [rax + 0x10]
3c48e48 898c24b0000000 mov dword ptr [rsp + 0xb0], ecx
3c48e4f f30f6f00 movdqu xmm0, xmmword ptr [rax]
3c48e53 660f7f8424a0000000 movdqa xmmword ptr [rsp + 0xa0], xmm0
3c48e5c 4080fd01 cmp bpl, 1
3c48e60 7532 jne 0x3c48e94
3c48e62 f3410f6f0424 movdqu xmm0, xmmword ptr [r12]
3c48e68 660f6e8c24b0000000 movd xmm1, dword ptr [rsp + 0xb0]
3c48e71 66410f6e542410 movd xmm2, dword ptr [r12 + 0x10]
3c48e78 660f748424a0000000 pcmpeqb xmm0, xmmword ptr [rsp + 0xa0]
3c48e81 660f74d1 pcmpeqb xmm2, xmm1
3c48e85 660fdbc2 pand xmm0, xmm2
3c48e89 660fd7c0 pmovmskb eax, xmm0
3c48e8d 3dffff0000 cmp eax, 0xffff
3c48e92 742d je 0x3c48ec1
3c48e94 66c703ee00 mov word ptr [rbx], 0xee
3c48e99 488d05b732b7fc lea rax, [rip - 0x348cd49]
3c48ea0 48894308 mov qword ptr [rbx + 8], rax
3c48ea4 48c7431019000000 mov qword ptr [rbx + 0x10], 0x19
3c48eac e993000000 jmp 0x3c48f44
3c48eb1 4885f6 test rsi, rsi
3c48eb4 740b je 0x3c48ec1
3c48eb6 4889c7 mov rdi, rax
3c48eb9 31d2 xor edx, edx
3c48ebb ff15df658902 call qword ptr [rip + 0x28965df]
421b150 53 push rbx
421b151 4889fb mov rbx, rdi
421b154 bf04000000 mov edi, 4
421b159 ff1521432c02 call qword ptr [rip + 0x22c4321]
421b15f 4885c0 test rax, rax
421b162 741e je 0x421b182
421b164 c70055534443 mov dword ptr [rax], 0x43445355
421b16a 48c70304000000 mov qword ptr [rbx], 4
421b171 48894308 mov qword ptr [rbx + 8], rax
421b175 48c7431004000000 mov qword ptr [rbx + 0x10], 4
421b17d 4889d8 mov rax, rbx
421b180 5b pop rbx
421b181 c3 ret
421b182 bf01000000 mov edi, 1
421b187 be04000000 mov esi, 4
421b18c ff1506432c02 call qword ptr [rip + 0x22c4306]
