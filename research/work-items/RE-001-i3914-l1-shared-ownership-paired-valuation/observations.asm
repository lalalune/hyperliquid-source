0x4215360 55                       push rbp
0x4215361 4157                     push r15
0x4215363 4156                     push r14
0x4215365 4155                     push r13
0x4215367 4154                     push r12
0x4215369 53                       push rbx
0x421536a 4883ec18                 sub rsp, 0x18
0x421536e 4989f6                   mov r14, rsi
0x4215371 488b06                   mov rax, qword ptr [rsi]
0x4215374 488b4e08                 mov rcx, qword ptr [rsi + 8]
0x4215378 4889442408               mov qword ptr [rsp + 8], rax
0x421537d 4c8b6008                 mov r12, qword ptr [rax + 8]
0x4215381 4c89e0                   mov rax, r12
0x4215384 48890c24                 mov qword ptr [rsp], rcx
0x4215388 48f76158                 mul qword ptr [rcx + 0x58]
0x421538c 4989c5                   mov r13, rax
0x421538f 4889d5                   mov rbp, rdx
0x4215392 4889fb                   mov rbx, rdi
0x4215395 49bf00407a10f35a0000     movabs r15, 0x5af3107a4000
0x421539f 4889c7                   mov rdi, rax
0x42153a2 4889d6                   mov rsi, rdx
0x42153a5 4c89fa                   mov rdx, r15
0x42153a8 31c9                     xor ecx, ecx
0x42153aa ff1548a72c02             call qword ptr [rip + 0x22ca748]
0x42153b0 4889c6                   mov rsi, rax
0x42153b3 4889d1                   mov rcx, rdx
0x42153b6 4889d7                   mov rdi, rdx
0x42153b9 490fafff                 imul rdi, r15
0x42153bd 49f7e7                   mul r15
0x42153c0 4801fa                   add rdx, rdi
0x42153c3 4929c5                   sub r13, rax
0x42153c6 4819d5                   sbb rbp, rdx
0x42153c9 4531ff                   xor r15d, r15d
0x42153cc 4c09ed                   or rbp, r13
0x42153cf 410f95c7                 setne r15b
0x42153d3 4901f7                   add r15, rsi
0x42153d6 4883d100                 adc rcx, 0
0x42153da 40b501                   mov bpl, 1
0x42153dd 740b                     je 0x42153ea
0x42153df 41b503                   mov r13b, 3
0x42153e2 41b701                   mov r15b, 1
0x42153e5 e9d4000000               jmp 0x42154be
0x42153ea 4d85e4                   test r12, r12
0x42153ed 7510                     jne 0x42153ff
0x42153ef 4c09f9                   or rcx, r15
0x42153f2 740b                     je 0x42153ff
0x42153f4 41b502                   mov r13b, 2
0x42153f7 41b701                   mov r15b, 1
0x42153fa e9bf000000               jmp 0x42154be
0x42153ff 498b4618                 mov rax, qword ptr [r14 + 0x18]
0x4215403 4c8b20                   mov r12, qword ptr [rax]
0x4215406 4d85e4                   test r12, r12
0x4215409 7444                     je 0x421544f
0x421540b 4d8b6e10                 mov r13, qword ptr [r14 + 0x10]
0x421540f 498b5620                 mov rdx, qword ptr [r14 + 0x20]
0x4215413 4c89ef                   mov rdi, r13
0x4215416 4c89e6                   mov rsi, r12
0x4215419 ff15b1242d02             call qword ptr [rip + 0x22d24b1]
0x421541f 4885c0                   test rax, rax
0x4215422 7445                     je 0x4215469
0x4215424 4d8d4510                 lea r8, [r13 + 0x10]
0x4215428 4c89ff                   mov rdi, r15
0x421542b 4531ff                   xor r15d, r15d
0x421542e 4c89e6                   mov rsi, r12
0x4215431 4889c2                   mov rdx, rax
0x4215434 31c9                     xor ecx, ecx
0x4215436 ff157c1d2d02             call qword ptr [rip + 0x22d1d7c]
0x421543c a801                     test al, 1
0x421543e 490f44d7                 cmove rdx, r15
0x4215442 4983fc01                 cmp r12, 1
0x4215446 752f                     jne 0x4215477
0x4215448 4889542410               mov qword ptr [rsp + 0x10], rdx
0x421544d eb6f                     jmp 0x42154be
0x421544f 49c1ef02                 shr r15, 2
0x4215453 48b9c3f5285c8fc2f528     movabs rcx, 0x28f5c28f5c28f5c3
0x421545d 4c89f8                   mov rax, r15
0x4215460 48f7e1                   mul rcx
0x4215463 48c1ea02                 shr rdx, 2
0x4215467 eb4d                     jmp 0x42154b6
0x4215469 48c744241000000000       mov qword ptr [rsp + 0x10], 0
0x4215472 4531ff                   xor r15d, r15d
0x4215475 eb47                     jmp 0x42154be
0x4215477 4d3b6538                 cmp r12, qword ptr [r13 + 0x38]
0x421547b 0f836d010000             jae 0x42155ee
0x4215481 498b4530                 mov rax, qword ptr [r13 + 0x30]
0x4215485 4969cc58010000           imul rcx, r12, 0x158
0x421548c 48837c084004             cmp qword ptr [rax + rcx + 0x40], 4
0x4215492 7511                     jne 0x42154a5
0x4215494 4801c8                   add rax, rcx
0x4215497 488b4038                 mov rax, qword ptr [rax + 0x38]
0x421549b 8b00                     mov eax, dword ptr [rax]
0x421549d 3b056d4a24fc             cmp eax, dword ptr [rip - 0x3dbb593]
0x42154a3 7411                     je 0x42154b6
0x42154a5 48b80000c16ff2862300     movabs rax, 0x2386f26fc10000
0x42154af 4839c2                   cmp rdx, rax
0x42154b2 480f43d0                 cmovae rdx, rax
0x42154b6 4889542410               mov qword ptr [rsp + 0x10], rdx
0x42154bb 4531ff                   xor r15d, r15d
0x42154be 488b4c2408               mov rcx, qword ptr [rsp + 8]
0x42154c3 488b0424                 mov rax, qword ptr [rsp]
0x42154c7 488b4078                 mov rax, qword ptr [rax + 0x78]
0x42154cb 48f76118                 mul qword ptr [rcx + 0x18]
0x42154cf 4889d6                   mov rsi, rdx
0x42154d2 48b9ff3f7a10f35a0000     movabs rcx, 0x5af3107a3fff
0x42154dc 4839ce                   cmp rsi, rcx
0x42154df 0f87db000000             ja 0x42155c0
0x42154e5 48ba00407a10f35a0000     movabs rdx, 0x5af3107a4000
0x42154ef 4889c7                   mov rdi, rax
0x42154f2 31c9                     xor ecx, ecx
0x42154f4 ff15fea52c02             call qword ptr [rip + 0x22ca5fe]
0x42154fa 498b4e18                 mov rcx, qword ptr [r14 + 0x18]
0x42154fe 4c8b21                   mov r12, qword ptr [rcx]
0x4215501 4d85e4                   test r12, r12
0x4215504 744f                     je 0x4215555
0x4215506 44882c24                 mov byte ptr [rsp], r13b
0x421550a 4c897c2408               mov qword ptr [rsp + 8], r15
0x421550f 4989c7                   mov r15, rax
0x4215512 4d8b6e10                 mov r13, qword ptr [r14 + 0x10]
0x4215516 498b5620                 mov rdx, qword ptr [r14 + 0x20]
0x421551a 4c89ef                   mov rdi, r13
0x421551d 4c89e6                   mov rsi, r12
0x4215520 ff15aa232d02             call qword ptr [rip + 0x22d23aa]
0x4215526 4885c0                   test rax, rax
0x4215529 7443                     je 0x421556e
0x421552b 4d8d4510                 lea r8, [r13 + 0x10]
0x421552f 31ed                     xor ebp, ebp
0x4215531 4c89ff                   mov rdi, r15
0x4215534 4c89e6                   mov rsi, r12
0x4215537 4889c2                   mov rdx, rax
0x421553a 31c9                     xor ecx, ecx
0x421553c ff15761c2d02             call qword ptr [rip + 0x22d1c76]
0x4215542 a801                     test al, 1
0x4215544 480f44d5                 cmove rdx, rbp
0x4215548 4983fc01                 cmp r12, 1
0x421554c 752b                     jne 0x4215579
0x421554e 4c8b7c2408               mov r15, qword ptr [rsp + 8]
0x4215553 eb66                     jmp 0x42155bb
0x4215555 48c1e802                 shr rax, 2
0x4215559 48b9c3f5285c8fc2f528     movabs rcx, 0x28f5c28f5c28f5c3
0x4215563 48f7e1                   mul rcx
0x4215566 48c1ea02                 shr rdx, 2
0x421556a 31ed                     xor ebp, ebp
0x421556c eb52                     jmp 0x42155c0
0x421556e 31d2                     xor edx, edx
0x4215570 31ed                     xor ebp, ebp
0x4215572 4c8b7c2408               mov r15, qword ptr [rsp + 8]
0x4215577 eb42                     jmp 0x42155bb
0x4215579 4d3b6538                 cmp r12, qword ptr [r13 + 0x38]
0x421557d 4c8b7c2408               mov r15, qword ptr [rsp + 8]
0x4215582 736a                     jae 0x42155ee
0x4215584 498b4530                 mov rax, qword ptr [r13 + 0x30]
0x4215588 4969cc58010000           imul rcx, r12, 0x158
0x421558f 48837c084004             cmp qword ptr [rax + rcx + 0x40], 4
0x4215595 7511                     jne 0x42155a8
0x4215597 4801c8                   add rax, rcx
0x421559a 488b4038                 mov rax, qword ptr [rax + 0x38]
0x421559e 8b00                     mov eax, dword ptr [rax]
0x42155a0 3b056a4924fc             cmp eax, dword ptr [rip - 0x3dbb696]
0x42155a6 7411                     je 0x42155b9
0x42155a8 48b80000c16ff2862300     movabs rax, 0x2386f26fc10000
0x42155b2 4839c2                   cmp rdx, rax
0x42155b5 480f43d0                 cmovae rdx, rax
0x42155b9 31ed                     xor ebp, ebp
0x42155bb 440fb62c24               movzx r13d, byte ptr [rsp]
0x42155c0 44883b                   mov byte ptr [rbx], r15b
0x42155c3 44886b01                 mov byte ptr [rbx + 1], r13b
0x42155c7 488b442410               mov rax, qword ptr [rsp + 0x10]
0x42155cc 48894308                 mov qword ptr [rbx + 8], rax
0x42155d0 40886b10                 mov byte ptr [rbx + 0x10], bpl
0x42155d4 c6431103                 mov byte ptr [rbx + 0x11], 3
0x42155d8 48895318                 mov qword ptr [rbx + 0x18], rdx
0x42155dc 4889d8                   mov rax, rbx
0x42155df 4883c418                 add rsp, 0x18
0x42155e3 5b                       pop rbx
0x42155e4 415c                     pop r12
0x42155e6 415d                     pop r13
0x42155e8 415e                     pop r14
0x42155ea 415f                     pop r15
0x42155ec 5d                       pop rbp
0x42155ed c3                       ret
0x42155ee 488d3de3122602           lea rdi, [rip + 0x22612e3]
0x42155f5 ff1535a22c02             call qword ptr [rip + 0x22ca235]
0x3693447 48898424a0000000         mov qword ptr [rsp + 0xa0], rax
0x369344f 4889ac24a8000000         mov qword ptr [rsp + 0xa8], rbp
0x3693457 488b442468               mov rax, qword ptr [rsp + 0x68]
0x369345c 48898424b0000000         mov qword ptr [rsp + 0xb0], rax
0x3693464 4c89a424b8000000         mov qword ptr [rsp + 0xb8], r12
0x369346c 488b442470               mov rax, qword ptr [rsp + 0x70]
0x3693471 48898424c0000000         mov qword ptr [rsp + 0xc0], rax
0x3693479 488dbc2480000000         lea rdi, [rsp + 0x80]
0x3693481 488db424a0000000         lea rsi, [rsp + 0xa0]
0x3693489 e8d21eb800               call 0x4215360
0x369348e 80bc249000000000         cmp byte ptr [rsp + 0x90], 0
0x3693496 7548                     jne 0x36934e0
0x3693498 80bc248000000000         cmp byte ptr [rsp + 0x80], 0
0x36934a0 753e                     jne 0x36934e0
0x36934a2 488b842498000000         mov rax, qword ptr [rsp + 0x98]
0x36934aa 4885c0                   test rax, rax
0x36934ad 0f888e000000             js 0x3693541
0x36934b3 488b8c2488000000         mov rcx, qword ptr [rsp + 0x88]
0x36934bb 4885c9                   test rcx, rcx
0x36934be 0f887d000000             js 0x3693541
