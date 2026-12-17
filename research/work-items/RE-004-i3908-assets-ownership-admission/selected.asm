0x2f0f47a 49beff3f7a10f35a0000 movabs r14, 0x5af3107a3fff
0x2f0f484 498b4540 mov rax, qword ptr [r13 + 0x40]
0x2f0f488 49f76558 mul qword ptr [r13 + 0x58]
0x2f0f48c 4889d3 mov rbx, rdx
0x2f0f48f 498b4d78 mov rcx, qword ptr [r13 + 0x78]
0x2f0f493 48894c2410 mov qword ptr [rsp + 0x10], rcx
0x2f0f498 498b6d60 mov rbp, qword ptr [r13 + 0x60]
0x2f0f49c 48c744242800000000 mov qword ptr [rsp + 0x28], 0
0x2f0f4a5 48ba00407a10f35a0000 movabs rdx, 0x5af3107a4000
0x2f0f4af 4889c7 mov rdi, rax
0x2f0f4b2 4889de mov rsi, rbx
0x2f0f4b5 31c9 xor ecx, ecx
0x2f0f4b7 ff153b065d03 call qword ptr [rip + 0x35d063b]
0x2f0f4bd 4c89742448 mov qword ptr [rsp + 0x48], r14
0x2f0f4c2 4c39f3 cmp rbx, r14
0x2f0f4c5 775d ja 0x2f0f524
0x2f0f4c7 488b1424 mov rdx, qword ptr [rsp]
0x2f0f4cb 493b542428 cmp rdx, qword ptr [r12 + 0x28]
0x2f0f4d0 0f833d040000 jae 0x2f0f913
0x2f0f51a b801000000 mov eax, 1
0x2f0f51f 4889442428 mov qword ptr [rsp + 0x28], rax
0x2f0f524 4889e8 mov rax, rbp
0x2f0f527 48f7642410 mul qword ptr [rsp + 0x10]
0x2f0f52c 4889d3 mov rbx, rdx
0x2f0f52f 4989c6 mov r14, rax
0x2f0f532 48c744242000000000 mov qword ptr [rsp + 0x20], 0
0x2f0f53b 48bd00407a10f35a0000 movabs rbp, 0x5af3107a4000
0x2f0f545 4889c7 mov rdi, rax
0x2f0f548 4889d6 mov rsi, rdx
0x2f0f54b 4889ea mov rdx, rbp
0x2f0f54e 31c9 xor ecx, ecx
0x2f0f550 ff15a2055d03 call qword ptr [rip + 0x35d05a2]
0x2f0f556 48c7c1ffffffff mov rcx, 0xffffffffffffffff
0x2f0f55d 4c39f1 cmp rcx, r14
0x2f0f560 48b9ff3f7a10f35a0000 movabs rcx, 0x5af3107a3fff
0x2f0f56a 4819d9 sbb rcx, rbx
0x2f0f56d 488b3424 mov rsi, qword ptr [rsp]
0x2f0f571 7259 jb 0x2f0f5cc
0x2f0f573 493b742428 cmp rsi, qword ptr [r12 + 0x28]
0x2f0f578 0f8395030000 jae 0x2f0f913
0x2f0f5c2 b801000000 mov eax, 1
0x2f0f5c7 4889442420 mov qword ptr [rsp + 0x20], rax
0x2f0f6bf 4c89642440 mov qword ptr [rsp + 0x40], r12
0x2f0f6c4 4c897c2410 mov qword ptr [rsp + 0x10], r15
0x2f0f6c9 4c89ef mov rdi, r13
0x2f0f6cc ff15c67a5d03 call qword ptr [rip + 0x35d7ac6]
0x2f0f6d2 4d8b7540 mov r14, qword ptr [r13 + 0x40]
0x2f0f6d6 4c89f0 mov rax, r14
0x2f0f6d9 49f76558 mul qword ptr [r13 + 0x58]
0x2f0f6dd 4989c7 mov r15, rax
0x2f0f6e0 4889d3 mov rbx, rdx
0x2f0f6e3 f20f11442438 movsd qword ptr [rsp + 0x38], xmm0
0x2f0f6e9 4889c7 mov rdi, rax
0x2f0f6ec 4889d6 mov rsi, rdx
0x2f0f6ef 4889ea mov rdx, rbp
0x2f0f6f2 31c9 xor ecx, ecx
0x2f0f6f4 ff15fe035d03 call qword ptr [rip + 0x35d03fe]
0x2f0f6fa 4889c6 mov rsi, rax
0x2f0f6fd 4889d1 mov rcx, rdx
0x2f0f700 4889d7 mov rdi, rdx
0x2f0f703 480faffd imul rdi, rbp
0x2f0f707 48f7e5 mul rbp
0x2f0f70a 4801fa add rdx, rdi
0x2f0f70d 4929c7 sub r15, rax
0x2f0f710 4819d3 sbb rbx, rdx
0x2f0f713 31ed xor ebp, ebp
0x2f0f715 4c09fb or rbx, r15
0x2f0f718 400f95c5 setne bpl
0x2f0f71c 4801f5 add rbp, rsi
0x2f0f71f 4883d100 adc rcx, 0
0x2f0f723 7405 je 0x2f0f72a
0x2f0f725 41b401 mov r12b, 1
0x2f0f728 eb10 jmp 0x2f0f73a
0x2f0f72a 4d85f6 test r14, r14
0x2f0f72d 0f94c0 sete al
0x2f0f730 4809e9 or rcx, rbp
0x2f0f733 410f95c4 setne r12b
0x2f0f737 4120c4 and r12b, al
0x2f0f73a 498b4578 mov rax, qword ptr [r13 + 0x78]
0x2f0f73e 49f76560 mul qword ptr [r13 + 0x60]
0x2f0f742 4889d3 mov rbx, rdx
0x2f0f745 4989c7 mov r15, rax
0x2f0f748 49be00407a10f35a0000 movabs r14, 0x5af3107a4000
0x2f0f752 4889c7 mov rdi, rax
0x2f0f755 4889d6 mov rsi, rdx
0x2f0f758 4c89f2 mov rdx, r14
0x2f0f75b 31c9 xor ecx, ecx
0x2f0f75d ff1595035d03 call qword ptr [rip + 0x35d0395]
0x2f0f763 4889d1 mov rcx, rdx
0x2f0f766 48c7c2ffffffff mov rdx, 0xffffffffffffffff
0x2f0f76d 4c39fa cmp rdx, r15
0x2f0f770 48195c2448 sbb qword ptr [rsp + 0x48], rbx
0x2f0f775 0f92c2 setb dl
0x2f0f778 4408e2 or dl, r12b
0x2f0f77b 4c8b7c2410 mov r15, qword ptr [rsp + 0x10]
0x2f0f780 7522 jne 0x2f0f7a4
0x2f0f782 4885c0 test rax, rax
0x2f0f785 7439 je 0x2f0f7c0
0x2f0f787 4989c0 mov r8, rax
0x2f0f78a 4889e8 mov rax, rbp
0x2f0f78d 49f7e6 mul r14
0x2f0f790 4889c7 mov rdi, rax
0x2f0f793 4889d6 mov rsi, rdx
0x2f0f796 4c89c2 mov rdx, r8
0x2f0f799 ff1559035d03 call qword ptr [rip + 0x35d0359]
0x2f0f79f 4885d2 test rdx, rdx
0x2f0f7a2 7422 je 0x2f0f7c6
0x2f0f7a4 49c70702000000 mov qword ptr [r15], 2
0x2f0f7ab 4c89f8 mov rax, r15
0x2f0f7ae 4881c4a8000000 add rsp, 0xa8
0x2f0f7b5 5b pop rbx
0x2f0f7b6 415c pop r12
0x2f0f7b8 415d pop r13
0x2f0f7ba 415e pop r14
0x2f0f7bc 415f pop r15
0x2f0f7be 5d pop rbp
0x2f0f7bf c3 ret
0x2f0f7c0 660f57c0 xorpd xmm0, xmm0
0x2f0f7c4 eb0f jmp 0x2f0f7d5
0x2f0f7c6 4c39f0 cmp rax, r14
0x2f0f7c9 4c0f42f0 cmovb r14, rax
0x2f0f7cd 0f57c0 xorps xmm0, xmm0
0x2f0f7d0 f2490f2ac6 cvtsi2sd xmm0, r14
