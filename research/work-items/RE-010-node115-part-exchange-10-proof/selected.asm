5591630 55 push rbp
5591631 4157 push r15
5591633 4156 push r14
5591635 4155 push r13
5591637 4154 push r12
5591639 53 push rbx
559163a 4881ecb8010000 sub rsp, 0x1b8
5591641 4c894c2448 mov qword ptr [rsp + 0x48], r9
5591646 4c89442428 mov qword ptr [rsp + 0x28], r8
559164b 48894c2440 mov qword ptr [rsp + 0x40], rcx
5591650 4989f4 mov r12, rsi
5591653 48897c2438 mov qword ptr [rsp + 0x38], rdi
5591658 8b4210 mov eax, dword ptr [rdx + 0x10]
559165b 89442460 mov dword ptr [rsp + 0x60], eax
559165f 4889542430 mov qword ptr [rsp + 0x30], rdx
5591664 0f1002 movups xmm0, xmmword ptr [rdx]
5591667 0f29442450 movaps xmmword ptr [rsp + 0x50], xmm0
559166c 488dbed8140000 lea rdi, [rsi + 0x14d8]
5591673 488d742450 lea rsi, [rsp + 0x50]
5591678 e8032e96ff call 0x4ef4480
559167d 488b1d245bf500 mov rbx, qword ptr [rip + 0xf55b24]
5591684 8b4b40 mov ecx, dword ptr [rbx + 0x40]
5591687 85c9 test ecx, ecx
5591689 0f856f050000 jne 0x5591bfe
559168f 4885c0 test rax, rax
5591692 7503 jne 0x5591697
5591694 4889d8 mov rax, rbx
5591697 440fb6683c movzx r13d, byte ptr [rax + 0x3c]
559169c 4183fd04 cmp r13d, 4
55916a0 0f8589010000 jne 0x559182f
55916a6 41f68424b807000001 test byte ptr [r12 + 0x7b8], 1
55916af 488b5c2438 mov rbx, qword ptr [rsp + 0x38]
55916b4 0f858f010000 jne 0x5591849
55916ba 418b442468 mov eax, dword ptr [r12 + 0x68]
55916bf 898424d8000000 mov dword ptr [rsp + 0xd8], eax
55916c6 498b442460 mov rax, qword ptr [r12 + 0x60]
55916cb 48898424d0000000 mov qword ptr [rsp + 0xd0], rax
55916d3 498db42420150000 lea rsi, [r12 + 0x1520]
55916db 488d7c2450 lea rdi, [rsp + 0x50]
55916e0 488b542430 mov rdx, qword ptr [rsp + 0x30]
55916e5 e8e62f96ff call 0x4ef46d0
55916ea 488d7c2450 lea rdi, [rsp + 0x50]
55916ef e8aca92900 call 0x582c0a0
55916f4 4989c6 mov r14, rax
55916f7 498b942428070000 mov rdx, qword ptr [r12 + 0x728]
55916ff 498b8c2430070000 mov rcx, qword ptr [r12 + 0x730]
5591707 4d8bbc2438070000 mov r15, qword ptr [r12 + 0x738]
559170f 498bac2440070000 mov rbp, qword ptr [r12 + 0x740]
5591717 488db424d0000000 lea rsi, [rsp + 0xd0]
559171f 4889c7 mov rdi, rax
5591722 ff15083af500 call qword ptr [rip + 0xf53a08]
5591728 89c3 mov ebx, eax
559172a 4c89f7 mov rdi, r14
559172d 4883c718 add rdi, 0x18
5591731 488db424d0000000 lea rsi, [rsp + 0xd0]
5591739 4c89fa mov rdx, r15
559173c 4889e9 mov rcx, rbp
559173f ff15eb39f500 call qword ptr [rip + 0xf539eb]
5591745 08c3 or bl, al
5591747 0f8414010000 je 0x5591861
559174d 498b4630 mov rax, qword ptr [r14 + 0x30]
5591751 48ffc0 inc rax
5591754 48c7c1ffffffff mov rcx, 0xffffffffffffffff
559175b 480f44c1 cmove rax, rcx
559175f 49894630 mov qword ptr [r14 + 0x30], rax
5591763 498b842418160000 mov rax, qword ptr [r12 + 0x1618]
559176b 48ffc0 inc rax
559176e 480f44c1 cmove rax, rcx
5591772 4989842418160000 mov qword ptr [r12 + 0x1618], rax
559177a 4c8b442428 mov r8, qword ptr [rsp + 0x28]
559177f 4d89c6 mov r14, r8
5591782 f644244001 test byte ptr [rsp + 0x40], 1
5591787 7538 jne 0x55917c1
5591789 4d3b842440130000 cmp r8, qword ptr [r12 + 0x1340]
5591791 0f83af040000 jae 0x5591c46
5591797 498b9c2438130000 mov rbx, qword ptr [r12 + 0x1338]
559179f 66c74424505601 mov word ptr [rsp + 0x50], 0x156
55917a6 488d7c2450 lea rdi, [rsp + 0x50]
55917ab e860f0f4fe call 0x44e0810
55917b0 4c8b442428 mov r8, qword ptr [rsp + 0x28]
55917b5 4969c010050000 imul rax, r8, 0x510
55917bc 4c8b740358 mov r14, qword ptr [rbx + rax + 0x58]
55917c1 31c0 xor eax, eax
55917c3 4183fd04 cmp r13d, 4
55917c7 0f94c0 sete al
55917ca 488b4c2440 mov rcx, qword ptr [rsp + 0x40]
55917cf 4883f101 xor rcx, 1
55917d3 890424 mov dword ptr [rsp], eax
55917d6 4c89e7 mov rdi, r12
55917d9 488b742430 mov rsi, qword ptr [rsp + 0x30]
55917de 4c89f2 mov rdx, r14
55917e1 4989cf mov r15, rcx
55917e4 4c8b4c2448 mov r9, qword ptr [rsp + 0x48]
55917e9 e84277ffff call 0x5588f30
55917ee 488d7c2450 lea rdi, [rsp + 0x50]
55917f3 488bb424f0010000 mov rsi, qword ptr [rsp + 0x1f0]
55917fb 4c89e2 mov rdx, r12
55917fe e80db90000 call 0x559d110
5591803 4183fd04 cmp r13d, 4
5591807 488b5c2438 mov rbx, qword ptr [rsp + 0x38]
559180c 0f85c7020000 jne 0x5591ad9
5591812 4c89e7 mov rdi, r12
5591815 488b742430 mov rsi, qword ptr [rsp + 0x30]
559181a 4c89f2 mov rdx, r14
559181d 4c89f9 mov rcx, r15
5591820 4c8b442428 mov r8, qword ptr [rsp + 0x28]
5591825 e8766bffff call 0x55883a0
559182a e964030000 jmp 0x5591b93
559182f 41f68424b907000001 test byte ptr [r12 + 0x7b9], 1
5591838 488b5c2438 mov rbx, qword ptr [rsp + 0x38]
559183d 750a jne 0x5591849
559183f 4183fd02 cmp r13d, 2
5591843 0f8388000000 jae 0x55918d1
5591849 4889df mov rdi, rbx
559184c 488bb424f0010000 mov rsi, qword ptr [rsp + 0x1f0]
5591854 4c89e2 mov rdx, r12
5591857 e8b4b80000 call 0x559d110
559185c e988030000 jmp 0x5591be9
5591861 488b5c2438 mov rbx, qword ptr [rsp + 0x38]
5591866 66c743108601 mov word ptr [rbx + 0x10], 0x186
559186c 48c7430800000000 mov qword ptr [rbx + 8], 0
5591874 48c70301000000 mov qword ptr [rbx], 1
55918d1 0f85e3fdffff jne 0x55916ba
55918d7 488b442448 mov rax, qword ptr [rsp + 0x48]
55918dc 488b00 mov rax, qword ptr [rax]
55918df 83f802 cmp eax, 2
55918e2 0f8261ffffff jb 0x5591849
55918e8 410fb684241f4e0000 movzx eax, byte ptr [r12 + 0x4e1f]
55918f1 3401 xor al, 1
55918f3 0a442440 or al, byte ptr [rsp + 0x40]
55918f7 a801 test al, 1
55918f9 0f854affffff jne 0x5591849
55918ff 488b742428 mov rsi, qword ptr [rsp + 0x28]
5591904 4885f6 test rsi, rsi
5591907 0f843cffffff je 0x5591849
559190d 4d8dbc2430130000 lea r15, [r12 + 0x1330]
5591915 4c89ff mov rdi, r15
5591918 ff150262f500 call qword ptr [rip + 0xf56202]
559191e 488b4858 mov rcx, qword ptr [rax + 0x58]
5591922 4531c0 xor r8d, r8d
5591925 4885c9 test rcx, rcx
5591928 410f94c0 sete r8b
559192c 488b442428 mov rax, qword ptr [rsp + 0x28]
5591931 4889442408 mov qword ptr [rsp + 8], rax
5591936 48c744241000000000 mov qword ptr [rsp + 0x10], 0
559193f 48c7042401000000 mov qword ptr [rsp], 1
5591947 488dbc24d0000000 lea rdi, [rsp + 0xd0]
559194f 4c89e6 mov rsi, r12
5591952 488b542430 mov rdx, qword ptr [rsp + 0x30]
5591957 4531c9 xor r9d, r9d
559195a e881edfeff call 0x55806e0
559195f 6681bc24d0000000a201 cmp word ptr [rsp + 0xd0], 0x1a2
5591969 7471 je 0x55919dc
55919d7 e824e60900 call 0x5630000
55919dc 488d7c2450 lea rdi, [rsp + 0x50]
55919e1 488bb424f0010000 mov rsi, qword ptr [rsp + 0x1f0]
55919e9 4c89e2 mov rdx, r12
55919ec e81fb70000 call 0x559d110
55919f1 4180bc241f4e000001 cmp byte ptr [r12 + 0x4e1f], 1
55919fa 0f8593010000 jne 0x5591b93
5591a00 4c89ff mov rdi, r15
5591a03 4c8b742428 mov r14, qword ptr [rsp + 0x28]
5591a08 4c89f6 mov rsi, r14
5591a0b ff150f61f500 call qword ptr [rip + 0xf5610f]
5591a11 488b4858 mov rcx, qword ptr [rax + 0x58]
5591a15 31c0 xor eax, eax
5591a17 4885c9 test rcx, rcx
5591a1a 0f94c0 sete al
5591a1d 0f57c0 xorps xmm0, xmm0
5591a20 0f11442408 movups xmmword ptr [rsp + 8], xmm0
5591a25 48890424 mov qword ptr [rsp], rax
5591a29 488dbc2440010000 lea rdi, [rsp + 0x140]
5591a31 41b801000000 mov r8d, 1
5591a37 4c89e6 mov rsi, r12
5591a3a 488b542430 mov rdx, qword ptr [rsp + 0x30]
5591a3f 4d89f1 mov r9, r14
5591a42 e899ecfeff call 0x55806e0
5591a47 6681bc2440010000a201 cmp word ptr [rsp + 0x140], 0x1a2
5591a51 0f843c010000 je 0x5591b93
