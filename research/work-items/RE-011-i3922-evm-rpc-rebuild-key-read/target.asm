0x3d48700 4157 push r15
0x3d48702 4156 push r14
0x3d48704 53 push rbx
0x3d48705 4883ec60 sub rsp, 0x60
0x3d48709 4889fb mov rbx, rdi
0x3d4870c 4c8b7e18 mov r15, qword ptr [rsi + 0x18]
0x3d48710 4989e6 mov r14, rsp
0x3d48713 4c89f7 mov rdi, r14
0x3d48716 e805f6ffff call 0x3d47d20
0x3d4871b 48c744241800000000 mov qword ptr [rsp + 0x18], 0
0x3d48724 48c744242001000000 mov qword ptr [rsp + 0x20], 1
0x3d4872d 48c744242800000000 mov qword ptr [rsp + 0x28], 0
0x3d48736 488d7c2448 lea rdi, [rsp + 0x48]
0x3d4873b ba02000000 mov edx, 2
0x3d48740 4c89f6 mov rsi, r14
0x3d48743 e8d8600500 call 0x3d9e820
0x3d48748 488b3424 mov rsi, qword ptr [rsp]
0x3d4874c 4885f6 test rsi, rsi
0x3d4874f 740d je 0x3d4875e
0x3d48751 488b7c2408 mov rdi, qword ptr [rsp + 8]
0x3d48756 31d2 xor edx, edx
0x3d48758 ff15426d7902 call qword ptr [rip + 0x2796d42]
0x3d4875e 498b7740 mov rsi, qword ptr [r15 + 0x40]
0x3d48762 488d7c2430 lea rdi, [rsp + 0x30]
0x3d48767 488d542448 lea rdx, [rsp + 0x48]
0x3d4876c e8ef610100 call 0x3d5e960
0x3d48771 488b442430 mov rax, qword ptr [rsp + 0x30]
0x3d48776 4889c1 mov rcx, rax
0x3d48779 48f7d9 neg rcx
0x3d4877c 7156 jno 0x3d487d4
0x3d4877e 837c243801 cmp dword ptr [rsp + 0x38], 1
0x3d48783 756d jne 0x3d487f2
0x3d48785 4c8b742440 mov r14, qword ptr [rsp + 0x40]
0x3d4878a 48c7042400000000 mov qword ptr [rsp], 0
0x3d48792 4889e6 mov rsi, rsp
0x3d48795 4c89f7 mov rdi, r14
0x3d48798 ff1512da7902 call qword ptr [rip + 0x279da12]
0x3d4879e 488b1424 mov rdx, qword ptr [rsp]
0x3d487a2 4889e7 mov rdi, rsp
0x3d487a5 4889c6 mov rsi, rax
0x3d487a8 e8d3f9ffff call 0x3d48180
0x3d487ad 488b0424 mov rax, qword ptr [rsp]
0x3d487b1 0f10442418 movups xmm0, xmmword ptr [rsp + 0x18]
0x3d487b6 0f114318 movups xmmword ptr [rbx + 0x18], xmm0
0x3d487ba 0f10442408 movups xmm0, xmmword ptr [rsp + 8]
0x3d487bf 0f114308 movups xmmword ptr [rbx + 8], xmm0
0x3d487c3 48ffc0 inc rax
0x3d487c6 488903 mov qword ptr [rbx], rax
0x3d487c9 4c89f7 mov rdi, r14
0x3d487cc ff15e6d97902 call qword ptr [rip + 0x279d9e6]
0x3d487d2 eb25 jmp 0x3d487f9
0x3d487d4 0f10442438 movups xmm0, xmmword ptr [rsp + 0x38]
0x3d487d9 48c7430803000000 mov qword ptr [rbx + 8], 3
0x3d487e1 48894310 mov qword ptr [rbx + 0x10], rax
0x3d487e5 0f114318 movups xmmword ptr [rbx + 0x18], xmm0
0x3d487e9 48c70302000000 mov qword ptr [rbx], 2
0x3d487f0 eb07 jmp 0x3d487f9
0x3d487f2 48c70300000000 mov qword ptr [rbx], 0
0x3d487f9 4889d8 mov rax, rbx
0x3d487fc 4883c460 add rsp, 0x60
0x3d48800 5b pop rbx
0x3d48801 415e pop r14
0x3d48803 415f pop r15
0x3d48805 c3 ret
0x3d48806 4889c3 mov rbx, rax
0x3d48809 4c89f7 mov rdi, r14
0x3d4880c ff15a6d97902 call qword ptr [rip + 0x279d9a6]
0x3d48812 4889df mov rdi, rbx
0x3d48815 e836826a02 call 0x63f0a50
0x3d4881a 4889c3 mov rbx, rax
0x3d4881d 4889e7 mov rdi, rsp
0x3d48820 e85bbd0000 call 0x3d54580
0x3d48825 4889df mov rdi, rbx
0x3d48828 e823826a02 call 0x63f0a50
