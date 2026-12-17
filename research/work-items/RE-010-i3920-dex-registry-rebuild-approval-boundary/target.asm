4527670 55 push rbp
4527671 4157 push r15
4527673 4156 push r14
4527675 4155 push r13
4527677 4154 push r12
4527679 53 push rbx
452767a 4881ec88000000 sub rsp, 0x88
4527681 4489442404 mov dword ptr [rsp + 4], r8d
4527686 483b5110 cmp rdx, qword ptr [rcx + 0x10]
452768a 0f8348010000 jae 0x45277d8
4527690 4989f7 mov r15, rsi
4527693 4889fb mov rbx, rdi
4527696 4c8b6908 mov r13, qword ptr [rcx + 8]
452769a 4c69f210050000 imul r14, rdx, 0x510
45276a1 66c74424105601 mov word ptr [rsp + 0x10], 0x156
45276a8 488d7c2410 lea rdi, [rsp + 0x10]
45276ad e85e91fbff call 0x44e0810
45276b2 31c0 xor eax, eax
45276b4 4b3b843578030000 cmp rax, qword ptr [r13 + r14 + 0x378]
45276bc 701d jo 0x45276db
45276be 48b80000000000000080 movabs rax, 0x8000000000000000
45276c8 4d01f5 add r13, r14
45276cb 498bad08040000 mov rbp, qword ptr [r13 + 0x408]
45276d2 4c8d6001 lea r12, [rax + 1]
45276d6 4c39e5 cmp rbp, r12
45276d9 7522 jne 0x45276fd
45276db c6430201 mov byte ptr [rbx + 2], 1
45276df 6641bea201 mov r14w, 0x1a2
45276e4 66448933 mov word ptr [rbx], r14w
45276e8 4889d8 mov rax, rbx
45276eb 4881c488000000 add rsp, 0x88
45276f2 5b pop rbx
45276f3 415c pop r12
45276f5 415d pop r13
45276f7 415e pop r14
45276f9 415f pop r15
45276fb 5d pop rbp
45276fc c3 ret
45276fd 498dbd08040000 lea rdi, [r13 + 0x408]
4527704 4839c5 cmp rbp, rax
4527707 7547 jne 0x4527750
4527709 498bb510040000 mov rsi, qword ptr [r13 + 0x410]
4527710 6641be9d01 mov r14w, 0x19d
4527715 4885f6 test rsi, rsi
4527718 74ca je 0x45276e4
452771a 48897c2408 mov qword ptr [rsp + 8], rdi
452771f 498b9518040000 mov rdx, qword ptr [r13 + 0x418]
4527726 488d7c2410 lea rdi, [rsp + 0x10]
452772b 4c89f9 mov rcx, r15
452772e e85d7309ff call 0x35bea90
4527733 837c241001 cmp dword ptr [rsp + 0x10], 1
4527738 74aa je 0x45276e4
452773a 488b442418 mov rax, qword ptr [rsp + 0x18]
452773f 488b4c2428 mov rcx, qword ptr [rsp + 0x28]
4527744 488d0448 lea rax, [rax + rcx*2]
4527748 4805e8000000 add rax, 0xe8
452774e eb53 jmp 0x45277a3
4527750 48897c2408 mov qword ptr [rsp + 8], rdi
4527755 4c89fe mov rsi, r15
4527758 e843360300 call 0x455ada0
452775d 6641be9d01 mov r14w, 0x19d
4527762 a801 test al, 1
4527764 0f857affffff jne 0x45276e4
452776a 493b9520040000 cmp rdx, qword ptr [r13 + 0x420]
4527771 0f836dffffff jae 0x45276e4
4527777 49039518040000 add rdx, qword ptr [r13 + 0x418]
452777e 31c0 xor eax, eax
4527780 4839ea cmp rdx, rbp
4527783 480f43c5 cmovae rax, rbp
4527787 4829c2 sub rdx, rax
452778a 498b8510040000 mov rax, qword ptr [r13 + 0x410]
4527791 488d0c92 lea rcx, [rdx + rdx*4]
4527795 488d0c8a lea rcx, [rdx + rcx*4]
4527799 4801d1 add rcx, rdx
452779c 4801c8 add rax, rcx
452779f 4883c014 add rax, 0x14
45277a3 0fb600 movzx eax, byte ptr [rax]
45277a6 6641be9d01 mov r14w, 0x19d
45277ab 3c02 cmp al, 2
45277ad 0f8431ffffff je 0x45276e4
45277b3 807c240400 cmp byte ptr [rsp + 4], 0
45277b8 750d jne 0x45277c7
45277ba 6641be2001 mov r14w, 0x120
45277bf a801 test al, 1
45277c1 0f851dffffff jne 0x45276e4
45277c7 488b442408 mov rax, qword ptr [rsp + 8]
45277cc 4c3920 cmp qword ptr [rax], r12
45277cf 0f944302 sete byte ptr [rbx + 2]
45277d3 e907ffffff jmp 0x45276df
45277d8 66c74424105601 mov word ptr [rsp + 0x10], 0x156
45277df 488d3d2cba2afc lea rdi, [rip - 0x3d545d4]
45277e6 488d0d0b4ef601 lea rcx, [rip + 0x1f64e0b]
45277ed 4c8d059c41f601 lea r8, [rip + 0x1f6419c]
45277f4 488d542410 lea rdx, [rsp + 0x10]
45277f9 be2b000000 mov esi, 0x2b
45277fe ff159c7efb01 call qword ptr [rip + 0x1fb7e9c]
4527804 0f0b ud2
4527806 4889c3 mov rbx, rax
4527809 488d7c2410 lea rdi, [rsp + 0x10]
452780e e8fd8ffbff call 0x44e0810
4527813 4889df mov rdi, rbx
4527816 e83592ec01 call 0x63f0a50
452781b ff159f7cfb01 call qword ptr [rip + 0x1fb7c9f]
