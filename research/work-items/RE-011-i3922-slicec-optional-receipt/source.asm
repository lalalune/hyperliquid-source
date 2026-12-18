0x0 55                     push rbp
0x1 4156                   push r14
0x3 53                     push rbx
0x4 4883ec30               sub rsp, 0x30
0x8 4889fb                 mov rbx, rdi
0xb 4885f6                 test rsi, rsi
0xe 7441                   je 0x51
0x10 0fb76e20               movzx ebp, word ptr [rsi + 0x20]
0x14 4c8b7618               mov r14, qword ptr [rsi + 0x18]
0x18 488d7c2408             lea rdi, [rsp + 8]
0x1d e800000000             call 0x22
0x22 66896c2428             mov word ptr [rsp + 0x28], bp
0x27 4c89742420             mov qword ptr [rsp + 0x20], r14
0x2c 0f10442408             movups xmm0, xmmword ptr [rsp + 8]
0x31 0f1103                 movups xmmword ptr [rbx], xmm0
0x34 488b442428             mov rax, qword ptr [rsp + 0x28]
0x39 48894320               mov qword ptr [rbx + 0x20], rax
0x3d 488b442418             mov rax, qword ptr [rsp + 0x18]
0x42 48894310               mov qword ptr [rbx + 0x10], rax
0x46 488b442420             mov rax, qword ptr [rsp + 0x20]
0x4b 48894318               mov qword ptr [rbx + 0x18], rax
0x4f eb0d                   jmp 0x5e
0x51 48b80000000000000080   movabs rax, 0x8000000000000000
0x5b 488903                 mov qword ptr [rbx], rax
0x5e 4889d8                 mov rax, rbx
0x61 4883c430               add rsp, 0x30
0x65 5b                     pop rbx
0x66 415e                   pop r14
0x68 5d                     pop rbp
0x69 c3                     ret 
