0x2316480 55                     push rbp
0x2316481 4156                   push r14
0x2316483 53                     push rbx
0x2316484 4883ec30               sub rsp, 0x30
0x2316488 4889fb                 mov rbx, rdi
0x231648b 4885f6                 test rsi, rsi
0x231648e 7441                   je 0x23164d1
0x2316490 0fb76e20               movzx ebp, word ptr [rsi + 0x20]
0x2316494 4c8b7618               mov r14, qword ptr [rsi + 0x18]
0x2316498 488d7c2408             lea rdi, [rsp + 8]
0x231649d e84eb30000             call 0x23217f0
0x23164a2 66896c2428             mov word ptr [rsp + 0x28], bp
0x23164a7 4c89742420             mov qword ptr [rsp + 0x20], r14
0x23164ac 0f10442408             movups xmm0, xmmword ptr [rsp + 8]
0x23164b1 0f1103                 movups xmmword ptr [rbx], xmm0
0x23164b4 488b442428             mov rax, qword ptr [rsp + 0x28]
0x23164b9 48894320               mov qword ptr [rbx + 0x20], rax
0x23164bd 488b442418             mov rax, qword ptr [rsp + 0x18]
0x23164c2 48894310               mov qword ptr [rbx + 0x10], rax
0x23164c6 488b442420             mov rax, qword ptr [rsp + 0x20]
0x23164cb 48894318               mov qword ptr [rbx + 0x18], rax
0x23164cf eb0d                   jmp 0x23164de
0x23164d1 48b80000000000000080   movabs rax, 0x8000000000000000
0x23164db 488903                 mov qword ptr [rbx], rax
0x23164de 4889d8                 mov rax, rbx
0x23164e1 4883c430               add rsp, 0x30
0x23164e5 5b                     pop rbx
0x23164e6 415e                   pop r14
0x23164e8 5d                     pop rbp
0x23164e9 c3                     ret 
