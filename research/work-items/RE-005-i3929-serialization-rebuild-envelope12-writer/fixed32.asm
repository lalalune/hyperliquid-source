5822260: 4157                   push r15
5822262: 4156                   push r14
5822264: 53                     push rbx
5822265: 4989f1                 mov r9, rsi
5822268: 4889f8                 mov rax, rdi
582226b: 488b4a10               mov rcx, qword ptr [rdx + 0x10]
582226f: 488b7220               mov rsi, qword ptr [rdx + 0x20]
5822273: 4829f1                 sub rcx, rsi
5822276: 4883f91f               cmp rcx, 0x1f
582227a: 762b                   jbe 0x58222a7
582227c: 488b4a18               mov rcx, qword ptr [rdx + 0x18]
5822280: 410f1001               movups xmm0, xmmword ptr [r9]
5822284: 410f104910             movups xmm1, xmmword ptr [r9 + 0x10]
5822289: 0f114c3110             movups xmmword ptr [rcx + rsi + 0x10], xmm1
582228e: 0f110431               movups xmmword ptr [rcx + rsi], xmm0
5822292: 4883c620               add rsi, 0x20
5822296: 48897220               mov qword ptr [rdx + 0x20], rsi
582229a: 48c70008000000         mov qword ptr [rax], 8
58222a1: 5b                     pop rbx
58222a2: 415e                   pop r14
58222a4: 415f                   pop r15
58222a6: c3                     ret
58222a7: 488d7a10               lea rdi, [rdx + 0x10]
58222ab: 4889d3                 mov rbx, rdx
58222ae: ba20000000             mov edx, 0x20
58222b3: b901000000             mov ecx, 1
58222b8: 41b801000000           mov r8d, 1
58222be: 4d89ce                 mov r14, r9
58222c1: 4989c7                 mov r15, rax
58222c4: e847171400             call 0x5963a10
58222c9: 4d89f1                 mov r9, r14
58222cc: 4c89f8                 mov rax, r15
58222cf: 4889da                 mov rdx, rbx
58222d2: 488b7320               mov rsi, qword ptr [rbx + 0x20]
58222d6: eba4                   jmp 0x582227c
