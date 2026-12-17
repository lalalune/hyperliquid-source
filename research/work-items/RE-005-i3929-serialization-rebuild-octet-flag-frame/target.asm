58235d0: 55                     push rbp
58235d1: 4157                   push r15
58235d3: 4156                   push r14
58235d5: 4154                   push r12
58235d7: 53                     push rbx
58235d8: 4883ec70               sub rsp, 0x70
58235dc: 4989ce                 mov r14, rcx
58235df: 4989d4                 mov r12, rdx
58235e2: 4989f7                 mov r15, rsi
58235e5: 4889fb                 mov rbx, rdi
58235e8: 0fb66e01               movzx ebp, byte ptr [rsi + 1]
58235ec: bf03000000             mov edi, 3
58235f1: ff1589becb00           call qword ptr [rip + 0xcbbe89]
58235f7: 4885c0                 test rax, rax
58235fa: 0f8412010000           je 0x5823712
5823600: 48c744241803000000     mov qword ptr [rsp + 0x18], 3
5823609: 4889442420             mov qword ptr [rsp + 0x20], rax
582360e: 4c89642408             mov qword ptr [rsp + 8], r12
5823613: 4c89742410             mov qword ptr [rsp + 0x10], r14
5823618: 410fb60f               movzx ecx, byte ptr [r15]
582361c: 8808                   mov byte ptr [rax], cl
582361e: 48c744242801000000     mov qword ptr [rsp + 0x28], 1
5823627: 4084ed                 test bpl, bpl
582362a: 7418                   je 0x5823644
582362c: 488d35296ac3fa         lea rsi, [rip - 0x53c95d7]
5823633: 488d7c2450             lea rdi, [rsp + 0x50]
5823638: 488d542408             lea rdx, [rsp + 8]
582363d: e8eee8ffff             call 0x5821f30
5823642: eb16                   jmp 0x582365a
5823644: 488d352168c3fa         lea rsi, [rip - 0x53c97df]
582364b: 488d7c2450             lea rdi, [rsp + 0x50]
5823650: 488d542408             lea rdx, [rsp + 8]
5823655: e8d6e8ffff             call 0x5821f30
582365a: 488b442450             mov rax, qword ptr [rsp + 0x50]
582365f: 4883f808               cmp rax, 8
5823663: 753b                   jne 0x58236a0
5823665: 4c8d742418             lea r14, [rsp + 0x18]
582366a: 488b742428             mov rsi, qword ptr [rsp + 0x28]
582366f: 4839742418             cmp qword ptr [rsp + 0x18], rsi
5823674: 747a                   je 0x58236f0
5823676: 488b442420             mov rax, qword ptr [rsp + 0x20]
582367b: c6043000               mov byte ptr [rax + rsi], 0
582367f: 48ffc6                 inc rsi
5823682: 4889742428             mov qword ptr [rsp + 0x28], rsi
5823687: 498b4610               mov rax, qword ptr [r14 + 0x10]
582368b: 48894318               mov qword ptr [rbx + 0x18], rax
582368f: 410f1006               movups xmm0, xmmword ptr [r14]
5823693: 0f114308               movups xmmword ptr [rbx + 8], xmm0
5823697: 48c70308000000         mov qword ptr [rbx], 8
582369e: eb40                   jmp 0x58236e0
58236a0: 488b4c2468             mov rcx, qword ptr [rsp + 0x68]
58236a5: 48894c2440             mov qword ptr [rsp + 0x40], rcx
58236aa: 0f10442458             movups xmm0, xmmword ptr [rsp + 0x58]
58236af: 0f29442430             movaps xmmword ptr [rsp + 0x30], xmm0
58236b4: 488b4c2440             mov rcx, qword ptr [rsp + 0x40]
58236b9: 48894b18               mov qword ptr [rbx + 0x18], rcx
58236bd: 0f28442430             movaps xmm0, xmmword ptr [rsp + 0x30]
58236c2: 0f114308               movups xmmword ptr [rbx + 8], xmm0
58236c6: 488903                 mov qword ptr [rbx], rax
58236c9: 488b742418             mov rsi, qword ptr [rsp + 0x18]
58236ce: 4885f6                 test rsi, rsi
58236d1: 740d                   je 0x58236e0
58236d3: 488b7c2420             mov rdi, qword ptr [rsp + 0x20]
58236d8: 31d2                   xor edx, edx
58236da: ff15c0bdcb00           call qword ptr [rip + 0xcbbdc0]
58236e0: 4889d8                 mov rax, rbx
58236e3: 4883c470               add rsp, 0x70
58236e7: 5b                     pop rbx
58236e8: 415c                   pop r12
58236ea: 415e                   pop r14
58236ec: 415f                   pop r15
58236ee: 5d                     pop rbp
58236ef: c3                     ret 
58236f0: ba01000000             mov edx, 1
58236f5: b901000000             mov ecx, 1
58236fa: 41b801000000           mov r8d, 1
5823700: 4c89f7                 mov rdi, r14
5823703: e808031400             call 0x5963a10
5823708: 488b742428             mov rsi, qword ptr [rsp + 0x28]
582370d: e964ffffff             jmp 0x5823676
5823712: bf01000000             mov edi, 1
5823717: be03000000             mov esi, 3
582371c: ff1576bdcb00           call qword ptr [rip + 0xcbbd76]
5823722: 4889c3                 mov rbx, rax
5823725: 488b742418             mov rsi, qword ptr [rsp + 0x18]
582372a: 4885f6                 test rsi, rsi
582372d: 740d                   je 0x582373c
582372f: 488b7c2420             mov rdi, qword ptr [rsp + 0x20]
5823734: 31d2                   xor edx, edx
5823736: ff1564bdcb00           call qword ptr [rip + 0xcbbd64]
582373c: 4889df                 mov rdi, rbx
582373f: e80cd3bc00             call 0x63f0a50
