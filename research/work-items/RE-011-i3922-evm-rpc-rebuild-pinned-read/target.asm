0x3d5e960  55  push rbp
0x3d5e961  4157  push r15
0x3d5e963  4156  push r14
0x3d5e965  4155  push r13
0x3d5e967  4154  push r12
0x3d5e969  53  push rbx
0x3d5e96a  4883ec78  sub rsp, 0x78
0x3d5e96e  4989f6  mov r14, rsi
0x3d5e971  48897c2418  mov qword ptr [rsp + 0x18], rdi
0x3d5e976  49bc0000000000000080  movabs r12, 0x8000000000000000
0x3d5e980  488b2a  mov rbp, qword ptr [rdx]
0x3d5e983  488b5a08  mov rbx, qword ptr [rdx + 8]
0x3d5e987  4c8b6a10  mov r13, qword ptr [rdx + 0x10]
0x3d5e98b  ff150f787802  call qword ptr [rip + 0x278780f]
0x3d5e991  4989c7  mov r15, rax
0x3d5e994  4889442470  mov qword ptr [rsp + 0x70], rax
0x3d5e999  4c89642440  mov qword ptr [rsp + 0x40], r12
0x3d5e99e  4c89642458  mov qword ptr [rsp + 0x58], r12
0x3d5e9a3  4885c0  test rax, rax
0x3d5e9a6  48895c2410  mov qword ptr [rsp + 0x10], rbx
0x3d5e9ab  0f8485000000  je 0x3d5ea36
0x3d5e9b1  48896c2408  mov qword ptr [rsp + 8], rbp
0x3d5e9b6  48c744242000000000  mov qword ptr [rsp + 0x20], 0
0x3d5e9bf  4c8d442420  lea r8, [rsp + 0x20]
0x3d5e9c4  4c89f7  mov rdi, r14
0x3d5e9c7  4c89fe  mov rsi, r15
0x3d5e9ca  4889da  mov rdx, rbx
0x3d5e9cd  4c89e9  mov rcx, r13
0x3d5e9d0  ff158a857802  call qword ptr [rip + 0x278858a]
0x3d5e9d6  488b6c2420  mov rbp, qword ptr [rsp + 0x20]
0x3d5e9db  4885ed  test rbp, rbp
0x3d5e9de  0f84ae000000  je 0x3d5ea92
0x3d5e9e4  4889ef  mov rdi, rbp
0x3d5e9e7  ff15ab0c7802  call qword ptr [rip + 0x2780cab]
0x3d5e9ed  488d7c2428  lea rdi, [rsp + 0x28]
0x3d5e9f2  4889ee  mov rsi, rbp
0x3d5e9f5  4889c2  mov rdx, rax
0x3d5e9f8  ff15420c7802  call qword ptr [rip + 0x2780c42]
0x3d5e9fe  4c8b6c2428  mov r13, qword ptr [rsp + 0x28]
0x3d5ea03  4c8b742430  mov r14, qword ptr [rsp + 0x30]
0x3d5ea08  488b5c2438  mov rbx, qword ptr [rsp + 0x38]
0x3d5ea0d  48b80000000000000080  movabs rax, 0x8000000000000000
0x3d5ea17  4939c5  cmp r13, rax
0x3d5ea1a  0f85f3000000  jne 0x3d5eb13
0x3d5ea20  4885db  test rbx, rbx
0x3d5ea23  0f8988000000  jns 0x3d5eab1
0x3d5ea29  31ff  xor edi, edi
0x3d5ea2b  4889de  mov rsi, rbx
0x3d5ea2e  ff15640a7802  call qword ptr [rip + 0x2780a64]
0x3d5ea34  0f0b  ud2
0x3d5ea36  bb98000000  mov ebx, 0x98
0x3d5ea3b  bf98000000  mov edi, 0x98
0x3d5ea40  ff153a0a7802  call qword ptr [rip + 0x2780a3a]
0x3d5ea46  4885c0  test rax, rax
0x3d5ea49  0f840f010000  je 0x3d5eb5e
0x3d5ea4f  4989c6  mov r14, rax
0x3d5ea52  488d35e9eca5fc  lea rsi, [rip - 0x35a1317]
0x3d5ea59  ba98000000  mov edx, 0x98
0x3d5ea5e  4889c7  mov rdi, rax
0x3d5ea61  ff15a10a7802  call qword ptr [rip + 0x2780aa1]
0x3d5ea67  488b442418  mov rax, qword ptr [rsp + 0x18]
0x3d5ea6c  48c70098000000  mov qword ptr [rax], 0x98
0x3d5ea73  4c897008  mov qword ptr [rax + 8], r14
0x3d5ea77  48c7401098000000  mov qword ptr [rax + 0x10], 0x98
0x3d5ea7f  488b7c2410  mov rdi, qword ptr [rsp + 0x10]
0x3d5ea84  4885ed  test rbp, rbp
0x3d5ea87  0f85ae000000  jne 0x3d5eb3b
0x3d5ea8d  e9b4000000  jmp 0x3d5eb46
0x3d5ea92  4885c0  test rax, rax
0x3d5ea95  7448  je 0x3d5eadf
0x3d5ea97  488b4c2418  mov rcx, qword ptr [rsp + 0x18]
0x3d5ea9c  48894110  mov qword ptr [rcx + 0x10], rax
0x3d5eaa0  b801000000  mov eax, 1
0x3d5eaa5  488b6c2408  mov rbp, qword ptr [rsp + 8]
0x3d5eaaa  488b7c2410  mov rdi, qword ptr [rsp + 0x10]
0x3d5eaaf  eb3f  jmp 0x3d5eaf0
0x3d5eab1  7455  je 0x3d5eb08
0x3d5eab3  4889df  mov rdi, rbx
0x3d5eab6  ff15c4097802  call qword ptr [rip + 0x27809c4]
0x3d5eabc  4885c0  test rax, rax
0x3d5eabf  0f849e000000  je 0x3d5eb63
0x3d5eac5  4989c4  mov r12, rax
0x3d5eac8  4889c7  mov rdi, rax
0x3d5eacb  4c89f6  mov rsi, r14
0x3d5eace  4889da  mov rdx, rbx
0x3d5ead1  ff15310a7802  call qword ptr [rip + 0x2780a31]
0x3d5ead7  4d89e6  mov r14, r12
0x3d5eada  4989dd  mov r13, rbx
0x3d5eadd  eb34  jmp 0x3d5eb13
0x3d5eadf  31c0  xor eax, eax
0x3d5eae1  488b6c2408  mov rbp, qword ptr [rsp + 8]
0x3d5eae6  488b7c2410  mov rdi, qword ptr [rsp + 0x10]
0x3d5eaeb  488b4c2418  mov rcx, qword ptr [rsp + 0x18]
0x3d5eaf0  48894108  mov qword ptr [rcx + 8], rax
0x3d5eaf4  48b80000000000000080  movabs rax, 0x8000000000000000
0x3d5eafe  488901  mov qword ptr [rcx], rax
0x3d5eb01  4885ed  test rbp, rbp
0x3d5eb04  7535  jne 0x3d5eb3b
0x3d5eb06  eb3e  jmp 0x3d5eb46
0x3d5eb08  41be01000000  mov r14d, 1
0x3d5eb0e  4531ed  xor r13d, r13d
0x3d5eb11  31db  xor ebx, ebx
0x3d5eb13  4889ef  mov rdi, rbp
0x3d5eb16  ff15bc357802  call qword ptr [rip + 0x27835bc]
0x3d5eb1c  488b442418  mov rax, qword ptr [rsp + 0x18]
0x3d5eb21  4c8928  mov qword ptr [rax], r13
0x3d5eb24  4c897008  mov qword ptr [rax + 8], r14
0x3d5eb28  48895810  mov qword ptr [rax + 0x10], rbx
0x3d5eb2c  488b6c2408  mov rbp, qword ptr [rsp + 8]
0x3d5eb31  488b7c2410  mov rdi, qword ptr [rsp + 0x10]
0x3d5eb36  4885ed  test rbp, rbp
0x3d5eb39  740b  je 0x3d5eb46
0x3d5eb3b  4889ee  mov rsi, rbp
0x3d5eb3e  31d2  xor edx, edx
0x3d5eb40  ff155a097802  call qword ptr [rip + 0x278095a]
0x3d5eb46  4c89ff  mov rdi, r15
0x3d5eb49  ff1539707802  call qword ptr [rip + 0x2787039]
0x3d5eb4f  4883c478  add rsp, 0x78
0x3d5eb53  5b  pop rbx
0x3d5eb54  415c  pop r12
0x3d5eb56  415d  pop r13
0x3d5eb58  415e  pop r14
0x3d5eb5a  415f  pop r15
0x3d5eb5c  5d  pop rbp
0x3d5eb5d  c3  ret
0x3d5eb5e  48896c2408  mov qword ptr [rsp + 8], rbp
0x3d5eb63  bf01000000  mov edi, 1
0x3d5eb68  e9befeffff  jmp 0x3d5ea2b
0x3d5eb6d  4989c6  mov r14, rax
0x3d5eb70  488b742408  mov rsi, qword ptr [rsp + 8]
0x3d5eb75  4885f6  test rsi, rsi
0x3d5eb78  740d  je 0x3d5eb87
0x3d5eb7a  488b7c2410  mov rdi, qword ptr [rsp + 0x10]
0x3d5eb7f  31d2  xor edx, edx
0x3d5eb81  ff1519097802  call qword ptr [rip + 0x2780919]
0x3d5eb87  488d7c2440  lea rdi, [rsp + 0x40]
0x3d5eb8c  e87fa8ffff  call 0x3d59410
0x3d5eb91  4c89f7  mov rdi, r14
0x3d5eb94  e8b71e6902  call 0x63f0a50
