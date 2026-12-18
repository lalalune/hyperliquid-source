handler
016b85b0  4157                     push r15
016b85b2  4156                     push r14
016b85b4  4154                     push r12
016b85b6  53                       push rbx
016b85b7  50                       push rax
016b85b8  4889fb                   mov rbx, rdi
016b85bb  0fb64730                 movzx eax, byte ptr [rdi + 0x30]
016b85bf  85c0                     test eax, eax
016b85c1  744f                     je 0x16b8612
016b85c3  83f803                   cmp eax, 3
016b85c6  0f858b000000             jne 0x16b8657
016b85cc  4c8b7b20                 mov r15, qword ptr [rbx + 0x20]
016b85d0  4c8b6328                 mov r12, qword ptr [rbx + 0x28]
016b85d4  498b0424                 mov rax, qword ptr [r12]
016b85d8  4885c0                   test rax, rax
016b85db  7405                     je 0x16b85e2
016b85dd  4c89ff                   mov rdi, r15
016b85e0  ffd0                     call rax
016b85e2  498b742408               mov rsi, qword ptr [r12 + 8]
016b85e7  4885f6                   test rsi, rsi
016b85ea  7422                     je 0x16b860e
016b85ec  498b442410               mov rax, qword ptr [r12 + 0x10]
016b85f1  f3480fbcc8               tzcnt rcx, rax
016b85f6  31d2                     xor edx, edx
016b85f8  4839f0                   cmp rax, rsi
016b85fb  0f47d1                   cmova edx, ecx
016b85fe  4883f811                 cmp rax, 0x11
016b8602  0f43d1                   cmovae edx, ecx
016b8605  4c89ff                   mov rdi, r15
016b8608  ff15926ee204             call qword ptr [rip + 0x4e26e92]
016b860e  c6433100                 mov byte ptr [rbx + 0x31], 0
016b8612  488b33                   mov rsi, qword ptr [rbx]
016b8615  48b80200000000000080     movabs rax, 0x8000000000000002
016b861f  4839c6                   cmp rsi, rax
016b8622  7c11                     jl 0x16b8635
016b8624  4885f6                   test rsi, rsi
016b8627  740c                     je 0x16b8635
016b8629  488b7b08                 mov rdi, qword ptr [rbx + 8]
016b862d  31d2                     xor edx, edx
016b862f  ff156b6ee204             call qword ptr [rip + 0x4e26e6b]
016b8635  488b4318                 mov rax, qword ptr [rbx + 0x18]
016b8639  f048ff08                 lock dec qword ptr [rax]
016b863d  7518                     jne 0x16b8657
016b863f  4883c318                 add rbx, 0x18
016b8643  4889df                   mov rdi, rbx
016b8646  4883c408                 add rsp, 8
016b864a  5b                       pop rbx
016b864b  415c                     pop r12
016b864d  415e                     pop r14
016b864f  415f                     pop r15
016b8651  ff25499be204             jmp qword ptr [rip + 0x4e29b49]
016b8657  4883c408                 add rsp, 8
016b865b  5b                       pop rbx
016b865c  415c                     pop r12
016b865e  415e                     pop r14
016b8660  415f                     pop r15
016b8662  c3                       ret
016b8663  4989c6                   mov r14, rax
016b8666  498b742408               mov rsi, qword ptr [r12 + 8]
016b866b  4885f6                   test rsi, rsi
016b866e  7518                     jne 0x16b8688
016b8670  c6433100                 mov byte ptr [rbx + 0x31], 0
016b8674  488b33                   mov rsi, qword ptr [rbx]
016b8677  4885f6                   test rsi, rsi
016b867a  7f3a                     jg 0x16b86b6
016b867c  488b4318                 mov rax, qword ptr [rbx + 0x18]
016b8680  f048ff08                 lock dec qword ptr [rax]
016b8684  7446                     je 0x16b86cc
016b8686  eb51                     jmp 0x16b86d9
016b8688  498b442410               mov rax, qword ptr [r12 + 0x10]
016b868d  f3480fbcc8               tzcnt rcx, rax
016b8692  31d2                     xor edx, edx
016b8694  4839f0                   cmp rax, rsi
016b8697  0f47d1                   cmova edx, ecx
016b869a  4883f811                 cmp rax, 0x11
016b869e  0f43d1                   cmovae edx, ecx
016b86a1  4c89ff                   mov rdi, r15
016b86a4  ff15f66de204             call qword ptr [rip + 0x4e26df6]
016b86aa  c6433100                 mov byte ptr [rbx + 0x31], 0
016b86ae  488b33                   mov rsi, qword ptr [rbx]
016b86b1  4885f6                   test rsi, rsi
016b86b4  7ec6                     jle 0x16b867c
016b86b6  488b7b08                 mov rdi, qword ptr [rbx + 8]
016b86ba  31d2                     xor edx, edx
016b86bc  ff15de6de204             call qword ptr [rip + 0x4e26dde]
016b86c2  488b4318                 mov rax, qword ptr [rbx + 0x18]
016b86c6  f048ff08                 lock dec qword ptr [rax]
016b86ca  750d                     jne 0x16b86d9
016b86cc  4883c318                 add rbx, 0x18
016b86d0  4889df                   mov rdi, rbx
016b86d3  ff15c79ae204             call qword ptr [rip + 0x4e29ac7]
016b86d9  4c89f7                   mov rdi, r14
016b86dc  e86f83d304               call 0x63f0a50
016b86e1  ff15d96de204             call qword ptr [rip + 0x4e26dd9]
wrapper
016ba380  4157                     push r15
016ba382  4156                     push r14
016ba384  53                       push rbx
016ba385  4889fb                   mov rbx, rdi
016ba388  0fb68780000000           movzx eax, byte ptr [rdi + 0x80]
016ba38f  85c0                     test eax, eax
016ba391  7448                     je 0x16ba3db
016ba393  83f803                   cmp eax, 3
016ba396  0f85ba000000             jne 0x16ba456
016ba39c  488d7b48                 lea rdi, [rbx + 0x48]
016ba3a0  e80be2ffff               call 0x16b85b0
016ba3a5  4c8b7b38                 mov r15, qword ptr [rbx + 0x38]
016ba3a9  4d85ff                   test r15, r15
016ba3ac  7418                     je 0x16ba3c6
016ba3ae  4c89ff                   mov rdi, r15
016ba3b1  e8faa90100               call 0x16d4db0
016ba3b6  be20000000               mov esi, 0x20
016ba3bb  4c89ff                   mov rdi, r15
016ba3be  31d2                     xor edx, edx
016ba3c0  ff15da50e204             call qword ptr [rip + 0x4e250da]
016ba3c6  488b7318                 mov rsi, qword ptr [rbx + 0x18]
016ba3ca  48b80300000000000080     movabs rax, 0x8000000000000003
016ba3d4  4839c6                   cmp rsi, rax
016ba3d7  7d67                     jge 0x16ba440
016ba3d9  eb7b                     jmp 0x16ba456
016ba3db  49be0300000000000080     movabs r14, 0x8000000000000003
016ba3e5  488b33                   mov rsi, qword ptr [rbx]
016ba3e8  498d46ff                 lea rax, [r14 - 1]
016ba3ec  4839c6                   cmp rsi, rax
016ba3ef  7c11                     jl 0x16ba402
016ba3f1  4885f6                   test rsi, rsi
016ba3f4  740c                     je 0x16ba402
016ba3f6  488b7b08                 mov rdi, qword ptr [rbx + 8]
016ba3fa  31d2                     xor edx, edx
016ba3fc  ff159e50e204             call qword ptr [rip + 0x4e2509e]
016ba402  488b4330                 mov rax, qword ptr [rbx + 0x30]
016ba406  f048ff08                 lock dec qword ptr [rax]
016ba40a  750a                     jne 0x16ba416
016ba40c  488d7b30                 lea rdi, [rbx + 0x30]
016ba410  ff158a7de204             call qword ptr [rip + 0x4e27d8a]
016ba416  4c8b7b38                 mov r15, qword ptr [rbx + 0x38]
016ba41a  4d85ff                   test r15, r15
016ba41d  7418                     je 0x16ba437
016ba41f  4c89ff                   mov rdi, r15
016ba422  e889a90100               call 0x16d4db0
016ba427  be20000000               mov esi, 0x20
016ba42c  4c89ff                   mov rdi, r15
016ba42f  31d2                     xor edx, edx
016ba431  ff156950e204             call qword ptr [rip + 0x4e25069]
016ba437  488b7318                 mov rsi, qword ptr [rbx + 0x18]
016ba43b  4c39f6                   cmp rsi, r14
016ba43e  7c16                     jl 0x16ba456
016ba440  4885f6                   test rsi, rsi
016ba443  7411                     je 0x16ba456
016ba445  488b7b20                 mov rdi, qword ptr [rbx + 0x20]
016ba449  31d2                     xor edx, edx
016ba44b  5b                       pop rbx
016ba44c  415e                     pop r14
016ba44e  415f                     pop r15
016ba450  ff254a50e204             jmp qword ptr [rip + 0x4e2504a]
016ba456  5b                       pop rbx
016ba457  415e                     pop r14
016ba459  415f                     pop r15
016ba45b  c3                       ret
016ba45c  4989c6                   mov r14, rax
016ba45f  488b7b38                 mov rdi, qword ptr [rbx + 0x38]
016ba463  e818f4ffff               call 0x16b9880
016ba468  eb23                     jmp 0x16ba48d
016ba46a  eb00                     jmp 0x16ba46c
016ba46c  4989c6                   mov r14, rax
016ba46f  be20000000               mov esi, 0x20
016ba474  4c89ff                   mov rdi, r15
016ba477  31d2                     xor edx, edx
016ba479  ff152150e204             call qword ptr [rip + 0x4e25021]
016ba47f  eb0c                     jmp 0x16ba48d
016ba481  4989c6                   mov r14, rax
016ba484  488b7b38                 mov rdi, qword ptr [rbx + 0x38]
016ba488  e8f3f3ffff               call 0x16b9880
016ba48d  488b7b18                 mov rdi, qword ptr [rbx + 0x18]
016ba491  488b7320                 mov rsi, qword ptr [rbx + 0x20]
016ba495  e8c6f2ffff               call 0x16b9760
016ba49a  4c89f7                   mov rdi, r14
016ba49d  e8ae65d304               call 0x63f0a50
016ba4a2  ff151850e204             call qword ptr [rip + 0x4e25018]
