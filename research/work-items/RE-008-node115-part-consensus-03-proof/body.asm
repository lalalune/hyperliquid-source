50f95f0 4157                         push r15
50f95f2 4156                         push r14
50f95f4 4154                         push r12
50f95f6 53                           push rbx
50f95f7 4883ec48                     sub rsp, 0x48
50f95fb 4889fb                       mov rbx, rdi
50f95fe c644240700                   mov byte ptr [rsp + 7], 0
50f9603 488b4610                     mov rax, qword ptr [rsi + 0x10]
50f9607 4889442430                   mov qword ptr [rsp + 0x30], rax
50f960c 0f1006                       movups xmm0, xmmword ptr [rsi]
50f960f 0f29442420                   movaps xmmword ptr [rsp + 0x20], xmm0
50f9614 488d442407                   lea rax, [rsp + 7]
50f9619 4889442438                   mov qword ptr [rsp + 0x38], rax
50f961e 488d7c2408                   lea rdi, [rsp + 8]
50f9623 488d742420                   lea rsi, [rsp + 0x20]
50f9628 e88334aa00                   call 0x5b9cab0
50f962d 807c240700                   cmp byte ptr [rsp + 7], 0
50f9632 745a                         je 0x50f968e
50f9634 48b80000000000000080         movabs rax, 0x8000000000000000
50f963e 488903                       mov qword ptr [rbx], rax
50f9641 488b442418                   mov rax, qword ptr [rsp + 0x18]
50f9646 4885c0                       test rax, rax
50f9649 7456                         je 0x50f96a1
50f964b 4c8b742410                   mov r14, qword ptr [rsp + 0x10]
50f9650 41bf01000000                 mov r15d, 1
50f9656 4929c7                       sub r15, rax
50f9659 4c8b2558b63e01               mov r12, qword ptr [rip + 0x13eb658]
50f9660 eb1b                         jmp 0x50f967d
50f9662 66666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
50f9670 4983c608                     add r14, 8
50f9674 49ffc7                       inc r15
50f9677 4983ff01                     cmp r15, 1
50f967b 7424                         je 0x50f96a1
50f967d 498b06                       mov rax, qword ptr [r14]
50f9680 f048ff08                     lock dec qword ptr [rax]
50f9684 75ea                         jne 0x50f9670
50f9686 4c89f7                       mov rdi, r14
50f9689 41ffd4                       call r12
50f968c ebe2                         jmp 0x50f9670
50f968e 488b442418                   mov rax, qword ptr [rsp + 0x18]
50f9693 48894310                     mov qword ptr [rbx + 0x10], rax
50f9697 0f10442408                   movups xmm0, xmmword ptr [rsp + 8]
50f969c 0f1103                       movups xmmword ptr [rbx], xmm0
50f969f eb1b                         jmp 0x50f96bc
50f96a1 488b742408                   mov rsi, qword ptr [rsp + 8]
50f96a6 4885f6                       test rsi, rsi
50f96a9 7411                         je 0x50f96bc
50f96ab 488b7c2410                   mov rdi, qword ptr [rsp + 0x10]
50f96b0 48c1e603                     shl rsi, 3
50f96b4 31d2                         xor edx, edx
50f96b6 ff15e45d3e01                 call qword ptr [rip + 0x13e5de4]
50f96bc 4889d8                       mov rax, rbx
50f96bf 4883c448                     add rsp, 0x48
50f96c3 5b                           pop rbx
50f96c4 415c                         pop r12
50f96c6 415e                         pop r14
50f96c8 415f                         pop r15
50f96ca c3                           ret
50f96cb 4889c3                       mov rbx, rax
50f96ce 4d85ff                       test r15, r15
50f96d1 7523                         jne 0x50f96f6
50f96d3 488b742408                   mov rsi, qword ptr [rsp + 8]
50f96d8 4885f6                       test rsi, rsi
50f96db 7411                         je 0x50f96ee
50f96dd 488b7c2410                   mov rdi, qword ptr [rsp + 0x10]
50f96e2 48c1e603                     shl rsi, 3
50f96e6 31d2                         xor edx, edx
50f96e8 ff15b25d3e01                 call qword ptr [rip + 0x13e5db2]
50f96ee 4889df                       mov rdi, rbx
50f96f1 e85a732f01                   call 0x63f0a50
50f96f6 4983c608                     add r14, 8
50f96fa 49f7df                       neg r15
50f96fd eb0a                         jmp 0x50f9709
50f96ff 90                           nop
50f9700 4983c608                     add r14, 8
50f9704 49ffcf                       dec r15
50f9707 74ca                         je 0x50f96d3
50f9709 498b06                       mov rax, qword ptr [r14]
50f970c f048ff08                     lock dec qword ptr [rax]
50f9710 75ee                         jne 0x50f9700
50f9712 4c89f7                       mov rdi, r14
50f9715 41ffd4                       call r12
50f9718 ebe6                         jmp 0x50f9700
50f971a ff15a05d3e01                 call qword ptr [rip + 0x13e5da0]
