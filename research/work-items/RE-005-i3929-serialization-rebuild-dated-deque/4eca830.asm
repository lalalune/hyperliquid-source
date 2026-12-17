4eca830 4156                     push r14
4eca832 53                       push rbx
4eca833 4883ec48                 sub rsp, 0x48
4eca837 4989d6                   mov r14, rdx
4eca83a 4889fb                   mov rbx, rdi
4eca83d 488b0e                   mov rcx, qword ptr [rsi]
4eca840 8b4608                   mov eax, dword ptr [rsi + 8]
4eca843 89ce                     mov esi, ecx
4eca845 c1fe0d                   sar esi, 0xd
4eca848 8d56ff                   lea edx, [rsi - 1]
4eca84b 31ff                     xor edi, edi
4eca84d 85f6                     test esi, esi
4eca84f 7f22                     jg 0x4eca873
4eca851 bf01000000               mov edi, 1
4eca856 29f7                     sub edi, esi
4eca858 4869f71f85eb51           imul rsi, rdi, 0x51eb851f
4eca85f 48c1ee27                 shr rsi, 0x27
4eca863 ffc6                     inc esi
4eca865 69fe90010000             imul edi, esi, 0x190
4eca86b 01fa                     add edx, edi
4eca86d 69fe4fc5fdff             imul edi, esi, 0xfffdc54f
4eca873 4889ce                   mov rsi, rcx
4eca876 48c1ee20                 shr rsi, 0x20
4eca87a c1e904                   shr ecx, 4
4eca87d 81e1ff010000             and ecx, 0x1ff
4eca883 01f9                     add ecx, edi
4eca885 69fab5050000             imul edi, edx, 0x5b5
4eca88b c1ff02                   sar edi, 2
4eca88e 4863d2                   movsxd rdx, edx
4eca891 4869d21f85eb51           imul rdx, rdx, 0x51eb851f
4eca898 4989d0                   mov r8, rdx
4eca89b 49c1e83f                 shr r8, 0x3f
4eca89f 48c1ea20                 shr rdx, 0x20
4eca8a3 c1fa05                   sar edx, 5
4eca8a6 4401c2                   add edx, r8d
4eca8a9 29d1                     sub ecx, edx
4eca8ab c1fa02                   sar edx, 2
4eca8ae 01f9                     add ecx, edi
4eca8b0 01d1                     add ecx, edx
4eca8b2 81c1c506f5ff             add ecx, 0xfff506c5
4eca8b8 4863c9                   movsxd rcx, ecx
4eca8bb 4869c980510100           imul rcx, rcx, 0x15180
4eca8c2 4801f1                   add rcx, rsi
4eca8c5 48894c2438               mov qword ptr [rsp + 0x38], rcx
4eca8ca 89442440                 mov dword ptr [rsp + 0x40], eax
4eca8ce 498d7610                 lea rsi, [r14 + 0x10]
4eca8d2 488d0409                 lea rax, [rcx + rcx]
4eca8d6 4885c9                   test rcx, rcx
4eca8d9 48f7d1                   not rcx
4eca8dc 488d540901               lea rdx, [rcx + rcx + 1]
4eca8e1 480f49d0                 cmovns rdx, rax
4eca8e5 488d7c2418               lea rdi, [rsp + 0x18]
4eca8ea e821809500               call 0x5822910
4eca8ef 488b442418               mov rax, qword ptr [rsp + 0x18]
4eca8f4 4883f808                 cmp rax, 8
4eca8f8 7526                     jne 0x4eca920
4eca8fa 488d742440               lea rsi, [rsp + 0x40]
4eca8ff 488d7c2418               lea rdi, [rsp + 0x18]
4eca904 4c89f2                   mov rdx, r14
4eca907 e824769500               call 0x5821f30
4eca90c 488b442418               mov rax, qword ptr [rsp + 0x18]
4eca911 4883f808                 cmp rax, 8
4eca915 7509                     jne 0x4eca920
4eca917 48c70308000000           mov qword ptr [rbx], 8
4eca91e eb27                     jmp 0x4eca947
4eca920 488b4c2430               mov rcx, qword ptr [rsp + 0x30]
4eca925 48894c2410               mov qword ptr [rsp + 0x10], rcx
4eca92a 0f10442420               movups xmm0, xmmword ptr [rsp + 0x20]
4eca92f 0f290424                 movaps xmmword ptr [rsp], xmm0
4eca933 488903                   mov qword ptr [rbx], rax
4eca936 0f280424                 movaps xmm0, xmmword ptr [rsp]
4eca93a 0f114308                 movups xmmword ptr [rbx + 8], xmm0
4eca93e 488b442410               mov rax, qword ptr [rsp + 0x10]
4eca943 48894318                 mov qword ptr [rbx + 0x18], rax
4eca947 4889d8                   mov rax, rbx
4eca94a 4883c448                 add rsp, 0x48
4eca94e 5b                       pop rbx
4eca94f 415e                     pop r14
4eca951 c3                       ret
