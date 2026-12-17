0234ae90 55                             push rbp
0234ae91 4157                           push r15
0234ae93 4156                           push r14
0234ae95 4155                           push r13
0234ae97 4154                           push r12
0234ae99 53                             push rbx
0234ae9a 4883ec58                       sub rsp, 0x58
0234ae9e 4889d1                         mov rcx, rdx
0234aea1 4989d7                         mov r15, rdx
0234aea4 4929f7                         sub r15, rsi
0234aea7 48bacdcccccccccccccc           movabs rdx, 0xcccccccccccccccd
0234aeb1 4c89f8                         mov rax, r15
0234aeb4 48f7e2                         mul rdx
0234aeb7 48b8f8ffffffffffff7f           movabs rax, 0x7ffffffffffffff8
0234aec1 4939c7                         cmp r15, rax
0234aec4 760b                           jbe 0x234aed1
0234aec6 31ff                           xor edi, edi
0234aec8 4c89fe                         mov rsi, r15
0234aecb ff15c7451904                   call qword ptr [rip + 0x41945c7]
0234aed1 4989f6                         mov r14, rsi
0234aed4 4889d3                         mov rbx, rdx
0234aed7 48c1eb05                       shr rbx, 5
0234aedb 4839f1                         cmp rcx, rsi
0234aede 7416                           je 0x234aef6
0234aee0 48897c2420                     mov qword ptr [rsp + 0x20], rdi
0234aee5 4c89ff                         mov rdi, r15
0234aee8 4983ff07                       cmp r15, 7
0234aeec 761d                           jbe 0x234af0b
0234aeee ff158c451904                   call qword ptr [rip + 0x419458c]
0234aef4 eb20                           jmp 0x234af16
0234aef6 48895c2408                     mov qword ptr [rsp + 8], rbx
0234aefb 48c744241008000000             mov qword ptr [rsp + 0x10], 8
0234af04 31db                           xor ebx, ebx
0234af06 e98d000000                     jmp 0x234af98
0234af0b be03000000                     mov esi, 3
0234af10 ff157a461904                   call qword ptr [rip + 0x419467a]
0234af16 4989c4                         mov r12, rax
0234af19 4885c0                         test rax, rax
0234af1c 0f84a2000000                   je 0x234afc4
0234af22 48895c2408                     mov qword ptr [rsp + 8], rbx
0234af27 4c89642410                     mov qword ptr [rsp + 0x10], r12
0234af2c 4983c421                       add r12, 0x21
0234af30 31ed                           xor ebp, ebp
0234af32 48895c2428                     mov qword ptr [rsp + 0x28], rbx
0234af37 660f1f840000000000             nop word ptr [rax + rax]
0234af40 450fb66e21                     movzx r13d, byte ptr [r14 + 0x21]
0234af45 450fb67e20                     movzx r15d, byte ptr [r14 + 0x20]
0234af4a 498b5e18                       mov rbx, qword ptr [r14 + 0x18]
0234af4e 488d7c2430                     lea rdi, [rsp + 0x30]
0234af53 4c89f6                         mov rsi, r14
0234af56 e89568fdff                     call 0x23217f0
0234af5b 488b442440                     mov rax, qword ptr [rsp + 0x40]
0234af60 49894424ef                     mov qword ptr [r12 - 0x11], rax
0234af65 0f10442430                     movups xmm0, xmmword ptr [rsp + 0x30]
0234af6a 410f114424df                   movups xmmword ptr [r12 - 0x21], xmm0
0234af70 49895c24f7                     mov qword ptr [r12 - 9], rbx
0234af75 45887c24ff                     mov byte ptr [r12 - 1], r15b
0234af7a 45882c24                       mov byte ptr [r12], r13b
0234af7e 48ffc5                         inc rbp
0234af81 4983c628                       add r14, 0x28
0234af85 4983c428                       add r12, 0x28
0234af89 488b5c2428                     mov rbx, qword ptr [rsp + 0x28]
0234af8e 4839eb                         cmp rbx, rbp
0234af91 75ad                           jne 0x234af40
0234af93 488b7c2420                     mov rdi, qword ptr [rsp + 0x20]
0234af98 48895c2418                     mov qword ptr [rsp + 0x18], rbx
0234af9d 48895f10                       mov qword ptr [rdi + 0x10], rbx
0234afa1 488b442408                     mov rax, qword ptr [rsp + 8]
0234afa6 488907                         mov qword ptr [rdi], rax
0234afa9 488b442410                     mov rax, qword ptr [rsp + 0x10]
0234afae 48894708                       mov qword ptr [rdi + 8], rax
0234afb2 4889f8                         mov rax, rdi
0234afb5 4883c458                       add rsp, 0x58
0234afb9 5b                             pop rbx
0234afba 415c                           pop r12
0234afbc 415d                           pop r13
0234afbe 415e                           pop r14
0234afc0 415f                           pop r15
0234afc2 5d                             pop rbp
0234afc3 c3                             ret
0234afc4 bf08000000                     mov edi, 8
0234afc9 4c89fe                         mov rsi, r15
0234afcc ff15c6441904                   call qword ptr [rip + 0x41944c6]
0234afd2 4889c3                         mov rbx, rax
0234afd5 48896c2418                     mov qword ptr [rsp + 0x18], rbp
0234afda 488d7c2408                     lea rdi, [rsp + 8]
0234afdf e87ca0fcff                     call 0x2315060
0234afe4 4889df                         mov rdi, rbx
0234afe7 e8645a0a04                     call 0x63f0a50
0234afec ff15ce441904                   call qword ptr [rip + 0x41944ce]
