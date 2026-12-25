3cd31a0  55                             push rbp
3cd31a1  4157                           push r15
3cd31a3  4156                           push r14
3cd31a5  4155                           push r13
3cd31a7  4154                           push r12
3cd31a9  53                             push rbx
3cd31aa  4881ec98000000                 sub rsp, 0x98
3cd31b1  4989d7                         mov r15, rdx
3cd31b4  4989f6                         mov r14, rsi
3cd31b7  4889fb                         mov rbx, rdi
3cd31ba  4c8b2e                         mov r13, qword ptr [rsi]
3cd31bd  488b4618                       mov rax, qword ptr [rsi + 0x18]
3cd31c1  4c89e9                         mov rcx, r13
3cd31c4  48f7d9                         neg rcx
3cd31c7  0f90c1                         seto cl
3cd31ca  4883f820                       cmp rax, 0x20
3cd31ce  0f92c2                         setb dl
3cd31d1  20ca                           and dl, cl
3cd31d3  80fa01                         cmp dl, 1
3cd31d6  0f8597000000                   jne 0x3cd3273
3cd31dc  498b4e08                       mov rcx, qword ptr [r14 + 8]
3cd31e0  498b5610                       mov rdx, qword ptr [r14 + 0x10]
3cd31e4  49c7460800000000               mov qword ptr [r14 + 8], 0
3cd31ec  49c7461800000000               mov qword ptr [r14 + 0x18], 0
3cd31f4  4885c9                         test rcx, rcx
3cd31f7  742d                           je 0x3cd3226
3cd31f9  48c744243800000000             mov qword ptr [rsp + 0x38], 0
3cd3202  48894c2440                     mov qword ptr [rsp + 0x40], rcx
3cd3207  4889542448                     mov qword ptr [rsp + 0x48], rdx
3cd320c  48c744245800000000             mov qword ptr [rsp + 0x58], 0
3cd3215  48894c2460                     mov qword ptr [rsp + 0x60], rcx
3cd321a  4889542468                     mov qword ptr [rsp + 0x68], rdx
3cd321f  b901000000                     mov ecx, 1
3cd3224  eb04                           jmp 0x3cd322a
3cd3226  31c9                           xor ecx, ecx
3cd3228  31c0                           xor eax, eax
3cd322a  48894c2430                     mov qword ptr [rsp + 0x30], rcx
3cd322f  48894c2450                     mov qword ptr [rsp + 0x50], rcx
3cd3234  4889442470                     mov qword ptr [rsp + 0x70], rax
3cd3239  488d7c2410                     lea rdi, [rsp + 0x10]
3cd323e  488d742430                     lea rsi, [rsp + 0x30]
3cd3243  e858811000                     call 0x3ddb3a0
3cd3248  4c8b6c2410                     mov r13, qword ptr [rsp + 0x10]
3cd324d  4c8b642418                     mov r12, qword ptr [rsp + 0x18]
3cd3252  488b6c2420                     mov rbp, qword ptr [rsp + 0x20]
3cd3257  498d7e08                       lea rdi, [r14 + 8]
3cd325b  e8703fc6ff                     call 0x39371d0
3cd3260  4d892e                         mov qword ptr [r14], r13
3cd3263  4d896608                       mov qword ptr [r14 + 8], r12
3cd3267  49c7461000000000               mov qword ptr [r14 + 0x10], 0
3cd326f  49896e18                       mov qword ptr [r14 + 0x18], rbp
3cd3273  49bc0000000000000080           movabs r12, 0x8000000000000000
3cd327d  4d39e5                         cmp r13, r12
3cd3280  0f8460010000                   je 0x3cd33e6
3cd3286  4c89f7                         mov rdi, r14
3cd3289  4c89fe                         mov rsi, r15
3cd328c  e87f548800                     call 0x4558710
3cd3291  4885c0                         test rax, rax
3cd3294  7459                           je 0x3cd32ef
3cd3296  49837e183f                     cmp qword ptr [r14 + 0x18], 0x3f
3cd329b  7652                           jbe 0x3cd32ef
3cd329d  410f1006                       movups xmm0, xmmword ptr [r14]
3cd32a1  410f104e10                     movups xmm1, xmmword ptr [r14 + 0x10]
3cd32a6  0f294c2440                     movaps xmmword ptr [rsp + 0x40], xmm1
3cd32ab  0f29442430                     movaps xmmword ptr [rsp + 0x30], xmm0
3cd32b0  49c70600000000                 mov qword ptr [r14], 0
3cd32b7  4d8d6e08                       lea r13, [r14 + 8]
3cd32bb  49c7460808000000               mov qword ptr [r14 + 8], 8
3cd32c3  0f57c0                         xorps xmm0, xmm0
3cd32c6  410f114610                     movups xmmword ptr [r14 + 0x10], xmm0
3cd32cb  488d7c2410                     lea rdi, [rsp + 0x10]
3cd32d0  488d742430                     lea rsi, [rsp + 0x30]
3cd32d5  e81601bcff                     call 0x38933f0
3cd32da  498b36                         mov rsi, qword ptr [r14]
3cd32dd  4c39e6                         cmp rsi, r12
3cd32e0  7550                           jne 0x3cd3332
3cd32e2  4c89ef                         mov rdi, r13
3cd32e5  e8e63ec6ff                     call 0x39371d0
3cd32ea  e9e1000000                     jmp 0x3cd33d0
3cd32ef  4d3926                         cmp qword ptr [r14], r12
3cd32f2  0f84ee000000                   je 0x3cd33e6
3cd32f8  4883f801                       cmp rax, 1
3cd32fc  756c                           jne 0x3cd336a
3cd32fe  410f1007                       movups xmm0, xmmword ptr [r15]
3cd3302  0f11842488000000               movups xmmword ptr [rsp + 0x88], xmm0
3cd330a  c60302                         mov byte ptr [rbx], 2
3cd330d  0f10842481000000               movups xmm0, xmmword ptr [rsp + 0x81]
3cd3315  0f114301                       movups xmmword ptr [rbx + 1], xmm0
3cd3319  488b842490000000               mov rax, qword ptr [rsp + 0x90]
3cd3321  48894310                       mov qword ptr [rbx + 0x10], rax
3cd3325  4c897318                       mov qword ptr [rbx + 0x18], r14
3cd3329  48895320                       mov qword ptr [rbx + 0x20], rdx
3cd332d  e987010000                     jmp 0x3cd34b9
3cd3332  498b4e18                       mov rcx, qword ptr [r14 + 0x18]
3cd3336  4885c9                         test rcx, rcx
3cd3339  4c89ef                         mov rdi, r13
3cd333c  7441                           je 0x3cd337f
3cd333e  498d4610                       lea rax, [r14 + 0x10]
3cd3342  488b00                         mov rax, qword ptr [rax]
3cd3345  31d2                           xor edx, edx
3cd3347  4839f0                         cmp rax, rsi
3cd334a  480f43d6                       cmovae rdx, rsi
3cd334e  4829d0                         sub rax, rdx
3cd3351  4889f2                         mov rdx, rsi
3cd3354  4829c2                         sub rdx, rax
3cd3357  4989cd                         mov r13, rcx
3cd335a  4929d5                         sub r13, rdx
3cd335d  7727                           ja 0x3cd3386
3cd335f  4801c1                         add rcx, rax
3cd3362  4531ed                         xor r13d, r13d
3cd3365  4889ce                         mov rsi, rcx
3cd3368  eb1c                           jmp 0x3cd3386
3cd336a  48c7430800000000               mov qword ptr [rbx + 8], 0
3cd3372  4c897310                       mov qword ptr [rbx + 0x10], r14
3cd3376  48895318                       mov qword ptr [rbx + 0x18], rdx
3cd337a  e937010000                     jmp 0x3cd34b6
3cd337f  4531ed                         xor r13d, r13d
3cd3382  31f6                           xor esi, esi
3cd3384  31c0                           xor eax, eax
3cd3386  48897c2428                     mov qword ptr [rsp + 0x28], rdi
3cd338b  488b2f                         mov rbp, qword ptr [rdi]
3cd338e  488d0cc0                       lea rcx, [rax + rax*8]
3cd3392  488d3ccd00000000               lea rdi, [rcx*8]
3cd339a  4801ef                         add rdi, rbp
3cd339d  4829c6                         sub rsi, rax
3cd33a0  e87bf38500                     call 0x4532720
3cd33a5  4889ef                         mov rdi, rbp
3cd33a8  4c89ee                         mov rsi, r13
3cd33ab  e870f38500                     call 0x4532720
3cd33b0  498b06                         mov rax, qword ptr [r14]
3cd33b3  4885c0                         test rax, rax
3cd33b6  4d8d6e08                       lea r13, [r14 + 8]
3cd33ba  7414                           je 0x3cd33d0
3cd33bc  498b7d00                       mov rdi, qword ptr [r13]
3cd33c0  48c1e003                       shl rax, 3
3cd33c4  488d34c0                       lea rsi, [rax + rax*8]
3cd33c8  31d2                           xor edx, edx
3cd33ca  ff15d0c08002                   call qword ptr [rip + 0x280c0d0]
3cd33d0  4d8926                         mov qword ptr [r14], r12
3cd33d3  488b442420                     mov rax, qword ptr [rsp + 0x20]
3cd33d8  49894510                       mov qword ptr [r13 + 0x10], rax
3cd33dc  0f10442410                     movups xmm0, xmmword ptr [rsp + 0x10]
3cd33e1  410f114500                     movups xmmword ptr [r13], xmm0
3cd33e6  4d8d6608                       lea r12, [r14 + 8]
3cd33ea  410f1007                       movups xmm0, xmmword ptr [r15]
3cd33ee  0f29442410                     movaps xmmword ptr [rsp + 0x10], xmm0
3cd33f3  498b7608                       mov rsi, qword ptr [r14 + 8]
3cd33f7  4885f6                         test rsi, rsi
3cd33fa  7473                           je 0x3cd346f
3cd33fc  498b5610                       mov rdx, qword ptr [r14 + 0x10]
3cd3400  488d7c2430                     lea rdi, [rsp + 0x30]
3cd3405  488d4c2410                     lea rcx, [rsp + 0x10]
3cd340a  e821bc8eff                     call 0x35bf030
3cd340f  488b4c2440                     mov rcx, qword ptr [rsp + 0x40]
3cd3414  807c243000                     cmp byte ptr [rsp + 0x30], 0
3cd3419  747e                           je 0x3cd3499
3cd341b  488b442438                     mov rax, qword ptr [rsp + 0x38]
3cd3420  488b742448                     mov rsi, qword ptr [rsp + 0x48]
3cd3425  0fb67c2410                     movzx edi, byte ptr [rsp + 0x10]
3cd342a  418b5701                       mov edx, dword ptr [r15 + 1]
3cd342e  458b4704                       mov r8d, dword ptr [r15 + 4]
3cd3432  89542408                       mov dword ptr [rsp + 8], edx
3cd3436  448944240b                     mov dword ptr [rsp + 0xb], r8d
3cd343b  488b542418                     mov rdx, qword ptr [rsp + 0x18]
3cd3440  4080ff02                       cmp dil, 2
3cd3444  744b                           je 0x3cd3491
3cd3446  40883b                         mov byte ptr [rbx], dil
3cd3449  8b7c2408                       mov edi, dword ptr [rsp + 8]
3cd344d  448b44240b                     mov r8d, dword ptr [rsp + 0xb]
3cd3452  897b01                         mov dword ptr [rbx + 1], edi
3cd3455  44894304                       mov dword ptr [rbx + 4], r8d
3cd3459  48895308                       mov qword ptr [rbx + 8], rdx
3cd345d  4c896310                       mov qword ptr [rbx + 0x10], r12
3cd3461  48894318                       mov qword ptr [rbx + 0x18], rax
3cd3465  48894b20                       mov qword ptr [rbx + 0x20], rcx
3cd3469  48897328                       mov qword ptr [rbx + 0x28], rsi
3cd346d  eb4a                           jmp 0x3cd34b9
3cd346f  0fb67c2410                     movzx edi, byte ptr [rsp + 0x10]
3cd3474  418b4701                       mov eax, dword ptr [r15 + 1]
3cd3478  418b4f04                       mov ecx, dword ptr [r15 + 4]
3cd347c  89442408                       mov dword ptr [rsp + 8], eax
3cd3480  894c240b                       mov dword ptr [rsp + 0xb], ecx
3cd3484  488b542418                     mov rdx, qword ptr [rsp + 0x18]
3cd3489  31c0                           xor eax, eax
3cd348b  4080ff02                       cmp dil, 2
3cd348f  75b5                           jne 0x3cd3446
3cd3491  4c89e6                         mov rsi, r12
3cd3494  4989cc                         mov r12, rcx
3cd3497  eb0d                           jmp 0x3cd34a6
3cd3499  488b542438                     mov rdx, qword ptr [rsp + 0x38]
3cd349e  488b442448                     mov rax, qword ptr [rsp + 0x48]
3cd34a3  4889ce                         mov rsi, rcx
3cd34a6  48895308                       mov qword ptr [rbx + 8], rdx
3cd34aa  48897310                       mov qword ptr [rbx + 0x10], rsi
3cd34ae  48894318                       mov qword ptr [rbx + 0x18], rax
3cd34b2  4c896320                       mov qword ptr [rbx + 0x20], r12
3cd34b6  c60303                         mov byte ptr [rbx], 3
3cd34b9  4889d8                         mov rax, rbx
3cd34bc  4881c498000000                 add rsp, 0x98
3cd34c3  5b                             pop rbx
3cd34c4  415c                           pop r12
3cd34c6  415d                           pop r13
3cd34c8  415e                           pop r14
3cd34ca  415f                           pop r15
3cd34cc  5d                             pop rbp
3cd34cd  c3                             ret
3cd34ce  4889c3                         mov rbx, rax
3cd34d1  eb0e                           jmp 0x3cd34e1
3cd34d3  4889c3                         mov rbx, rax
3cd34d6  4889ef                         mov rdi, rbp
3cd34d9  4c89ee                         mov rsi, r13
3cd34dc  e83ff28500                     call 0x4532720
3cd34e1  498b06                         mov rax, qword ptr [r14]
3cd34e4  4885c0                         test rax, rax
3cd34e7  7427                           je 0x3cd3510
3cd34e9  498d4e08                       lea rcx, [r14 + 8]
3cd34ed  488b39                         mov rdi, qword ptr [rcx]
3cd34f0  48c1e003                       shl rax, 3
3cd34f4  488d34c0                       lea rsi, [rax + rax*8]
3cd34f8  31d2                           xor edx, edx
3cd34fa  ff15a0bf8002                   call qword ptr [rip + 0x280bfa0]
3cd3500  eb0e                           jmp 0x3cd3510
3cd3502  ff15b8bf8002                   call qword ptr [rip + 0x280bfb8]
3cd3508  4c896c2428                     mov qword ptr [rsp + 0x28], r13
3cd350d  4889c3                         mov rbx, rax
3cd3510  4d8926                         mov qword ptr [r14], r12
3cd3513  488b442420                     mov rax, qword ptr [rsp + 0x20]
3cd3518  488b4c2428                     mov rcx, qword ptr [rsp + 0x28]
3cd351d  48894110                       mov qword ptr [rcx + 0x10], rax
3cd3521  0f10442410                     movups xmm0, xmmword ptr [rsp + 0x10]
3cd3526  0f1101                         movups xmmword ptr [rcx], xmm0
3cd3529  4889df                         mov rdi, rbx
3cd352c  e81fd57102                     call 0x63f0a50
3cd3531  4d892e                         mov qword ptr [r14], r13
3cd3534  4d896608                       mov qword ptr [r14 + 8], r12
3cd3538  49c7461000000000               mov qword ptr [r14 + 0x10], 0
3cd3540  49896e18                       mov qword ptr [r14 + 0x18], rbp
3cd3544  4889c7                         mov rdi, rax
3cd3547  e804d57102                     call 0x63f0a50
3ddb3a0  55                             push rbp
3ddb3a1  4157                           push r15
3ddb3a3  4156                           push r14
3ddb3a5  4155                           push r13
3ddb3a7  4154                           push r12
3ddb3a9  53                             push rbx
3ddb3aa  4881ec08010000                 sub rsp, 0x108
3ddb3b1  4989f6                         mov r14, rsi
3ddb3b4  4c8b7e40                       mov r15, qword ptr [rsi + 0x40]
3ddb3b8  4a8d04fd00000000               lea rax, [r15*8]
3ddb3c0  488d34c0                       lea rsi, [rax + rax*8]
3ddb3c4  48b8c7711cc7711cc701           movabs rax, 0x1c71c71c71c71c7
3ddb3ce  4939c7                         cmp r15, rax
3ddb3d1  760a                           jbe 0x3ddb3dd
3ddb3d3  31ff                           xor edi, edi
3ddb3d5  ff15bd407002                   call qword ptr [rip + 0x27040bd]
3ddb3db  0f0b                           ud2
3ddb3dd  4889fb                         mov rbx, rdi
3ddb3e0  4885f6                         test rsi, rsi
3ddb3e3  741b                           je 0x3ddb400
3ddb3e5  4989f4                         mov r12, rsi
3ddb3e8  4889f7                         mov rdi, rsi
3ddb3eb  ff158f407002                   call qword ptr [rip + 0x270408f]
3ddb3f1  4885c0                         test rax, rax
3ddb3f4  7512                           jne 0x3ddb408
3ddb3f6  bf08000000                     mov edi, 8
3ddb3fb  4c89e6                         mov rsi, r12
3ddb3fe  ebd5                           jmp 0x3ddb3d5
3ddb400  b808000000                     mov eax, 8
3ddb405  4531ff                         xor r15d, r15d
3ddb408  4c897c2408                     mov qword ptr [rsp + 8], r15
3ddb40d  4889442410                     mov qword ptr [rsp + 0x10], rax
3ddb412  48c744241800000000             mov qword ptr [rsp + 0x18], 0
3ddb41b  498b5640                       mov rdx, qword ptr [r14 + 0x40]
3ddb41f  4889942400010000               mov qword ptr [rsp + 0x100], rdx
3ddb427  410f1006                       movups xmm0, xmmword ptr [r14]
3ddb42b  410f104e10                     movups xmm1, xmmword ptr [r14 + 0x10]
3ddb430  410f105620                     movups xmm2, xmmword ptr [r14 + 0x20]
3ddb435  410f105e30                     movups xmm3, xmmword ptr [r14 + 0x30]
3ddb43a  0f299c24f0000000               movaps xmmword ptr [rsp + 0xf0], xmm3
3ddb442  0f299424e0000000               movaps xmmword ptr [rsp + 0xe0], xmm2
3ddb44a  0f298c24d0000000               movaps xmmword ptr [rsp + 0xd0], xmm1
3ddb452  0f298424c0000000               movaps xmmword ptr [rsp + 0xc0], xmm0
3ddb45a  4c39fa                         cmp rdx, r15
3ddb45d  0f872f010000                   ja 0x3ddb592
3ddb463  4531e4                         xor r12d, r12d
3ddb466  498b4e40                       mov rcx, qword ptr [r14 + 0x40]
3ddb46a  48898c24b0000000               mov qword ptr [rsp + 0xb0], rcx
3ddb472  410f1006                       movups xmm0, xmmword ptr [r14]
3ddb476  410f104e10                     movups xmm1, xmmword ptr [r14 + 0x10]
3ddb47b  410f105620                     movups xmm2, xmmword ptr [r14 + 0x20]
3ddb480  410f105e30                     movups xmm3, xmmword ptr [r14 + 0x30]
3ddb485  0f299c24a0000000               movaps xmmword ptr [rsp + 0xa0], xmm3
3ddb48d  0f29942490000000               movaps xmmword ptr [rsp + 0x90], xmm2
3ddb495  0f298c2480000000               movaps xmmword ptr [rsp + 0x80], xmm1
3ddb49d  0f29442470                     movaps xmmword ptr [rsp + 0x70], xmm0
3ddb4a2  4b8d0ce4                       lea rcx, [r12 + r12*8]
3ddb4a6  4c8d2cc8                       lea r13, [rax + rcx*8]
3ddb4aa  4983c518                       add r13, 0x18
3ddb4ae  4c8d742458                     lea r14, [rsp + 0x58]
3ddb4b3  4c8d7c2470                     lea r15, [rsp + 0x70]
3ddb4b8  48bd0100000000000080           movabs rbp, 0x8000000000000001
3ddb4c2  66666666662e0f1f840000000000   nop word ptr cs:[rax + rax]
3ddb4d0  4c89f7                         mov rdi, r14
3ddb4d3  4c89fe                         mov rsi, r15
3ddb4d6  e8a521b3ff                     call 0x390d680
3ddb4db  488b442458                     mov rax, qword ptr [rsp + 0x58]
3ddb4e0  4885c0                         test rax, rax
3ddb4e3  7478                           je 0x3ddb55d
3ddb4e5  488b542468                     mov rdx, qword ptr [rsp + 0x68]
3ddb4ea  486bf238                       imul rsi, rdx, 0x38
3ddb4ee  488b8c30b8000000               mov rcx, qword ptr [rax + rsi + 0xb8]
3ddb4f6  0f108430c0000000               movups xmm0, xmmword ptr [rax + rsi + 0xc0]
3ddb4fe  0f29442420                     movaps xmmword ptr [rsp + 0x20], xmm0
3ddb503  0f108430d0000000               movups xmm0, xmmword ptr [rax + rsi + 0xd0]
3ddb50b  0f29442430                     movaps xmmword ptr [rsp + 0x30], xmm0
3ddb510  0f108430e0000000               movups xmm0, xmmword ptr [rax + rsi + 0xe0]
3ddb518  0f29442440                     movaps xmmword ptr [rsp + 0x40], xmm0
3ddb51d  4839e9                         cmp rcx, rbp
3ddb520  743b                           je 0x3ddb55d
3ddb522  48c1e204                       shl rdx, 4
3ddb526  0f100410                       movups xmm0, xmmword ptr [rax + rdx]
3ddb52a  410f1145e8                     movups xmmword ptr [r13 - 0x18], xmm0
3ddb52f  49894df8                       mov qword ptr [r13 - 8], rcx
3ddb533  0f28442420                     movaps xmm0, xmmword ptr [rsp + 0x20]
3ddb538  0f284c2430                     movaps xmm1, xmmword ptr [rsp + 0x30]
3ddb53d  0f28542440                     movaps xmm2, xmmword ptr [rsp + 0x40]
3ddb542  410f114500                     movups xmmword ptr [r13], xmm0
3ddb547  410f114d10                     movups xmmword ptr [r13 + 0x10], xmm1
3ddb54c  410f115520                     movups xmmword ptr [r13 + 0x20], xmm2
3ddb551  49ffc4                         inc r12
3ddb554  4983c548                       add r13, 0x48
3ddb558  e973ffffff                     jmp 0x3ddb4d0
3ddb55d  4c89642418                     mov qword ptr [rsp + 0x18], r12
3ddb562  488d7c2470                     lea rdi, [rsp + 0x70]
3ddb567  e85422b6ff                     call 0x393d7c0
3ddb56c  488b442418                     mov rax, qword ptr [rsp + 0x18]
3ddb571  48894310                       mov qword ptr [rbx + 0x10], rax
3ddb575  0f10442408                     movups xmm0, xmmword ptr [rsp + 8]
3ddb57a  0f1103                         movups xmmword ptr [rbx], xmm0
3ddb57d  4889d8                         mov rax, rbx
3ddb580  4881c408010000                 add rsp, 0x108
3ddb587  5b                             pop rbx
3ddb588  415c                           pop r12
3ddb58a  415d                           pop r13
3ddb58c  415e                           pop r14
3ddb58e  415f                           pop r15
3ddb590  5d                             pop rbp
3ddb591  c3                             ret
3ddb592  488d7c2408                     lea rdi, [rsp + 8]
3ddb597  b908000000                     mov ecx, 8
3ddb59c  41b848000000                   mov r8d, 0x48
3ddb5a2  31f6                           xor esi, esi
3ddb5a4  e867235e00                     call 0x43bd910
3ddb5a9  488b442410                     mov rax, qword ptr [rsp + 0x10]
3ddb5ae  4c8b642418                     mov r12, qword ptr [rsp + 0x18]
3ddb5b3  e9aefeffff                     jmp 0x3ddb466
3ddb5b8  4889c3                         mov rbx, rax
3ddb5bb  488dbc24c0000000               lea rdi, [rsp + 0xc0]
3ddb5c3  e8f821b6ff                     call 0x393d7c0
3ddb5c8  eb1d                           jmp 0x3ddb5e7
3ddb5ca  ff15f03e7002                   call qword ptr [rip + 0x2703ef0]
3ddb5d0  4889c3                         mov rbx, rax
3ddb5d3  eb12                           jmp 0x3ddb5e7
3ddb5d5  4889c3                         mov rbx, rax
3ddb5d8  4c89642418                     mov qword ptr [rsp + 0x18], r12
3ddb5dd  488d7c2470                     lea rdi, [rsp + 0x70]
3ddb5e2  e8d921b6ff                     call 0x393d7c0
3ddb5e7  488d7c2408                     lea rdi, [rsp + 8]
3ddb5ec  e88f0cfbff                     call 0x3d8c280
3ddb5f1  eb11                           jmp 0x3ddb604
3ddb5f3  ff15c73e7002                   call qword ptr [rip + 0x2703ec7]
3ddb5f9  4889c3                         mov rbx, rax
3ddb5fc  4c89f7                         mov rdi, r14
3ddb5ff  e8bc21b6ff                     call 0x393d7c0
3ddb604  4889df                         mov rdi, rbx
3ddb607  e844546102                     call 0x63f0a50
3ddb60c  ff15ae3e7002                   call qword ptr [rip + 0x2703eae]
3d8c280  4156                           push r14
3d8c282  53                             push rbx
3d8c283  50                             push rax
3d8c284  4889fb                         mov rbx, rdi
3d8c287  e8e4af0100                     call 0x3da7270
3d8c28c  488b03                         mov rax, qword ptr [rbx]
3d8c28f  4885c0                         test rax, rax
3d8c292  741b                           je 0x3d8c2af
3d8c294  488b7b08                       mov rdi, qword ptr [rbx + 8]
3d8c298  48c1e003                       shl rax, 3
3d8c29c  488d34c0                       lea rsi, [rax + rax*8]
3d8c2a0  31d2                           xor edx, edx
3d8c2a2  4883c408                       add rsp, 8
3d8c2a6  5b                             pop rbx
3d8c2a7  415e                           pop r14
3d8c2a9  ff25f1317502                   jmp qword ptr [rip + 0x27531f1]
3d8c2af  4883c408                       add rsp, 8
3d8c2b3  5b                             pop rbx
3d8c2b4  415e                           pop r14
3d8c2b6  c3                             ret
3d8c2b7  4989c6                         mov r14, rax
3d8c2ba  488b03                         mov rax, qword ptr [rbx]
3d8c2bd  4885c0                         test rax, rax
3d8c2c0  7414                           je 0x3d8c2d6
3d8c2c2  488b7b08                       mov rdi, qword ptr [rbx + 8]
3d8c2c6  48c1e003                       shl rax, 3
3d8c2ca  488d34c0                       lea rsi, [rax + rax*8]
3d8c2ce  31d2                           xor edx, edx
3d8c2d0  ff15ca317502                   call qword ptr [rip + 0x27531ca]
3d8c2d6  4c89f7                         mov rdi, r14
3d8c2d9  e872476602                     call 0x63f0a50
43bd910  4156                           push r14
43bd912  53                             push rbx
43bd913  4883ec18                       sub rsp, 0x18
43bd917  4d89c1                         mov r9, r8
43bd91a  4d85c0                         test r8, r8
43bd91d  7508                           jne 0x43bd927
43bd91f  31ff                           xor edi, edi
43bd921  ff15711b1202                   call qword ptr [rip + 0x2121b71]
43bd927  4801f2                         add rdx, rsi
43bd92a  72f3                           jb 0x43bd91f
43bd92c  4989c8                         mov r8, rcx
43bd92f  488b37                         mov rsi, qword ptr [rdi]
43bd932  488d0436                       lea rax, [rsi + rsi]
43bd936  4839c2                         cmp rdx, rax
43bd939  480f47c2                       cmova rax, rdx
43bd93d  31c9                           xor ecx, ecx
43bd93f  4981f901040000                 cmp r9, 0x401
43bd946  0f92c1                         setb cl
43bd949  4983f901                       cmp r9, 1
43bd94d  488d4c4901                     lea rcx, [rcx + rcx*2 + 1]
43bd952  bb08000000                     mov ebx, 8
43bd957  480f45d9                       cmovne rbx, rcx
43bd95b  4839d8                         cmp rax, rbx
43bd95e  480f47d8                       cmova rbx, rax
43bd962  4989fe                         mov r14, rdi
43bd965  488b5708                       mov rdx, qword ptr [rdi + 8]
43bd969  4889e7                         mov rdi, rsp
43bd96c  4889d9                         mov rcx, rbx
43bd96f  e8dcfbffff                     call 0x43bd550
43bd974  833c2401                       cmp dword ptr [rsp], 1
43bd978  7414                           je 0x43bd98e
43bd97a  488b442408                     mov rax, qword ptr [rsp + 8]
43bd97f  49894608                       mov qword ptr [r14 + 8], rax
43bd983  49891e                         mov qword ptr [r14], rbx
43bd986  4883c418                       add rsp, 0x18
43bd98a  5b                             pop rbx
43bd98b  415e                           pop r14
43bd98d  c3                             ret
43bd98e  488b7c2408                     mov rdi, qword ptr [rsp + 8]
43bd993  488b742410                     mov rsi, qword ptr [rsp + 0x10]
43bd998  ff15fa1a1202                   call qword ptr [rip + 0x2121afa]
43bd550  4157                           push r15
43bd552  4156                           push r14
43bd554  4154                           push r12
43bd556  53                             push rbx
43bd557  50                             push rax
43bd558  4c89c8                         mov rax, r9
43bd55b  4d89c7                         mov r15, r8
43bd55e  4989d0                         mov r8, rdx
43bd561  4889fb                         mov rbx, rdi
43bd564  48f7e1                         mul rcx
43bd567  4989c6                         mov r14, rax
43bd56a  0f90c0                         seto al
43bd56d  48b90000000000000080           movabs rcx, 0x8000000000000000
43bd577  4c29f9                         sub rcx, r15
43bd57a  4939ce                         cmp r14, rcx
43bd57d  0f97c1                         seta cl
43bd580  08c1                           or cl, al
43bd582  41bc01000000                   mov r12d, 1
43bd588  740d                           je 0x43bd597
43bd58a  b808000000                     mov eax, 8
43bd58f  4531f6                         xor r14d, r14d
43bd592  e98f000000                     jmp 0x43bd626
43bd597  4885f6                         test rsi, rsi
43bd59a  7437                           je 0x43bd5d3
43bd59c  4983ff11                       cmp r15, 0x11
43bd5a0  0f92c0                         setb al
43bd5a3  4d39f7                         cmp r15, r14
43bd5a6  0f96c1                         setbe cl
43bd5a9  84c8                           test al, cl
43bd5ab  7518                           jne 0x43bd5c5
43bd5ad  f3490fbcd7                     tzcnt rdx, r15
43bd5b2  4885d2                         test rdx, rdx
43bd5b5  740e                           je 0x43bd5c5
43bd5b7  4c89c7                         mov rdi, r8
43bd5ba  4c89f6                         mov rsi, r14
43bd5bd  ff15bd1f1202                   call qword ptr [rip + 0x2121fbd]
43bd5c3  eb42                           jmp 0x43bd607
43bd5c5  4c89c7                         mov rdi, r8
43bd5c8  4c89f6                         mov rsi, r14
43bd5cb  ff15b71f1202                   call qword ptr [rip + 0x2121fb7]
43bd5d1  eb34                           jmp 0x43bd607
43bd5d3  4d85f6                         test r14, r14
43bd5d6  743f                           je 0x43bd617
43bd5d8  4983ff11                       cmp r15, 0x11
43bd5dc  0f92c0                         setb al
43bd5df  4d39f7                         cmp r15, r14
43bd5e2  0f96c1                         setbe cl
43bd5e5  84c8                           test al, cl
43bd5e7  7515                           jne 0x43bd5fe
43bd5e9  f3490fbcf7                     tzcnt rsi, r15
43bd5ee  4885f6                         test rsi, rsi
43bd5f1  740b                           je 0x43bd5fe
43bd5f3  4c89f7                         mov rdi, r14
43bd5f6  ff15941f1202                   call qword ptr [rip + 0x2121f94]
43bd5fc  eb09                           jmp 0x43bd607
43bd5fe  4c89f7                         mov rdi, r14
43bd601  ff15791e1202                   call qword ptr [rip + 0x2121e79]
43bd607  4885c0                         test rax, rax
43bd60a  750e                           jne 0x43bd61a
43bd60c  4c897b08                       mov qword ptr [rbx + 8], r15
43bd610  b810000000                     mov eax, 0x10
43bd615  eb0f                           jmp 0x43bd626
43bd617  4c89f8                         mov rax, r15
43bd61a  48894308                       mov qword ptr [rbx + 8], rax
43bd61e  b810000000                     mov eax, 0x10
43bd623  4531e4                         xor r12d, r12d
43bd626  4c893403                       mov qword ptr [rbx + rax], r14
43bd62a  4c8923                         mov qword ptr [rbx], r12
43bd62d  4883c408                       add rsp, 8
43bd631  5b                             pop rbx
43bd632  415c                           pop r12
43bd634  415e                           pop r14
43bd636  415f                           pop r15
43bd638  c3                             ret
