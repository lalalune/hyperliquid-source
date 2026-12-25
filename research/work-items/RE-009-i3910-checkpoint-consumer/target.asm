038c3240  55                             push rbp
038c3241  4157                           push r15
038c3243  4156                           push r14
038c3245  4155                           push r13
038c3247  4154                           push r12
038c3249  53                             push rbx
038c324a  4881ec48030000                 sub rsp, 0x348
038c3251  4989fd                         mov r13, rdi
038c3254  488b06                         mov rax, qword ptr [rsi]
038c3257  488b4e08                       mov rcx, qword ptr [rsi + 8]
038c325b  4c8b7618                       mov r14, qword ptr [rsi + 0x18]
038c325f  660f6f00                       movdqa xmm0, xmmword ptr [rax]
038c3263  4885c9                         test rcx, rcx
038c3266  7427                           je 0x38c328f
038c3268  4869f9a8000000                 imul rdi, rcx, 0xa8
038c326f  4881c7b7000000                 add rdi, 0xb7
038c3276  4883e7f0                       and rdi, 0xfffffffffffffff0
038c327a  488d1439                       lea rdx, [rcx + rdi]
038c327e  4883c211                       add rdx, 0x11
038c3282  4889c6                         mov rsi, rax
038c3285  4829fe                         sub rsi, rdi
038c3288  bf10000000                     mov edi, 0x10
038c328d  eb02                           jmp 0x38c3291
038c328f  31ff                           xor edi, edi
038c3291  4c8d4010                       lea r8, [rax + 0x10]
038c3295  66440fd7c8                     pmovmskb r9d, xmm0
038c329a  41f7d1                         not r9d
038c329d  4801c1                         add rcx, rax
038c32a0  48ffc1                         inc rcx
038c32a3  48897c2410                     mov qword ptr [rsp + 0x10], rdi
038c32a8  4889542418                     mov qword ptr [rsp + 0x18], rdx
038c32ad  4889742420                     mov qword ptr [rsp + 0x20], rsi
038c32b2  4889442428                     mov qword ptr [rsp + 0x28], rax
038c32b7  4c89442430                     mov qword ptr [rsp + 0x30], r8
038c32bc  48894c2438                     mov qword ptr [rsp + 0x38], rcx
038c32c1  6644894c2440                   mov word ptr [rsp + 0x40], r9w
038c32c7  4d85f6                         test r14, r14
038c32ca  0f84af060000                   je 0x38c397f
038c32d0  488dac24b8020000               lea rbp, [rsp + 0x2b8]
038c32d8  498d8510120000                 lea rax, [r13 + 0x1210]
038c32df  4889442408                     mov qword ptr [rsp + 8], rax
038c32e4  488d9c2490000000               lea rbx, [rsp + 0x90]
038c32ec  4c896c2450                     mov qword ptr [rsp + 0x50], r13
038c32f1  eb1e                           jmp 0x38c3311
038c32f3  4c89f7                         mov rdi, r14
038c32f6  be58000000                     mov esi, 0x58
038c32fb  31d2                           xor edx, edx
038c32fd  ff159dc1c102                   call qword ptr [rip + 0x2c1c19d]
038c3303  4c8b742448                     mov r14, qword ptr [rsp + 0x48]
038c3308  4d85f6                         test r14, r14
038c330b  0f846e060000                   je 0x38c397f
038c3311  0fb7442440                     movzx eax, word ptr [rsp + 0x40]
038c3316  4c8b7c2428                     mov r15, qword ptr [rsp + 0x28]
038c331b  6685c0                         test ax, ax
038c331e  7534                           jne 0x38c3354
038c3320  488b4c2430                     mov rcx, qword ptr [rsp + 0x30]
038c3325  66662e0f1f840000000000         nop word ptr cs:[rax + rax]
038c3330  660f6f01                       movdqa xmm0, xmmword ptr [rcx]
038c3334  4981c780f5ffff                 add r15, -0xa80
038c333b  4883c110                       add rcx, 0x10
038c333f  660fd7c0                       pmovmskb eax, xmm0
038c3343  35ffff0000                     xor eax, 0xffff
038c3348  74e6                           je 0x38c3330
038c334a  48894c2430                     mov qword ptr [rsp + 0x30], rcx
038c334f  4c897c2428                     mov qword ptr [rsp + 0x28], r15
038c3354  448d60ff                       lea r12d, [rax - 1]
038c3358  f30fbcc8                       tzcnt ecx, eax
038c335c  4121c4                         and r12d, eax
038c335f  664489642440                   mov word ptr [rsp + 0x40], r12w
038c3365  48f7d9                         neg rcx
038c3368  4869c1a8000000                 imul rax, rcx, 0xa8
038c336f  49ffce                         dec r14
038c3372  4c89742448                     mov qword ptr [rsp + 0x48], r14
038c3377  498d3407                       lea rsi, [r15 + rax]
038c337b  4881c658ffffff                 add rsi, -0xa8
038c3382  baa8000000                     mov edx, 0xa8
038c3387  488dbc24a0020000               lea rdi, [rsp + 0x2a0]
038c338f  ff15d3c1c102                   call qword ptr [rip + 0x2c1c1d3]
038c3395  4883bc24b802000000             cmp qword ptr [rsp + 0x2b8], 0
038c339e  0f846c050000                   je 0x38c3910
038c33a4  ba90000000                     mov edx, 0x90
038c33a9  488dbc2470010000               lea rdi, [rsp + 0x170]
038c33b1  4889ee                         mov rsi, rbp
038c33b4  ff154ec1c102                   call qword ptr [rip + 0x2c1c14e]
038c33ba  0fb68424fc010000               movzx eax, byte ptr [rsp + 0x1fc]
038c33c2  a804                           test al, 4
038c33c4  0f8465010000                   je 0x38c352f
038c33ca  a802                           test al, 2
038c33cc  0f850e010000                   jne 0x38c34e0
038c33d2  488dbc2458020000               lea rdi, [rsp + 0x258]
038c33da  4c89ee                         mov rsi, r13
038c33dd  488d9424a0020000               lea rdx, [rsp + 0x2a0]
038c33e5  488d8c24e0020000               lea rcx, [rsp + 0x2e0]
038c33ed  ff153d61c202                   call qword ptr [rip + 0x2c2613d]
038c33f3  0f10842458020000               movups xmm0, xmmword ptr [rsp + 0x258]
038c33fb  f30f6f8c2468020000             movdqu xmm1, xmmword ptr [rsp + 0x268]
038c3404  0f29842420010000               movaps xmmword ptr [rsp + 0x120], xmm0
038c340c  660f7f8c2430010000             movdqa xmmword ptr [rsp + 0x130], xmm1
038c3415  660f6f842420010000             movdqa xmm0, xmmword ptr [rsp + 0x120]
038c341e  660feb842430010000             por xmm0, xmmword ptr [rsp + 0x130]
038c3427  660fefc9                       pxor xmm1, xmm1
038c342b  660f76c1                       pcmpeqd xmm0, xmm1
038c342f  0f50c8                         movmskps ecx, xmm0
038c3432  31c0                           xor eax, eax
038c3434  83f10f                         xor ecx, 0xf
038c3437  0f95c1                         setne cl
038c343a  4883bc249802000000             cmp qword ptr [rsp + 0x298], 0
038c3443  488d942478020000               lea rdx, [rsp + 0x278]
038c344b  f30f6f02                       movdqu xmm0, xmmword ptr [rdx]
038c344f  f30f6f4a10                     movdqu xmm1, xmmword ptr [rdx + 0x10]
038c3454  660f7f8c2480000000             movdqa xmmword ptr [rsp + 0x80], xmm1
038c345d  660f7f442470                   movdqa xmmword ptr [rsp + 0x70], xmm0
038c3463  7538                           jne 0x38c349d
038c3465  88c8                           mov al, cl
038c3467  85c0                           test eax, eax
038c3469  7532                           jne 0x38c349d
038c346b  660f6f842480000000             movdqa xmm0, xmmword ptr [rsp + 0x80]
038c3474  660f7405a4ebb8fc               pcmpeqb xmm0, xmmword ptr [rip - 0x347145c]
038c347c  660f6f4c2470                   movdqa xmm1, xmmword ptr [rsp + 0x70]
038c3482  660f740d6603b9fc               pcmpeqb xmm1, xmmword ptr [rip - 0x346fc9a]
038c348a  660fdbc8                       pand xmm1, xmm0
038c348e  660fd7c1                       pmovmskb eax, xmm1
038c3492  3dffff0000                     cmp eax, 0xffff
038c3497  0f84ec030000                   je 0x38c3889
038c349d  4c8bb42470010000               mov r14, qword ptr [rsp + 0x170]
038c34a5  488bac2478010000               mov rbp, qword ptr [rsp + 0x178]
038c34ad  4885ed                         test rbp, rbp
038c34b0  0f8413010000                   je 0x38c35c9
038c34b6  486bc568                       imul rax, rbp, 0x68
038c34ba  4883c077                       add rax, 0x77
038c34be  4883e0f0                       and rax, 0xfffffffffffffff0
038c34c2  488d0c28                       lea rcx, [rax + rbp]
038c34c6  4883c111                       add rcx, 0x11
038c34ca  4c89f2                         mov rdx, r14
038c34cd  4829c2                         sub rdx, rax
038c34d0  be10000000                     mov esi, 0x10
038c34d5  e9f1000000                     jmp 0x38c35cb
038c34da  660f1f440000                   nop word ptr [rax + rax]
038c34e0  8b05f2ccc202                   mov eax, dword ptr [rip + 0x2c2ccf2]
038c34e6  85c0                           test eax, eax
038c34e8  0f85dc030000                   jne 0x38c38ca
038c34ee  4c89ef                         mov rdi, r13
038c34f1  488db424a0020000               lea rsi, [rsp + 0x2a0]
038c34f9  e8a2463600                     call 0x3c27ba0
038c34fe  8b8424b0020000                 mov eax, dword ptr [rsp + 0x2b0]
038c3505  89842480000000                 mov dword ptr [rsp + 0x80], eax
038c350c  f30f6f8424a0020000             movdqu xmm0, xmmword ptr [rsp + 0x2a0]
038c3515  660f7f442470                   movdqa xmmword ptr [rsp + 0x70], xmm0
038c351b  ba14000000                     mov edx, 0x14
038c3520  488b7c2408                     mov rdi, qword ptr [rsp + 8]
038c3525  488d742470                     lea rsi, [rsp + 0x70]
038c352a  e8e1473600                     call 0x3c27d10
038c352f  488b8424e0010000               mov rax, qword ptr [rsp + 0x1e0]
038c3537  4885c0                         test rax, rax
038c353a  7414                           je 0x38c3550
038c353c  f048ff08                       lock dec qword ptr [rax]
038c3540  750e                           jne 0x38c3550
038c3542  488dbc24e0010000               lea rdi, [rsp + 0x1e0]
038c354a  ff15581ac202                   call qword ptr [rip + 0x2c21a58]
038c3550  488bb42478010000               mov rsi, qword ptr [rsp + 0x178]
038c3558  4885f6                         test rsi, rsi
038c355b  7432                           je 0x38c358f
038c355d  486bc668                       imul rax, rsi, 0x68
038c3561  4883c077                       add rax, 0x77
038c3565  4883e0f0                       and rax, 0xfffffffffffffff0
038c3569  4801c6                         add rsi, rax
038c356c  4883c611                       add rsi, 0x11
038c3570  741d                           je 0x38c358f
038c3572  488bbc2470010000               mov rdi, qword ptr [rsp + 0x170]
038c357a  4829c7                         sub rdi, rax
038c357d  31d2                           xor edx, edx
038c357f  4883fe10                       cmp rsi, 0x10
038c3583  0f92c2                         setb dl
038c3586  c1e202                         shl edx, 2
038c3589  ff1511bfc102                   call qword ptr [rip + 0x2c1bf11]
038c358f  488bbc24f0010000               mov rdi, qword ptr [rsp + 0x1f0]
038c3597  4885ff                         test rdi, rdi
038c359a  0f8463fdffff                   je 0x38c3303
038c35a0  488b4748                       mov rax, qword ptr [rdi + 0x48]
038c35a4  4885c0                         test rax, rax
038c35a7  0f8449fdffff                   je 0x38c32f6
038c35ad  f048ff08                       lock dec qword ptr [rax]
038c35b1  0f853ffdffff                   jne 0x38c32f6
038c35b7  4989fe                         mov r14, rdi
038c35ba  4883c748                       add rdi, 0x48
038c35be  ff15e419c202                   call qword ptr [rip + 0x2c219e4]
038c35c4  e92afdffff                     jmp 0x38c32f3
038c35c9  31f6                           xor esi, esi
038c35cb  4c8bac2488010000               mov r13, qword ptr [rsp + 0x188]
038c35d3  66410f6f06                     movdqa xmm0, xmmword ptr [r14]
038c35d8  4d8d7e10                       lea r15, [r14 + 0x10]
038c35dc  66440fd7e0                     pmovmskb r12d, xmm0
038c35e1  41f7d4                         not r12d
038c35e4  498d442e01                     lea rax, [r14 + rbp + 1]
038c35e9  4889742458                     mov qword ptr [rsp + 0x58], rsi
038c35ee  4889b424e0000000               mov qword ptr [rsp + 0xe0], rsi
038c35f6  48894c2468                     mov qword ptr [rsp + 0x68], rcx
038c35fb  48898c24e8000000               mov qword ptr [rsp + 0xe8], rcx
038c3603  4889542460                     mov qword ptr [rsp + 0x60], rdx
038c3608  48899424f0000000               mov qword ptr [rsp + 0xf0], rdx
038c3610  4c89b424f8000000               mov qword ptr [rsp + 0xf8], r14
038c3618  4c89bc2400010000               mov qword ptr [rsp + 0x100], r15
038c3620  4889842408010000               mov qword ptr [rsp + 0x108], rax
038c3628  664489a42410010000             mov word ptr [rsp + 0x110], r12w
038c3631  4c89ac2418010000               mov qword ptr [rsp + 0x118], r13
038c3639  eb17                           jmp 0x38c3652
038c363b  0f1f440000                     nop dword ptr [rax + rax]
038c3640  488b7c2408                     mov rdi, qword ptr [rsp + 8]
038c3645  488db42420020000               lea rsi, [rsp + 0x220]
038c364d  e8ce433600                     call 0x3c27a20
038c3652  4d85ed                         test r13, r13
038c3655  0f84b8010000                   je 0x38c3813
038c365b  664585e4                       test r12w, r12w
038c365f  752d                           jne 0x38c368e
038c3661  6666666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
038c3670  66410f6f07                     movdqa xmm0, xmmword ptr [r15]
038c3675  4981c680f9ffff                 add r14, -0x680
038c367c  4983c710                       add r15, 0x10
038c3680  66440fd7e0                     pmovmskb r12d, xmm0
038c3685  4181f4ffff0000                 xor r12d, 0xffff
038c368c  74e2                           je 0x38c3670
038c368e  f3410fbcc4                     tzcnt eax, r12d
038c3693  48f7d8                         neg rax
038c3696  486bc068                       imul rax, rax, 0x68
038c369a  f3410f6f440698                 movdqu xmm0, xmmword ptr [r14 + rax - 0x68]
038c36a1  f3410f6f4c06a8                 movdqu xmm1, xmmword ptr [r14 + rax - 0x58]
038c36a8  410f105406b8                   movups xmm2, xmmword ptr [r14 + rax - 0x48]
038c36ae  f3410f6f5c06c8                 movdqu xmm3, xmmword ptr [r14 + rax - 0x38]
038c36b5  410f106406d8                   movups xmm4, xmmword ptr [r14 + rax - 0x28]
038c36bb  410f106c06e8                   movups xmm5, xmmword ptr [r14 + rax - 0x18]
038c36c1  498b4406f8                     mov rax, qword ptr [r14 + rax - 8]
038c36c6  48898424d0000000               mov qword ptr [rsp + 0xd0], rax
038c36ce  0f29ac24c0000000               movaps xmmword ptr [rsp + 0xc0], xmm5
038c36d6  0f29a424b0000000               movaps xmmword ptr [rsp + 0xb0], xmm4
038c36de  660f7f9c24a0000000             movdqa xmmword ptr [rsp + 0xa0], xmm3
038c36e7  0f29942490000000               movaps xmmword ptr [rsp + 0x90], xmm2
038c36ef  660f7f8c2480000000             movdqa xmmword ptr [rsp + 0x80], xmm1
038c36f8  660f7f442470                   movdqa xmmword ptr [rsp + 0x70], xmm0
038c36fe  80bc24d400000002               cmp byte ptr [rsp + 0xd4], 2
038c3706  0f8407010000                   je 0x38c3813
038c370c  418d4424ff                     lea eax, [r12 - 1]
038c3711  4421e0                         and eax, r12d
038c3714  4189c4                         mov r12d, eax
038c3717  49ffcd                         dec r13
038c371a  488b4340                       mov rax, qword ptr [rbx + 0x40]
038c371e  4889842460010000               mov qword ptr [rsp + 0x160], rax
038c3726  f30f6f03                       movdqu xmm0, xmmword ptr [rbx]
038c372a  f30f6f4b10                     movdqu xmm1, xmmword ptr [rbx + 0x10]
038c372f  f30f6f5320                     movdqu xmm2, xmmword ptr [rbx + 0x20]
038c3734  f30f6f5b30                     movdqu xmm3, xmmword ptr [rbx + 0x30]
038c3739  660f7f9c2450010000             movdqa xmmword ptr [rsp + 0x150], xmm3
038c3742  660f7f942440010000             movdqa xmmword ptr [rsp + 0x140], xmm2
038c374b  660f7f8c2430010000             movdqa xmmword ptr [rsp + 0x130], xmm1
038c3754  660f7f842420010000             movdqa xmmword ptr [rsp + 0x120], xmm0
038c375d  660f74cb                       pcmpeqb xmm1, xmm3
038c3761  660f74c2                       pcmpeqb xmm0, xmm2
038c3765  660fdbc1                       pand xmm0, xmm1
038c3769  660fd7c0                       pmovmskb eax, xmm0
038c376d  3dffff0000                     cmp eax, 0xffff
038c3772  0f84dafeffff                   je 0x38c3652
038c3778  0f104320                       movups xmm0, xmmword ptr [rbx + 0x20]
038c377c  0f104b30                       movups xmm1, xmmword ptr [rbx + 0x30]
038c3780  0f298c2410020000               movaps xmmword ptr [rsp + 0x210], xmm1
038c3788  0f29842400020000               movaps xmmword ptr [rsp + 0x200], xmm0
038c3790  8b8424b0020000                 mov eax, dword ptr [rsp + 0x2b0]
038c3797  488d8c2440020000               lea rcx, [rsp + 0x240]
038c379f  894110                         mov dword ptr [rcx + 0x10], eax
038c37a2  0f108424a0020000               movups xmm0, xmmword ptr [rsp + 0x2a0]
038c37aa  0f1101                         movups xmmword ptr [rcx], xmm0
038c37ad  660f6f442470                   movdqa xmm0, xmmword ptr [rsp + 0x70]
038c37b3  660f6f8c2480000000             movdqa xmm1, xmmword ptr [rsp + 0x80]
038c37bc  660f6f9424b0000000             movdqa xmm2, xmmword ptr [rsp + 0xb0]
038c37c5  660f7f842420020000             movdqa xmmword ptr [rsp + 0x220], xmm0
038c37ce  660feb9424c0000000             por xmm2, xmmword ptr [rsp + 0xc0]
038c37d7  660f7f8c2430020000             movdqa xmmword ptr [rsp + 0x230], xmm1
038c37e0  660fefc0                       pxor xmm0, xmm0
038c37e4  660f76d0                       pcmpeqd xmm2, xmm0
038c37e8  0f50c2                         movmskps eax, xmm2
038c37eb  83f00f                         xor eax, 0xf
038c37ee  0f844cfeffff                   je 0x38c3640
038c37f4  488b7c2408                     mov rdi, qword ptr [rsp + 8]
038c37f9  488db42420020000               lea rsi, [rsp + 0x220]
038c3801  488d942400020000               lea rdx, [rsp + 0x200]
038c3809  e8c24f3600                     call 0x3c287d0
038c380e  e93ffeffff                     jmp 0x38c3652
038c3813  4885ed                         test rbp, rbp
038c3816  488b742468                     mov rsi, qword ptr [rsp + 0x68]
038c381b  7425                           je 0x38c3842
038c381d  4885f6                         test rsi, rsi
038c3820  7420                           je 0x38c3842
038c3822  488b442458                     mov rax, qword ptr [rsp + 0x58]
038c3827  f3480fbcd0                     tzcnt rdx, rax
038c382c  4839f0                         cmp rax, rsi
038c382f  b800000000                     mov eax, 0
038c3834  0f46d0                         cmovbe edx, eax
038c3837  488b7c2460                     mov rdi, qword ptr [rsp + 0x60]
038c383c  ff155ebcc102                   call qword ptr [rip + 0x2c1bc5e]
038c3842  4c8b6c2450                     mov r13, qword ptr [rsp + 0x50]
038c3847  488dac24b8020000               lea rbp, [rsp + 0x2b8]
038c384f  488bbc24f0010000               mov rdi, qword ptr [rsp + 0x1f0]
038c3857  4885ff                         test rdi, rdi
038c385a  0f84a3faffff                   je 0x38c3303
038c3860  488b4748                       mov rax, qword ptr [rdi + 0x48]
038c3864  4885c0                         test rax, rax
038c3867  0f8489faffff                   je 0x38c32f6
038c386d  f048ff08                       lock dec qword ptr [rax]
038c3871  0f857ffaffff                   jne 0x38c32f6
038c3877  4989fe                         mov r14, rdi
038c387a  4883c748                       add rdi, 0x48
038c387e  ff152417c202                   call qword ptr [rip + 0x2c21724]
038c3884  e96afaffff                     jmp 0x38c32f3
038c3889  488bb42478010000               mov rsi, qword ptr [rsp + 0x178]
038c3891  4885f6                         test rsi, rsi
038c3894  74b9                           je 0x38c384f
038c3896  486bc668                       imul rax, rsi, 0x68
038c389a  4883c077                       add rax, 0x77
038c389e  4883e0f0                       and rax, 0xfffffffffffffff0
038c38a2  4801c6                         add rsi, rax
038c38a5  4883c611                       add rsi, 0x11
038c38a9  74a4                           je 0x38c384f
038c38ab  488bbc2470010000               mov rdi, qword ptr [rsp + 0x170]
038c38b3  4829c7                         sub rdi, rax
038c38b6  31d2                           xor edx, edx
038c38b8  4883fe10                       cmp rsi, 0x10
038c38bc  0f92c2                         setb dl
038c38bf  c1e202                         shl edx, 2
038c38c2  ff15d8bbc102                   call qword ptr [rip + 0x2c1bbd8]
038c38c8  eb85                           jmp 0x38c384f
038c38ca  488d05efc8c202                 lea rax, [rip + 0x2c2c8ef]
038c38d1  4889842420010000               mov qword ptr [rsp + 0x120], rax
038c38d9  488d842420010000               lea rax, [rsp + 0x120]
038c38e1  4889442470                     mov qword ptr [rsp + 0x70], rax
038c38e6  488d3debc8c202                 lea rdi, [rip + 0x2c2c8eb]
038c38ed  be01000000                     mov esi, 1
038c38f2  488d542470                     lea rdx, [rsp + 0x70]
038c38f7  488d0d52a9b302                 lea rcx, [rip + 0x2b3a952]
038c38fe  4c8d0573a9b302                 lea r8, [rip + 0x2b3a973]
038c3905  ff15e5c0c102                   call qword ptr [rip + 0x2c1c0e5]
038c390b  e9defbffff                     jmp 0x38c34ee
038c3910  4d85f6                         test r14, r14
038c3913  746a                           je 0x38c397f
038c3915  488b5c2430                     mov rbx, qword ptr [rsp + 0x30]
038c391a  eb33                           jmp 0x38c394f
038c391c  0f1f4000                       nop dword ptr [rax]
038c3920  418d6c24ff                     lea ebp, [r12 - 1]
038c3925  f3410fbcc4                     tzcnt eax, r12d
038c392a  4421e5                         and ebp, r12d
038c392d  48f7d8                         neg rax
038c3930  4869c0a8000000                 imul rax, rax, 0xa8
038c3937  498d3c07                       lea rdi, [r15 + rax]
038c393b  4881c758ffffff                 add rdi, -0xa8
038c3942  e8a9a25100                     call 0x3dddbf0
038c3947  4189ec                         mov r12d, ebp
038c394a  49ffce                         dec r14
038c394d  7430                           je 0x38c397f
038c394f  664585e4                       test r12w, r12w
038c3953  75cb                           jne 0x38c3920
038c3955  66662e0f1f840000000000         nop word ptr cs:[rax + rax]
038c3960  660f6f03                       movdqa xmm0, xmmword ptr [rbx]
038c3964  4981c780f5ffff                 add r15, -0xa80
038c396b  4883c310                       add rbx, 0x10
038c396f  66440fd7e0                     pmovmskb r12d, xmm0
038c3974  4181f4ffff0000                 xor r12d, 0xffff
038c397b  74e3                           je 0x38c3960
038c397d  eba1                           jmp 0x38c3920
038c397f  488b442410                     mov rax, qword ptr [rsp + 0x10]
038c3984  4885c0                         test rax, rax
038c3987  7429                           je 0x38c39b2
038c3989  488b742418                     mov rsi, qword ptr [rsp + 0x18]
038c398e  4885f6                         test rsi, rsi
038c3991  741f                           je 0x38c39b2
038c3993  f3480fbcc8                     tzcnt rcx, rax
038c3998  31d2                           xor edx, edx
038c399a  4839f0                         cmp rax, rsi
038c399d  0f47d1                         cmova edx, ecx
038c39a0  488b7c2420                     mov rdi, qword ptr [rsp + 0x20]
038c39a5  4883f811                       cmp rax, 0x11
038c39a9  0f43d1                         cmovae edx, ecx
038c39ac  ff15eebac102                   call qword ptr [rip + 0x2c1baee]
038c39b2  4881c448030000                 add rsp, 0x348
038c39b9  5b                             pop rbx
038c39ba  415c                           pop r12
038c39bc  415d                           pop r13
038c39be  415e                           pop r14
038c39c0  415f                           pop r15
038c39c2  5d                             pop rbp
038c39c3  c3                             ret
038c39c4  eb00                           jmp 0x38c39c6
038c39c6  4889c3                         mov rbx, rax
038c39c9  be58000000                     mov esi, 0x58
038c39ce  4c89f7                         mov rdi, r14
038c39d1  31d2                           xor edx, edx
038c39d3  ff15c7bac102                   call qword ptr [rip + 0x2c1bac7]
038c39d9  e99b000000                     jmp 0x38c3a79
038c39de  4889c3                         mov rbx, rax
038c39e1  488dbc2470010000               lea rdi, [rsp + 0x170]
038c39e9  e892056000                     call 0x3ec3f80
038c39ee  488bbc24f0010000               mov rdi, qword ptr [rsp + 0x1f0]
038c39f6  e855850200                     call 0x38ebf50
038c39fb  eb7c                           jmp 0x38c3a79
038c39fd  ff15bdbac102                   call qword ptr [rip + 0x2c1babd]
038c3a03  4889c3                         mov rbx, rax
038c3a06  eb24                           jmp 0x38c3a2c
038c3a08  4889c3                         mov rbx, rax
038c3a0b  488b8424e0010000               mov rax, qword ptr [rsp + 0x1e0]
038c3a13  4885c0                         test rax, rax
038c3a16  7414                           je 0x38c3a2c
038c3a18  f048ff08                       lock dec qword ptr [rax]
038c3a1c  750e                           jne 0x38c3a2c
038c3a1e  488dbc24e0010000               lea rdi, [rsp + 0x1e0]
038c3a26  ff157c15c202                   call qword ptr [rip + 0x2c2157c]
038c3a2c  488dbc2470010000               lea rdi, [rsp + 0x170]
038c3a34  e847056000                     call 0x3ec3f80
038c3a39  eb31                           jmp 0x38c3a6c
038c3a3b  4889c3                         mov rbx, rax
038c3a3e  664489a42410010000             mov word ptr [rsp + 0x110], r12w
038c3a47  4c89bc2400010000               mov qword ptr [rsp + 0x100], r15
038c3a4f  4c89b424f8000000               mov qword ptr [rsp + 0xf8], r14
038c3a57  4c89ac2418010000               mov qword ptr [rsp + 0x118], r13
038c3a5f  488dbc24e0000000               lea rdi, [rsp + 0xe0]
038c3a67  e8f4076000                     call 0x3ec4260
038c3a6c  488bbc24f0010000               mov rdi, qword ptr [rsp + 0x1f0]
038c3a74  e8d7840200                     call 0x38ebf50
038c3a79  488d7c2410                     lea rdi, [rsp + 0x10]
038c3a7e  e8fd066000                     call 0x3ec4180
038c3a83  4889df                         mov rdi, rbx
038c3a86  e8c5cfb202                     call 0x63f0a50
038c3a8b  ff152fbac102                   call qword ptr [rip + 0x2c1ba2f]
