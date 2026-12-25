00000000  55                             push rbp
00000001  4157                           push r15
00000003  4156                           push r14
00000005  4155                           push r13
00000007  4154                           push r12
00000009  53                             push rbx
0000000a  4881ec88030000                 sub rsp, 0x388
00000011  4989fd                         mov r13, rdi
00000014  488b06                         mov rax, qword ptr [rsi]
00000017  488b4e08                       mov rcx, qword ptr [rsi + 8]
0000001b  660f6f00                       movdqa xmm0, xmmword ptr [rax]
0000001f  488b5e18                       mov rbx, qword ptr [rsi + 0x18]
00000023  4885c9                         test rcx, rcx
00000026  7427                           je 0x4f
00000028  4869f9a8000000                 imul rdi, rcx, 0xa8
0000002f  4881c7b7000000                 add rdi, 0xb7
00000036  4883e7f0                       and rdi, 0xfffffffffffffff0
0000003a  488d1439                       lea rdx, [rcx + rdi]
0000003e  4883c211                       add rdx, 0x11
00000042  4889c6                         mov rsi, rax
00000045  4829fe                         sub rsi, rdi
00000048  bf10000000                     mov edi, 0x10
0000004d  eb02                           jmp 0x51
0000004f  31ff                           xor edi, edi
00000051  4c8d4010                       lea r8, [rax + 0x10]
00000055  66440fd7c8                     pmovmskb r9d, xmm0
0000005a  41f7d1                         not r9d
0000005d  4801c1                         add rcx, rax
00000060  48ffc1                         inc rcx
00000063  4889442428                     mov qword ptr [rsp + 0x28], rax
00000068  4c89442430                     mov qword ptr [rsp + 0x30], r8
0000006d  48894c2438                     mov qword ptr [rsp + 0x38], rcx
00000072  6644894c2440                   mov word ptr [rsp + 0x40], r9w
00000078  48897c2410                     mov qword ptr [rsp + 0x10], rdi
0000007d  4889542418                     mov qword ptr [rsp + 0x18], rdx
00000082  4889742420                     mov qword ptr [rsp + 0x20], rsi
00000087  4885db                         test rbx, rbx
0000008a  0f84c1060000                   je 0x751
00000090  488dac24b0020000               lea rbp, [rsp + 0x2b0]
00000098  498d8510120000                 lea rax, [r13 + 0x1210]
0000009f  4889442408                     mov qword ptr [rsp + 8], rax
000000a4  4c8da42490000000               lea r12, [rsp + 0x90]
000000ac  4c896c2450                     mov qword ptr [rsp + 0x50], r13
000000b1  eb26                           jmp 0xd9
000000b3  4889ef                         mov rdi, rbp
000000b6  488dac24b0020000               lea rbp, [rsp + 0x2b0]
000000be  be58000000                     mov esi, 0x58
000000c3  31d2                           xor edx, edx
000000c5  ff1500000000                   call qword ptr [rip]
000000cb  488b5c2448                     mov rbx, qword ptr [rsp + 0x48]
000000d0  4885db                         test rbx, rbx
000000d3  0f8478060000                   je 0x751
000000d9  0fb7442440                     movzx eax, word ptr [rsp + 0x40]
000000de  4c8b742428                     mov r14, qword ptr [rsp + 0x28]
000000e3  6685c0                         test ax, ax
000000e6  752c                           jne 0x114
000000e8  488b4c2430                     mov rcx, qword ptr [rsp + 0x30]
000000ed  0f1f00                         nop dword ptr [rax]
000000f0  660f6f01                       movdqa xmm0, xmmword ptr [rcx]
000000f4  4981c680f5ffff                 add r14, -0xa80
000000fb  4883c110                       add rcx, 0x10
000000ff  660fd7c0                       pmovmskb eax, xmm0
00000103  35ffff0000                     xor eax, 0xffff
00000108  74e6                           je 0xf0
0000010a  48894c2430                     mov qword ptr [rsp + 0x30], rcx
0000010f  4c89742428                     mov qword ptr [rsp + 0x28], r14
00000114  448d78ff                       lea r15d, [rax - 1]
00000118  f30fbcc8                       tzcnt ecx, eax
0000011c  4121c7                         and r15d, eax
0000011f  6644897c2440                   mov word ptr [rsp + 0x40], r15w
00000125  48f7d9                         neg rcx
00000128  4869c1a8000000                 imul rax, rcx, 0xa8
0000012f  48ffcb                         dec rbx
00000132  48895c2448                     mov qword ptr [rsp + 0x48], rbx
00000137  498d3406                       lea rsi, [r14 + rax]
0000013b  4881c658ffffff                 add rsi, -0xa8
00000142  baa8000000                     mov edx, 0xa8
00000147  488dbc2498020000               lea rdi, [rsp + 0x298]
0000014f  ff1500000000                   call qword ptr [rip]
00000155  4883bc24b002000000             cmp qword ptr [rsp + 0x2b0], 0
0000015e  0f847b050000                   je 0x6df
00000164  ba90000000                     mov edx, 0x90
00000169  488dbc2480010000               lea rdi, [rsp + 0x180]
00000171  4889ee                         mov rsi, rbp
00000174  ff1500000000                   call qword ptr [rip]
0000017a  0fb684240c020000               movzx eax, byte ptr [rsp + 0x20c]
00000182  a804                           test al, 4
00000184  0f84b5010000                   je 0x33f
0000018a  a802                           test al, 2
0000018c  0f855e010000                   jne 0x2f0
00000192  488b4578                       mov rax, qword ptr [rbp + 0x78]
00000196  48898424c0000000               mov qword ptr [rsp + 0xc0], rax
0000019e  0f104568                       movups xmm0, xmmword ptr [rbp + 0x68]
000001a2  0f298424b0000000               movaps xmmword ptr [rsp + 0xb0], xmm0
000001aa  f30f6f4528                     movdqu xmm0, xmmword ptr [rbp + 0x28]
000001af  f30f6f4d38                     movdqu xmm1, xmmword ptr [rbp + 0x38]
000001b4  f30f6f5548                     movdqu xmm2, xmmword ptr [rbp + 0x48]
000001b9  f30f6f5d58                     movdqu xmm3, xmmword ptr [rbp + 0x58]
000001be  660f7f9c24a0000000             movdqa xmmword ptr [rsp + 0xa0], xmm3
000001c7  660f7f942490000000             movdqa xmmword ptr [rsp + 0x90], xmm2
000001d0  660f7f8c2480000000             movdqa xmmword ptr [rsp + 0x80], xmm1
000001d9  660f7f442470                   movdqa xmmword ptr [rsp + 0x70], xmm0
000001df  488dbc2440030000               lea rdi, [rsp + 0x340]
000001e7  4c89ee                         mov rsi, r13
000001ea  488d942498020000               lea rdx, [rsp + 0x298]
000001f2  488d4c2470                     lea rcx, [rsp + 0x70]
000001f7  ff1500000000                   call qword ptr [rip]
000001fd  0f10842440030000               movups xmm0, xmmword ptr [rsp + 0x340]
00000205  f30f6f8c2450030000             movdqu xmm1, xmmword ptr [rsp + 0x350]
0000020e  0f29842440010000               movaps xmmword ptr [rsp + 0x140], xmm0
00000216  660f7f8c2450010000             movdqa xmmword ptr [rsp + 0x150], xmm1
0000021f  660f6f842440010000             movdqa xmm0, xmmword ptr [rsp + 0x140]
00000228  660feb842450010000             por xmm0, xmmword ptr [rsp + 0x150]
00000231  660fefc9                       pxor xmm1, xmm1
00000235  660f76c1                       pcmpeqd xmm0, xmm1
00000239  0f50c8                         movmskps ecx, xmm0
0000023c  31c0                           xor eax, eax
0000023e  83f10f                         xor ecx, 0xf
00000241  0f95c1                         setne cl
00000244  4883bc248003000000             cmp qword ptr [rsp + 0x380], 0
0000024d  488d942460030000               lea rdx, [rsp + 0x360]
00000255  f30f6f02                       movdqu xmm0, xmmword ptr [rdx]
00000259  f30f6f4a10                     movdqu xmm1, xmmword ptr [rdx + 0x10]
0000025e  660f7f8c2470010000             movdqa xmmword ptr [rsp + 0x170], xmm1
00000267  660f7f842460010000             movdqa xmmword ptr [rsp + 0x160], xmm0
00000270  753b                           jne 0x2ad
00000272  88c8                           mov al, cl
00000274  85c0                           test eax, eax
00000276  7535                           jne 0x2ad
00000278  660f6f842470010000             movdqa xmm0, xmmword ptr [rsp + 0x170]
00000281  660f740500000000               pcmpeqb xmm0, xmmword ptr [rip]
00000289  660f6f8c2460010000             movdqa xmm1, xmmword ptr [rsp + 0x160]
00000292  660f740d00000000               pcmpeqb xmm1, xmmword ptr [rip]
0000029a  660fdbc8                       pand xmm1, xmm0
0000029e  660fd7c1                       pmovmskb eax, xmm1
000002a2  3dffff0000                     cmp eax, 0xffff
000002a7  0f84b3000000                   je 0x360
000002ad  488b9c2480010000               mov rbx, qword ptr [rsp + 0x180]
000002b5  4c8bb42488010000               mov r14, qword ptr [rsp + 0x188]
000002bd  4d85f6                         test r14, r14
000002c0  0f8413010000                   je 0x3d9
000002c6  496bc668                       imul rax, r14, 0x68
000002ca  4883c077                       add rax, 0x77
000002ce  4883e0f0                       and rax, 0xfffffffffffffff0
000002d2  498d0c06                       lea rcx, [r14 + rax]
000002d6  4883c111                       add rcx, 0x11
000002da  4889da                         mov rdx, rbx
000002dd  4829c2                         sub rdx, rax
000002e0  be10000000                     mov esi, 0x10
000002e5  e9f1000000                     jmp 0x3db
000002ea  660f1f440000                   nop word ptr [rax + rax]
000002f0  8b0500000000                   mov eax, dword ptr [rip]
000002f6  85c0                           test eax, eax
000002f8  0f859b030000                   jne 0x699
000002fe  4c89ef                         mov rdi, r13
00000301  488db42498020000               lea rsi, [rsp + 0x298]
00000309  e800000000                     call 0x30e
0000030e  8b8424a8020000                 mov eax, dword ptr [rsp + 0x2a8]
00000315  89842480000000                 mov dword ptr [rsp + 0x80], eax
0000031c  f30f6f842498020000             movdqu xmm0, xmmword ptr [rsp + 0x298]
00000325  660f7f442470                   movdqa xmmword ptr [rsp + 0x70], xmm0
0000032b  ba14000000                     mov edx, 0x14
00000330  488b7c2408                     mov rdi, qword ptr [rsp + 8]
00000335  488d742470                     lea rsi, [rsp + 0x70]
0000033a  e800000000                     call 0x33f
0000033f  488b8424f0010000               mov rax, qword ptr [rsp + 0x1f0]
00000347  4885c0                         test rax, rax
0000034a  7414                           je 0x360
0000034c  f048ff08                       lock dec qword ptr [rax]
00000350  750e                           jne 0x360
00000352  488dbc24f0010000               lea rdi, [rsp + 0x1f0]
0000035a  ff1500000000                   call qword ptr [rip]
00000360  488bb42488010000               mov rsi, qword ptr [rsp + 0x188]
00000368  4885f6                         test rsi, rsi
0000036b  7432                           je 0x39f
0000036d  486bc668                       imul rax, rsi, 0x68
00000371  4883c077                       add rax, 0x77
00000375  4883e0f0                       and rax, 0xfffffffffffffff0
00000379  4801c6                         add rsi, rax
0000037c  4883c611                       add rsi, 0x11
00000380  741d                           je 0x39f
00000382  488bbc2480010000               mov rdi, qword ptr [rsp + 0x180]
0000038a  4829c7                         sub rdi, rax
0000038d  31d2                           xor edx, edx
0000038f  4883fe10                       cmp rsi, 0x10
00000393  0f92c2                         setb dl
00000396  c1e202                         shl edx, 2
00000399  ff1500000000                   call qword ptr [rip]
0000039f  488bbc2400020000               mov rdi, qword ptr [rsp + 0x200]
000003a7  4885ff                         test rdi, rdi
000003aa  0f841bfdffff                   je 0xcb
000003b0  488b4748                       mov rax, qword ptr [rdi + 0x48]
000003b4  4885c0                         test rax, rax
000003b7  0f8401fdffff                   je 0xbe
000003bd  f048ff08                       lock dec qword ptr [rax]
000003c1  0f85f7fcffff                   jne 0xbe
000003c7  4889fd                         mov rbp, rdi
000003ca  4883c748                       add rdi, 0x48
000003ce  ff1500000000                   call qword ptr [rip]
000003d4  e9dafcffff                     jmp 0xb3
000003d9  31f6                           xor esi, esi
000003db  4c8bbc2498010000               mov r15, qword ptr [rsp + 0x198]
000003e3  660f6f03                       movdqa xmm0, xmmword ptr [rbx]
000003e7  488d6b10                       lea rbp, [rbx + 0x10]
000003eb  66440fd7e8                     pmovmskb r13d, xmm0
000003f0  41f7d5                         not r13d
000003f3  4a8d443301                     lea rax, [rbx + r14 + 1]
000003f8  4889742458                     mov qword ptr [rsp + 0x58], rsi
000003fd  4889b424e0000000               mov qword ptr [rsp + 0xe0], rsi
00000405  48894c2468                     mov qword ptr [rsp + 0x68], rcx
0000040a  48898c24e8000000               mov qword ptr [rsp + 0xe8], rcx
00000412  4889542460                     mov qword ptr [rsp + 0x60], rdx
00000417  48899424f0000000               mov qword ptr [rsp + 0xf0], rdx
0000041f  48899c24f8000000               mov qword ptr [rsp + 0xf8], rbx
00000427  4889ac2400010000               mov qword ptr [rsp + 0x100], rbp
0000042f  4889842408010000               mov qword ptr [rsp + 0x108], rax
00000437  664489ac2410010000             mov word ptr [rsp + 0x110], r13w
00000440  4c89bc2418010000               mov qword ptr [rsp + 0x118], r15
00000448  eb18                           jmp 0x462
0000044a  660f1f440000                   nop word ptr [rax + rax]
00000450  488b7c2408                     mov rdi, qword ptr [rsp + 8]
00000455  488db42460020000               lea rsi, [rsp + 0x260]
0000045d  e800000000                     call 0x462
00000462  4d85ff                         test r15, r15
00000465  0f84b8010000                   je 0x623
0000046b  664585ed                       test r13w, r13w
0000046f  752d                           jne 0x49e
00000471  6666666666662e0f1f840000000000 nop word ptr cs:[rax + rax]
00000480  660f6f4500                     movdqa xmm0, xmmword ptr [rbp]
00000485  4881c380f9ffff                 add rbx, -0x680
0000048c  4883c510                       add rbp, 0x10
00000490  66440fd7e8                     pmovmskb r13d, xmm0
00000495  4181f5ffff0000                 xor r13d, 0xffff
0000049c  74e2                           je 0x480
0000049e  f3410fbcc5                     tzcnt eax, r13d
000004a3  48f7d8                         neg rax
000004a6  486bc068                       imul rax, rax, 0x68
000004aa  8b4c03f8                       mov ecx, dword ptr [rbx + rax - 8]
000004ae  898c24d0000000                 mov dword ptr [rsp + 0xd0], ecx
000004b5  0f104403e8                     movups xmm0, xmmword ptr [rbx + rax - 0x18]
000004ba  0f298424c0000000               movaps xmmword ptr [rsp + 0xc0], xmm0
000004c2  0f104403d8                     movups xmm0, xmmword ptr [rbx + rax - 0x28]
000004c7  0f298424b0000000               movaps xmmword ptr [rsp + 0xb0], xmm0
000004cf  f30f6f440398                   movdqu xmm0, xmmword ptr [rbx + rax - 0x68]
000004d5  f30f6f4c03a8                   movdqu xmm1, xmmword ptr [rbx + rax - 0x58]
000004db  f30f6f5403b8                   movdqu xmm2, xmmword ptr [rbx + rax - 0x48]
000004e1  f30f6f5c03c8                   movdqu xmm3, xmmword ptr [rbx + rax - 0x38]
000004e7  660f7f9c24a0000000             movdqa xmmword ptr [rsp + 0xa0], xmm3
000004f0  660f7f942490000000             movdqa xmmword ptr [rsp + 0x90], xmm2
000004f9  660f7f8c2480000000             movdqa xmmword ptr [rsp + 0x80], xmm1
00000502  660f7f442470                   movdqa xmmword ptr [rsp + 0x70], xmm0
00000508  807c03fc02                     cmp byte ptr [rbx + rax - 4], 2
0000050d  0f8410010000                   je 0x623
00000513  418d45ff                       lea eax, [r13 - 1]
00000517  4421e8                         and eax, r13d
0000051a  4189c5                         mov r13d, eax
0000051d  49ffcf                         dec r15
00000520  418b442440                     mov eax, dword ptr [r12 + 0x40]
00000525  89842450020000                 mov dword ptr [rsp + 0x250], eax
0000052c  f3410f6f0424                   movdqu xmm0, xmmword ptr [r12]
00000532  f3410f6f4c2410                 movdqu xmm1, xmmword ptr [r12 + 0x10]
00000539  f3410f6f542420                 movdqu xmm2, xmmword ptr [r12 + 0x20]
00000540  f3410f6f5c2430                 movdqu xmm3, xmmword ptr [r12 + 0x30]
00000547  660f7f9c2440020000             movdqa xmmword ptr [rsp + 0x240], xmm3
00000550  660f7f942430020000             movdqa xmmword ptr [rsp + 0x230], xmm2
00000559  660f7f8c2420020000             movdqa xmmword ptr [rsp + 0x220], xmm1
00000562  660f7f842410020000             movdqa xmmword ptr [rsp + 0x210], xmm0
0000056b  660f74cb                       pcmpeqb xmm1, xmm3
0000056f  660f74c2                       pcmpeqb xmm0, xmm2
00000573  660fdbc1                       pand xmm0, xmm1
00000577  660fd7c0                       pmovmskb eax, xmm0
0000057b  3dffff0000                     cmp eax, 0xffff
00000580  0f84dcfeffff                   je 0x462
00000586  410f10442420                   movups xmm0, xmmword ptr [r12 + 0x20]
0000058c  410f104c2430                   movups xmm1, xmmword ptr [r12 + 0x30]
00000592  0f298c2430010000               movaps xmmword ptr [rsp + 0x130], xmm1
0000059a  0f29842420010000               movaps xmmword ptr [rsp + 0x120], xmm0
000005a2  8b8424a8020000                 mov eax, dword ptr [rsp + 0x2a8]
000005a9  488d8c2480020000               lea rcx, [rsp + 0x280]
000005b1  894110                         mov dword ptr [rcx + 0x10], eax
000005b4  0f10842498020000               movups xmm0, xmmword ptr [rsp + 0x298]
000005bc  0f1101                         movups xmmword ptr [rcx], xmm0
000005bf  0f28442470                     movaps xmm0, xmmword ptr [rsp + 0x70]
000005c4  660f6f8c2480000000             movdqa xmm1, xmmword ptr [rsp + 0x80]
000005cd  0f29842460020000               movaps xmmword ptr [rsp + 0x260], xmm0
000005d5  660f6f842420010000             movdqa xmm0, xmmword ptr [rsp + 0x120]
000005de  660feb842430010000             por xmm0, xmmword ptr [rsp + 0x130]
000005e7  660f7f8c2470020000             movdqa xmmword ptr [rsp + 0x270], xmm1
000005f0  660fefc9                       pxor xmm1, xmm1
000005f4  660f76c1                       pcmpeqd xmm0, xmm1
000005f8  0f50c0                         movmskps eax, xmm0
000005fb  83f00f                         xor eax, 0xf
000005fe  0f844cfeffff                   je 0x450
00000604  488b7c2408                     mov rdi, qword ptr [rsp + 8]
00000609  488db42460020000               lea rsi, [rsp + 0x260]
00000611  488d942420010000               lea rdx, [rsp + 0x120]
00000619  e800000000                     call 0x61e
0000061e  e93ffeffff                     jmp 0x462
00000623  4d85f6                         test r14, r14
00000626  488b742468                     mov rsi, qword ptr [rsp + 0x68]
0000062b  7425                           je 0x652
0000062d  4885f6                         test rsi, rsi
00000630  7420                           je 0x652
00000632  488b442458                     mov rax, qword ptr [rsp + 0x58]
00000637  f3480fbcd0                     tzcnt rdx, rax
0000063c  4839f0                         cmp rax, rsi
0000063f  b800000000                     mov eax, 0
00000644  0f46d0                         cmovbe edx, eax
00000647  488b7c2460                     mov rdi, qword ptr [rsp + 0x60]
0000064c  ff1500000000                   call qword ptr [rip]
00000652  488bbc2400020000               mov rdi, qword ptr [rsp + 0x200]
0000065a  4885ff                         test rdi, rdi
0000065d  4c8b6c2450                     mov r13, qword ptr [rsp + 0x50]
00000662  488dac24b0020000               lea rbp, [rsp + 0x2b0]
0000066a  0f845bfaffff                   je 0xcb
00000670  488b4748                       mov rax, qword ptr [rdi + 0x48]
00000674  4885c0                         test rax, rax
00000677  0f8441faffff                   je 0xbe
0000067d  f048ff08                       lock dec qword ptr [rax]
00000681  0f8537faffff                   jne 0xbe
00000687  4889fd                         mov rbp, rdi
0000068a  4883c748                       add rdi, 0x48
0000068e  ff1500000000                   call qword ptr [rip]
00000694  e91afaffff                     jmp 0xb3
00000699  488d0500000000                 lea rax, [rip]
000006a0  4889842410020000               mov qword ptr [rsp + 0x210], rax
000006a8  488d842410020000               lea rax, [rsp + 0x210]
000006b0  4889442470                     mov qword ptr [rsp + 0x70], rax
000006b5  488d3d00000000                 lea rdi, [rip]
000006bc  be01000000                     mov esi, 1
000006c1  488d542470                     lea rdx, [rsp + 0x70]
000006c6  488d0d00000000                 lea rcx, [rip]
000006cd  4c8d0500000000                 lea r8, [rip]
000006d4  ff1500000000                   call qword ptr [rip]
000006da  e91ffcffff                     jmp 0x2fe
000006df  4885db                         test rbx, rbx
000006e2  746d                           je 0x751
000006e4  4c8b642430                     mov r12, qword ptr [rsp + 0x30]
000006e9  eb33                           jmp 0x71e
000006eb  0f1f440000                     nop dword ptr [rax + rax]
000006f0  418d6fff                       lea ebp, [r15 - 1]
000006f4  f3410fbcc7                     tzcnt eax, r15d
000006f9  4421fd                         and ebp, r15d
000006fc  48f7d8                         neg rax
000006ff  4869c0a8000000                 imul rax, rax, 0xa8
00000706  498d3c06                       lea rdi, [r14 + rax]
0000070a  4881c758ffffff                 add rdi, -0xa8
00000711  e800000000                     call 0x716
00000716  4189ef                         mov r15d, ebp
00000719  48ffcb                         dec rbx
0000071c  7433                           je 0x751
0000071e  664585ff                       test r15w, r15w
00000722  75cc                           jne 0x6f0
00000724  6666662e0f1f840000000000       nop word ptr cs:[rax + rax]
00000730  66410f6f0424                   movdqa xmm0, xmmword ptr [r12]
00000736  4981c680f5ffff                 add r14, -0xa80
0000073d  4983c410                       add r12, 0x10
00000741  66440fd7f8                     pmovmskb r15d, xmm0
00000746  4181f7ffff0000                 xor r15d, 0xffff
0000074d  74e1                           je 0x730
0000074f  eb9f                           jmp 0x6f0
00000751  488b442410                     mov rax, qword ptr [rsp + 0x10]
00000756  4885c0                         test rax, rax
00000759  7429                           je 0x784
0000075b  488b742418                     mov rsi, qword ptr [rsp + 0x18]
00000760  4885f6                         test rsi, rsi
00000763  741f                           je 0x784
00000765  f3480fbcc8                     tzcnt rcx, rax
0000076a  31d2                           xor edx, edx
0000076c  4839f0                         cmp rax, rsi
0000076f  0f47d1                         cmova edx, ecx
00000772  488b7c2420                     mov rdi, qword ptr [rsp + 0x20]
00000777  4883f811                       cmp rax, 0x11
0000077b  0f43d1                         cmovae edx, ecx
0000077e  ff1500000000                   call qword ptr [rip]
00000784  4881c488030000                 add rsp, 0x388
0000078b  5b                             pop rbx
0000078c  415c                           pop r12
0000078e  415d                           pop r13
00000790  415e                           pop r14
00000792  415f                           pop r15
00000794  5d                             pop rbp
00000795  c3                             ret
00000796  eb00                           jmp 0x798
00000798  4989c6                         mov r14, rax
0000079b  be58000000                     mov esi, 0x58
000007a0  4889ef                         mov rdi, rbp
000007a3  31d2                           xor edx, edx
000007a5  ff1500000000                   call qword ptr [rip]
000007ab  e995000000                     jmp 0x845
000007b0  4989c6                         mov r14, rax
000007b3  488dbc2480010000               lea rdi, [rsp + 0x180]
000007bb  e800000000                     call 0x7c0
000007c0  488bbc2400020000               mov rdi, qword ptr [rsp + 0x200]
000007c8  e800000000                     call 0x7cd
000007cd  eb76                           jmp 0x845
000007cf  4989c6                         mov r14, rax
000007d2  eb24                           jmp 0x7f8
000007d4  4989c6                         mov r14, rax
000007d7  488b8424f0010000               mov rax, qword ptr [rsp + 0x1f0]
000007df  4885c0                         test rax, rax
000007e2  7414                           je 0x7f8
000007e4  f048ff08                       lock dec qword ptr [rax]
000007e8  750e                           jne 0x7f8
000007ea  488dbc24f0010000               lea rdi, [rsp + 0x1f0]
000007f2  ff1500000000                   call qword ptr [rip]
000007f8  488dbc2480010000               lea rdi, [rsp + 0x180]
00000800  e800000000                     call 0x805
00000805  eb31                           jmp 0x838
00000807  4989c6                         mov r14, rax
0000080a  664489ac2410010000             mov word ptr [rsp + 0x110], r13w
00000813  4889ac2400010000               mov qword ptr [rsp + 0x100], rbp
0000081b  48899c24f8000000               mov qword ptr [rsp + 0xf8], rbx
00000823  4c89bc2418010000               mov qword ptr [rsp + 0x118], r15
0000082b  488dbc24e0000000               lea rdi, [rsp + 0xe0]
00000833  e800000000                     call 0x838
00000838  488bbc2400020000               mov rdi, qword ptr [rsp + 0x200]
00000840  e800000000                     call 0x845
00000845  488d7c2410                     lea rdi, [rsp + 0x10]
0000084a  e800000000                     call 0x84f
0000084f  4c89f7                         mov rdi, r14
00000852  e800000000                     call 0x857
00000857  ff1500000000                   call qword ptr [rip]
