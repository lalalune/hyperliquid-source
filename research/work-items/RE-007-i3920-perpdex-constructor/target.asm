# 0x44d9510..0x44d98c9
0x44d9510  55                               push     rbp
0x44d9511  4157                             push     r15
0x44d9513  4156                             push     r14
0x44d9515  53                               push     rbx
0x44d9516  4881ec18010000                   sub      rsp, 0x118
0x44d951d  4889fb                           mov      rbx, rdi
0x44d9520  48c744242000000000               mov      qword ptr [rsp + 0x20], 0
0x44d9529  48c744242808000000               mov      qword ptr [rsp + 0x28], 8
0x44d9532  0f57c0                           xorps    xmm0, xmm0
0x44d9535  0f11442430                       movups   xmmword ptr [rsp + 0x30], xmm0
0x44d953a  49c7c7b0fbffff                   mov      r15, 0xfffffffffffffbb0
0x44d9541  644c8b342500000000               mov      r14, qword ptr fs:[0]
0x44d954a  4d01fe                           add      r14, r15
0x44d954d  40b501                           mov      bpl, 1
0x44d9550  6441807f1000                     cmp      byte ptr fs:[r15 + 0x10], 0
0x44d9556  b201                             mov      dl, 1
0x44d9558  0f8480020000                     je       0x44d97de
0x44d955e  64498b37                         mov      rsi, qword ptr fs:[r15]
0x44d9562  64498b4708                       mov      rax, qword ptr fs:[r15 + 8]
0x44d9567  488d4e01                         lea      rcx, [rsi + 1]
0x44d956b  6449890f                         mov      qword ptr fs:[r15], rcx
0x44d956f  48c744244000000000               mov      qword ptr [rsp + 0x40], 0
0x44d9578  48c744244808000000               mov      qword ptr [rsp + 0x48], 8
0x44d9581  48c744245000000000               mov      qword ptr [rsp + 0x50], 0
0x44d958a  0f10250ff2fa01                   movups   xmm4, xmmword ptr [rip + 0x1faf20f]
0x44d9591  0f11642458                       movups   xmmword ptr [rsp + 0x58], xmm4
0x44d9596  0f102d13f2fa01                   movups   xmm5, xmmword ptr [rip + 0x1faf213]
0x44d959d  0f116c2468                       movups   xmmword ptr [rsp + 0x68], xmm5
0x44d95a2  4889742478                       mov      qword ptr [rsp + 0x78], rsi
0x44d95a7  4889842480000000                 mov      qword ptr [rsp + 0x80], rax
0x44d95af  48c744240800000000               mov      qword ptr [rsp + 8], 0
0x44d95b8  48c744241800000000               mov      qword ptr [rsp + 0x18], 0
0x44d95c1  84d2                             test     dl, dl
0x44d95c3  0f842a020000                     je       0x44d97f3
0x44d95c9  488d5101                         lea      rdx, [rcx + 1]
0x44d95cd  64498917                         mov      qword ptr fs:[r15], rdx
0x44d95d1  48c784248800000000000000         mov      qword ptr [rsp + 0x88], 0
0x44d95dd  48c784249000000008000000         mov      qword ptr [rsp + 0x90], 8
0x44d95e9  48c784249800000000000000         mov      qword ptr [rsp + 0x98], 0
0x44d95f5  0f11a424a0000000                 movups   xmmword ptr [rsp + 0xa0], xmm4
0x44d95fd  0f11ac24b0000000                 movups   xmmword ptr [rsp + 0xb0], xmm5
0x44d9605  48898c24c0000000                 mov      qword ptr [rsp + 0xc0], rcx
0x44d960d  48898424c8000000                 mov      qword ptr [rsp + 0xc8], rax
0x44d9615  40b601                           mov      sil, 1
0x44d9618  4084ed                           test     bpl, bpl
0x44d961b  0f84fe010000                     je       0x44d981f
0x44d9621  488d4a01                         lea      rcx, [rdx + 1]
0x44d9625  6449890f                         mov      qword ptr fs:[r15], rcx
0x44d9629  48c78424d000000000000000         mov      qword ptr [rsp + 0xd0], 0
0x44d9635  48c78424d800000008000000         mov      qword ptr [rsp + 0xd8], 8
0x44d9641  48c78424e000000000000000         mov      qword ptr [rsp + 0xe0], 0
0x44d964d  0f11a424e8000000                 movups   xmmword ptr [rsp + 0xe8], xmm4
0x44d9655  0f11ac24f8000000                 movups   xmmword ptr [rsp + 0xf8], xmm5
0x44d965d  4889942408010000                 mov      qword ptr [rsp + 0x108], rdx
0x44d9665  4889842410010000                 mov      qword ptr [rsp + 0x110], rax
0x44d966d  4084f6                           test     sil, sil
0x44d9670  0f84d5010000                     je       0x44d984b
0x44d9676  488d5101                         lea      rdx, [rcx + 1]
0x44d967a  64498917                         mov      qword ptr fs:[r15], rdx
0x44d967e  0f10442420                       movups   xmm0, xmmword ptr [rsp + 0x20]
0x44d9683  0f104c2430                       movups   xmm1, xmmword ptr [rsp + 0x30]
0x44d9688  0f118b30010000                   movups   xmmword ptr [rbx + 0x130], xmm1
0x44d968f  0f118320010000                   movups   xmmword ptr [rbx + 0x120], xmm0
0x44d9696  0f10442440                       movups   xmm0, xmmword ptr [rsp + 0x40]
0x44d969b  0f104c2450                       movups   xmm1, xmmword ptr [rsp + 0x50]
0x44d96a0  0f10542460                       movups   xmm2, xmmword ptr [rsp + 0x60]
0x44d96a5  0f105c2470                       movups   xmm3, xmmword ptr [rsp + 0x70]
0x44d96aa  0f114b10                         movups   xmmword ptr [rbx + 0x10], xmm1
0x44d96ae  0f115320                         movups   xmmword ptr [rbx + 0x20], xmm2
0x44d96b2  0f115b30                         movups   xmmword ptr [rbx + 0x30], xmm3
0x44d96b6  488b942480000000                 mov      rdx, qword ptr [rsp + 0x80]
0x44d96be  48895340                         mov      qword ptr [rbx + 0x40], rdx
0x44d96c2  0f1103                           movups   xmmword ptr [rbx], xmm0
0x44d96c5  48ba613255302aa9333f             movabs   rdx, 0x3f33a92a30553261
0x44d96cf  48899340010000                   mov      qword ptr [rbx + 0x140], rdx
0x44d96d6  48ba00bca06501000000             movabs   rdx, 0x165a0bc00
0x44d96e0  48899348010000                   mov      qword ptr [rbx + 0x148], rdx
0x44d96e7  0f10442408                       movups   xmm0, xmmword ptr [rsp + 8]
0x44d96ec  0f118350010000                   movups   xmmword ptr [rbx + 0x150], xmm0
0x44d96f3  488b542418                       mov      rdx, qword ptr [rsp + 0x18]
0x44d96f8  48899360010000                   mov      qword ptr [rbx + 0x160], rdx
0x44d96ff  c6836801000000                   mov      byte ptr [rbx + 0x168], 0
0x44d9706  488b9424c8000000                 mov      rdx, qword ptr [rsp + 0xc8]
0x44d970e  48899388000000                   mov      qword ptr [rbx + 0x88], rdx
0x44d9715  0f10842488000000                 movups   xmm0, xmmword ptr [rsp + 0x88]
0x44d971d  0f108c2498000000                 movups   xmm1, xmmword ptr [rsp + 0x98]
0x44d9725  0f109424a8000000                 movups   xmm2, xmmword ptr [rsp + 0xa8]
0x44d972d  0f109c24b8000000                 movups   xmm3, xmmword ptr [rsp + 0xb8]
0x44d9735  0f115b78                         movups   xmmword ptr [rbx + 0x78], xmm3
0x44d9739  0f115368                         movups   xmmword ptr [rbx + 0x68], xmm2
0x44d973d  0f114b58                         movups   xmmword ptr [rbx + 0x58], xmm1
0x44d9741  0f114348                         movups   xmmword ptr [rbx + 0x48], xmm0
0x44d9745  0f108424d0000000                 movups   xmm0, xmmword ptr [rsp + 0xd0]
0x44d974d  0f118390000000                   movups   xmmword ptr [rbx + 0x90], xmm0
0x44d9754  0f108424e0000000                 movups   xmm0, xmmword ptr [rsp + 0xe0]
0x44d975c  0f108c24f0000000                 movups   xmm1, xmmword ptr [rsp + 0xf0]
0x44d9764  0f10942400010000                 movups   xmm2, xmmword ptr [rsp + 0x100]
0x44d976c  0f1183a0000000                   movups   xmmword ptr [rbx + 0xa0], xmm0
0x44d9773  0f118bb0000000                   movups   xmmword ptr [rbx + 0xb0], xmm1
0x44d977a  0f1193c0000000                   movups   xmmword ptr [rbx + 0xc0], xmm2
0x44d9781  488b942410010000                 mov      rdx, qword ptr [rsp + 0x110]
0x44d9789  488993d0000000                   mov      qword ptr [rbx + 0xd0], rdx
0x44d9790  48c783d800000000000000           mov      qword ptr [rbx + 0xd8], 0
0x44d979b  48c783e000000008000000           mov      qword ptr [rbx + 0xe0], 8
0x44d97a6  48c783e800000000000000           mov      qword ptr [rbx + 0xe8], 0
0x44d97b1  0f11a3f0000000                   movups   xmmword ptr [rbx + 0xf0], xmm4
0x44d97b8  0f11ab00010000                   movups   xmmword ptr [rbx + 0x100], xmm5
0x44d97bf  48898b10010000                   mov      qword ptr [rbx + 0x110], rcx
0x44d97c6  48898318010000                   mov      qword ptr [rbx + 0x118], rax
0x44d97cd  4889d8                           mov      rax, rbx
0x44d97d0  4881c418010000                   add      rsp, 0x118
0x44d97d7  5b                               pop      rbx
0x44d97d8  415e                             pop      r14
0x44d97da  415f                             pop      r15
0x44d97dc  5d                               pop      rbp
0x44d97dd  c3                               ret
0x44d97de  4c89f7                           mov      rdi, r14
0x44d97e1  31f6                             xor      esi, esi
0x44d97e3  e81878a3ff                       call     0x3f11000
0x44d97e8  64410fb65710                     movzx    edx, byte ptr fs:[r15 + 0x10]
0x44d97ee  e96bfdffff                       jmp      0x44d955e
0x44d97f3  4c89f7                           mov      rdi, r14
0x44d97f6  31f6                             xor      esi, esi
0x44d97f8  e80378a3ff                       call     0x3f11000
0x44d97fd  64498b0f                         mov      rcx, qword ptr fs:[r15]
0x44d9801  64498b4708                       mov      rax, qword ptr fs:[r15 + 8]
0x44d9806  64410fb66f10                     movzx    ebp, byte ptr fs:[r15 + 0x10]
0x44d980c  0f10258deffa01                   movups   xmm4, xmmword ptr [rip + 0x1faef8d]
0x44d9813  0f102d96effa01                   movups   xmm5, xmmword ptr [rip + 0x1faef96]
0x44d981a  e9aafdffff                       jmp      0x44d95c9
0x44d981f  4c89f7                           mov      rdi, r14
0x44d9822  31f6                             xor      esi, esi
0x44d9824  e8d777a3ff                       call     0x3f11000
0x44d9829  64498b17                         mov      rdx, qword ptr fs:[r15]
0x44d982d  64498b4708                       mov      rax, qword ptr fs:[r15 + 8]
0x44d9832  64410fb67710                     movzx    esi, byte ptr fs:[r15 + 0x10]
0x44d9838  0f102561effa01                   movups   xmm4, xmmword ptr [rip + 0x1faef61]
0x44d983f  0f102d6aeffa01                   movups   xmm5, xmmword ptr [rip + 0x1faef6a]
0x44d9846  e9d6fdffff                       jmp      0x44d9621
0x44d984b  4c89f7                           mov      rdi, r14
0x44d984e  31f6                             xor      esi, esi
0x44d9850  e8ab77a3ff                       call     0x3f11000
0x44d9855  64498b0f                         mov      rcx, qword ptr fs:[r15]
0x44d9859  64498b4708                       mov      rax, qword ptr fs:[r15 + 8]
0x44d985e  0f10253beffa01                   movups   xmm4, xmmword ptr [rip + 0x1faef3b]
0x44d9865  0f102d44effa01                   movups   xmm5, xmmword ptr [rip + 0x1faef44]
0x44d986c  e905feffff                       jmp      0x44d9676
0x44d9871  4889c3                           mov      rbx, rax
0x44d9874  488dbc24d0000000                 lea      rdi, [rsp + 0xd0]
0x44d987c  e8bf530000                       call     0x44dec40
0x44d9881  eb03                             jmp      0x44d9886
0x44d9883  4889c3                           mov      rbx, rax
0x44d9886  488dbc2488000000                 lea      rdi, [rsp + 0x88]
0x44d988e  e8ad530000                       call     0x44dec40
0x44d9893  eb03                             jmp      0x44d9898
0x44d9895  4889c3                           mov      rbx, rax
0x44d9898  488d7c2408                       lea      rdi, [rsp + 8]
0x44d989d  e80e4845ff                       call     0x392e0b0
0x44d98a2  488d7c2440                       lea      rdi, [rsp + 0x40]
0x44d98a7  e894530000                       call     0x44dec40
0x44d98ac  eb03                             jmp      0x44d98b1
0x44d98ae  4889c3                           mov      rbx, rax
0x44d98b1  488d7c2420                       lea      rdi, [rsp + 0x20]
0x44d98b6  e8253e0000                       call     0x44dd6e0
0x44d98bb  4889df                           mov      rdi, rbx
0x44d98be  e88d71f101                       call     0x63f0a50
0x44d98c3  ff15f75b0002                     call     qword ptr [rip + 0x2005bf7]

# 0x3f11000..0x3f11053
0x3f11000  4889f8                           mov      rax, rdi
0x3f11003  807f1000                         cmp      byte ptr [rdi + 0x10], 0
0x3f11007  7549                             jne      0x3f11052
0x3f11009  4885f6                           test     rsi, rsi
0x3f1100c  7410                             je       0x3f1101e
0x3f1100e  0f104608                         movups   xmm0, xmmword ptr [rsi + 8]
0x3f11012  f60601                           test     byte ptr [rsi], 1
0x3f11015  48c70600000000                   mov      qword ptr [rsi], 0
0x3f1101c  752d                             jne      0x3f1104b
0x3f1101e  53                               push     rbx
0x3f1101f  4883ec10                         sub      rsp, 0x10
0x3f11023  0f57c0                           xorps    xmm0, xmm0
0x3f11026  0f290424                         movaps   xmmword ptr [rsp], xmm0
0x3f1102a  4889e7                           mov      rdi, rsp
0x3f1102d  be10000000                       mov      esi, 0x10
0x3f11032  ba01000000                       mov      edx, 1
0x3f11037  4889c3                           mov      rbx, rax
0x3f1103a  e871edd801                       call     0x5c9fdb0
0x3f1103f  4889d8                           mov      rax, rbx
0x3f11042  0f280424                         movaps   xmm0, xmmword ptr [rsp]
0x3f11046  4883c410                         add      rsp, 0x10
0x3f1104a  5b                               pop      rbx
0x3f1104b  0f1100                           movups   xmmword ptr [rax], xmm0
0x3f1104e  c6401001                         mov      byte ptr [rax + 0x10], 1
0x3f11052  c3                               ret

# 0x44dec40..0x44decf4
0x44dec40  4156                             push     r14
0x44dec42  53                               push     rbx
0x44dec43  50                               push     rax
0x44dec44  4889fb                           mov      rbx, rdi
0x44dec47  488b7720                         mov      rsi, qword ptr [rdi + 0x20]
0x44dec4b  4885f6                           test     rsi, rsi
0x44dec4e  743a                             je       0x44dec8a
0x44dec50  4883feff                         cmp      rsi, -1
0x44dec54  745f                             je       0x44decb5
0x44dec56  4883feee                         cmp      rsi, -0x12
0x44dec5a  7762                             ja       0x44decbe
0x44dec5c  488d04f517000000                 lea      rax, [rsi*8 + 0x17]
0x44dec64  4883e0f0                         and      rax, 0xfffffffffffffff0
0x44dec68  4801c6                           add      rsi, rax
0x44dec6b  4883c611                         add      rsi, 0x11
0x44dec6f  7419                             je       0x44dec8a
0x44dec71  488b7b18                         mov      rdi, qword ptr [rbx + 0x18]
0x44dec75  4829c7                           sub      rdi, rax
0x44dec78  31d2                             xor      edx, edx
0x44dec7a  4883fe10                         cmp      rsi, 0x10
0x44dec7e  0f92c2                           setb     dl
0x44dec81  c1e202                           shl      edx, 2
0x44dec84  ff1516080002                     call     qword ptr [rip + 0x2000816]
0x44dec8a  488b03                           mov      rax, qword ptr [rbx]
0x44dec8d  4885c0                           test     rax, rax
0x44dec90  741b                             je       0x44decad
0x44dec92  488b7b08                         mov      rdi, qword ptr [rbx + 8]
0x44dec96  48c1e003                         shl      rax, 3
0x44dec9a  488d3440                         lea      rsi, [rax + rax*2]
0x44dec9e  31d2                             xor      edx, edx
0x44deca0  4883c408                         add      rsp, 8
0x44deca4  5b                               pop      rbx
0x44deca5  415e                             pop      r14
0x44deca7  ff25f3070002                     jmp      qword ptr [rip + 0x20007f3]
0x44decad  4883c408                         add      rsp, 8
0x44decb1  5b                               pop      rbx
0x44decb2  415e                             pop      r14
0x44decb4  c3                               ret
0x44decb5  488d3d64bbf901                   lea      rdi, [rip + 0x1f9bb64]
0x44decbc  eb07                             jmp      0x44decc5
0x44decbe  488d3d4bbcf901                   lea      rdi, [rip + 0x1f9bc4b]
0x44decc5  ff1555080002                     call     qword ptr [rip + 0x2000855]
0x44deccb  0f0b                             ud2
0x44deccd  4989c6                           mov      r14, rax
0x44decd0  488b03                           mov      rax, qword ptr [rbx]
0x44decd3  4885c0                           test     rax, rax
0x44decd6  7414                             je       0x44decec
0x44decd8  488b7b08                         mov      rdi, qword ptr [rbx + 8]
0x44decdc  48c1e003                         shl      rax, 3
0x44dece0  488d3440                         lea      rsi, [rax + rax*2]
0x44dece4  31d2                             xor      edx, edx
0x44dece6  ff15b4070002                     call     qword ptr [rip + 0x20007b4]
0x44decec  4c89f7                           mov      rdi, r14
0x44decef  e85c1df101                       call     0x63f0a50

# 0x392e0b0..0x392e13b
0x392e0b0  4156                             push     r14
0x392e0b2  53                               push     rbx
0x392e0b3  4883ec68                         sub      rsp, 0x68
0x392e0b7  488b0f                           mov      rcx, qword ptr [rdi]
0x392e0ba  4885c9                           test     rcx, rcx
0x392e0bd  7435                             je       0x392e0f4
0x392e0bf  488b5708                         mov      rdx, qword ptr [rdi + 8]
0x392e0c3  488b4710                         mov      rax, qword ptr [rdi + 0x10]
0x392e0c7  48c744241000000000               mov      qword ptr [rsp + 0x10], 0
0x392e0d0  48894c2418                       mov      qword ptr [rsp + 0x18], rcx
0x392e0d5  4889542420                       mov      qword ptr [rsp + 0x20], rdx
0x392e0da  48c744243000000000               mov      qword ptr [rsp + 0x30], 0
0x392e0e3  48894c2438                       mov      qword ptr [rsp + 0x38], rcx
0x392e0e8  4889542440                       mov      qword ptr [rsp + 0x40], rdx
0x392e0ed  b901000000                       mov      ecx, 1
0x392e0f2  eb04                             jmp      0x392e0f8
0x392e0f4  31c9                             xor      ecx, ecx
0x392e0f6  31c0                             xor      eax, eax
0x392e0f8  48894c2408                       mov      qword ptr [rsp + 8], rcx
0x392e0fd  48894c2428                       mov      qword ptr [rsp + 0x28], rcx
0x392e102  4889442448                       mov      qword ptr [rsp + 0x48], rax
0x392e107  488d5c2450                       lea      rbx, [rsp + 0x50]
0x392e10c  4c8d742408                       lea      r14, [rsp + 8]
0x392e111  6666666666662e0f1f840000000000   nop      word ptr cs:[rax + rax]
0x392e120  4889df                           mov      rdi, rbx
0x392e123  4c89f6                           mov      rsi, r14
0x392e126  e805f2fdff                       call     0x390d330
0x392e12b  48837c245000                     cmp      qword ptr [rsp + 0x50], 0
0x392e131  75ed                             jne      0x392e120
0x392e133  4883c468                         add      rsp, 0x68
0x392e137  5b                               pop      rbx
0x392e138  415e                             pop      r14
0x392e13a  c3                               ret

# 0x44dd6e0..0x44dd8d8
0x44dd6e0  55                               push     rbp
0x44dd6e1  4157                             push     r15
0x44dd6e3  4156                             push     r14
0x44dd6e5  4155                             push     r13
0x44dd6e7  4154                             push     r12
0x44dd6e9  53                               push     rbx
0x44dd6ea  4883ec78                         sub      rsp, 0x78
0x44dd6ee  4889fb                           mov      rbx, rdi
0x44dd6f1  4c8b37                           mov      r14, qword ptr [rdi]
0x44dd6f4  4c89f0                           mov      rax, r14
0x44dd6f7  48f7d8                           neg      rax
0x44dd6fa  7145                             jno      0x44dd741
0x44dd6fc  488b4b08                         mov      rcx, qword ptr [rbx + 8]
0x44dd700  4885c9                           test     rcx, rcx
0x44dd703  0f84f1000000                     je       0x44dd7fa
0x44dd709  488b5310                         mov      rdx, qword ptr [rbx + 0x10]
0x44dd70d  488b4318                         mov      rax, qword ptr [rbx + 0x18]
0x44dd711  48c744243800000000               mov      qword ptr [rsp + 0x38], 0
0x44dd71a  48894c2440                       mov      qword ptr [rsp + 0x40], rcx
0x44dd71f  4889542448                       mov      qword ptr [rsp + 0x48], rdx
0x44dd724  48c744245800000000               mov      qword ptr [rsp + 0x58], 0
0x44dd72d  48894c2460                       mov      qword ptr [rsp + 0x60], rcx
0x44dd732  4889542468                       mov      qword ptr [rsp + 0x68], rdx
0x44dd737  b901000000                       mov      ecx, 1
0x44dd73c  e9bd000000                       jmp      0x44dd7fe
0x44dd741  4c8b6318                         mov      r12, qword ptr [rbx + 0x18]
0x44dd745  4d85e4                           test     r12, r12
0x44dd748  0f8482000000                     je       0x44dd7d0
0x44dd74e  4c8b7b08                         mov      r15, qword ptr [rbx + 8]
0x44dd752  488b4310                         mov      rax, qword ptr [rbx + 0x10]
0x44dd756  31d2                             xor      edx, edx
0x44dd758  4c39f0                           cmp      rax, r14
0x44dd75b  4c89f1                           mov      rcx, r14
0x44dd75e  480f42ca                         cmovb    rcx, rdx
0x44dd762  4889c6                           mov      rsi, rax
0x44dd765  4829ce                           sub      rsi, rcx
0x44dd768  4c89f7                           mov      rdi, r14
0x44dd76b  4829f7                           sub      rdi, rsi
0x44dd76e  4a8d2c26                         lea      rbp, [rsi + r12]
0x44dd772  4c89642410                       mov      qword ptr [rsp + 0x10], r12
0x44dd777  48897c2408                       mov      qword ptr [rsp + 8], rdi
0x44dd77c  4929fc                           sub      r12, rdi
0x44dd77f  4c0f42e2                         cmovb    r12, rdx
0x44dd783  490f47ee                         cmova    rbp, r14
0x44dd787  4829f5                           sub      rbp, rsi
0x44dd78a  0f85fe000000                     jne      0x44dd88e
0x44dd790  488b442408                       mov      rax, qword ptr [rsp + 8]
0x44dd795  483b442410                       cmp      rax, qword ptr [rsp + 0x10]
0x44dd79a  7334                             jae      0x44dd7d0
0x44dd79c  4983c710                         add      r15, 0x10
0x44dd7a0  4c8b2df91c0002                   mov      r13, qword ptr [rip + 0x2001cf9]
0x44dd7a7  eb10                             jmp      0x44dd7b9
0x44dd7a9  0f1f8000000000                   nop      dword ptr [rax]
0x44dd7b0  4983c720                         add      r15, 0x20
0x44dd7b4  49ffcc                           dec      r12
0x44dd7b7  7417                             je       0x44dd7d0
0x44dd7b9  498b77f8                         mov      rsi, qword ptr [r15 - 8]
0x44dd7bd  4885f6                           test     rsi, rsi
0x44dd7c0  74ee                             je       0x44dd7b0
0x44dd7c2  498b3f                           mov      rdi, qword ptr [r15]
0x44dd7c5  48c1e603                         shl      rsi, 3
0x44dd7c9  31d2                             xor      edx, edx
0x44dd7cb  41ffd5                           call     r13
0x44dd7ce  ebe0                             jmp      0x44dd7b0
0x44dd7d0  4d85f6                           test     r14, r14
0x44dd7d3  0f84a6000000                     je       0x44dd87f
0x44dd7d9  488b7b08                         mov      rdi, qword ptr [rbx + 8]
0x44dd7dd  49c1e605                         shl      r14, 5
0x44dd7e1  4c89f6                           mov      rsi, r14
0x44dd7e4  31d2                             xor      edx, edx
0x44dd7e6  4883c478                         add      rsp, 0x78
0x44dd7ea  5b                               pop      rbx
0x44dd7eb  415c                             pop      r12
0x44dd7ed  415d                             pop      r13
0x44dd7ef  415e                             pop      r14
0x44dd7f1  415f                             pop      r15
0x44dd7f3  5d                               pop      rbp
0x44dd7f4  ff25a61c0002                     jmp      qword ptr [rip + 0x2001ca6]
0x44dd7fa  31c9                             xor      ecx, ecx
0x44dd7fc  31c0                             xor      eax, eax
0x44dd7fe  48894c2430                       mov      qword ptr [rsp + 0x30], rcx
0x44dd803  48894c2450                       mov      qword ptr [rsp + 0x50], rcx
0x44dd808  4889442470                       mov      qword ptr [rsp + 0x70], rax
0x44dd80d  488d7c2418                       lea      rdi, [rsp + 0x18]
0x44dd812  488d742430                       lea      rsi, [rsp + 0x30]
0x44dd817  e8248242ff                       call     0x3905a40
0x44dd81c  488b442418                       mov      rax, qword ptr [rsp + 0x18]
0x44dd821  4885c0                           test     rax, rax
0x44dd824  7459                             je       0x44dd87f
0x44dd826  488d5c2418                       lea      rbx, [rsp + 0x18]
0x44dd82b  4c8d742430                       lea      r14, [rsp + 0x30]
0x44dd830  4c8b3d691c0002                   mov      r15, qword ptr [rip + 0x2001c69]
0x44dd837  eb1c                             jmp      0x44dd855
0x44dd839  0f1f8000000000                   nop      dword ptr [rax]
0x44dd840  4889df                           mov      rdi, rbx
0x44dd843  4c89f6                           mov      rsi, r14
0x44dd846  e8f58142ff                       call     0x3905a40
0x44dd84b  488b442418                       mov      rax, qword ptr [rsp + 0x18]
0x44dd850  4885c0                           test     rax, rax
0x44dd853  742a                             je       0x44dd87f
0x44dd855  488b4c2428                       mov      rcx, qword ptr [rsp + 0x28]
0x44dd85a  488d0c49                         lea      rcx, [rcx + rcx*2]
0x44dd85e  488b74c860                       mov      rsi, qword ptr [rax + rcx*8 + 0x60]
0x44dd863  4885f6                           test     rsi, rsi
0x44dd866  74d8                             je       0x44dd840
0x44dd868  488d04c8                         lea      rax, [rax + rcx*8]
0x44dd86c  4883c060                         add      rax, 0x60
0x44dd870  488b7808                         mov      rdi, qword ptr [rax + 8]
0x44dd874  48c1e603                         shl      rsi, 3
0x44dd878  31d2                             xor      edx, edx
0x44dd87a  41ffd7                           call     r15
0x44dd87d  ebc1                             jmp      0x44dd840
0x44dd87f  4883c478                         add      rsp, 0x78
0x44dd883  5b                               pop      rbx
0x44dd884  415c                             pop      r12
0x44dd886  415d                             pop      r13
0x44dd888  415e                             pop      r14
0x44dd88a  415f                             pop      r15
0x44dd88c  5d                               pop      rbp
0x44dd88d  c3                               ret
0x44dd88e  48c1e005                         shl      rax, 5
0x44dd892  48c1e105                         shl      rcx, 5
0x44dd896  4829c8                           sub      rax, rcx
0x44dd899  4d8d2c07                         lea      r13, [r15 + rax]
0x44dd89d  4983c510                         add      r13, 0x10
0x44dd8a1  eb1a                             jmp      0x44dd8bd
0x44dd8a3  666666662e0f1f840000000000       nop      word ptr cs:[rax + rax]
0x44dd8b0  4983c520                         add      r13, 0x20
0x44dd8b4  48ffcd                           dec      rbp
0x44dd8b7  0f84d3feffff                     je       0x44dd790
0x44dd8bd  498b75f8                         mov      rsi, qword ptr [r13 - 8]
0x44dd8c1  4885f6                           test     rsi, rsi
0x44dd8c4  74ea                             je       0x44dd8b0
0x44dd8c6  498b7d00                         mov      rdi, qword ptr [r13]
0x44dd8ca  48c1e603                         shl      rsi, 3
0x44dd8ce  31d2                             xor      edx, edx
0x44dd8d0  ff15ca1b0002                     call     qword ptr [rip + 0x2001bca]
0x44dd8d6  ebd8                             jmp      0x44dd8b0
