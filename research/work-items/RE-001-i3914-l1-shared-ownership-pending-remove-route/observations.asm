035bcbf0 53                             push rbx
035bcbf1 4881ec90000000                 sub rsp, 0x90
035bcbf8 4889fb                         mov rbx, rdi
035bcbfb 488b06                         mov rax, qword ptr [rsi]
035bcbfe 488b7e08                       mov rdi, qword ptr [rsi + 8]
035bcc02 488b4e10                       mov rcx, qword ptr [rsi + 0x10]
035bcc06 4885ff                         test rdi, rdi
035bcc09 0f84d3010000                   je 0x35bcde2
035bcc0f 488b8cc870010000               mov rcx, qword ptr [rax + rcx*8 + 0x170]
035bcc17 4889f8                         mov rax, rdi
035bcc1a 48ffc8                         dec rax
035bcc1d 0f84cb000000                   je 0x35bccee
035bcc23 4883c7fe                       add rdi, -2
035bcc27 4889c6                         mov rsi, rax
035bcc2a 4883e607                       and rsi, 7
035bcc2e 742b                           je 0x35bcc5b
035bcc30 4531c0                         xor r8d, r8d
035bcc33 666666662e0f1f840000000000     nop word ptr cs:[rax + rax]
035bcc40 440fb7896a010000               movzx r9d, word ptr [rcx + 0x16a]
035bcc48 4a8b8cc970010000               mov rcx, qword ptr [rcx + r9*8 + 0x170]
035bcc50 49ffc0                         inc r8
035bcc53 4c39c6                         cmp rsi, r8
035bcc56 75e8                           jne 0x35bcc40
035bcc58 4c29c0                         sub rax, r8
035bcc5b 4883ff07                       cmp rdi, 7
035bcc5f 0f8289000000                   jb 0x35bccee
035bcc65 66662e0f1f840000000000         nop word ptr cs:[rax + rax]
035bcc70 0fb7b16a010000                 movzx esi, word ptr [rcx + 0x16a]
035bcc77 488b8cf170010000               mov rcx, qword ptr [rcx + rsi*8 + 0x170]
035bcc7f 0fb7b16a010000                 movzx esi, word ptr [rcx + 0x16a]
035bcc86 488b8cf170010000               mov rcx, qword ptr [rcx + rsi*8 + 0x170]
035bcc8e 0fb7b16a010000                 movzx esi, word ptr [rcx + 0x16a]
035bcc95 488b8cf170010000               mov rcx, qword ptr [rcx + rsi*8 + 0x170]
035bcc9d 0fb7b16a010000                 movzx esi, word ptr [rcx + 0x16a]
035bcca4 488b8cf170010000               mov rcx, qword ptr [rcx + rsi*8 + 0x170]
035bccac 0fb7b16a010000                 movzx esi, word ptr [rcx + 0x16a]
035bccb3 488b8cf170010000               mov rcx, qword ptr [rcx + rsi*8 + 0x170]
035bccbb 0fb7b16a010000                 movzx esi, word ptr [rcx + 0x16a]
035bccc2 488b8cf170010000               mov rcx, qword ptr [rcx + rsi*8 + 0x170]
035bccca 0fb7b16a010000                 movzx esi, word ptr [rcx + 0x16a]
035bccd1 488b8cf170010000               mov rcx, qword ptr [rcx + rsi*8 + 0x170]
035bccd9 0fb7b16a010000                 movzx esi, word ptr [rcx + 0x16a]
035bcce0 488b8cf170010000               mov rcx, qword ptr [rcx + rsi*8 + 0x170]
035bcce8 4883c0f8                       add rax, -8
035bccec 7582                           jne 0x35bcc70
035bccee 0fb7816a010000                 movzx eax, word ptr [rcx + 0x16a]
035bccf5 48ffc8                         dec rax
035bccf8 48894c2458                     mov qword ptr [rsp + 0x58], rcx
035bccfd 48c744246000000000             mov qword ptr [rsp + 0x60], 0
035bcd06 4889442468                     mov qword ptr [rsp + 0x68], rax
035bcd0b 4889e7                         mov rdi, rsp
035bcd0e 488d742458                     lea rsi, [rsp + 0x58]
035bcd13 e818e0feff                     call 0x35aad30
035bcd18 0f100424                       movups xmm0, xmmword ptr [rsp]
035bcd1c 0f104c2410                     movups xmm1, xmmword ptr [rsp + 0x10]
035bcd21 0f298c2480000000               movaps xmmword ptr [rsp + 0x80], xmm1
035bcd29 0f29442470                     movaps xmmword ptr [rsp + 0x70], xmm0
035bcd2e 488b442420                     mov rax, qword ptr [rsp + 0x20]
035bcd33 488b4c2428                     mov rcx, qword ptr [rsp + 0x28]
035bcd38 488b542430                     mov rdx, qword ptr [rsp + 0x30]
035bcd3d 0fb7b06a010000                 movzx esi, word ptr [rax + 0x16a]
035bcd44 4839f2                         cmp rdx, rsi
035bcd47 7221                           jb 0x35bcd6a
035bcd49 0f1f8000000000                 nop dword ptr [rax]
035bcd50 0fb79068010000                 movzx edx, word ptr [rax + 0x168]
035bcd57 488b8060010000                 mov rax, qword ptr [rax + 0x160]
035bcd5e 48ffc1                         inc rcx
035bcd61 663b906a010000                 cmp dx, word ptr [rax + 0x16a]
035bcd68 73e6                           jae 0x35bcd50
035bcd6a 4889d6                         mov rsi, rdx
035bcd6d 48c1e605                       shl rsi, 5
035bcd71 0f100430                       movups xmm0, xmmword ptr [rax + rsi]
035bcd75 0f104c3010                     movups xmm1, xmmword ptr [rax + rsi + 0x10]
035bcd7a 0f294c2410                     movaps xmmword ptr [rsp + 0x10], xmm1
035bcd7f 0f290424                       movaps xmmword ptr [rsp], xmm0
035bcd83 0f28442470                     movaps xmm0, xmmword ptr [rsp + 0x70]
035bcd88 0f288c2480000000               movaps xmm1, xmmword ptr [rsp + 0x80]
035bcd90 0f110430                       movups xmmword ptr [rax + rsi], xmm0
035bcd94 0f114c3010                     movups xmmword ptr [rax + rsi + 0x10], xmm1
035bcd99 4885c9                         test rcx, rcx
035bcd9c 7470                           je 0x35bce0e
035bcd9e 488d34d0                       lea rsi, [rax + rdx*8]
035bcda2 4881c678010000                 add rsi, 0x178
035bcda9 4889ca                         mov rdx, rcx
035bcdac 4883e207                       and rdx, 7
035bcdb0 7461                           je 0x35bce13
035bcdb2 4531c0                         xor r8d, r8d
035bcdb5 66662e0f1f840000000000         nop word ptr cs:[rax + rax]
035bcdc0 488b06                         mov rax, qword ptr [rsi]
035bcdc3 488db070010000                 lea rsi, [rax + 0x170]
035bcdca 49ffc0                         inc r8
035bcdcd 4c39c2                         cmp rdx, r8
035bcdd0 75ee                           jne 0x35bcdc0
035bcdd2 4889cf                         mov rdi, rcx
035bcdd5 4c29c7                         sub rdi, r8
035bcdd8 31d2                           xor edx, edx
035bcdda 4883f908                       cmp rcx, 8
035bcdde 7340                           jae 0x35bce20
035bcde0 eb7f                           jmp 0x35bce61
035bcde2 4889442440                     mov qword ptr [rsp + 0x40], rax
035bcde7 48c744244800000000             mov qword ptr [rsp + 0x48], 0
035bcdf0 48894c2450                     mov qword ptr [rsp + 0x50], rcx
035bcdf5 488d742440                     lea rsi, [rsp + 0x40]
035bcdfa 4889df                         mov rdi, rbx
035bcdfd e82edffeff                     call 0x35aad30
035bce02 4889d8                         mov rax, rbx
035bce05 4881c490000000                 add rsp, 0x90
035bce0c 5b                             pop rbx
035bce0d c3                             ret
035bce0e 48ffc2                         inc rdx
035bce11 eb4e                           jmp 0x35bce61
035bce13 4889cf                         mov rdi, rcx
035bce16 31d2                           xor edx, edx
035bce18 4883f908                       cmp rcx, 8
035bce1c 7243                           jb 0x35bce61
035bce1e 6690                           nop
035bce20 488b06                         mov rax, qword ptr [rsi]
035bce23 488b8070010000                 mov rax, qword ptr [rax + 0x170]
035bce2a 488b8070010000                 mov rax, qword ptr [rax + 0x170]
035bce31 488b8070010000                 mov rax, qword ptr [rax + 0x170]
035bce38 488b8070010000                 mov rax, qword ptr [rax + 0x170]
035bce3f 488b8070010000                 mov rax, qword ptr [rax + 0x170]
035bce46 488b8070010000                 mov rax, qword ptr [rax + 0x170]
035bce4d 488b8070010000                 mov rax, qword ptr [rax + 0x170]
035bce54 488db070010000                 lea rsi, [rax + 0x170]
035bce5b 4883c7f8                       add rdi, -8
035bce5f 75bf                           jne 0x35bce20
035bce61 0f280424                       movaps xmm0, xmmword ptr [rsp]
035bce65 0f284c2410                     movaps xmm1, xmmword ptr [rsp + 0x10]
035bce6a 0f114b10                       movups xmmword ptr [rbx + 0x10], xmm1
035bce6e 0f1103                         movups xmmword ptr [rbx], xmm0
035bce71 48894320                       mov qword ptr [rbx + 0x20], rax
035bce75 48c7432800000000               mov qword ptr [rbx + 0x28], 0
035bce7d 48895330                       mov qword ptr [rbx + 0x30], rdx
035bce81 4889d8                         mov rax, rbx
035bce84 4881c490000000                 add rsp, 0x90
035bce8b 5b                             pop rbx
035bce8c c3                             ret
