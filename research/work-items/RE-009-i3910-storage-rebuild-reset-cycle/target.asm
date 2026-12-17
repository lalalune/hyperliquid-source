6129f60 f30f1efa endbr64
6129f64 53 push rbx
6129f65 488b4708 mov rax, qword ptr [rdi + 8]
6129f69 4889fb mov rbx, rdi
6129f6c 48c7471000000000 mov qword ptr [rdi + 0x10], 0
6129f74 c60000 mov byte ptr [rax], 0
6129f77 488b5730 mov rdx, qword ptr [rdi + 0x30]
6129f7b 488b4728 mov rax, qword ptr [rdi + 0x28]
6129f7f 4889d1 mov rcx, rdx
6129f82 4829c1 sub rcx, rax
6129f85 7469 je 0x6129ff0
6129f87 4883f904 cmp rcx, 4
6129f8b 7553 jne 0x6129fe0
6129f8d 488b4350 mov rax, qword ptr [rbx + 0x50]
6129f91 48c7434008000000 mov qword ptr [rbx + 0x40], 8
6129f99 c7434800000000 mov dword ptr [rbx + 0x48], 0
6129fa0 c6434c00 mov byte ptr [rbx + 0x4c], 0
6129fa4 48c7435800000000 mov qword ptr [rbx + 0x58], 0
6129fac c60000 mov byte ptr [rax], 0
6129faf 80bb8000000000 cmp byte ptr [rbx + 0x80], 0
6129fb6 7420 je 0x6129fd8
6129fb8 f20f104b70 movsd xmm1, qword ptr [rbx + 0x70]
6129fbd 660fefc0 pxor xmm0, xmm0
6129fc1 660f2fc8 comisd xmm1, xmm0
6129fc5 7611 jbe 0x6129fd8
6129fc7 488d7b70 lea rdi, [rbx + 0x70]
6129fcb 5b pop rbx
6129fcc e93f2e0000 jmp 0x612ce10
6129fd1 0f1f8000000000 nop dword ptr [rax]
6129fd8 5b pop rbx
6129fd9 c3 ret
6129fda 660f1f440000 nop word ptr [rax + rax]
6129fe0 4883c004 add rax, 4
6129fe4 4839c2 cmp rdx, rax
6129fe7 74a4 je 0x6129f8d
6129fe9 48894730 mov qword ptr [rdi + 0x30], rax
6129fed eb9e jmp 0x6129f8d
6129fef 90 nop
6129ff0 488d7f28 lea rdi, [rdi + 0x28]
6129ff4 be01000000 mov esi, 1
6129ff9 e892fdffff call 0x6129d90
6129ffe eb8d jmp 0x6129f8d
612a000 f30f1efa endbr64
612a004 53 push rbx
612a005 4889fb mov rbx, rdi
612a008 488d7f08 lea rdi, [rdi + 8]
612a00c e8bf712c00 call 0x63f11d0
612a011 4889df mov rdi, rbx
612a014 5b pop rbx
612a015 e946ffffff jmp 0x6129f60
612ce10 f30f1efa endbr64
612ce14 48c7470800000000 mov qword ptr [rdi + 8], 0
612ce1c 488b4718 mov rax, qword ptr [rdi + 0x18]
612ce20 c6471001 mov byte ptr [rdi + 0x10], 1
612ce24 483b4720 cmp rax, qword ptr [rdi + 0x20]
612ce28 7404 je 0x612ce2e
612ce2a 48894720 mov qword ptr [rdi + 0x20], rax
612ce2e c3 ret
