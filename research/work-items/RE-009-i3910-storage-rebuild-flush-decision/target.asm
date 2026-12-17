613ba90: f30f1efa endbr64
613ba94: 55 push rbp
613ba95: 53 push rbx
613ba96: 4889fb mov rbx, rdi
613ba99: 4883ec08 sub rsp, 8
613ba9d: 488b7f20 mov rdi, qword ptr [rdi + 0x20]
613baa1: 48837f1000 cmp qword ptr [rdi + 0x10], 0
613baa6: 7478 je 0x613bb20
613baa8: 0fb68780000000 movzx eax, byte ptr [rdi + 0x80]
613baaf: 488b6f40 mov rbp, qword ptr [rdi + 0x40]
613bab3: 84c0 test al, al
613bab5: 7519 jne 0x613bad0
613bab7: b801000000 mov eax, 1
613babc: 483b6b08 cmp rbp, qword ptr [rbx + 8]
613bac0: 7233 jb 0x613baf5
613bac2: 4883c408 add rsp, 8
613bac6: 5b pop rbx
613bac7: 5d pop rbp
613bac8: c3 ret
613bac9: 0f1f8000000000 nop dword ptr [rax]
613bad0: f20f104f70 movsd xmm1, qword ptr [rdi + 0x70]
613bad5: 660fefc0 pxor xmm0, xmm0
613bad9: 660f2fc8 comisd xmm1, xmm0
613badd: 7610 jbe 0x613baef
613badf: f20f2c4f78 cvttsd2si ecx, qword ptr [rdi + 0x78]
613bae4: 83c901 or ecx, 1
613bae7: 0fb7c9 movzx ecx, cx
613baea: 488d6c0d02 lea rbp, [rbp + rcx + 2]
613baef: 483b6b08 cmp rbp, qword ptr [rbx + 8]
613baf3: 73cd jae 0x613bac2
613baf5: 48837b1000 cmp qword ptr [rbx + 0x10], 0
613bafa: 7424 je 0x613bb20
613bafc: e80fe0feff call 0x6129b10
613bb01: 807b1800 cmp byte ptr [rbx + 0x18], 0
613bb05: 7529 jne 0x613bb30
613bb07: 48394308 cmp qword ptr [rbx + 8], rax
613bb0b: 7313 jae 0x613bb20
613bb0d: 48396b10 cmp qword ptr [rbx + 0x10], rbp
613bb11: 0f92c0 setb al
613bb14: ebac jmp 0x613bac2
613bb16: 662e0f1f840000000000 nop word ptr cs:[rax + rax]
613bb20: 4883c408 add rsp, 8
613bb24: 31c0 xor eax, eax
613bb26: 5b pop rbx
613bb27: 5d pop rbp
613bb28: c3 ret
613bb29: 0f1f8000000000 nop dword ptr [rax]
613bb30: 4883c005 add rax, 5
613bb34: 48394308 cmp qword ptr [rbx + 8], rax
613bb38: 0f92c0 setb al
613bb3b: eb85 jmp 0x613bac2
