0: 4157 push r15
2: 4156 push r14
4: 4154 push r12
6: 53 push rbx
7: 50 push rax
8: 488b4f20 mov rcx, qword ptr [rdi + 0x20]
c: 4883791000 cmp qword ptr [rcx + 0x10], 0
11: 0f84b1000000 je 0xc8
17: 488b5940 mov rbx, qword ptr [rcx + 0x40]
1b: 8b8180000000 mov eax, dword ptr [rcx + 0x80]
21: 4189c0 mov r8d, eax
24: 3c01 cmp al, 1
26: 83d000 adc eax, 0
29: 4584c0 test r8b, r8b
2c: 7468 je 0x96
2e: f20f104170 movsd xmm0, qword ptr [rcx + 0x70]
33: 660f57c9 xorpd xmm1, xmm1
37: 660f2ec1 ucomisd xmm0, xmm1
3b: 7659 jbe 0x96
3d: f20f104178 movsd xmm0, qword ptr [rcx + 0x78]
42: f20f100d00000000 movsd xmm1, qword ptr [rip]
4a: 660f28d0 movapd xmm2, xmm0
4e: f20f5fd1 maxsd xmm2, xmm1
52: f20f5d1500000000 minsd xmm2, qword ptr [rip]
5a: f2440f2cc2 cvttsd2si r8d, xmm2
5f: 4531c9 xor r9d, r9d
62: 660f2ec0 ucomisd xmm0, xmm0
66: 450f4bc8 cmovnp r9d, r8d
6a: 4181e1feff0000 and r9d, 0xfffe
71: 4183c103 add r9d, 3
75: f20f101500000000 movsd xmm2, qword ptr [rip]
7d: 660f2ed0 ucomisd xmm2, xmm0
81: 41b803000000 mov r8d, 3
87: 4d0f46c8 cmovbe r9, r8
8b: 660f2ec1 ucomisd xmm0, xmm1
8f: 4d0f42c8 cmovb r9, r8
93: 4c01cb add rbx, r9
96: 4c8b7708 mov r14, qword ptr [rdi + 8]
9a: 4c39f3 cmp rbx, r14
9d: 732b jae 0xca
9f: 4c8b7f10 mov r15, qword ptr [rdi + 0x10]
a3: 4d85ff test r15, r15
a6: 7420 je 0xc8
a8: 4989fc mov r12, rdi
ab: 4889cf mov rdi, rcx
ae: ff1500000000 call qword ptr [rip]
b4: 41807c241800 cmp byte ptr [r12 + 0x18], 0
ba: 741a je 0xd6
bc: 4883c005 add rax, 5
c0: 4c39f0 cmp rax, r14
c3: 0f97c0 seta al
c6: eb02 jmp 0xca
c8: 31c0 xor eax, eax
ca: 4883c408 add rsp, 8
ce: 5b pop rbx
cf: 415c pop r12
d1: 415e pop r14
d3: 415f pop r15
d5: c3 ret
d6: 4c39f0 cmp rax, r14
d9: 0f97c1 seta cl
dc: 4c39fb cmp rbx, r15
df: 0f97c0 seta al
e2: 20c8 and al, cl
e4: ebe4 jmp 0xca
