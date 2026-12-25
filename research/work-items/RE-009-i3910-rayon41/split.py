"""Partition the worker interval tree by concrete budget and migration conditions."""
from functools import lru_cache
from capture import (ENTRY, LAUNCH, BRIDGE, JOIN, COLD, CROSS, RUN_COLD, RUN_CROSS,
                   RUN_RIGHT, WORK, EMPTY, require, eq, literal, ref)


def startup(g):
    # The only writes to the new 1416-byte allocation are these 59 leading words.
    a=ENTRY
    g.match(a,0x17,"mov edi, 1",("call",0x5c842e0),"mov r14, rax","mov ebp, edx")
    eq([i.address-a for i in g.code(a) if i.address<a+0x475 and
        (i.mnemonic in ("ret","call") or i.mnemonic.startswith("j"))],[0x1c],"capture gate")
    g.match(0x5c842e0,0x9,"lea rsi, [rbp - 0x20]","call qword ptr [rip + 0x85cf55]",
            "cmp eax, -1","je 0x5c84341","mov rdx, qword ptr [rbp - 0x18]",
            "cmp rdx, 0x3b9aca00","jae 0x5c84310","mov rax, qword ptr [rbp - 0x20]",
            "add rsp, 0x18","pop rbx","pop rbp","ret")
    g.match(LAUNCH,0x65b,"mov al, 1","xor ecx, ecx","cmp rcx, qword ptr [rsi]",
            "jo 0x2b807e4","mov al, 3","cmp qword ptr [rsi + 0x10], 0x3b",
            "jne 0x2b807e4","mov rax, qword ptr [rsi + 8]")
    g.match(LAUNCH,0x119d,"mov byte ptr [rsp + 6], 0","mov qword ptr [rsp + 0x7a0], 1",
            "mov qword ptr [rsp + 0x3d0], 0x3b")
    pc=g.match(a,0x475,"mov edi, 0x588",("call",0x6355830),"test rax, rax",
               "je 0x269ab07","movabs r12, 0x8000000000000001")
    for j in range(59):
        p="rax" if not j else f"rax + {24*j:#x}"
        pc=g.match(a,pc,f"mov qword ptr [{p}], r12")
    eq(pc,0x61d,"last slot")
    g.match(a,pc,"mov qword ptr [rsp + 0x18], 0x3b","mov qword ptr [rsp + 0x20], rax",
            "mov qword ptr [rsp + 0x28], 0x3b","mov r13b, 1","lea rdi, [rsp + 0x128]",
            "lea rsi, [rsp + 0x18]",("call",LAUNCH),"cmp al, 4","jne 0x269a85f",
            "mov rax, qword ptr [rsp + 0x28]","mov qword ptr [rsp + 0xe0], rax",
            "movupd xmm0, xmmword ptr [rsp + 0x18]","movapd xmmword ptr [rsp + 0xd0], xmm0",
            "xor r13d, r13d","lea rdi, [rsp + 0x30]","lea rsi, [rsp + 0xd0]",("call",0x141a250))
    g.match(LAUNCH,0x11ba,"xor edi, edi",("call",0x5bbd780),"mov rax, qword ptr [rax]",
            "test rax, rax","je 0x2b80781","add rax, 0x110","jmp 0x2b80787",
            ("call",0x5bbc210),"lea rcx, [rsp + 0xb68]","mov rax, qword ptr [rax]",
            "mov rdx, qword ptr [rax + 0x208]","lea rax, [rsp + 7]",
            "mov qword ptr [rsp + 0x3d8], rax","mov qword ptr [rsp + 0x3e0], rax",
            "lea rax, [rsp + 6]","mov qword ptr [rsp + 0x3e8], rax",
            "mov qword ptr [rsp + 0x3f0], rcx","lea r8, [rsp + 0x3b8]",
            "lea r9, [rsp + 0x3d8]","mov edi, 0x3b","mov ecx, 1","xor esi, esi",("call",BRIDGE))


def split_ops(g):
    a=BRIDGE
    g.match(a,0x11,"mov qword ptr [rsp + 8], rdi","mov qword ptr [rsp + 0xe0], rcx",
            "mov r10, qword ptr [r9 + 0x10]","movzx r11d, byte ptr [r10]","mov al, 4",
            "test r11b, r11b","jne 0x29f962b","shr rdi, 1","cmp rdi, rcx","jae 0x29f93db",
            "mov rax, qword ptr [r9 + 8]","mov rcx, qword ptr [r9 + 0x18]",
            "mov qword ptr [rsp + 0x100], rax","mov qword ptr [rsp + 0x108], r10",
            "mov byte ptr [rsp + 0x110], 4")
    g.match(a,0x8b,"mov qword ptr [rsp + 0xf0], r10","mov byte ptr [rsp + 0xf8], 4")
    g.match(a,0xb4,"lea rdi, [rsp + 0x100]","lea rsi, [rsp + 0xe8]","lea rdx, [rsp + 0x10]",
            ("call",WORK),"movzx eax, byte ptr [rsp + 0x110]","jmp 0x29f962b")
    g.match(a,0xdb,"test sil, sil","je 0x29f9403","mov r14, rdx","mov r15, r8",
            "mov r12, rdi","mov rbx, r9","xor edi, edi",("call",0x5bbd780),
            "mov rax, qword ptr [rax]","test rax, rax","je 0x29f9411","add rax, 0x110",
            "jmp 0x29f9417","test rdx, rdx","je 0x29f933d","shr rdx, 1","jmp 0x29f9437",
            ("call",0x5bbc210),"mov rdi, r12","mov r8, r15","mov rax, qword ptr [rax]",
            "mov rax, qword ptr [rax + 0x208]","mov rdx, r14","shr rdx, 1","cmp rdx, rax",
            "cmovbe rdx, rax","mov r9, rbx","mov qword ptr [rsp + 0xd8], rdx")
    g.match(a,0x17e,"mov r14, 0xfffffffffffffb78","mov rsi, qword ptr fs:[r14]",
            "test rsi, rsi","je 0x29f951d")
    g.match(a,0x23d,("call",0x5bbc210),"mov rdi, qword ptr [rax]",
            "mov rsi, qword ptr fs:[r14]","test rsi, rsi","je 0x29f966f",
            "cmp qword ptr [rsi + 0x110], rdi","mov rax, qword ptr [rsp + 0xc8]",
            "mov rcx, qword ptr [rsp + 0xd0]","mov r10, qword ptr [rsp + 0xc0]",
            "lea rdx, [rsp + 8]","jne 0x29f9736")
    g.match(a,0x319,"xor edx, edx",("call",JOIN),"cmp al, 4","movzx ecx, al",
            "movzx eax, dl","cmovne eax, ecx")
    g.match(a,0x42c,("call",COLD),"jmp 0x29f9620")
    g.match(a,0x4d6,("call",CROSS),"jmp 0x29f9620")
    # Both indirect jobs receive the pointer to the same split budget at +0xd8.
    for cb,off in ((RUN_COLD,0xdd),(RUN_CROSS,0xd7)):
        g.match(cb,off,"mov edx, 1",("call",JOIN),"mov r12d, eax","mov ebp, edx","mov r14b, 1")
    g.match(JOIN,0x11,"mov dword ptr [rsp + 8], edx")
    g.match(JOIN,0x18b,"mov rax, qword ptr [r12 + 0x58]","mov rcx, qword ptr [r12 + 0x60]",
            "lea r8, [r12 + 0x68]","mov rdi, qword ptr [rax]","mov rdx, qword ptr [rcx]",
            "mov rcx, qword ptr [rcx + 8]","add r12, 0x88","movzx esi, byte ptr [rsp + 8]",
            "mov dword ptr [rsp + 0xc], esi","mov r9, r12",("call",BRIDGE),
            "mov byte ptr [rsp + 8], al")
    g.match(JOIN,0x2eb,"mov rdx, qword ptr [rax]","mov rcx, qword ptr [rax + 8]")
    g.match(JOIN,0x335,"mov esi, dword ptr [rsp + 0xc]",("call",BRIDGE),"mov ebx, eax")
    g.match(RUN_RIGHT,0x48,"mov rdx, qword ptr [rcx]","mov rcx, qword ptr [rcx + 8]")
    g.match(RUN_RIGHT,0x7f,"mov esi, 1",("call",BRIDGE),"mov ebp, eax","mov r13b, 1")
    g.match(RUN_RIGHT,0xd3,"mov byte ptr [rbx + 0x58], r13b","mov byte ptr [rbx + 0x59], bpl")
    g.match(JOIN,0x264,"movzx eax, byte ptr [rsp + 0x68]","cmp eax, 1","je 0x29579d7")
    g.match(JOIN,0x287,"movzx ebx, byte ptr [rsp + 0x69]","jmp 0x2957ae1")
    g.match(JOIN,0x391,"movzx eax, byte ptr [rsp + 8]","mov edx, ebx")
    for parent,cb,origin,ret,extra in ((COLD,RUN_COLD,0x13d,0x10b,8),(CROSS,RUN_CROSS,0x137,0x12e,0)):
        pos=0xa8+extra
        g.match(cb,origin,*(f"mov byte ptr [rbx + {pos+j:#x}], {reg}"
                            for j,reg in enumerate(("r14b","r12b","bpl"))))
        # +8 cold payload bias, already verified by the 21-word transport.
        pos+=extra
        middle=("cmp al, 5","je 0x2959ea5") if extra else ()
        g.match(parent,ret,f"movzx eax, byte ptr [rsp + {pos+1:#x}]",
                *middle,f"movzx edx, byte ptr [rsp + {pos+2:#x}]")


def serial(g):
    a=WORK
    g.match(a,0x30,"movabs rbp, 0x8000000000000001")
    g.match(a,0x79,"mov rbx, qword ptr [rax]","mov r15, qword ptr [rax + 8]","shl r15, 4",
            "jmp 0x26e1706")
    g.match(a,0x90,"add rbx, 0x10","mov rdi, r13","mov rsi, r12","call qword ptr [r14 + 0x18]",
            "add r15, -0x10","cmp al, 4","jne 0x26e1742","test r15, r15","je 0x26e1740",
            "mov r13, qword ptr [rbx]","mov r14, qword ptr [rbx + 8]","cmp qword ptr [r12], rbp",
            "jne 0x26e16f0","lea rdi, [rsp + 8]","mov rsi, r13","call qword ptr [r14 + 0x20]",
            "mov rax, qword ptr [rsp + 0x18]","mov qword ptr [r12 + 0x10], rax",
            "movups xmm0, xmmword ptr [rsp + 8]","movups xmmword ptr [r12], xmm0","jmp 0x26e16f0")
    g.match(a,0xe0,"mov al, 4","mov rsi, qword ptr [rsp + 0x30]","mov rdx, qword ptr [rsi]",
            "mov rcx, qword ptr [rsi + 8]","movzx edi, byte ptr [rsi + 0x10]")
    g.match(a,0x108,"cmp dil, 4","jne 0x26e1777","mov r8b, 4","mov edi, eax",
            "cmp al, 4","je 0x26e177d","mov byte ptr [rcx], 1","mov r8d, edi")
    g.match(a,0x133,"mov byte ptr [rsi + 0x10], r8b")
    g.match(a,0x145,"cmp r8b, 4","jne 0x26e17c0","movzx ecx, byte ptr [rcx]",
            "mov rax, qword ptr [rsp + 0x48]","mov r12, qword ptr [rsp + 0x50]",
            "test cl, cl","je 0x26e16b0","mov rcx, qword ptr [rsi + 0x10]",
            "mov rax, qword ptr [rsp + 0x20]","mov qword ptr [rax + 0x10], rcx")
def registry_ready(g):
    """Check the completed Once path that separates local and injected launches."""
    a=0x5bbc210
    g.match(0x5bbd780,0,"mov rax, qword ptr fs:[0]","lea rax, [rax - 0x488]","ret")
    g.match(a,0,"push rbx","sub rsp, 0x20","mov qword ptr [rsp], 0",
            "mov rax, qword ptr [rip + 0x92ffb4]","mov eax, dword ptr [rax]",
            "test eax, eax","jne 0x5bbc26c","mov rcx, qword ptr [rsp]",
            "mov rax, qword ptr [rsp + 8]","cmp rcx, 3","jne 0x5bbc245")
    g.match(a,0x35,"mov rbx, qword ptr [rip + 0x92ff94]","cmp qword ptr [rbx], 0",
            "je 0x5bbc2a2","mov qword ptr [rsp], rcx","mov qword ptr [rsp + 8], rax",
            "mov rdi, rsp",("call",0x5bbde00),"mov rax, rbx","add rsp, 0x20","pop rbx","ret")
    g.match(0x5bbde00,0,"push r15","push r14","push r12","push rbx","push rax",
            "cmp dword ptr [rdi], 2","jb 0x5bbde23")
    g.match(0x5bbde00,0x23,"add rsp, 8","pop rbx","pop r12","pop r14","pop r15","ret")
    g.match(a,0x8a,("call",0x5c87d50),"jmp 0x5bbc22a")
    eq([g.slots[ref(g.index(a)[n])] for n in (0xd,0x6e,0x35)],
       [0x64fdfbc,0x64fdfbc,0x64fff38],"Once and registry cells")
    eq([ref(g.index(x)[off]) for x,off in ((LAUNCH,0x11d1),(BRIDGE,0x111),(BRIDGE,0x23d))],
       [0x64e4e70]*3,"different registry")
    # With the caller's successful registry lookup already complete, a null
    # second read stays null over this fast path. All recursive calls run
    # inside a worker under the scoped-join assumption.
    eq([i.address for i in g.code(BRIDGE) if BRIDGE+0x17e<=i.address<BRIDGE+0x24a
        and i.mnemonic=="call"],[BRIDGE+0x23d],"intervening callback")
