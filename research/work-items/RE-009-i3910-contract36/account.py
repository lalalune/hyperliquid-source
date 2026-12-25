"""The account path can reject a value before either encoder sees it."""
from witness import (
    ACCOUNT, COMMIT, FREE, PIN, RELEASE, UPDATE, check, const_pair, exclude, flow,
    origins, require,
)


def commits(b):
    rows = check(b, COMMIT, {
        0x128: "imul rax, rcx, 0xa8", 0x13b: "add rsi, -0xa8", 0x142: "mov edx, 0xa8",
        0x147: "lea rdi, [rsp + 0x2a0]", 0x164: "mov edx, 0x90",
        0x169: "lea rdi, [rsp + 0x170]", 0x171: "mov rsi, rbp",
        0x17a: "movzx eax, byte ptr [rsp + 0x1fc]", 0x182: "test al, 4",
        0x184: "je 0x38c352f", 0x18a: "test al, 2", 0x18c: "jne 0x38c34e0",
        0x192: "lea rdi, [rsp + 0x258]", 0x19d: "lea rdx, [rsp + 0x2a0]",
        0x1a5: "lea rcx, [rsp + 0x2e0]",
        0x1b3: "movups xmm0, xmmword ptr [rsp + 0x258]",
        0x1bb: "movdqu xmm1, xmmword ptr [rsp + 0x268]",
        0x1c4: "movaps xmmword ptr [rsp + 0x120], xmm0",
        0x1cc: "movdqa xmmword ptr [rsp + 0x130], xmm1",
        0x1d5: "movdqa xmm0, xmmword ptr [rsp + 0x120]",
        0x1de: "por xmm0, xmmword ptr [rsp + 0x130]", 0x1e7: "pxor xmm1, xmm1",
        0x1eb: "pcmpeqd xmm0, xmm1", 0x1ef: "movmskps ecx, xmm0", 0x1f2: "xor eax, eax",
        0x1f4: "xor ecx, 0xf", 0x1f7: "setne cl", 0x1fa: "cmp qword ptr [rsp + 0x298], 0",
        0x203: "lea rdx, [rsp + 0x278]", 0x20b: "movdqu xmm0, xmmword ptr [rdx]",
        0x20f: "movdqu xmm1, xmmword ptr [rdx + 0x10]",
        0x214: "movdqa xmmword ptr [rsp + 0x80], xmm1", 0x21d: "movdqa xmmword ptr [rsp + 0x70], xmm0",
        0x223: "jne 0x38c349d", 0x225: "mov al, cl", 0x227: "test eax, eax",
        0x229: "jne 0x38c349d", 0x22b: "movdqa xmm0, xmmword ptr [rsp + 0x80]",
        0x234: "pcmpeqb xmm0, xmmword ptr [rip - 0x347145c]",
        0x23c: "movdqa xmm1, xmmword ptr [rsp + 0x70]",
        0x242: "pcmpeqb xmm1, xmmword ptr [rip - 0x346fc9a]",
        0x24a: "pand xmm1, xmm0", 0x24e: "pmovmskb eax, xmm1", 0x252: "cmp eax, 0xffff",
        0x257: "je 0x38c3889", 0x649: "mov rsi, qword ptr [rsp + 0x178]",
        0x654: "je 0x38c384f", 0x669: "je 0x38c384f", 0x688: "jmp 0x38c384f"},
        calls=[(0x14f, "memmove"), (0x174, "memcpy"), (0x1ad, ACCOUNT), (0x40d, 0x3c27a20),
               (0x5c9, 0x3c287d0), (0x682, FREE)],
        regs=[(0x1ad, "rcx", 0x1a5, "rcx"), (0x1ad, "rdi", 0x192, "rdi")],
        cuts={(0x184, 0x18a): [0x1ad], (0x18c, 0x192): [0x1ad],
              (0x257, 0x649): [0x682], (0x1ad, 0x1b3): [0x40d, 0x5c9]},
        blocks=[(0x17a, 0x1ad), (0x1ad, 0x257)])
    rows["empty_digest"] = const_pair(b, COMMIT, 0x242, 0x234)
    rows["discard"] = exclude(b, COMMIT, 0x257, 0x649, (0x40d, 0x5c9), (0xc3,))
    return rows


def presence(b):
    # The native pinned result may indicate found even for a logically empty value.
    return check(b, PIN, {
        0x076: "mov rbp, qword ptr [rsp + 0x20]", 0x07b: "test rbp, rbp", 0x07e: "je 0x3d5ea92",
        0x132: "test rax, rax", 0x135: "je 0x3d5eadf", 0x13c: "mov qword ptr [rcx + 0x10], rax",
        0x140: "mov eax, 1", 0x14f: "jmp 0x3d5eaf0", 0x17f: "xor eax, eax",
        0x190: "mov qword ptr [rcx + 8], rax", 0x194: "movabs rax, 0x8000000000000000",
        0x19e: "mov qword ptr [rcx], rax"}, calls=[(0x70, 0x5d34e40)],
        regs=[(0x132, "rax", 0x70, "rax")], cuts={(0x7e, 0x132): [0x190]},
        blocks=[(0x70, 0x7e), (0x132, 0x14f), (0x17f, 0x18b), (0x190, 0x19e)])


def account(b):
    g = flow(b, ACCOUNT)
    rows = check(b, ACCOUNT, {
        0x1d: "mov rbp, qword ptr [rcx + 0x40]", 0x21: "movdqu xmm0, xmmword ptr [rcx + 0x20]",
        0x26: "movups xmm1, xmmword ptr [rcx + 0x30]",
        0x35: "mov r15, qword ptr [rcx + 0x48]", 0x39: "test r15, r15",
        0x3c: "je 0x38c2b15", 0x47: "cmp qword ptr [r15 + 0x50], 0", 0x4c: "je 0x38c2b04",
        0x5a: "pcmpeqb xmm1, xmmword ptr [rip - 0x3470a82]",
        0x62: "pcmpeqb xmm0, xmmword ptr [rip - 0x346f2ba]",
        0x6a: "mov qword ptr [rsp + 8], r15", 0x6f: "pand xmm0, xmm1",
        0x73: "pmovmskb eax, xmm0", 0x77: "cmp eax, 0xffff", 0x7c: "je 0x38c2ada",
        0x84: "por xmm0, xmmword ptr [rsp + 0x20]", 0x8a: "pxor xmm1, xmm1",
        0x8e: "pcmpeqd xmm1, xmm0", 0x92: "movmskps eax, xmm1", 0x95: "xor eax, 0xf",
        0x98: "jne 0x38c2b18", 0x9a: "mov eax, dword ptr [r15 + 0x78]", 0x9e: "add r15, 0x58",
        0xa4: "jne 0x38c2d50", 0xaa: "movups xmm0, xmmword ptr [r15]",
        0xae: "movups xmm1, xmmword ptr [r15 + 0x10]", 0xb3: "movaps xmmword ptr [rsp + 0x50], xmm1",
        0xb8: "movaps xmmword ptr [rsp + 0x40], xmm0", 0xbd: "mov r15, qword ptr [rsp + 8]",
        0xc4: "lock dec qword ptr [r15]", 0xd5: "xor r15d, r15d",
        0xde: "por xmm0, xmmword ptr [rsp + 0x20]", 0xee: "xor eax, 0xf",
        0xf1: "je 0x38c2b44", 0x104: "movups xmm0, xmmword ptr [rip - 0x346a59b]",
        0x110: "movups xmm0, xmmword ptr [rip - 0x346a5b7]",
        0x11c: "movdqu xmm0, xmmword ptr [r13]", 0x122: "movdqu xmm1, xmmword ptr [r13 + 0x10]",
        0x134: "movaps xmm2, xmmword ptr [rsp + 0x40]", 0x139: "movaps xmm3, xmmword ptr [rsp + 0x50]",
        0x14e: "movups xmmword ptr [rbx + 0x30], xmm3", 0x152: "movups xmmword ptr [rbx + 0x20], xmm2",
        0x156: "movdqu xmmword ptr [rbx + 0x10], xmm1", 0x15b: "movdqu xmmword ptr [rbx], xmm0",
        0x15f: "lea r13, [rbx + 0x20]", 0x163: "mov qword ptr [rbx + 0x40], rbp",
        0x16c: "test r15, r15", 0x16f: "je 0x38c2c88", 0x175: "mov qword ptr [rsp + 8], r15",
        0x17a: "lea rsi, [r14 + 0x928]", 0x199: "mov rbp, qword ptr [r14 + 0x940]",
        0x1af: "mov rsi, qword ptr [rbp + 0x40]", 0x1b3: "lea rdi, [rsp + 0x10]",
        0x1c2: "mov rsi, qword ptr [rsp + 0x10]", 0x1c7: "mov rax, rsi", 0x1ca: "neg rax",
        0x1cd: "jno 0x38c2c24", 0x1cf: "cmp qword ptr [rsp + 0x18], 0", 0x1d5: "je 0x38c2c33",
        0x1e2: "jmp 0x38c2c6e", 0x1e4: "jae 0x38c2c33", 0x1f3: "mov rbp, qword ptr [rsp + 8]",
        0x1f8: "lock inc qword ptr [rbp]", 0x1fd: "jle 0x38c2d62", 0x203: "lea rdi, [r14 + 0x908]",
        0x20a: "mov qword ptr [rsp + 0x60], rbp", 0x20f: "lea rdx, [rsp + 0x60]",
        0x21c: "lock dec qword ptr [rbp]", 0x233: "lock dec qword ptr [rax]",
        0x310: "lea rsi, [rsp + 8]", 0x315: "mov rdi, r15", 0x31d: "jmp 0x38c2aea"},
        calls=[(0xcf, RELEASE), (0x1aa, 0x3d48680), (0x1bd, PIN), (0x1dc, 0x5d35010),
               (0x1ed, FREE), (0x217, UPDATE), (0x228, RELEASE), (0x23e, RELEASE), (0x318, 0x4350478)],
        cuts={(0x16f, 0x175): [0x1bd, 0x217], (0x1fd, 0x203): [0x217]},
        regs=[(0x35, "rcx", 0, "rcx"), (0x47, "r15", 0x35, "r15"), (0x6a, "r15", 0x35, "r15"),
              (0x11c, "r13", 0, "rcx"), (0x15f, "rbx", 0, "rdi"), (0x163, "rbp", 0x1d, "rbp"),
              (0x17a, "r14", 0, "rsi"), (0x20a, "rbp", 0x1f3, "rbp"), (0x203, "r14", 0, "rsi"),
              (0x217, "rdi", 0x203, "rdi"), (0x217, "rsi", 0x15f, "r13"), (0x217, "rdx", 0x20f, "rdx")],
        spills=[(0xbd, 8, 0x6a), (0x1f3, 8, 0x175), (0x217, 0x60, 0x20a)],
        blocks=[(0x35, 0x4c), (0x4e, 0x98), (0xaa, 0xbd), (0x11c, 0x175),
                (0x1bd, 0x1dc), (0x1f3, 0x21c)])
    origins(g, 0x16c, "r15", [(0x35, "r15"), (0xbd, "r15"), (0xd5, "r15")])
    rows["empty_hash"] = [const_pair(b, ACCOUNT, 0x62, 0x5a), const_pair(b, ACCOUNT, 0x110, 0x104)]
    rows["excluded"] = [exclude(b, ACCOUNT, 0x1d5, 0x1d7, (0x217,)),
                        exclude(b, ACCOUNT, 0x16f, 0x248, (0x217,))]
    require(g.pred[ACCOUNT + 0x1f3] == {ACCOUNT + x for x in (0x1d5, 0x1e4, 0x1ed)}, "absent/error paths")
    return rows


def normalized(b):
    # A zero balance means that both 16-byte halves are zero. The scalar test covers the nonce.
    g = flow(b, ACCOUNT)
    row = check(b, ACCOUNT, {
        0x244: "mov rbp, qword ptr [rbx + 0x40]", 0x248: "movups xmm0, xmmword ptr [r13]",
        0x24d: "movups xmm1, xmmword ptr [r13 + 0x10]", 0x252: "movaps xmmword ptr [rsp + 0x70], xmm1",
        0x257: "movaps xmmword ptr [rsp + 0x60], xmm0", 0x25c: "movdqu xmm0, xmmword ptr [rbx]",
        0x260: "movdqu xmm1, xmmword ptr [rbx + 0x10]", 0x265: "por xmm1, xmm0",
        0x269: "pxor xmm0, xmm0", 0x26d: "pcmpeqd xmm0, xmm1", 0x271: "movmskps ecx, xmm0",
        0x274: "xor eax, eax", 0x276: "xor ecx, 0xf", 0x279: "setne cl", 0x27c: "test rbp, rbp",
        0x27f: "jne 0x38c2cf2", 0x281: "mov al, cl", 0x283: "test eax, eax",
        0x285: "jne 0x38c2cf2", 0x287: "movdqa xmm0, xmmword ptr [rsp + 0x60]",
        0x28d: "movdqa xmm1, xmmword ptr [rsp + 0x70]",
        0x293: "pcmpeqb xmm1, xmmword ptr [rip - 0x3470cbb]",
        0x29b: "pcmpeqb xmm0, xmmword ptr [rip - 0x346f4f3]",
        0x2a3: "pand xmm0, xmm1", 0x2a7: "pmovmskb eax, xmm0", 0x2ab: "cmp eax, 0xffff",
        0x2b0: "je 0x38c2d15", 0x2c0: "mov rax, rbx", 0x2e0: "add r14, 0x1210",
        0x2e7: "mov eax, dword ptr [r12 + 0x10]", 0x2ec: "mov dword ptr [rsp + 0x70], eax",
        0x2f0: "movdqu xmm0, xmmword ptr [r12]", 0x2f6: "movdqa xmmword ptr [rsp + 0x60], xmm0",
        0x2fc: "lea rsi, [rsp + 0x60]", 0x301: "mov edx, 0x14", 0x30e: "jmp 0x38c2d00"},
        calls=[(0x2bb, 0x3c28d80), (0x2db, 0x3c27ba0), (0x309, 0x3c27d10)],
        regs=[(0x248, "r13", 0x15f, "r13"), (0x25c, "rbx", 0, "rdi"),
              (0x2bb, "rdi", 0, "rsi"), (0x2bb, "rsi", 0, "rdx"), (0x2bb, "rdx", 0, "rdi"),
              (0x2db, "rdi", 0, "rsi"), (0x2db, "rsi", 0, "rdx"), (0x2e0, "r14", 0, "rsi"),
              (0x2e7, "r12", 0, "rdx"), (0x309, "rdi", 0x2e0, "r14"),
              (0x309, "rsi", 0x2fc, "rsi"), (0x309, "rdx", 0x301, "rdx")],
        cuts={(0x27f, 0x281): [0x2db, 0x309], (0x285, 0x287): [0x2db, 0x309],
              (0x2b0, 0x2d5): [0x2db, 0x309], (0x2db, 0x2e0): [0x309]},
        blocks=[(0x248, 0x2b0), (0x2d5, 0x30e)])
    origins(g, 0x27c, "rbp", [(0x1d, "rbp"), (0x244, "rbp")])
    require(g.pred[ACCOUNT + 0x2b2] == {ACCOUNT + j for j in (0x27f, 0x285, 0x2b0)}, "store gates")
    row["empty_digest"] = const_pair(b, ACCOUNT, 0x29b, 0x293)
    row["excludes"] = [exclude(b, ACCOUNT, 0x2b0, 0x2d5, (0x2bb,)),
                       exclude(b, ACCOUNT, 0x2b0, 0x2b2, (0x2db, 0x309))]
    return row
