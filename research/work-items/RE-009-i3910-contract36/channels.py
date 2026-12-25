"""Read result versus replacement identity, serializations, cleanup and batch use."""
from witness import (
    DEC, ELEMENT, ENCODE, EVEN, FREE, JOURNAL, ODD, PIN, READ, RELEASE, ROTATE, SHARED, STORE, UPDATE,
    check, consumers, dispatch, exclude, flow, origins, require,
)


def reader(b):
    decoded = check(b, 0x3d484f0, {
        0x30: "mov byte ptr [rsp + 0x40], 1", 0x4b: "cmp byte ptr [rsp + 0x60], 9",
        0x50: "jne 0x3d48555", 0x52: "mov rax, qword ptr [rsp + 0x68]",
        0x57: "mov qword ptr [rbx + 8], rax", 0x5b: "mov eax, 5",
        0x60: "jmp 0x3d48632", 0x142: "mov qword ptr [rbx], rax"},
        calls=[(0x46, DEC)], blocks=[(0x46, 0x60)])
    source = check(b, READ, {
        0x79: "neg rcx", 0x7c: "jno 0x3d488f5", 0x7e: "cmp dword ptr [rsp + 0x38], 1",
        0x83: "jne 0x3d4890b", 0x85: "mov r14, qword ptr [rsp + 0x40]",
        0x9e: "mov rdx, qword ptr [rsp]", 0xa5: "mov rsi, rax", 0xad: "cmp dword ptr [rsp], 5",
        0xb1: "jne 0x3d4891c", 0xb3: "mov rax, qword ptr [rsp + 8]",
        0xb8: "mov qword ptr [rbx + 8], rax", 0xbc: "mov qword ptr [rbx], 5",
        0xca: "mov qword ptr [rbx], 3", 0xdb: "mov qword ptr [rbx + 8], 0", 0xe3: "mov qword ptr [rbx], 5"},
        calls=[(0x6c, PIN), (0x98, 0x5d35050), (0xa8, 0x3d484f0), (0xff, 0x5d35010)],
        blocks=[(0x6c, 0xbc)])
    return dict(decoded=decoded, source=source)


def updater(b):
    row = check(b, UPDATE, {
        0xe: "mov r14, rdx", 0x17: "lea rsi, [rdi + 0x20]", 0x32: "lea rdi, [rsp + 0x10]",
        0x41: "mov rax, qword ptr [rsp + 0x10]", 0x46: "cmp rax, 5", 0x4a: "jne 0x3c28c06",
        0x50: "mov r12, qword ptr [rsp + 0x18]", 0x55: "test r12, r12", 0x58: "je 0x3c28c34",
        0x5e: "mov qword ptr [rsp + 8], r12", 0x63: "mov rax, qword ptr [r12 + 0x40]",
        0x68: "mov rdx, qword ptr [r12 + 0x50]", 0x6d: "cmp rdx, rax", 0x70: "ja 0x3c28d3b",
        0x76: "mov rcx, qword ptr [r14]", 0x79: "mov rax, qword ptr [rcx + 0x40]",
        0x7d: "mov rsi, qword ptr [rcx + 0x50]", 0x81: "cmp rsi, rax", 0x84: "ja 0x3c28d38",
        0x8a: "cmp rdx, rsi", 0x8d: "jne 0x3c28b36", 0x8f: "mov rdi, qword ptr [r12 + 0x38]",
        0x94: "mov rsi, qword ptr [rcx + 0x38]", 0x9e: "test eax, eax", 0xa0: "je 0x3c28d24",
        0xab: "lea rdx, [rsp + 8]", 0xb8: "mov rax, qword ptr [rbx + 0x8f8]",
        0xbf: "cmp rax, 1", 0xc3: "adc rax, -1", 0xc7: "mov rcx, qword ptr [rbx + 0x900]",
        0xce: "xor edx, edx", 0xd0: "sub rcx, qword ptr [rsp + 0x40]", 0xdc: "cmovae rdx, rcx",
        0xe0: "mov qword ptr [rbx + 0x900], rdx", 0x133: "psubw xmm0, xmm1",
        0x156: "cmp rax, 0x400", 0x163: "lock dec qword ptr [rax]",
        0x1af: "mov rdx, r14", 0x1c5: "inc rax", 0x1c8: "mov rdx, 0xffffffffffffffff",
        0x1cf: "cmove rax, rdx", 0x1d3: "add rcx, qword ptr [rsp + 0x58]",
        0x1dc: "mov qword ptr [rbx + 0x8f8], rax", 0x1e3: "cmovae rdx, rcx",
        0x1e7: "mov qword ptr [rbx + 0x900], rdx", 0x232: "paddw xmm1, xmm0",
        0x251: "cmp rax, 0x47c", 0x259: "movdqu xmm0, xmmword ptr [r15]",
        0x25e: "movdqu xmm1, xmmword ptr [r15 + 0x10]", 0x264: "movdqa xmmword ptr [rsp + 0x70], xmm1",
        0x26a: "movdqa xmmword ptr [rsp + 0x60], xmm0", 0x270: "mov qword ptr [rsp + 0x80], r14",
        0x278: "lea rsi, [rsp + 0x60]", 0x294: "lock dec qword ptr [r12]"},
        calls=[(0x3c, READ), (0x98, "bcmp"), (0xb3, ELEMENT), (0xf1, 0x36c6100),
               (0x16e, RELEASE), (0x1b2, ELEMENT), (0x1f6, 0x36c6100), (0x280, STORE), (0x2a0, RELEASE)],
        regs=[(0x76, "r14", 0, "rdx"), (0x98, "rdx", 0x68, "rdx"), (0x98, "rdi", 0x8f, "rdi"),
              (0x98, "rsi", 0x94, "rsi"), (0x1b2, "rdx", 0, "rdx"), (0x1b2, "rsi", 0, "rsi"),
              (0x259, "r15", 0, "rsi"), (0x270, "r14", 0, "rdx"), (0x280, "rsi", 0x278, "rsi"),
              (0x280, "rdi", 0, "rdi")],
        spills=[(0xb3, 8, 0x5e), (0x280, 0x80, 0x270)],
        cuts={(0x58, 0x5e): [0x98, 0xb3], (0x8d, 0x8f): [0x98],
              (0x1b2, 0x1b7): [0x280], (0x1f6, 0x1fb): [0x280]},
        blocks=[(0x3c, 0xa0), (0x259, 0x280)])
    row["excluded"] = [exclude(b, UPDATE, 0xa0, 0x294, (0xb3, 0x1b2, 0x280)),
                       exclude(b, UPDATE, 0x58, 0x1a4, (0xb3,)),
                       exclude(b, UPDATE, 0x4a, 0x176, (0xb3,))]
    row["element"] = check(b, ELEMENT, {
        0x16: "mov edi, 0x20", 0x2d: "movups xmm0, xmmword ptr [r12]",
        0x32: "movups xmm1, xmmword ptr [r12 + 0x10]", 0x3f: "mov rax, qword ptr [r15]",
        0x42: "mov rdx, qword ptr [rax + 0x40]", 0x46: "mov r15, qword ptr [rax + 0x50]",
        0x4a: "cmp r15, rdx", 0x4d: "ja 0x3c29313", 0x6a: "mov r13, qword ptr [rax + 0x38]",
        0x86: "mov rsi, r13", 0x89: "mov rdx, r15", 0xa7: "mov qword ptr [rsp + 0x10], 0x20",
        0xba: "mov qword ptr [rsp + 0x28], r15", 0xc2: "mov edx, 2"},
        calls=[(0x8c, "memcpy"), (0xca, 0x3d9e820)],
        regs=[(0x2d, "r12", 0, "rsi"), (0x3f, "r15", 0, "rdx"), (0x8c, "rdx", 0x46, "r15"),
              (0xba, "r15", 0x46, "r15")])
    return row


def routes(b):
    row = check(b, STORE, {
        0x2a: "mov r12, qword ptr [rbx + 0x20]", 0x2e: "test r12, r12", 0x31: "je 0x3d490fd",
        0x4c: "mov qword ptr [rsp + 0xa0], r12", 0x269: "mov qword ptr [rsp + 0x78], 0x20",
        0x27a: "mov qword ptr [rsp + 0x88], 0x20", 0x2fa: "mov r12, qword ptr [rsp + 0xa0]",
        0x302: "lea r15, [r14 + 0x48]", 0x315: "cmp qword ptr [r15], 0", 0x319: "js 0x3d48e45",
        0x33b: "mov qword ptr [rsp + 0x80], r12", 0x348: "lea rdx, [rsp + 0x60]",
        0x381: "movzx eax, byte ptr [r14 + 0x40]", 0x386: "cmp eax, 0x17", 0x392: "jae 0x3d48f99",
        0x3bb: "mov dword ptr [rsp + 0xb0], 0x400", 0x3c6: "mov byte ptr [rsp + 0xb4], 0",
        0x3d3: "lea rdx, [rsp + 0xa8]", 0x3db: "mov rsi, r12",
        0x35a: "movabs r15, 0x8000000000000004", 0x3e3: "mov r13, qword ptr [rsp + 0x60]",
        0x3e8: "cmp r13, r15", 0x3eb: "jne 0x3d48ef6", 0x3f2: "mov r15, qword ptr [rsp + 0x38]",
        0x3f7: "mov r8, qword ptr [rsp + 0x40]", 0x401: "jmp 0x3d49015",
        0x4a9: "mov ecx, 0x1c800000", 0x4ae: "bt ecx, eax", 0x4b1: "jae 0x3d48e88",
        0x4da: "mov dword ptr [rsp + 0xb0], 0x1000400", 0x4e5: "mov byte ptr [rsp + 0xb4], 0",
        0x4f2: "lea rdx, [rsp + 0xa8]", 0x4fa: "mov rsi, r12", 0x502: "jmp 0x3d48ed3",
        0x51a: "mov r15d, 1", 0x522: "xor r8d, r8d", 0x530: "mov rdx, rbp", 0x533: "mov rcx, r15",
        0x578: "movzx eax, byte ptr [r14 + 0x40]", 0x582: "mov ecx, 0x1fffe5", 0x587: "bt ecx, eax",
        0x5a0: "mov ecx, 0x1fe00000", 0x5a5: "bt ecx, eax", 0x60d: "mov rax, qword ptr [r14 + 0x38]",
        0x611: "mov rsi, qword ptr [rax + 0x40]", 0x61a: "mov rdx, r13"},
        calls=[(0x21, 0x5d34a00), (0x295, 0x3d9e820), (0x2ed, 0x3d9e820),
               (0x350, ROTATE), (0x3de, ENCODE), (0x4fd, ENCODE),
               (0x536, 0x5d34a50), (0x5c0, 0x5d3a910), (0x61d, 0x3d5eba0)],
        regs=[(0x2a, "rbx", 0, "rsi"), (0x4c, "r12", 0x2a, "r12"),
              (0x33b, "r12", 0x2fa, "r12"), (0x350, "rdx", 0x348, "rdx"),
              (0x3de, "rsi", 0x2fa, "r12"), (0x4fd, "rsi", 0x2fa, "r12"),
              (0x3de, "rdx", 0x3d3, "rdx"), (0x4fd, "rdx", 0x4f2, "rdx")],
        spills=[(0x2fa, 0xa0, 0x4c), (0x350, 0x80, 0x33b)],
        cuts={(0x31, 0x37): [0x350, 0x3de, 0x4fd, 0x536], (0x319, 0x31b): [0x350],
              (0x4b1, 0x4b7): [0x4fd], (0x536, 0x53c): [0x578]},
        blocks=[(0x33b, 0x350), (0x3bb, 0x3de), (0x4da, 0x4fd)])
    g = flow(b, STORE)
    origins(g, 0x536, "rcx", [(0x3f2, "r15"), (0x51a, "r15")])
    origins(g, 0x536, "r8", [(0x3f7, "r8"), (0x522, "r8")])
    row["null"] = exclude(b, STORE, 0x31, 0x60d, (0x350, 0x3de, 0x4fd, 0x536))
    row["skip"] = exclude(b, STORE, 0x319, 0x355, (0x350,))
    row["rotate"] = check(b, ROTATE, {0x11: "mov r12, rdx", 0x139: "mov rdx, r12"},
                          calls=[(0x13c, JOURNAL)], regs=[(0x13c, "rdx", 0, "rdx")])
    return row


def encoders(b):
    consumers.encoders(b)
    tables = dispatch.linked(b)["tables"]
    clones = dispatch.clone_paths(b, tables)["returns"]
    dispatch.drop_paths(b, tables)
    require(all(clones[hex(k)] == hex(SHARED) for k in (EVEN, ODD)), "shared results")
    clone = sorted(tables[hex(k)]["clone"] for k in (EVEN, ODD))
    drop = tables[hex(SHARED)]["drop"]
    j = check(b, JOURNAL, {
        0xb: "mov r12, rdx", 0xb2: "mov r12, qword ptr [r12 + 0x20]", 0xd8: "mov rsi, qword ptr [r12]",
        0xdc: "mov r15, qword ptr [rsi + 0x50]", 0xfc: "mov rax, qword ptr [rsi + 0x30]",
        0x104: "add rsi, 0x48", 0x10d: "call qword ptr [rax]",
        0x132: "mov rsi, qword ptr [rsp + 0x38]", 0x137: "mov rdx, qword ptr [rsp + 0x40]",
        0x1b8: "call qword ptr [rax + 0x20]", 0x420: "call qword ptr [rax + 0x20]"},
        calls=[(0x162, 0x4592490), (0x17e, 0x46705e0)],
        regs=[(0xb2, "r12", 0, "rdx"), (0xd8, "r12", 0xb2, "r12"), (0xdc, "rsi", 0xd8, "rsi")],
        spills=[(0x137, 0x40, 0x123)], blocks=[(0xd8, 0x10d), (0x10f, 0x13c)])
    e = check(b, ENCODE, {
        9: "mov rax, qword ptr [rsi]", 0xc: "mov r15, qword ptr [rax + 0x50]", 0x27: "mov r14, rdx",
        0x36: "lea rsi, [rax + 0x48]", 0x3a: "mov r8, qword ptr [rax + 0x30]",
        0x47: "call qword ptr [r8]", 0x6c: "mov rdx, qword ptr [rsp + 8]",
        0x71: "mov rcx, qword ptr [rsp + 0x10]", 0x76: "cmp byte ptr [r14 + 0xa], 0",
        0x7b: "je 0x391644a", 0xe3: "cmp byte ptr [r14 + 0xa], 0",
        0xe8: "jne 0x39163dd", 0xed: "mov rsi, r14",
        0x12a: "call qword ptr [rax + 0x20]", 0x1a8: "call qword ptr [rax + 0x20]"},
        calls=[(0x88, 0x4592490), (0xf0, 0x4199e30)],
        regs=[(9, "rsi", 0, "rsi"), (0xc, "rax", 9, "rax"), (0x76, "r14", 0, "rdx")],
        spills=[(0x71, 0x10, 0x5d)], blocks=[(9, 0x47), (0x4a, 0x7b)])
    for a, off, handler in ((JOURNAL, 0x162, 0x3ef), (JOURNAL, 0x17e, 0x3f4), (ENCODE, 0xf0, 0x192)):
        require((a + off, a + handler) in flow(b, a).exceptional, "serializer LSDA")
    sites = {}
    for a, offsets in ((JOURNAL, (0x10d, 0x1b8, 0x420)), (ENCODE, (0x47, 0x12a, 0x1a8))):
        for k, off in enumerate(offsets):
            sites[hex(a + off)] = clone if k == 0 else [drop]
    return dict(journal=j, persisted=e, installer_targets=sites)


def framing(b):
    binary = check(b, 0x4199e30, {
        0xe: "mov r14, rcx", 0x11: "mov r13, rdx", 0x29: "mov edx, r14d",
        0x36: "cmp r15, 2", 0x3a: "jne 0x4199f0a", 0xf6: "mov rsi, r13", 0xf9: "mov rdx, r14",
        0x107: "add rdi, r14", 0x10a: "mov qword ptr [r12 + 0x10], rdi", 0x10f: "add rbp, 4",
        0x113: "mov qword ptr [rbx], rbp"}, calls=[(0x2c, 0x41c5d30), (0xfc, "memcpy")],
        regs=[(0xfc, "rdx", 0, "rcx")])
    marker = check(b, 0x41c5d30, {
        0xe: "mov ebp, edx", 0x13: "cmp edx, 0x100", 0x19: "jae 0x41c5dfe",
        0x3f: "mov byte ptr [rax + rsi], 0xc4", 0xbf: "mov byte ptr [rax + rsi], bpl",
        0xce: "cmp ebp, 0x10000", 0xd4: "mov r13b, 0xc6", 0xd7: "sbb r13b, 0",
        0x104: "mov byte ptr [rcx + r12], al", 0x114: "cmp ebp, 0x10000", 0x11a: "jae 0x41c5edf",
        0x197: "rol bp, 8", 0x19f: "mov word ptr [rax + rsi], bp", 0x342: "bswap ebp",
        0x348: "mov dword ptr [rax + rsi], ebp", 0x355: "mov qword ptr [rbx], 2"},
        calls=[(0xf2, 0x3d52310)])
    identity = check(b, 0x3d52310, {
        0: "mov eax, edi", 2: "movzx ecx, al", 5: "lea edx, [rcx - 0xc0]",
        0xb: "cmp edx, 0x20", 0xe: "jae 0x3d52321", 0x10: "ret "})
    string = check(b, 0x4592490, {
        0xb: "lea rbx, [rdx + rdx]", 0xf: "add rbx, 2", 0x44: "mov word ptr [rax], 0x7830",
        0x108: "and edx, 0xf", 0x116: "shr ecx, 4", 0x11d: "mov byte ptr [r13 + rax*2], cl",
        0x122: "mov byte ptr [r13 + rax*2 + 1], dl", 0x12e: "mov qword ptr [r14 + 0x10], rbx"})
    return dict(binary=binary, marker=marker, identity=identity, string=string)
