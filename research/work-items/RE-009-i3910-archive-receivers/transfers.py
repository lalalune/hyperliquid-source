"""Ordinary return-buffer transfers. Offsets are relative to the respective function entry."""
from guards import error_only, numeric
from flow import MEM, cs
from linked import ADMIT, BLOCK, BYTES, ENUM, HEADER, READER, SEALED, require
from methods import SITES, archive, drops


def errors(graph, a, number, failures, tag_writes, success):
    """Prove the outer error epilogue and exclude the u8-as-fixed-bytes route."""
    g = graph(a)
    numeric(graph(number), graph, 2)
    num = 0xB6 if a == HEADER else 0xC5
    g.call(num, number)
    require(g._origin(g.start+num, "rdi") == {"rdi"}, "numeric return buffer")
    for pc, child in failures.items():
        g.call(pc, child)
        require(g._origin(g.start+pc, "rdi") == {"rdi"}, "failure return buffer")
        h = graph(child)
        if child == 0x183C860:
            # The sequence of scalar u8 elements cannot produce the first fixed hash.
            h.call(0x71, 0x264E150)
            error_only(graph(0x264E150), 1)
            h.ops({0x6A: "lea rdi, [rsp + 0x38]", 0x76: "cmp byte ptr [rsp + 0x38], 0",
                   0x9F: "mov qword ptr [rbx], 2"})
            h.origins(0x9F, "rbx", "rdi")
            h.branch(0x7B, "je", 0xB8)
            h.call(0x47E, 0x1681DA0)
            panic = graph(0x1681DA0)
            panic.call(0x13, 0x1680E80)
            require(not panic.returns, "overflow panic returns")
            h.exits(0x9F, exclude={(0x7B, 0xB8), (0x47E, 0x484)})
            require(0xCAF not in h.walk(exclude={(0x7B, 0xB8), (0x47E, 0x484)}), "scalar Header success")
        else:
            error_only(h, 2)
    for pc in tag_writes:
        g.ops({pc: "mov qword ptr [rbx], 2"})
        require(g._origin(g.start+pc, "rbx") == {"rdi"}, "output tag destination")
    g.exits(num, *failures, *tag_writes, success)


def transfer(g, source, sink, field, *, exclude=()):
    """A complete four-qword initialized receiver, from a call/write to its next copy."""
    g.stable(source, sink, field, 32, exclude=exclude)
    if source in g.ordinary and sink in g.ordinary and sink not in g.walk(stop={source}):
        g.cut(sink, source)


def header(graph):
    g = graph(HEADER)
    errors(graph, HEADER, 0x3427440, {0xC45: 0x183C860, 0x250D: 0x22B1360, 0x25E8: 0x22AD3F0},
           (0x24A1, 0x2B67), 0x2365)
    # The final copy chooses one of two stack buffers, each also used by diagnostics.
    g.copy(0x2365, 0x300, "rdi", 0x4E0, 0x8E0)
    g.origins(0x235D, "rsi", 0x2232, 0x2355)
    g.cut(0x2232, 0x2216, 0xB0C)
    g.cut(0x2355, 0x3AEE, 0x233A, 0x245D)
    g.ops({0xB0C: "mov qword ptr [rsp + 0x4e0], 2", 0x232A: "lea rdi, [rsp + 0x8e0]",
           0x244F: "lea rdi, [rsp + 0x8e0]", 0x2462: "cmp dword ptr [rsp + 0x8e0], 2"})
    for pc, dest in ((0x233A, 0x22AF690), (0x245D, 0x22AD3F0)):
        g.call(pc, dest)
        error_only(graph(dest), 2)
    # Map: a null table is the absence niche and cannot satisfy the final present guard.
    g.ops({0x129: "mov qword ptr [rsp + 0xd60], 0", 0x111E: "cmp qword ptr [rsp + 0xd60], 0",
           0x112D: "lea rdi, [rsp + 0x4e0]", 0x113D: "mov eax, dword ptr [rsp + 0x4e0]",
           0x1144: "lea rcx, [rsp + 0x4e8]", 0x114C: "movups xmm0, xmmword ptr [rcx]",
           0x114F: "movaps xmmword ptr [rsp + 0x2e0], xmm0",
           0x1157: "movdqu xmm1, xmmword ptr [rsp + 0x4f8]", 0x1160: "cmp eax, 1",
           0x1169: "movdqa xmmword ptr [rsp + 0x50], xmm1",
           0x116F: "mov rax, qword ptr [rsp + 0xd60]", 0x1177: "test rax, rax",
           0xCA2: "movaps xmm0, xmmword ptr [rsp + 0x2e0]", 0xCAA: "movaps xmmword ptr [rsp + 0xd60], xmm0",
           0xCB2: "movdqa xmm0, xmmword ptr [rsp + 0x50]", 0xCB8: "movdqa xmmword ptr [rsp + 0xd70], xmm0",
           0x2794: "cmp qword ptr [rsp + 0xd60], 0", 0x27A7: "movdqa xmm0, xmmword ptr [rsp + 0xd60]",
           0x27B0: "movdqa xmm1, xmmword ptr [rsp + 0xd70]", 0x27B9: "movdqa xmmword ptr [rsp + 0xe0], xmm1",
           0x27C2: "movdqa xmmword ptr [rsp + 0xd0], xmm0", 0x3AD4: "movaps xmm0, xmmword ptr [rsp + 0xd0]",
           0x3ADC: "movdqa xmm1, xmmword ptr [rsp + 0xe0]", 0x3AE5: "movdqu xmmword ptr [rsp + 0x930], xmm1",
           0x3AEE: "movups xmmword ptr [rsp + 0x920], xmm0"})
    g.call(0x1138, BYTES)
    g.branch(0x1127, "jne", 0x3744)
    g.branch(0x1163, "je", 0x2A89)
    g.branch(0x117A, "je", 0xCA2)
    g.branch(0x27A1, "je", 0x2FF3)
    g.cut(0xCAA, 0x1169)
    g.cut(0x1169, 0x1138)
    g.word(0xCA2, 0x2E0, 0x114F)
    g.word(0xCB2, 0x50, 0x1169)
    g.word(0x2794, 0xD60, 0x129, 0xCAA)
    g.stable(0x111E, 0x116F, 0xD60, 8)
    g.stable(0x129, 0x2794, 0xD60, 8, exclude={(0x117A, 0xCA2), (0x119B, 0xCA2)})
    transfer(g, 0xCB8, 0x27A7, 0xD60)
    g.cut(0x3AEE, 0x27C2)
    transfer(g, 0x27C2, 0x3AD4, 0xD0)
    transfer(g, 0x3AEE, 0x2365, 0x920)
    # Sequence: the many error paths reaching +42a all set r8d=2. Only
    # the successful path loading r8 from +c0 can take the packing branch.
    g.call(0x2E5E, BYTES)
    g.ops({0x2E59: "lea rdi, [rsp + 0x10]", 0x2E63: "mov rdi, qword ptr [rsp + 0x18]",
           0x2E68: "mov r15, qword ptr [rsp + 0x20]", 0x2E6D: "movdqu xmm1, xmmword ptr [rsp + 0x28]",
           0x2E73: "cmp byte ptr [rsp + 0x10], 0", 0x3FAF: "test rdi, rdi",
           0x3FB8: "mov qword ptr [rsp + 0x408], r15", 0x3FC0: "movdqu xmmword ptr [rsp + 0x410], xmm1",
           0x3FC9: "mov qword ptr [rsp + 0x400], rdi", 0x4823: "movups xmm0, xmmword ptr [rsp + 0x400]",
           0x482B: "movups xmm1, xmmword ptr [rsp + 0x410]", 0x4833: "movaps xmmword ptr [rsp + 0x8c0], xmm0",
           0x483B: "movaps xmmword ptr [rsp + 0x8d0], xmm1", 0x49F4: "mov r8, qword ptr [rsp + 0xc0]",
           0x42A: "cmp r8d, 2", 0x5F6: "movaps xmm0, xmmword ptr [rsp + 0x8c0]",
           0x607: "movdqa xmm1, xmmword ptr [rsp + 0x8d0]", 0x610: "movdqu xmmword ptr [rsp + 0x930], xmm1",
           0x619: "movups xmmword ptr [rsp + 0x920], xmm0"})
    g.branch(0x2E78, "je", 0x3FAF)
    g.branch(0x3FB2, "je", 0x41EE)
    g.branch(0x42E, "jne", 0x5F6)
    failures = (0x3CC, 0x21F6, 0x23F6, 0x290D, 0x2CB3, 0x2EE8, 0x4A82)
    g.origins(0x42A, "r8", *sorted((*failures, 0x49F4)))
    g.ops({off: "mov r8d, 2" for off in failures})
    g.cut(0x49F4, 0x483B)
    g.cut(0x3FC9, 0x2E5E)
    g.cut(0x2216, 0x619)
    transfer(g, 0x3FC9, 0x4823, 0x400)
    transfer(g, 0x483B, 0x5F6, 0x8C0)
    transfer(g, 0x619, 0x2216, 0x920)
    g.copy(0x2216, 0x300, 0x4E0, 0x8E0)
    transfer(g, 0x2216, 0x2365, 0x520)


def sealed(graph):
    g = graph(SEALED)
    errors(graph, SEALED, 0x341F310, {0xDC7: 0x18027B0, 0x1222: 0x22B1470, 0x1377: 0x22AD680},
           (0x1160, 0x142F), 0x1321)
    g.call(0x2AC, HEADER)
    g.call(0xC3A, HEADER)
    g.call(0x103F, 0x22AE320)
    error_only(graph(0x22AE320), 2)
    g.call(0x111E, 0x22AD680)
    g.ops({0x138: "mov qword ptr [rsp + 0x788], 2", 0x16D: "mov qword ptr [rsp + 0x788], rbp",
           0x291: "cmp dword ptr [rsp + 0x788], 2", 0x29F: "lea rdi, [rsp + 0x160]",
           0x2B7: "mov rbp, qword ptr [rsp + 0x160]", 0x2F0: "cmp rbp, 2",
           0x30D: "cmp dword ptr [rsp + 0x788], 2", 0xF44: "mov r12, qword ptr [rsp + 0x788]",
           0xF4C: "cmp r12, 2", 0xC2D: "lea rdi, [rsp + 0x480]", 0xC3F: "mov r12, qword ptr [rsp + 0x480]",
           0xC61: "cmp r12, 2", 0x102F: "lea rdi, [rsp + 0xaa8]", 0x1110: "lea rdi, [rsp + 0xaa8]",
           0x1078: "mov qword ptr [rsp + 0x788], 2"})
    g.branch(0x299, "jne", 0x14D5)
    g.branch(0x2F4, "je", 0x11C4)
    g.branch(0x315, "je", 0x16D)
    g.branch(0xF50, "jne", 0x122C)
    g.branch(0xC65, "jne", 0xE5D)
    g.word(0xF44, 0x788, 0x138, 0x16D)
    g.stable(0x291, 0x30D, 0x788, 4)
    g.stable(0x138, 0xF44, 0x788, 8, exclude={(0x315, 0x16D), (0x33E, 0x16D)})
    g.cut(0x126D, 0xF50)
    g.cut(0x1311, 0x12E0, 0x103F, 0x111E)
    g.cut(0x10BD, 0xF32, 0x1078)
    g.copy(0x1321, 0x320, "rdi", 0xAA8, 0x788)
    # +0x28 is the split point, so the receiver starts at +0x18 of each suffix.
    for off, n, dst, src in ((0x307, 0x2D8, 0x480, 0x188), (0x1B9, 0x2D8, 0x7B0, 0x480),
                             (0x126D, 0x2D8, 0xDC8, 0x7B0), (0x12E0, 0x2DF, 0xAD0, 0xDC8),
                             (0xE7C, 0x2D8, 0xAD0, 0x4A8), (0xEE9, 0x2F8, 0x188, 0xAD0),
                             (0xF32, 0x320, 0x788, 0x160)):
        g.copy(off, n, dst, src)
    for src, dst, at in ((0x2AC, 0x307, 0x1A0), (0x307, 0x1B9, 0x498), (0x1B9, 0x126D, 0x7C8),
                         (0x126D, 0x12E0, 0xDE0), (0x12E0, 0x1321, 0xAE8),
                         (0xC3A, 0xE7C, 0x4C0), (0xE7C, 0xEE9, 0xAE8),
                         (0xEE9, 0xF32, 0x1A0), (0xF32, 0x1321, 0x7C8)):
        transfer(g, src, dst, at)


def block(graph):
    g = graph(BLOCK)
    errors(graph, BLOCK, 0x345C8B0, {0xE8C: 0x1802490, 0x152C: 0x22B1A30, 0x1674: 0x22AD780},
           (0x121A, 0x14FD), 0x1663)
    g.call(0x70B, SEALED)
    g.call(0xA53, SEALED)
    g.call(0x1036, 0x22AE140)
    error_only(graph(0x22AE140), 2)
    g.call(0x11D8, 0x22AD780)
    g.ops({0x142: "mov qword ptr [rsp + 0x840], 2", 0x175: "mov qword ptr [rsp + 0x840], r13",
           0x6F0: "cmp dword ptr [rsp + 0x840], 2", 0x6FE: "lea rdi, [rsp + 0x170]",
           0x710: "mov r13, qword ptr [rsp + 0x170]", 0x749: "cmp r13, 2",
           0x76E: "cmp dword ptr [rsp + 0x840], 2", 0xFF4: "cmp dword ptr [rsp + 0x840], 2",
           0xA46: "lea rdi, [rsp + 0x840]", 0xA58: "mov r15, qword ptr [rsp + 0x840]",
           0xA7A: "cmp r15, 2", 0x1624: "mov qword ptr [rsp + 0x4d8], 2"})
    for k, op, dst in ((0x6F8, "jne", 0x1944), (0x74D, "je", 0x1388), (0x776, "je", 0x175),
                       (0xFFC, "jne", 0x1233), (0xA7E, "jne", 0xCE7)):
        g.branch(k, op, dst)
    g.word(0xFF4, 0x840, 0x142, 0x175)
    g.stable(0x6F0, 0x76E, 0x840, 4)
    g.stable(0x142, 0xFF4, 0x840, 4, exclude={(0x776, 0x175), (0x79F, 0x175)})
    g.cut(0x1248, 0xFFC)
    for k in (0x1036, 0x11D8):
        require(g._origin(g.start+k, "rdi") == {0xB60}, "block alternate failure buffer")
    g.cut(0x1051, 0x16EA, 0x1036, 0x11D8)
    g.cut(0x1653, 0x115E, 0x1624)
    g.copy(0x1663, 0x368, "rdi", 0xB60, 0x4D8)
    for off, n, dst, src in ((0x768, 0x2F8, 0x4D8, 0x198), (0x1C2, 0x2F8, 0x868, 0x4D8),
                             (0x1248, 0x320, 0x4D8, 0x840), (0x15B8, 0x2F8, 0xEC8, 0x868),
                             (0x16EA, 0x2F8, 0xB88, 0xEC8), (0xCFC, 0x2F8, 0xEF0, 0x868),
                             (0x10BD, 0x320, 0xB60, 0xEC8), (0x1112, 0x340, 0x198, 0xB88),
                             (0x115E, 0x368, 0x4D8, 0x170)):
        g.copy(off, n, dst, src)
    for src, dst, at in ((0x70B, 0x768, 0x1B0), (0x768, 0x1C2, 0x4F0), (0x1C2, 0x1248, 0x880),
                         (0x1248, 0x15B8, 0x880), (0x15B8, 0x16EA, 0xEE0), (0x16EA, 0x1663, 0xBA0),
                         (0xA53, 0xCFC, 0x880), (0xCFC, 0x10BD, 0xF08), (0x10BD, 0x1112, 0xBA0),
                         (0x1112, 0x115E, 0x1B0), (0x115E, 0x1663, 0x518)):
        transfer(g, src, dst, at)


def wrapped(graph):
    g = graph(ENUM)
    g.call(0x110, BLOCK)
    g.call(0x1EF, 0x18BF580)
    error_only(graph(0x18BF580), 2)
    failures = (0x9D, 0x12E, 0x15D, 0x211, 0x245, 0x277)
    g.ops({pc: "mov qword ptr [rbx], 2" for pc in failures})
    g.ops({0x106: "lea rdi, [rsp + 8]", 0x115: "cmp dword ptr [rsp + 8], 2",
           0x1EA: "lea rdi, [rsp + 8]", 0x1F4: "cmp dword ptr [rsp + 8], 2"})
    g.branch(0x11A, "jne", 0x169)
    g.branch(0x1F9, "jne", 0x280)
    g.copy(0x176, 0x368, "rdi", 8)
    transfer(g, 0x110, 0x176, 0x48)
    g.exits(*failures, 0x176, exclude={(0x1F9, 0x280)})
    require(0x28D not in g.walk(exclude={(0x1F9, 0x280)}), "alternate success")


def admit(graph):
    c = graph(0x176CC20)
    c.copy(0xCA, 0x300, 0x70, "rsi")
    c.copy(0x140, 0x300, "rdi", 0x70)
    c.ops({0xF0: "mov qword ptr [rsp + 0x370], 2", 0x104: "mov rax, qword ptr [rsp + 0x370]",
           0x10C: "cmp rax, 2", 0x181: "mov qword ptr [rbx + 0x300], 2"})
    c.word(0x104, 0x370, 0xF0)
    c.branch(0x110, "jne", 0x1A7)
    c.stable(0xCA, 0x140, 0xB0, 32, exclude={(0x110, 0x1A7)})
    c.cut(0x140, 0xCA)
    c.cut(0x181, 0x140)
    c.exits(0x181)
    g = graph(ADMIT)
    g.call(0x15, c.start)
    g.origins(0x15, "rsi", "rsi")
    g.ops({0xD: "lea rdi, [rsp + 0xd0]", 0x1B: "mov rax, qword ptr [rsp + 0x3d0]",
           0x23: "cmp rax, 2", 0x4F: "lea rsi, [rsp + 0xd0]", 0x7C: "cmp eax, 0xffff",
           0x1F5: "mov word ptr [rbx + 0x10], 0x165", 0x1FB: "mov qword ptr [rbx], 1",
           0x2CE: "lea rdi, [rbx + 8]", 0x2D2: "lea rsi, [rsp + 0xd0]",
           0x2DA: "mov edx, 0x378", 0x2E5: "mov qword ptr [rbx], 0"})
    g.branch(0x27, "jne", 0x2F1)
    g.call(0x57, 0x1426DC0)
    for site in (0x81, 0x189, 0x194, 0x1C2, 0x285, 0x2BE, 0x2C8):
        g.branch(site, "je" if site == 0x285 else "jne", 0x1F5)
    g.call(0x2DF, "memcpy")
    g.cut(0x22A, 0x1FB)
    g.cut(0x2E5, 0x2DF)
    g.exits(0x22A, 0x2E5)
    require(0x2DF not in g.walk(0x22A) and 0x22A not in g.walk(0x2DF), "not distinct outcomes")
    for site in (0x22A, 0x2DF):
        g.stable(0x15, site, 0x110, 32, exclude={(0x27, 0x2F1)})
        g.cut(site, 0x15)


def outer(graph):
    g = graph(READER)
    g.ops({0x142: "mov qword ptr [rsp + 0xd80], 2",
           0x1D9: "cmp dword ptr [rsp + 0x1530], 2", 0x4D4: "cmp dword ptr [rsp + 0xd80], 1",
           0x4FD: "mov r15, qword ptr [rsp + 0x610]", 0x525: "cmp r15, 2",
           0x804: "cmp dword ptr [rsp + 0xd80], 2", 0x822: "cmp dword ptr [rsp + 0x610], 2",
           0xC7B: "cmp dword ptr [rsp + 0x230], 1", 0x867: "mov r15d, 2",
           0xCFE: "mov qword ptr [rsp + 0x9a0], 2",
           0xD0A: "mov r15d, 2", 0xD9A: "mov r15, qword ptr [rsp + 0x9a0]",
           0xE14: "cmp r15, 2", 0xE39: "cmp dword ptr [rsp + 0xd80], 2",
           0xE73: "mov qword ptr [rsp + 0xd80], r15", 0x2836: "cmp dword ptr [rsp + 0xd80], 2",
           0x283E: "setne al", 0x2841: "test al, r14b"})
    for off, op, dst in ((0x1E1, "jne", 0x4BE), (0x4DC, "je", 0x1FAC), (0x529, "jne", 0x14F7),
                         (0x80C, "jne", 0x2970), (0x832, "jne", 0xC65), (0xC83, "jne", 0xD7F),
                         (0xE18, "je", 0x1ECB), (0xE41, "je", 0xE73), (0x284A, "je", 0x287C)):
        g.branch(off, op, dst)
    g.origins(0xE14, "r15", 0x867, 0xD0A, 0xD9A)
    g.word(0xE39, 0xD80, 0x142, 0xE73)
    g.word(0x2836, 0xD80, 0x142, 0xE73)
    # Speculative CFG with both outcomes retained reaches the replacement drop.
    # On an ordinary path, however, both tests refer to the same unmodified tag.
    g.cut(0xE63, 0x804)
    g.cut(0xE63, 0xE39)
    g.cut(0xE63, exclude={(0x80C, 0x812)})
    g.cut(0xE63, exclude={(0xE41, 0xE43)})
    g.stable(0x804, 0xE39, 0xD80, 4)
    # The error builder at +cf9 cannot contribute to a successful replacement.
    # The two result buffers and two memcpy destinations all miss the old tag.
    active = g.region(0x804, 0xE39, exclude={(0x832, 0x838), (0xC83, 0xC89)})
    sizes = {0x81D: 0x368, 0xC75: 0x380, 0xD94: 0x378, 0xE33: 0x350}
    require([k for k in active if g.at(k).mnemonic == "call"] == list(sizes), "replacement calls")
    for k, n in sizes.items():
        dst, = g._origin(g.start+k, "rdi")
        require(dst + n <= 0xD80 or dst >= 0xD84, "replacement tag overwritten")
        g.record("disjoint result buffer", call=hex(k), destination=hex(dst), size=hex(n))
    require(0xE63 in g.ordinary and 0xE63 not in g.walk(exclude={(0xE41, 0xE43)}),
            "replacement contradiction")
    # The map guard at +2836 alone is insufficient if the bit in r14b is clear.
    g.stable(0x142, 0x2836, 0xD80, 4, exclude={(0xE41, 0xE73), (0xE6E, 0xE73)})
    g.stable(0xE73, 0x2836, 0xD80, 4)
    g.ops({0x21A7: "xor r14d, r14d", 0x2246: "mov r14b, 1", 0x2751: "mov r14b, 1",
           0x1559: "cmp r12d, 1", 0x72C: "dec r12d", 0x752: "test rax, rax"})
    g.origins(0x2841, "r14", 0x21A7, 0x2246, 0x2751)
    g.origins(0x2841, "rax", 0x283E)
    g.branch(0x155D, "jne", 0x1621)
    g.branch(0x15A7, "jmp", 0x2653)
    g.call(0x157E, 0x17FBB40)
    g.branch(0x755, "je", 0x1738)
    require(0x2673 in g.walk(0x150C, stop={0x1621}) and
            0x286C in g.walk(0xEFE, stop={0x804, 0x21A7, 0x2246}) and
            0x2751 in g.walk(0x1738), "missing cleanup continuations")
    g.cut(0x286C, 0x2836)
    g.cut(0x2836, 0x142)
    g.cut(0x2836, 0xEFE, start=0xE73)
    g.cut(0x2673, 0x150C)
    g.cut(0xE73, 0xE33)
    for off, n, dst, src in ((0x4F7, 0x378, 0x610, 0xD88), (0x150C, 0x350, 0x18C8, 0x638),
                             (0xD94, 0x378, 0x9A0, 0x238), (0xE33, 0x350, 0x18A0, 0x9C8),
                             (0xEFE, 0x350, 0xDA8, 0x18A0)):
        g.copy(off, n, dst, src)
    for src, dst, at in ((0x1D4, 0x4CE, 0x1570), (0x81D, 0xC75, 0x650), (0x4CE, 0x4F7, 0xDC8),
                         (0xC75, 0xD94, 0x278), (0x4F7, 0x150C, 0x650), (0x150C, 0x2673, 0x18E0),
                         (0xD94, 0xE33, 0x9E0), (0xE33, 0xEFE, 0x18B8), (0xEFE, 0x286C, 0xDC0)):
        transfer(g, src, dst, at)
    # Include the previous mechanical four-word ABI and direct chain checks.
    result = dict(outer=archive(g.binary), receivers={})
    for a in (READER, ADMIT):
        c = graph(a)
        for pc in SITES[a]:
            row = drops(c, c.at(pc))
            require(row["mechanism"] == "bytes_archive_header_drop", "receiver type")
            result["receivers"][hex(a+pc)] = row["evidence"]
    return result


def borrowed_hash(graph):
    """Corroborate reads of the same data and length in the admission hash path."""
    g = graph(0x1426DC0)
    g.call(0x3E, 0x1427910)
    g.origins(0x3E, "rdi", "rsi")
    rlp = graph(0x1427910)
    rlp.call(0x17, 0x14268E0)
    rlp.origins(0x17, "rdi", "rdi")
    rlp.ops({0x235: "mov r13, qword ptr [r12 + 0x48]", 0x23A: "mov rbp, qword ptr [r12 + 0x50]",
             0x290: "mov r13, qword ptr [r12 + 0x48]", 0x295: "mov rbp, qword ptr [r12 + 0x50]"})
    length = graph(0x14268E0)
    length.ops({0x101: "mov r9, qword ptr [rdi + 0x50]", 0x142: "mov rdx, qword ptr [rdi + 0x48]"})
    for g, reg, sites in ((rlp, "r12", (0x235, 0x23A, 0x290, 0x295)), (length, "rdi", (0x101, 0x142))):
        for k in sites:
            g.origins(k, reg, "rdi")
        for pc in g.ordinary:
            op = g.at(pc)
            for arg in op.operands:
                if arg.type == MEM and arg.mem.base and op.reg_name(arg.mem.base) == reg:
                    require(not arg.access & cs.CS_AC_WRITE, "direct mutation of borrowed header")
        g.record("read-only direct base accesses", register=reg)
