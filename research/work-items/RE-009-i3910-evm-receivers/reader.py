"""Bound the Bytes producers accepted by the mode-one reader, including non-buffer exits."""
from proof import (
    ARRAY, DEC, EVEN, HEX, HEX_VEC, MALLOC, NUM, ODD, RAW, READER, SHARED, STATIC, SWITCHES,
    by_address, detail, direct, exits, flow, guards, hexes, methods, origins, require, sha,
    straight, table_ref, verify_ops,
)


def diagnostic(b, a):
    g = flow(b, a)
    require(len(g.code) == len(g.live) and g.code[-1].mnemonic == "ret"
            and all(g.succ[x.address] == {y.address} for x, y in zip(g.code, g.code[1:])),
            "return-only diagnostic")
    writes = [i for i in g.code if i.mnemonic == "mov" and i.op_str == "qword ptr [rbx], 1"]
    require(len(writes) == 1 and writes[0] == g.code[-5], "diagnostic discriminant")
    origins(g, writes[0].address - a, "rbx")
    return dict(store=detail(writes[0]), end=detail(g.code[-1]))


def numbers(b):
    g = flow(b, NUM)
    ops = verify_ops(g, {1: "movzx r8d, dl", 5: "lea eax, [r8 - 0xc0]", 0xc: "cmp eax, 0x20",
                         0xf: "ja 0x3435f1b", 0x23: "jmp rax", 0x1e2: "mov qword ptr [rdi], 1",
                         0x22e: "mov qword ptr [rdi], 1"})
    returns = [i.address - NUM for i in g.code if i.mnemonic == "ret"]
    calls = [i for i in g.code if i.mnemonic == "call"]
    require((len(returns), len(calls)) == (16, 14), "numeric exits")
    leaves = {b.dest(i) for i in calls}
    require(len(leaves) == 12, "distinct numeric diagnostics")
    rows = {hex(a): diagnostic(b, a) for a in sorted(leaves)}
    gates = {0x1e2: "error", 0x22e: "error"}
    for i in calls:
        gates[i.address - NUM] = hex(b.dest(i))
    for off in gates:
        origins(g, off, "rdi")
        straight(g, off, next(k for k in returns if k > off))
    return dict(checks=ops, leaves=rows, exits=exits(g, gates, returns))


def switches(b):
    rows = []
    for f, pc, reg, (base, count) in zip((READER, READER, NUM), (0x92, 0xd4, 0x23),
                                         ("r9", "r9", "rax"), SWITCHES):
        g = flow(b, f)
        t = g.tables[f + pc]
        require((t["index"], t["base"], len(t["entries"])) == (reg, base, count), "dispatch")
        rows.append(dict(jump=detail(g.ins[f + pc]), base=hex(base), index=reg, count=count,
                         sha256=sha(b.read(".rodata", base, 4 * count)), targets=hexes(set(t["entries"]))))
    return rows


def sequence(b):
    """The 32-bit count and the Vec's capacity are identical on each successful iteration."""
    g = flow(b, ARRAY)
    checks = verify_ops(g, {
        0x11: "mov r12d, dword ptr [rsi + 8]", 0x15: "test r12, r12", 0x18: "je 0x3efac11",
        0x21: "mov rdi, r12", 0x33: "mov qword ptr [rsp], r12",
        0x37: "mov qword ptr [rsp + 8], rax", 0x3c: "mov qword ptr [rsp + 0x10], 0",
        0x48: "lea ebp, [r12 - 1]", 0x4d: "jmp 0x3efab1a",
        0x50: "mov rax, qword ptr [rsp + 8]", 0x55: "mov byte ptr [rax + r13], r12b",
        0x59: "inc r13", 0x5c: "mov qword ptr [rsp + 0x10], r13",
        0x61: "add ebp, -1", 0x64: "jae 0x3efabd4", 0x6a: "mov dword ptr [r14 + 8], ebp",
        0xe6: "lea rdi, [rsp + 0x18]", 0xeb: "mov rsi, r15",
        0xff: "cmp al, 9", 0x101: "jne 0x3efac40", 0x107: "mov r13, qword ptr [rsp + 0x10]",
        0x10c: "cmp r13, qword ptr [rsp]", 0x110: "jne 0x3efab00", 0x116: "mov rdi, rsp",
        0x11f: "jmp 0x3efab00", 0x124: "mov r15, qword ptr [rsp]",
        0x128: "mov r14, qword ptr [rsp + 8]", 0x12d: "cmp r13, r15", 0x130: "jne 0x3efaca0",
        0x136: "test r13, r13", 0x139: "je 0x3efac11", 0x13b: "test r14b, 1",
        0x13f: "jne 0x3efacd4", 0x14d: "mov qword ptr [rbx + 0x18], r13",
        0x169: "xorps xmm0, xmm0", 0x16c: "movups xmmword ptr [rbx + 0x18], xmm0",
        0x1d1: "mov qword ptr [rbx], 1", 0x207: "mov qword ptr [rax + 0x10], 1",
        0x228: "mov qword ptr [rbx + 0x18], r13", 0x237: "mov qword ptr [rbx + 8], rax",
        0x23b: "mov qword ptr [rbx], 0"})
    for off, target in ((0x24, MALLOC), (0xee, 0x14bae70), (0x119, 0x141e080)):
        checks.append(direct(g, off, target))
    for off, reg in ((0x21, "r12"), (0x33, "r12"), (0x48, "r12")):
        origins(g, off, reg, [(0x11, "r12")])
    origins(g, 0x55, "r13", [(0x107, "r13")])
    origins(g, 0x6a, "rbp", [(0x48, "rbp"), (0x61, "rbp")])
    origins(g, 0x61, "rbp", [(0x48, "rbp"), (0x61, "rbp")])
    origins(g, 0x12d, "r13", [(0x59, "r13")])
    origins(g, 0x1d1, "rbx")
    origins(g, 0x237, "rbx")
    for off, slot, writers in ((0x107, 16, [0x3c, 0x5c]), (0x10c, 0, [0x33]),
                               (0x124, 0, [0x33]), (0x128, 8, [0x37])):
        require(g.spills(ARRAY + off, slot)[0] == [ARRAY + w for w in writers], "array stack words")
    for start, stop in ((0x33, 0x4d), (0x50, 0x64), (0x107, 0x110), (0x124, 0x130)):
        straight(g, start, stop)
    require(g.pred[ARRAY + 0x6a] == {ARRAY + 0x4d, ARRAY + 0x64}
            and g.pred[ARRAY + 0x50] & g.live == {ARRAY + 0x110, ARRAY + 0x11f},
            "array loop entries")
    # If k elements have already been written then 0 <= k < N <= 2**32-1,
    # rbp.low32 = N-k-1, [rsp] = N and [rsp+16] = k. The equality branch at
    # +110 cannot grow, so +59 writes k+1. Adding 0xffffffff to ebp lacks
    # carry exactly at zero. +64 therefore exits exactly when k+1 == N.
    return dict(checks=checks, invariant="k<N, cap=N, len=k, ebp=N-k-1",
                guards=guards(g, {(0x18, 0x1e): [0x6a], (0x101, 0x107): [0x55],
                                  (0x64, 0x124): [0x12d]}),
                returns=exits(g, {0x1d1: "error", 0x170: "zero", 0x155: "even", 0x230: "odd"},
                              [0x253], [(0x110, 0x116), (0x130, 0x1f0), (0x139, 0x161)]))


def hex_string(b):
    h = flow(b, HEX_VEC)
    err = "movabs {}, 0x8000000000000000"
    checks = verify_ops(h, {
        0x3b: "shr rdi, 1", 0x3e: "mov qword ptr [rsp], rdi", 0x42: "je 0x167b041",
        0x53: "mov r12, rax", 0x5f: err.format("rax"), 0x69: "mov qword ptr [rbx], rax",
        0x71: "mov r12d, 1", 0x77: err.format("rbp"), 0x14d: "mov qword ptr [rbx], rbp",
        0x239: "mov qword ptr [rbx], rsi", 0x23c: "mov qword ptr [rbx + 8], r12",
        0x240: "mov qword ptr [rbx + 0x10], rsi"})
    checks.append(direct(h, 0x44, MALLOC))
    for off in (0x69, 0x14d, 0x239):
        origins(h, off, "rbx")
    origins(h, 0x69, "rax", [(0x5f, "rax")])
    origins(h, 0x14d, "rbp", [(0x77, "rbp")])
    origins(h, 0x23c, "r12", [(0x44, "rax"), (0x71, "r12")])
    straight(h, 0x239, 0x240)
    vec_exits = exits(h, {0x69: "error", 0x14d: "error", 0x240: "len=cap"}, [0x255])

    g = flow(b, HEX)
    checks.extend(verify_ops(g, {
        0x17: "lea rdi, [rsp + 0x18]", 0x22: "mov r14, qword ptr [rsp + 0x18]",
        0x27: "mov rax, r14", 0x2a: "neg rax", 0x2d: "jo 0x3efaf94",
        0x33: "mov r15, qword ptr [rsp + 0x20]", 0x38: "mov r12, qword ptr [rsp + 0x28]",
        0x3d: "cmp r12, r14", 0x40: "jne 0x3efaf16", 0x42: "test r14, r14",
        0x45: "je 0x3efaf4e", 0x47: "test r15b, 1", 0x4b: "jne 0x3efaf66",
        0x55: "mov qword ptr [rbx + 0x18], r14", 0x81: "mov qword ptr [rax + 0x10], 1",
        0xa6: "xorps xmm0, xmm0", 0xa9: "movups xmmword ptr [rbx + 0x18], xmm0",
        0xba: "mov qword ptr [rbx + 0x18], r14", 0xc9: "mov qword ptr [rbx + 8], rax",
        0xcd: "xor eax, eax", 0xcf: "mov qword ptr [rbx], rax", 0x167: "mov eax, 1",
        0x16c: "jmp 0x3efaf7f"}))
    checks.append(direct(g, 0x1c, HEX_VEC))
    origins(g, 0xcf, "rax", [(0xcd, "rax"), (0x167, "rax")])
    origins(g, 0xcf, "rbx")
    straight(g, 0x17, 0x40)
    return dict(checks=checks, vec_returns=vec_exits,
                returns=exits(g, {0x167: "error", 0x5d: "even", 0xad: "zero", 0xc2: "odd"},
                              [0xe3], [(0x40, 0x66)]))


def raw(b):
    g = flow(b, RAW)
    checks = verify_ops(g, {
        0xb: "test rdx, rdx", 0xe: "je 0x3efa278", 0x10: "mov r14, rdx",
        0x16: "mov rdi, rdx", 0x24: "mov r15, rax", 0x36: "test r15b, 1",
        0x3a: "jne 0x3efa290", 0x47: "mov qword ptr [rbx + 0x18], r14",
        0x60: "xorps xmm0, xmm0", 0x63: "movups xmmword ptr [rbx + 0x18], xmm0",
        0x74: "mov qword ptr [rbx + 0x18], r14", 0x83: "mov qword ptr [rbx + 8], rax",
        0x87: "mov qword ptr [rbx], 0"})
    checks.extend([direct(g, 0x19, MALLOC), direct(g, 0x30, "memcpy")])
    for off in (0x47, 0x74):
        origins(g, off, "r14", [(0, "rdx")])
    return dict(checks=checks, guards=guards(g, {(0xe, 0x58): [0x67], (0xe, 0x10): [0x4f, 0x7c]}),
                returns=exits(g, {0x4f: "even", 0x67: "zero", 0x7c: "odd"}, [0x9c]))


def transit(b):
    """Audit all normal exits from the mode-one reader before narrowing the three consumers."""
    g = flow(b, READER)
    w = flow(b, 0x3d484f0)
    d = flow(b, DEC)
    wrapper = verify_ops(w, {
        0x30: "mov byte ptr [rsp + 0x40], 1", 0x35: "mov word ptr [rsp + 0x42], 0x20",
        0x41: "lea rsi, [rsp + 0x20]", 0x4b: "cmp byte ptr [rsp + 0x60], 9",
        0x50: "jne 0x3d48555", 0x52: "mov rax, qword ptr [rsp + 0x68]",
        0x57: "mov qword ptr [rbx + 8], rax"})
    wrapper += [direct(w, 0x46, DEC), direct(d, 0x18, READER)]
    wrapper.extend(verify_ops(d, {0x10: "mov rdi, rsp", 0x13: "mov edx, 1"}))
    straight(w, 0x30, 0x57)
    origins(d, 0x18, "rsi", [(0, "rsi")])
    origins(d, 0x18, "rdx", [(0x13, "rdx")])
    checks = verify_ops(g, {
        0xc: "movzx eax, byte ptr [rsi + 0x20]", 0x19: "cmp al, 1", 0x1b: "jne 0x31a0a90",
        0x2d: "movzx eax, byte ptr [r8]", 0x3c: "test al, al", 0x3e: "js 0x31a0a5e",
        0x4e: "mov r9b, 0xe0", 0x51: "cmp al, 0xdf", 0x53: "ja 0x31a0aab",
        0x78: "cmp al, 0xc0", 0x7a: "jb 0x31a0ccd", 0x80: "movzx r9d, al", 0x92: "jmp r10",
        0xbc: "cmp r9d, 0x11", 0xc0: "ja 0x31a0e85", 0xd4: "jmp r9",
        0x122: "lea rdi, [rsp + 0x58]", 0x134: "mov eax, dword ptr [rsp + 0x58]",
        0x152: "cmp eax, 1", 0x155: "jne 0x31a112b", 0x175: "mov qword ptr [r14], 1",
        0x1b7: "lea rdi, [rsp + 0x58]", 0x1c9: "mov eax, dword ptr [rsp + 0x58]",
        0x1cd: "movups xmm0, xmmword ptr [rsp + 0x60]",
        0x1d2: "movaps xmmword ptr [rsp + 0x80], xmm0",
        0x1da: "movups xmm0, xmmword ptr [rsp + 0x70]",
        0x1df: "movaps xmmword ptr [rsp + 0x90], xmm0", 0x1e7: "cmp eax, 1",
        0x1ea: "jne 0x31a0db8", 0x20a: "mov qword ptr [r15], 1",
        0x3a8: "movaps xmm0, xmmword ptr [rsp + 0x80]",
        0x3b0: "movaps xmm1, xmmword ptr [rsp + 0x90]",
        0x3b8: "movaps xmmword ptr [rsp + 0x40], xmm1",
        0x3bd: "movaps xmmword ptr [rsp + 0x30], xmm0", 0x3cb: "je 0x31a1078",
        0x3e2: "mov qword ptr [rsp + 8], 1", 0x402: "jmp 0x31a1095",
        0x4d0: "test dl, dl", 0x4d2: "je 0x31a1033",
        0x564: "lea rdi, [rsp + 0x58]", 0x574: "cmp byte ptr [rsp + 0x58], 0",
        0x579: "je 0x31a1058", 0x5ad: "mov qword ptr [r15], 1", 0x60c: "mov qword ptr [rdi], 1",
        0x648: "movups xmm0, xmmword ptr [rsp + 0x60]",
        0x64d: "movups xmm1, xmmword ptr [rsp + 0x70]",
        0x652: "movups xmmword ptr [r15 + 0x18], xmm1", 0x657: "movups xmmword ptr [r15 + 8], xmm0",
        0x65c: "mov qword ptr [r15], 0", 0x668: "movaps xmm0, xmmword ptr [rsp + 0x30]",
        0x66d: "movaps xmm1, xmmword ptr [rsp + 0x40]",
        0x672: "movups xmmword ptr [rsp + 0x20], xmm1",
        0x677: "movups xmmword ptr [rsp + 0x10], xmm0", 0x67c: "mov qword ptr [rsp + 8], 0",
        0x685: "mov rdi, r15", 0x69e: "mov rax, qword ptr [rsp + 0x28]",
        0x6a3: "mov qword ptr [rdi + 0x20], rax", 0x6a7: "movups xmm0, xmmword ptr [rsp + 8]",
        0x6ac: "movups xmm1, xmmword ptr [rsp + 0x18]",
        0x6b1: "movups xmmword ptr [rdi + 0x10], xmm1", 0x6b5: "movups xmmword ptr [rdi], xmm0",
        0x6ce: "lea rdi, [rsp + 0x58]", 0x702: "movups xmm0, xmmword ptr [rsp + 0x58]",
        0x710: "movups xmmword ptr [rbx], xmm0"})
    for off, target in ((0xa5, NUM), (0x12f, 0x3eeabb0), (0x1c4, ARRAY), (0x4e1, RAW),
                        (0x56f, RAW), (0x5d0, HEX), (0x63e, 0x3efa580), (0x6de, 0x3ee9250)):
        checks.append(direct(g, off, target))
    for off, reg in ((0xa5, "rdi"), (0x175, "r14"), (0x20a, "r15"), (0x4e1, "rdi"),
                     (0x5ad, "r15"), (0x5d0, "rdi"), (0x60c, "rdi"), (0x65c, "r15"),
                     (0x6b5, "rdi"), (0x710, "rbx")):
        origins(g, off, reg)
    origins(g, 0x4d0, "rdx", [(0, "rdx")])
    for lo, hi in ((0x122, 0x155), (0x1b7, 0x1ea), (0x3a8, 0x3cb),
                   (0x564, 0x579), (0x648, 0x65c), (0x668, 0x67c),
                   (0x69e, 0x6b5), (0x6ce, 0x710)):
        straight(g, lo, hi)
    guards_used = guards(g, {
        (0x155, 0x71b): [0x746, 0x77e], (0x1ea, 0x3a8): [0x67c, 0x3e2],
        (0x3cb, 0x668): [0x67c], (0x4d2, 0x623): [0x63e], (0x579, 0x648): [0x65c]})
    blocked = [(0x155, 0x71b), (0x4d2, 0x623)]
    frontier = exits(g, {0xa5: "numeric error", 0x175: "map error", 0x20a: "sequence error",
                         0x3e2: "unconsumed sequence error", 0x4e1: "raw", 0x5ad: "error",
                         0x5d0: "hex or error", 0x60c: "error", 0x65c: "raw copy",
                         0x67c: "sequence copy", 0x710: "extension error"}, [0x622], blocked)
    return dict(wrapper=wrapper, checks=checks, guards=guards_used, returns=frontier,
                map_error=diagnostic(b, 0x3eeabb0), ext_error=diagnostic(b, 0x3ee9250))


def producers(b):
    visitors = methods.visitors(b, READER, methods.VISITORS)
    observed = {}
    for a, labels in {
        RAW: {0x4f: EVEN, 0x67: STATIC, 0x7c: ODD},
        ARRAY: {0x155: EVEN, 0x170: STATIC, 0x21b: SHARED, 0x230: ODD},
        HEX: {0x5d: EVEN, 0x95: SHARED, 0xad: STATIC, 0xc2: ODD},
    }.items():
        g = flow(b, a)
        observed[hex(a)] = [table_ref(g, off, "rax", table) for off, table in labels.items()]
        store, _ = methods.VISITORS[a]
        origins(g, store, "rax", [(off, "rax") for off in labels])
        require({int(item["load"]["pc"], 16) - a for item in visits(visitors, a)} == set(labels),
                "exact visitor table loads")
    return dict(switches=switches(b), gates=transit(b), numeric=numbers(b),
                array=sequence(b), hex=hex_string(b), raw=raw(b), table_refs=observed,
                excluded_mode_zero=visitors["visitors"]["0x3efa580"],
                successful_tables={"zero": [hex(STATIC)], "positive": hexes([ODD, EVEN])})


def visits(visitors, a):
    return visitors["visitors"][hex(a)]["definitions"]
