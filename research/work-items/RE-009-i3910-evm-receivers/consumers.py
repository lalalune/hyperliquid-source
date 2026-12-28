"""Nine Storage calls. The decoder owns its receiver. The other two functions borrow one."""
import json

from proof import (
    DEC, EMPTY, ENCODE, EVEN, FP, JOURNAL, MALLOC, ODD, SHARED, STATIC, TARGET,
    direct, exits, flow, guards, hexes, methods, origins, require, straight, table_ref, verify_ops,
)


def baseline(b):
    previous = json.loads((FP / "records.json").read_text(encoding="utf-8"))
    require(previous["target_sha256"] == TARGET, "baseline digest")
    old = {row["pc"]: row for row in previous["sites"] if int(row["start"], 16) in (JOURNAL, ENCODE, DEC)
           and row["mechanism"].startswith("bytes_")}
    require(len(old) == 9, "nine original sites")
    current = {}
    for a in (JOURNAL, ENCODE, DEC):
        g = flow(b, a)
        for off in methods.SITES[a]:
            i = g.ins[a + off]
            key = hex(i.address)
            proof = methods.drops(g, i)
            row = old[key]
            require((i.mnemonic, i.op_str) == (row["op"], row["operands"])
                    and all(row[k] == v for k, v in proof.items())
                    and row["classification"] == "dynamic" and not row["targets"], "site identity")
            current[key] = dict(start=hex(a), pc=key, method=row["mechanism"], evidence=proof["evidence"])
    require(set(current) == set(old), "site coverage")
    return current


def decoder(b):
    g = flow(b, DEC)
    checks = verify_ops(g, {
        0x1d: "mov rax, qword ptr [rsp + 8]", 0x27: "mov r14, qword ptr [rsp + 0x18]",
        0x31: "cmp dword ptr [rsp], 1", 0x35: "jne 0x391656b",
        0x4b: "cmp r14, 2", 0x4f: "jae 0x39165e7",
        0x51: "mov qword ptr [rsp + 0x80], rax", 0x71: "test r14, r14", 0x74: "jne 0x39165f2",
        0x76: "lea r14, [rsp + 0x98]", 0xa1: "mov rax, qword ptr [rsp + 0x80]",
        0xbc: "call qword ptr [rax + 0x20]", 0xc7: "cmp word ptr [rsi], 0x1ef",
        0xcc: "je 0x39166b6", 0x196: "mov qword ptr [rsp + 0xa0], rax",
        0x1b6: "cmp r14, 0x17", 0x1ba: "jne 0x39167c2", 0x1c0: "cmp word ptr [rsi], 0x1ef",
        0x1c5: "jne 0x39167c6", 0x1cb: "cmp byte ptr [rsi + 2], 0", 0x1cf: "jne 0x39167cb",
        0x2b9: "call qword ptr [rax + 0x20]", 0x2f0: "mov rax, qword ptr [rsp + 0x80]",
        0x30b: "call qword ptr [rax + 0x20]"})
    checks.append(direct(g, 0x2d1, 0x435059c))
    for off in (0x4b, 0x71, 0x1b6):
        origins(g, off, "r14", [(0x27, "r14")])
    origins(g, 0x2b9, "rax", [(0x1d, "rax")])
    require((DEC + 0x2d1, DEC + 0x2ed) in g.exceptional, "default initializer LSDA")
    dom = guards(g, {(0x35, 0x4b): [0xbc, 0x2b9, 0x30b], (0x74, 0x76): [0xbc, 0x30b],
                     (0x4f, 0xc7): [0x2b9], (0xcc, 0x196): [0x2b9], (0x2d1, 0x2ed): [0x30b]})
    return dict(checks=checks, guards=dom,
                lengths={hex(DEC + off): "positive" if off == 0x2b9 else "zero"
                         for off in methods.SITES[DEC]})


def legacy(b):
    # Either preserve the input table or construct another table after padding the code.
    a = 0x5bde030
    g = flow(b, a)
    checks = verify_ops(g, {
        0xe: "mov r13, rsi", 0x27: "mov r12, rdi", 0x35: "mov qword ptr [rsp + 8], r13",
        0x122: "mov rax, qword ptr [rsp + 8]", 0x132: "mov r13, qword ptr [rsp + 8]",
        0x174: "mov rax, r13", 0x17f: "mov rcx, qword ptr [rax]",
        0x1a0: "mov qword ptr [r12 + 0x20], rcx", 0x1a5: "mov qword ptr [r12 + 0x28], r13",
        0x1aa: "mov qword ptr [r12 + 0x30], r14", 0x1af: "mov qword ptr [r12 + 0x38], rax",
        0x212: "mov r13, qword ptr [rsp + 8]", 0x2e7: "cmp r14, rax", 0x2ea: "jne 0x5bde337",
        0x2ec: "test rax, rax", 0x2ef: "je 0x5bde366", 0x2f1: "test r13b, 1",
        0x2f5: "jne 0x5bde377", 0x325: "mov qword ptr [rax + 0x10], 1",
        0x351: "xor edx, edx", 0x353: "jmp 0x5bde1b8"})
    origins(g, 0x35, "r13", [(0, "rsi")])
    origins(g, 0x17f, "rax", [(0, "rsi"), (0x122, "rax"), (0x132, "r13"), (0x212, "r13")])
    for load in (0x122, 0x132, 0x212):
        require(g.spills(a + load, 8)[0] == [a + 0x35], "legacy input preservation")
    origins(g, 0x1a0, "r12")
    refs = {0x2fe: EVEN, 0x32d: SHARED, 0x336: STATIC, 0x347: ODD}
    origins(g, 0x1a0, "rcx", [(off, "rcx") for off in [0x17f, *refs]])
    loads = [table_ref(g, off, "rcx", table) for off, table in refs.items()]
    dom = guards(g, {(0x2ea, 0x2ec): [0x336], (0x2ef, 0x336): [0x33d]})
    straight(g, 0x2e7, 0x2ef)
    straight(g, 0x336, 0x345)
    # No write to the length between the zero test and storing it with the static table.
    for lo, hi in ((0x2e7, 0x2ef), (0x336, 0x345), (0x351, 0x353), (0x188, 0x1aa)):
        require(all("r14" not in g.writes[i.address] for i in g.code if a+lo <= i.address <= a+hi),
                "static legacy zero length")
    return dict(checks=checks, guards=dom, loads=loads,
                returns=exits(g, {0x17f: "input", **{k: hex(v) for k, v in refs.items()}}, [0x1e0]))


def carried(b):
    # Track table and length through the two different aggregate copies into the 128-byte Arc.
    g = flow(b, DEC)
    checks = verify_ops(g, {
        0xd2: "mov qword ptr [rsp + 0xa0], rax", 0xe2: "mov qword ptr [rsp + 0xb0], r14",
        0xf2: "mov rdi, rsp", 0xf5: "lea rsi, [rsp + 0xa0]",
        0x10c: "movups xmm2, xmmword ptr [rsp + 0x20]",
        0x111: "movups xmm3, xmmword ptr [rsp + 0x30]",
        0x151: "movups xmmword ptr [rsp + 0x30], xmm2", 0x156: "movups xmmword ptr [rsp + 0x40], xmm3",
        0x15b: "mov qword ptr [rsp + 0x50], r14", 0x16d: "mov edi, 0x80",
        0x17b: "jne 0x3916764", 0x196: "mov qword ptr [rsp + 0xa0], rax",
        0x1a6: "mov qword ptr [rsp + 0xb0], r14",
        0x1d5: "movups xmm0, xmmword ptr [rsp + 0xa0]",
        0x1dd: "movups xmm1, xmmword ptr [rsp + 0xb0]",
        0x1e5: "movups xmmword ptr [rsp + 0x40], xmm1", 0x1ea: "movups xmmword ptr [rsp + 0x30], xmm0",
        0x21a: "mov qword ptr [rsp + 0x50], 0x17", 0x230: "mov edi, 0x80",
        0x256: "movups xmm0, xmmword ptr [rsp + 0x50]", 0x25b: "movups xmmword ptr [rax + 0x50], xmm0",
        0x25f: "movups xmm0, xmmword ptr [rsp + 0x40]", 0x264: "movups xmmword ptr [rax + 0x40], xmm0",
        0x276: "movups xmm3, xmmword ptr [rsp + 0x30]", 0x27b: "movups xmmword ptr [rax + 0x30], xmm3",
        0x28a: "mov qword ptr [rbx + 8], rax", 0x28e: "mov byte ptr [rbx], 9"})
    checks.extend([direct(g, 0xfd, 0x5bde030), direct(g, 0x172, MALLOC), direct(g, 0x235, MALLOC)])
    for off in (0xd2, 0x196):
        origins(g, off, "rax", [(0x1d, "rax")])
    origins(g, 0x15b, "r14", [(0x27, "r14")])
    origins(g, 0x27b, "rax", [(0x172, "rax"), (0x235, "rax")])
    origins(g, 0x28a, "rbx")
    for lo, hi in ((0xd2, 0x17b), (0x196, 0x23e), (0x244, 0x287)):
        straight(g, lo, hi)
    require(g.pred[DEC + 0x244] == {DEC + 0x17b, DEC + 0x23e}, "Arc copy paths")
    return dict(checks=checks, legacy=legacy(b))


def encoders(b):
    original = methods.clones(b)
    for a, low, high, check, fallthrough, zero, branch, empty, call, copy, guard, extra in (
        (JOURNAL, 0xe0, 0x100, 0xee, 0xf1, 0xf7, 0xfa, 0x13e, 0x10d, 0x119, 0xfc,
         {0x10f: "mov qword ptr [rsp + 0x20], r15", 0x123: "mov qword ptr [rsp + 0x40], rax",
          0x14a: "movaps xmmword ptr [rsp + 0x40], xmm0", 0x147: "xorps xmm0, xmm0"}),
        (ENCODE, 0x10, 0x3e, 0x1e, 0x21, 0x2d, 0x30, 0xc5, 0x47, 0x54, 0x36,
         {0x4a: "mov qword ptr [rsp + 0x30], r15", 0x5d: "mov qword ptr [rsp + 0x10], rax",
          0xd1: "movaps xmmword ptr [rsp + 0x10], xmm0", 0xce: "xorps xmm0, xmm0"}),
    ):
        g = flow(b, a)
        base = "rsi" if a == JOURNAL else "rax"
        checks = verify_ops(g, {
            low: f"mov rcx, qword ptr [{base} + 0x40]", high: f"mov rdx, qword ptr [{base} + 0x38]",
            check: "cmp r15, rcx", fallthrough: "ja 0x38dcb65" if a == JOURNAL else "ja 0x391649a",
            zero: "test r15, r15", branch: f"je {a + empty:#x}", **extra})
        origins(g, call, "rcx", [(low, "rcx")])
        origins(g, call, "rdx", [(high, "rdx")])
        origins(g, zero, "r15", [(0xdc if a == JOURNAL else 0xc, "r15")])
        straight(g, call, copy)
        dom = guards(g, {(fallthrough, fallthrough+6): [call], (branch, guard): [call],
                         (branch, empty): [0x156 if a == JOURNAL else 0xdd]})
        original[hex(a)].update(checks=checks, guards=dom)
    return original
