"""Bytes method dispatch in contract payloads and archived block headers."""
from flow import Flow, detail, indirect, require, via_rip, register
from bindings import direct, result, verify_ops

EMPTY = 0x648C7D0
VISITORS = {
    0x3EFA220: (0x83, [0x4E1, 0x56F]),
    0x3EFA580: (0x1B5, [0x63E]),
    0x3EFAAB0: (0x237, [0x1C4]),
    0x3EFAEB0: (0xC9, [0x5D0]),
}
HEADER_VISITORS = {
    0x26912B0: (0x83, [0x339, 0x54F]),
    0x2691610: (0x237, [0x1B3]),
    0x2691ED0: (0xC9, [0x5A5]),
}
SITES = {
    0x183E710: {0x67F: 0x65F},
    0x1968F20: {0xE63: 0xE43, 0x2673: 0x2653, 0x286C: 0x284C},
    0x41D5D90: {0x22A: 0x20A},
    0x38DC850: {0x10D: 0xFC, 0x1B8: 0x1A4, 0x420: 0x40C},
    0x3916360: {0x47: 0x3A, 0x12A: 0x11C, 0x1A8: 0x195},
    0x3916520: {0xBC: 0xA1, 0x2B9: 0x1D, 0x30B: 0x2F0},
}


def vtable(binary, table):
    methods = []
    for j in range(5):
        addr = table + j * 8
        k, target = binary.rela[addr]
        require(k == 8 and target in binary.image.fdes, "Bytes method relocation")
        methods.append(hex(target))
    return dict(methods=methods, clone=methods[0], drop=methods[-1])


def visitors(binary, parent, family):
    ins = {i.address - parent: i for i in binary.decode(parent)}
    facts, tables = {}, set()
    for a, (store, calls) in family.items():
        g = Flow(binary, a)
        dst = g.ins[a + store]
        out = register(dst, dst.operands[0].mem.base)
        require(dst.mnemonic == "mov" and dst.op_str == f"qword ptr [{out} + 8], rax", "result table")
        defs = g.definitions(dst.address, out)[0]
        if a == 0x3EFA580:
            verify_ops(g, {0x35: "mov qword ptr [rsp + 8], rdi"})
            require(g.definitions(a + 0x35, "rdi")[0] == [(0, "rdi")], "visitor result")
            for origin, _ in defs:
                require(g.ins[origin].op_str == "rcx, qword ptr [rsp + 8]"
                        and g.spills(origin, 8)[0] == [a + 0x35], "visitor output pointer")
        else:
            require(defs == [(0, "rdi")], "visitor result pointer")
        refs = []
        for pc, reg in g.definitions(dst.address, "rax")[0]:
            insn = g.ins[pc]
            slot = via_rip(insn)
            require(slot is not None and reg == "rax" and insn.mnemonic in ("mov", "lea"), "table ref")
            if insn.mnemonic == "mov":
                kind, target = binary.rela[slot]
                require(kind == 8, "Bytes table GOT")
            else:
                target = slot
            tables.add(target)
            refs.append(dict(load=detail(insn), source=hex(slot), table=hex(target)))
        require([off for off, i in ins.items() if i.mnemonic in ("call", "jmp") and binary.dest(i) == a] == calls,
                "reader visitor calls")
        facts[hex(a)] = dict(calls=[detail(ins[j]) for j in calls], definitions=refs, store=detail(dst))
    require(tables == {0x6403FC0, 0x6404008, 0x64040C0, 0x64040E8}, "observed Bytes tables")
    return dict(reader=hex(parent), visitors=facts, tables={hex(t): vtable(binary, t) for t in sorted(tables)})


def clones(binary):
    facts = {}
    for a, base, clone, fallback in ((0x38DC850, 0x30, 0x10D, 0x14F), (0x3916360, 0, 0x47, 0xD6)):
        g = Flow(binary, a)
        reads = {
            0x38DC850: {0xB2: "mov r12, qword ptr [r12 + 0x20]", 0xD8: "mov rsi, qword ptr [r12]",
                        0xDC: "mov r15, qword ptr [rsi + 0x50]", 0xF7: "test r15, r15",
                        0xFA: "je 0x38dc98e", 0xFC: "mov rax, qword ptr [rsi + 0x30]",
                        0x104: "add rsi, 0x48", 0x108: "lea rdi, [rsp + 0x10]",
                        0x114: "movups xmm0, xmmword ptr [rsp + 0x10]",
                        0x119: "movaps xmmword ptr [rsp + 0x30], xmm0",
                        0x156: "mov qword ptr [rsp + 0x30], rax"},
            0x3916360: {9: "mov rax, qword ptr [rsi]", 0xC: "mov r15, qword ptr [rax + 0x50]",
                        0x2D: "test r15, r15", 0x30: "je 0x3916425",
                        0x36: "lea rsi, [rax + 0x48]", 0x3A: "mov r8, qword ptr [rax + 0x30]",
                        0x42: "lea rdi, [rsp + 0x20]", 0x4F: "movups xmm0, xmmword ptr [rsp + 0x20]",
                        0x54: "movaps xmmword ptr [rsp], xmm0", 0xDD: "mov qword ptr [rsp], rax"},
        }[a]
        paths = ([(0xB2, "r12", 0, "rdx"), (0xD8, "r12", a + 0xB2, "r12"),
                  (0xFC, "rsi", a + 0xD8, "rsi")] if base else
                 [(9, "rsi", 0, "rsi"), (0x3A, "rax", a + 9, "rax")])
        for where, reg, origin, source in paths:
            require(g.definitions(a + where, reg)[0] == [(origin, source)], "outer contract receiver")
        lea = g.ins[a + fallback]
        require(lea.mnemonic == "lea" and via_rip(lea) == EMPTY, "static empty buffer")
        facts[hex(a)] = dict(reads=verify_ops(g, reads), clone=detail(g.ins[a + clone]),
                             fallback_load=detail(lea), fallback_table=hex(EMPTY),
                             fallback_methods=vtable(binary, EMPTY), stack=hex(base))
    return facts


def reachable_except(g, forbidden):
    seen, pending = set(), [g.start]
    while pending:
        u = pending.pop()
        if u in seen:
            continue
        seen.add(u)
        pending.extend(v for v in g.succ[u] if (u, v) not in forbidden)
    return seen


def scalar_error(binary):
    # The U8 deserializer can never return a block, only the diagnostic.
    g = Flow(binary, 0x22EBAB0)
    ops = verify_ops(g, {8: "mov rbx, rdi", 0x83: "mov qword ptr [rbx], 2", 0x92: "ret "})
    require(g.definitions(g.start + 0x83, "rbx")[0] == [(0, "rdi")], "scalar result pointer")
    require(len(g.code) == len(g.live) and all(g.succ[i.address] == {j.address}
            for i, j in zip(g.code, g.code[1:])), "straight line scalar deserializer")
    a = 0x183E710
    caller = Flow(binary, a)
    guard = verify_ops(caller, {0x83: "lea rdi, [rsp + 0x108]", 0x92: "mov r13, qword ptr [rsp + 0x108]",
                                0xB4: "cmp r13, 2", 0xB8: "jne 0x183e7f1"})
    require(caller.definitions(a + 0xB4, "r13")[0] == [(a + 0x92, "r13")], "scalar comparison")
    live = reachable_except(caller, {(a + 0xB8, a + 0xE1)})
    excluded = [i.address for i in caller.code if indirect(i) and i.address not in live]
    sites = [a + k for k in (0x4C5, 0x521, 0x67F)]
    require(sites == excluded, "dead success sites")
    return dict(producer=ops, error=direct(g, 0x6C, 0x18BE120), call=direct(caller, 0x8D, g.start),
                guard=guard, excluded=[hex(k) for k in sites])


def archive(binary):
    # Inspect both sequence and map visitor paths. The chain witnesses Bytes
    # construction in the nested header. It is not a global type census.
    chain = []
    for a, target, offsets in (
        (0x1968F20, 0x17B82E0, [0x1D4, 0x81D]),
        (0x17B82E0, 0x18EABC0, [0x110]),
        (0x18EABC0, 0x1BF2A40, [0x70B, 0xA53]),
        (0x1BF2A40, 0x1A9EF20, [0x2AC, 0xC3A]),
        (0x1A9EF20, 0x18BE2A0, [0x1138, 0x2E5E]),
    ):
        calls = [i for i in binary.decode(a) if i.mnemonic == "call" and binary.dest(i) == target]
        require([i.address - a for i in calls] == offsets, "header visitor edges")
        chain.append(dict(start=hex(a), target=hex(target), calls=[detail(i) for i in calls]))
    converter = Flow(binary, 0x176CC20)
    copy = verify_ops(converter, {0x10: "mov r14, rsi", 0x13: "mov rbx, rdi",
        0xBD: "lea rdi, [rsp + 0x70]", 0xC2: "mov edx, 0x300", 0xC7: "mov rsi, r14",
        0x133: "lea rsi, [rsp + 0x70]", 0x138: "mov edx, 0x300", 0x13D: "mov rdi, rbx"})
    copy.extend(direct(converter, off, "memcpy") for off in (0xCA, 0x140))
    check = Flow(binary, 0x41D5D90)
    wire = verify_ops(check, {0xD: "lea rdi, [rsp + 0xd0]", 0x2CE: "lea rdi, [rbx + 8]",
                              0x2D2: "lea rsi, [rsp + 0xd0]", 0x2DA: "mov edx, 0x378",
                              0x2E5: "mov qword ptr [rbx], 0"})
    wire.extend([direct(check, 0x15, converter.start), direct(check, 0x2DF, "memcpy")])
    outer = Flow(binary, 0x1968F20)
    seq = verify_ops(outer, {0x1C9: "lea rdi, [rsp + 0x1530]", 0x4BE: "lea rdi, [rsp + 0xd80]",
        0x4C6: "lea rsi, [rsp + 0x1530]", 0x4E2: "lea rsi, [rsp + 0xd88]", 0x4EA: "lea rdi, [rsp + 0x610]",
        0x4F2: "mov edx, 0x378", 0x14F7: "lea rsi, [rsp + 0x638]",
        0x14FF: "lea rdi, [rsp + 0x18c8]", 0x1507: "mov edx, 0x350"})
    seq += [direct(outer, 0x4CE, check.start), direct(outer, 0x4F7, "memcpy"), direct(outer, 0x150C, "memcpy")]
    field = verify_ops(outer, {0x812: "lea rdi, [rsp + 0x610]", 0xC65: "lea rdi, [rsp + 0x230]",
        0xC6D: "lea rsi, [rsp + 0x610]", 0xD7F: "mov edx, 0x378", 0xD84: "lea rdi, [rsp + 0x9a0]",
        0xD8C: "lea rsi, [rsp + 0x238]", 0xE1E: "mov edx, 0x350", 0xE23: "lea rdi, [rsp + 0x18a0]",
        0xE2B: "lea rsi, [rsp + 0x9c8]", 0xEE9: "mov edx, 0x350", 0xEEE: "lea rdi, [rsp + 0xda8]",
        0xEF6: "lea rsi, [rsp + 0x18a0]"})
    field.append(direct(outer, 0xC75, check.start))
    field.extend(direct(outer, k, "memcpy") for k in (0xD94, 0xE33, 0xEFE))
    return dict(header=chain, converter=copy, check=wire, sequence=seq, map=field,
                header_field="0x40", suffix_field="0x18")


def drops(g, i):
    a = g.start
    off = i.address - a
    load = g.ins[a + SITES[a][off]]
    reg = register(i, i.operands[0].mem.base)
    require(g.definitions(i.address, reg)[0] == [(load.address, reg)], "method table base")
    displacement = i.operands[0].mem.disp
    require(displacement in (0, 32) and not i.operands[0].mem.index, "Bytes method")
    evidence = dict(load=detail(load), method_offset=hex(displacement))
    if a == 0x3916520:
        evidence["proof"] = "contract_visitors"
        evidence["result"] = direct(g, 0x18, 0x31A0A10)
        checks = {0x10: "mov rdi, rsp", 0x1D: "mov rax, qword ptr [rsp + 8]",
                  0x27: "mov r14, qword ptr [rsp + 0x18]", 0x31: "cmp dword ptr [rsp], 1",
                  0x4B: "cmp r14, 2", 0x4F: "jae 0x39165e7"}
        if off == 0x2B9:
            checks.update({0x196: "mov qword ptr [rsp + 0xa0], rax", 0x1B6: "cmp r14, 0x17",
                           0x2AE: "lea rdi, [rsp + 0xb8]"})
            require(i.address not in reachable_except(g, {(a + 0x4F, a + 0xC7)}), "malformed prefix path")
            evidence["length"] = "at least two"
        else:
            checks.update({0x51: "mov qword ptr [rsp + 0x80], rax", 0x71: "test r14, r14",
                           0x74: "jne 0x39165f2", 0x76: "lea r14, [rsp + 0x98]"})
            require(g.definitions(a + 0x51, "rax")[0] == [(a + 0x1D, "rax")], "contract spill source")
            writes, edges = g.spills(load.address, 0x80)
            require(writes == [a + 0x51] and i.address not in reachable_except(g, {(a + 0x74, a + 0x76)}),
                    "empty contract path")
            evidence.update(length="zero", exceptions=[[hex(s), hex(t)] for s, t in edges])
        evidence["selector"] = verify_ops(g, checks)
        return result("dynamic", "bytes_decoded_drop", evidence)
    if not displacement:
        require(a in (0x38DC850, 0x3916360), "clone site")
        evidence.update(proof="clones", source="entry contract code at +0x30")
        return result("dynamic", "bytes_input_clone", evidence)
    base = load.operands[1].mem.disp
    reads = g.code[g.ix[i.address] - 4:g.ix[i.address]]
    require({j.mnemonic + " " + j.op_str for j in reads} == {
        "mov rax, qword ptr [rsp" + (f" + {base:#x}]" if base else "]"),
        f"mov rsi, qword ptr [rsp + {hex(base + 8) if base else 8}]",
        f"mov rdx, qword ptr [rsp + {base + 16:#x}]",
        f"lea rdi, [rsp + {base + 24:#x}]"}, "Bytes four-word receiver")
    evidence.update(reads=[detail(j) for j in reads], stack=hex(base))
    if a in (0x38DC850, 0x3916360):
        writes, edges = g.spills(load.address, base)
        expected = (0x119, 0x156) if a == 0x38DC850 else (0x54, 0xDD)
        require(writes == [a + k for k in expected], "clone result and static fallback")
        evidence.update(proof="clones", stores=[detail(g.ins[p]) for p in writes],
                        exceptions=[[hex(s), hex(t)] for s, t in edges], empty_table=hex(EMPTY),
                        empty_drop=vtable(g.binary, EMPTY)["drop"])
        return result("dynamic", "bytes_clone_result_drop", evidence)
    if a == 0x183E710:
        evidence.update(proof="scalar_error", required="tag != 2", produced="tag == 2")
        return result("unreachable", "excluded_scalar_block", evidence)
    expected = 0xD0 + 0x40 if a == 0x41D5D90 else (0x18C8 if off == 0x2673 else 0xDA8) + 0x18
    require(base == expected, "archive header field")
    evidence.update(proof="archive", source="wire block header +0x40", visitor_tables="header_visitors")
    return result("dynamic", "bytes_archive_header_drop", evidence)
