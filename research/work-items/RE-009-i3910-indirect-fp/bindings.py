"""Local switches, register calls, snapshots, task-header and trait dispatch."""
from bisect import bisect_right
from collections import defaultdict
import re
import struct

from flow import Flow, REG, MEM, RIP, detail, end, register, require, via_rip

GOT_NAMES = {
    0x5C94BB0: "std::sys::process::Command::arg",
    0x141E3A0: "alloc::fmt::format_inner", 0x635DE30: "_rjem_sdallocx",
    0x5D34810: "rocksdb_iter_valid", 0x160BEE0: "Platform::detect",
    0x160B3A0: "Hasher::update", 0x160BCD0: "Hasher::finalize",
    0x1500A60: "is_dir", 0x5BDE820: "Arc::drop_slow",
}


def result(status, mechanism, evidence, targets=(), symbols=()):
    return dict(classification=status, mechanism=mechanism, evidence=evidence,
                targets=[hex(k) for k in sorted(set(targets))], target_symbols=list(symbols))


def sequence(flow, offsets):
    return [detail(flow.ins[flow.start + off]) for off in offsets]


def verify_ops(flow, required):
    for off, op in required.items():
        i = flow.ins[flow.start + off]
        require(i.mnemonic + " " + i.op_str == op, f"{i.address:#x} operand check")
    return sequence(flow, sorted(required))


def direct(flow, offset, target):
    call = flow.ins[flow.start + offset]
    require(call.mnemonic == "call" and flow.binary.dest(call) == target, "callee check")
    return detail(call)


def trace(flow, pc, reg):
    defs, copies, edges = flow.definitions(pc, reg)
    require(len(defs) > 0, "missing live definition")
    return dict(definitions=[detail(flow.ins[k]) if k else {"entry": r} for k, r in defs],
                copies=[detail(flow.ins[k]) for k in copies],
                exceptions=[[hex(a), hex(b)] for a, b in edges])


def switch(flow, pc):
    t = flow.tables[pc]
    j = flow.ix[pc]
    cells = t["entries"]
    facts = dict(base=hex(t["base"]), index=t["index"], region=t["owner"],
                 dispatch=[detail(i) for i in flow.code[j - 3:j]],
                 count=len(cells), cases=[hex(a) for a in cells])
    return result("table", "signed_rel32_switch", facts, cells)


def got_call(flow, i):
    a = i.address
    defs, _, _ = flow.definitions(a, i.op_str)
    if len(defs) != 1 or not defs[0][0]:
        return None
    load = flow.ins[defs[0][0]]
    slot = via_rip(load)
    if slot is None:
        return None
    require(load.mnemonic == "mov" and load.operands[1].type == MEM
            and load.operands[1].mem.base == RIP and not load.operands[1].mem.index
            and load.operands[1].size == 8, "unaltered pointer load")
    flow.binary.read(".got", slot, 8)
    kind, value = flow.binary.rela[slot]
    facts = dict(slot=hex(slot), reaching=trace(flow, a, i.op_str))
    if kind == 6:
        require(value in ("memcpy", "memcmp"), "unexpected dynamic symbol")
        facts["rela"] = "R_X86_64_GLOB_DAT"
        return result("static", "got_import", facts, symbols=[value])
    require(kind == 8 and value in flow.binary.image.fdes, "local GOT target")
    facts.update(rela="R_X86_64_RELATIVE", role=GOT_NAMES[value])
    return result("static", "got_register", facts, [value])


def direct_users(binary, targets):
    """Census of near call/jump, RIP-relative LEA and RELATIVE data references."""
    image = binary.image
    starts = sorted(image.fdes)
    found = defaultdict(list)
    sec = image.secs[".text"]
    base = sec["address"]
    blob = image.data[sec["offset"]:sec["offset"] + sec["size"]]
    for m in re.finditer(br"(?=([\xe8\xe9]|\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]))", blob):
        j = m.end(1)
        if j + 4 > len(blob):
            continue
        dst = base + j + 4 + struct.unpack_from("<i", blob, j)[0]
        if dst not in targets:
            continue
        idx = bisect_right(starts, base + j) - 1
        if idx < 0:
            continue
        a = starts[idx]
        if image.fdes[a]["end"] < base + j + 4:
            continue
        for ins in binary.decode(a):
            if end(ins) < base + j + 4:
                continue
            if end(ins) == base + j + 4 and ((ins.mnemonic in ("call", "jmp") and ins.size == 5)
                                            or (ins.mnemonic == "lea" and via_rip(ins) == dst)):
                found[dst].append((a, ins.address - a, ins.mnemonic))
            break
    for loc, (kind, dst) in binary.rela.items():
        if kind == 8 and dst in targets:
            found[dst].append((loc, 0, "slot"))
    return found


def snapshot(binary):
    # Six callee-save pushes and sub rsp,0x2a8 place [rsp+0x2f0] at
    # [entry_rsp+0x18], the third stack argument after the return address.
    sink, clone = 0x22B6220, 0x2774990
    users = {0x22B6CD0: 0x273BD20, 0x22B7510: 0x273BB10}
    incoming = direct_users(binary, set(users) | {sink, 0x3D4C440})
    require(incoming[0x3D4C440] == [(0x3C27D10, 0x1D9, "call")], "slot producer users")
    sites = (0x1D7, 0x1F2, 0x286)
    require(incoming[sink] == [(a, off, "call") for a in users for off in sites], "snapshot users")
    chains = []
    for producer, wrapper in users.items():
        require(incoming[producer] == [(wrapper, 0x140, "call")], "producer users")
        w, p = Flow(binary, wrapper), Flow(binary, producer)
        load = w.ins[wrapper + 0x11D]
        require(via_rip(load) == clone and load.mnemonic == "lea" and load.op_str.startswith("r10,"),
                "concrete callback")
        pushes = verify_ops(w, {0x13B: "push r10", 0x13D: "push r14", 0x13F: "push rbx"})
        require(w.definitions(wrapper + 0x13B, "r10")[0] == [(load.address, "r10")], "pushed function")
        require([i.mnemonic for i in p.code[:6]] == ["push"] * 6 and
                all(i.operands[0].size == 8 for i in p.code[:6]), "producer saves")
        chain = verify_ops(p, {0xA: "sub rsp, 0x2a8", 0x1CC: "mov rbx, qword ptr [rsp + 0x2f0]",
                               0x27E: "mov rcx, qword ptr [rsp + 0x2f0]"})
        for off in sites:
            source = producer + (0x27E if off == 0x286 else 0x1CC)
            require([k for k, _ in p.definitions(producer + off, "rcx")[0]] == [source],
                    "forwarded stack function")
        require(all("rsp" not in p.writes[i.address] or i.mnemonic == "call"
                    for i in p.code[7:] if i.address < producer + 0x286), "fixed producer stack")
        chains.append(dict(address=detail(load), pushes=pushes, caller=direct(w, 0x140, producer),
                           stack=chain, forwards=[direct(p, off, sink) for off in sites]))
    body = Flow(binary, clone)
    verify_ops(body, {4: "mov edx, 0xa8"})
    copy = direct(body, 9, "memcpy")
    return dict(chains=chains, clone_copy=copy, row_size=168)


def snapshot_call(flow, i):
    writes, _ = flow.spills(i.address, 0x10)
    require(i.op_str == "qword ptr [rsp + 0x10]" and writes == [flow.start + 0x18], "callback spill")
    ops = verify_ops(flow, {0x18: "mov qword ptr [rsp + 0x10], rcx"})
    require(flow.definitions(flow.start + 0x18, "rcx")[0] == [(0, "rcx")], "incoming callback")
    return result("static", "stack_callback", dict(store=ops, argument="rcx", proof="snapshot"), [0x2774990])


def point_task(binary):
    a = 0x2B3DDB0
    factory = Flow(binary, a)
    lea = factory.ins[a + 0xC1]
    table = via_rip(lea)
    require(lea.mnemonic == "lea" and lea.op_str.startswith("rsi,") and table == 0x6449510,
            "point dispatch address")
    ops = verify_ops(factory, {0xC8: "mov qword ptr [rsp + 0x90], rsi", 0x158: "mov edi, 0x480",
                               0x171: "mov r15, rax", 0x18B: "lea rsi, [rsp + 0x80]",
                               0x193: "mov edx, 0x480", 0x198: "mov rdi, r15", 0x1F5: "mov rax, r15"})
    require(factory.spills(a + 0x19B, 0x90)[0] == [a + 0xC8], "task-header table survives to copy")
    require(factory.definitions(a + 0x206, "rax")[0] == [(a + 0x162, "rax")], "returned allocation")
    require(binary.rela[table + 0x20] == (8, 0x2B1CBC0), "point slow drop")
    require(0x2B1CBC0 in binary.image.fdes, "point slow drop FDE")
    point = Flow(binary, 0x2A191E0)
    owner = verify_ops(point, {0x173: "mov qword ptr [rbx + 0x98], rax",
                               0x17D: "lea r13, [rbx + 0x98]", 0x18C: "mov rsi, r13"})
    return dict(table=hex(table), slot=hex(table + 0x20), load=detail(lea), factory=ops,
                allocation=direct(factory, 0x162, 0x63577F0), copy=direct(factory, 0x19B, "memcpy"),
                spawn=direct(point, 0x16E, a), join=direct(point, 0x18F, 0x2E4B3D0), owner=owner)


def point_call(flow, i):
    off = i.address - flow.start
    begin = {0x21C: 0x203, 0x384: 0x36B}[off]
    reads = verify_ops(flow, {begin: "mov rdi, qword ptr [r13]", begin + 0xE: "lock cmpxchg qword ptr [rdi], rcx",
                              off - 4: "mov rax, qword ptr [rdi + 0x10]"})
    require(i.op_str == "qword ptr [rax + 0x20]", "task method offset")
    path = trace(flow, flow.start + begin, "r13")
    require(path["definitions"] == sequence(flow, [0x17D]), "point task receiver")
    return result("static", "join_handle_slow_drop", dict(proof="point_task", reads=reads, receiver=path),
                  [0x2B1CBC0])


def trait_call(flow, i):
    if i.mnemonic == "jmp":
        off = i.address - flow.start
        entry, slot = {0x17: (0x03, 0x07), 0x2A: (0x1F, 0x23)}[off]
        key = i.op_str
        loads = verify_ops(flow, {entry: f"mov {key}, qword ptr [rsi + 8]",
                                  slot: f"mov {key}, qword ptr [{key} + 0x18]"})
        require(flow.definitions(flow.start + entry, "rsi")[0] == [(0, "rsi")], "formatter entry")
        require(flow.definitions(i.address, key)[0] == [(flow.start + slot, key)], "formatter method")
        return result("dynamic", "formatter_write_str", dict(reads=loads, method_offset="0x18",
                                                             source="entry Formatter writer"))
    require(flow.start in (0x29B0880, 0x2C7F720) and i.op_str == "rax", "panic drop site")
    reads = verify_ops(flow, {9: "mov r15, rsi", 0x3F: "mov rbx, qword ptr [r15 + 8]",
                              0x48: "mov r15, qword ptr [r15 + 0x10]", 0x4C: "mov rax, qword ptr [r15]",
                              0x4F: "test rax, rax", 0x54: "mov rdi, rbx"})
    require(flow.ins[flow.start + 0x52].mnemonic == "je", "null drop branch")
    return result("dynamic", "join_error_payload_drop",
                  dict(reads=reads, method_offset="0x0", source="JoinError boxed panic payload"))
