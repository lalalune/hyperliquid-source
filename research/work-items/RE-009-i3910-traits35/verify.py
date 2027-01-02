"""Static trace of ten dependency dispatches reached by the pinned Storage graph."""
import argparse
from functools import lru_cache
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
FP = ITEMS / "RE-009-i3910-indirect-fp"
DEP = ITEMS / "RE-009-i3910-indirect-dep"
GROUP = ITEMS / "RE-009-i3910-a-root-dispatch"
TOOLS = ROOT / "tools"
sys.path[:0] = list(map(str, (TOOLS, FP, GROUP)))
import bindings
import decoders
import errors
import flow
import map_root
from flow import Binary, Flow, detail, end, indirect, require, sha, via_rip

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DEBUG = {0x38F5E80: 0x646EAF8, 0x44E0800: 0x648C5D8, 0x4E507A0: 0x649DBD8}
SLOTS = {0x3D56240: 0x4F, 0x3D57B50: 0x2E, 0x3D87230: 0x36, 0x3DA4C20: 0x29}
WORKER = 0x26E1660
TARGETS = (set(DEBUG) | set(DEBUG.values()) | set(SLOTS) |
           {0x3D4C440, 0x3D4A1F0, 0x3D55E60, 0x3CFB490, 0x2A978D0,
            0x2AB7290, 0x2AB9190, 0x2B1CBC0, 0x2B31DE0, 0x2B39490, 0x2E4B3D0, 0x2AB3C40, 0x2B2BE60, 0x2B16F30, 0x6449510, WORKER, 0x29F9300,
            0x2957750, 0x2B7F5B0, 0x2959D30, 0x295D130, 0x2A14830, 0x2A17900, 0x2A18510})


def read(path):
    return json.loads(path.read_text())


def hx(values):
    return [hex(k) for k in sorted(set(values))]


def check(condition, msg):
    require(bool(condition), msg)


def rejected(test, reason):
    try:
        test()
    except ValueError as err:
        check(str(err) == reason, "different failure " + str(err))
        return reason
    raise ValueError("counterexample accepted " + reason)


def site(a, off, mechanism, classification, targets, evidence, limits):
    pc = a + off
    key = (hex(a), hex(pc))
    check(key in prior and prior[key]["mechanism"] == mechanism, "site provenance")
    ins = g(a).ins[pc]
    check(pc in g(a).live and indirect(ins), "indirect transfer")
    sites.append(dict(start=hex(a), pc=hex(pc), mechanism=mechanism,
                      instruction=detail(ins), classification=classification,
                      targets=hx(targets), evidence=evidence, limits=limits,
                      global_classification="dynamic"))


@lru_cache(None)
def g(a):
    visited.add(a)
    return Flow(b, a)


def op(a, offset, instruction):
    bindings.verify_ops(g(a), {offset: instruction})


def ops(a, expected):
    return bindings.verify_ops(g(a), expected)


def call(a, offset, dst):
    return bindings.direct(g(a), offset, dst)


def ref(a, offset, addr, reg):
    i = g(a).ins[a + offset]
    check(i.mnemonic == "lea" and i.op_str.startswith(reg + ", ") and via_rip(i) == addr,
          "RIP-relative reference")
    return detail(i)


def edges(a, expected):
    x = g(a)
    check(all((a + k, a + v) in x.exceptional for k, v in expected.items()), "LSDA edge")
    return [[hex(a+k), hex(a+v)] for k, v in expected.items()]


def span(a, start, last):
    x = g(a)
    return [detail(i) for i in x.code[x.ix[a + start]:x.ix[a + last]+1]]


def users(dst, *spec):
    check(sorted(refs[dst]) == sorted(spec), f"caller set {dst:#x}")


def cuts(a, pc, edges):
    x = g(a)
    todo, seen = [a], set()
    blocked = {(a + s, a + t) for s, t in edges}
    check(all(t in x.succ[s] for s, t in blocked), "real CFG edge")
    while todo:
        s = todo.pop()
        if s in seen:
            continue
        seen.add(s)
        todo.extend(t for t in x.succ[s] if (s, t) not in blocked)
    check(a + pc in x.live and a + pc not in seen, f"guard dominance {a + pc:#x}")


def scanner(e):
    a = 0x3915D30
    listing, evidence = e.directories(g(0x4468C20), None)
    check(listing == {0x14CC980, 0x43030C0}, "directory producers")
    evidence += [call(a, 0x3D, 0x4468E30)]
    evidence += ops(a, {0x38: "lea rdi, [rsp + 0x10]", 0x42: "mov rcx, qword ptr [rsp + 0x10]",
                        0x47: "mov rax, rcx", 0x4A: "neg rax", 0x4D: "jo 0x3915f41",
                        0x211: "mov rax, qword ptr [rsp + 0x18]",
                        0x216: "mov qword ptr [rsp + 0x48], rax"})
    cuts(a, 0x2AE, [(0x4D, 0x211)])
    x = g(0x4468E30)
    prefix = {0x11: "mov r12, rdi", 0x660: "movups xmmword ptr [r12], xmm0"}
    for k in (0xFE, 0x70F, 0x8BD):
        prefix[k] = "movabs rax, 0x8000000000000000"
        prefix[k + 10] = "mov qword ptr [r12], rax"
    evidence += ops(x.start, prefix)
    check({i.address - x.start for i in x.code if i.op_str.startswith(
        ("qword ptr [r12],", "xmmword ptr [r12],"))} == {0x108, 0x660, 0x719, 0x8C7},
        "all directory prefix writes")
    check(g(a).spills(a + 0x2A6, 0x48)[0] == [a + 0x216], "directory spill")
    return dict(targets=hx(set().union(*(e.resolve(v) for v in listing))),
                evidence=dict(producers=hx(listing), chain=evidence,
                              assumes="A live vector capacity is never the signed minimum."))


def debug_layout(table, drop):
    check(b.read(".data.rel.ro", table, 32) == struct.pack("<4Q", 0, 8, 8, 0), "Debug layout")
    check([(k, b.rela.get(table + k)) for k in range(0, 32, 8)] ==
          [(0, (8, drop)), (8, None), (16, None), (24, (8, 0x1457040))], "Debug relocations")


def debug_proof():
    e = errors.Errors(b)
    a, shim, fmt = 0x1680C30, 0x1687260, 0x1457040
    setup = ops(a, {0x10: "mov qword ptr [rbp - 0x20], rdx",
                    0x14: "mov qword ptr [rbp - 0x18], rcx",
                    0x2B: "lea rax, [rbp - 0x20]", 0x2F: "mov qword ptr [rbp - 0x30], rax",
                    0x3A: "mov qword ptr [rbp - 0x28], rax", 0x45: "lea rsi, [rbp - 0x40]"})
    setup += [ref(a, 0x33, shim, "rax"), call(a, 0x4C, 0x1680E80)]
    setup += ops(shim, {0: "mov rax, qword ptr [rdi]", 3: "mov rcx, qword ptr [rdi + 8]",
                        7: "mov rcx, qword ptr [rcx + 0x18]", 11: "mov rdi, rax", 14: "jmp rcx"})
    setup += ops(fmt, {0: "mov rdi, qword ptr [rdi]"})
    tail = g(fmt).ins[fmt + 3]
    check(tail.mnemonic == "jmp" and b.dest(tail) == 0x14566A0, "Debug tail")
    setup += [detail(tail)]
    known = {int(i["pc"], 16): i["targets"] for i in read(FP / "records.json")["sites"]
             if i["mechanism"] == "anyhow_object_drop"}
    uses, tables = [], []
    for drop, table in DEBUG.items():
        users(drop, (table, 0, "slot"))
        debug_layout(table, drop)
        thunk = ops(drop, {0: "mov rdi, qword ptr [rdi]", 3: "mov rax, qword ptr [rdi]",
                          6: "jmp qword ptr [rax]"})
        tables.append(dict(address=hex(table), drop=hex(drop), size=8, alignment=8, dispatch=thunk,
                           borrowed_formatter=hex(fmt)))
        places = []
        for parent, off, kind in refs[table]:
            check(kind == "lea", "descriptor access")
            pc = parent + off
            places.append(hex(pc))
            flow = g(parent)
            ref(parent, off, table, "rcx")
            call(parent, off + 24, a)
            check(flow.definitions(pc + 24, "rcx")[0] == [(pc, "rcx")], "descriptor in rcx")
            loc = flow.ins[pc + 14]
            check(loc.mnemonic == "lea" and loc.op_str.startswith("rdx, [rsp + "), "borrowed spill")
            spill = loc.operands[1].mem.disp
            msg = via_rip(flow.ins[pc - 7])
            check(b.read(".rodata", msg, 43) == b"called \x60Result::unwrap()\x60 on an \x60Err\x60 value",
                  "diagnostic prefix")
            op(parent, off + 19, "mov esi, 0x2b")
            [pad] = [t for s, t in flow.exceptional if s == pc + 24]
            actual = pad + 11
            ops(parent, {pad-parent+3: f"mov rdi, qword ptr [rsp + {str(spill) if spill < 10 else hex(spill)}]",
                         pad-parent+8: "mov rax, qword ptr [rdi]",
                         actual-parent: "call qword ptr [rax]"})
            check(flow.spills(pad + 3, spill)[0] == [pc - 12], "borrow and release same spill")
            path = scanner(e) if parent == 0x3915D30 else e.dispatch(flow, flow.ins[actual])
            if actual in known:
                check(known[actual] == path["targets"], "independent Storage result")
            uses.append(dict(descriptor=hex(table), start=hex(parent), reference=hex(pc),
                             message=hex(msg), unwrap=span(parent, off-12, off+24),
                             landing_pad=span(parent, pad-parent, actual-parent), drop_pc=hex(actual),
                             prior_storage=actual in known, object_targets=path["targets"],
                             object_origins=path["evidence"]))
        site(drop, 6, "error_drop", "excluded", [],
             dict(table=hex(table), references=places, borrowed_slot=24, owned_slot=0,
                  alternate_cleanup_pcs=[r["drop_pc"] for r in uses if r["descriptor"] == hex(table)]),
             "Observed unwrap_failed users borrow the error. An owned trait object or unobserved caller remains open.")
    check(len(uses) == 11 and sum(row["prior_storage"] for row in uses) == 6, "diagnostic totals")
    visited.update(int(k, 16) for k in e.facts)
    visited.update(int(dst, 16) for v in e.facts.values() if "vtable" in v for dst in v["methods"])
    visited.update((0x4468E30, 0x1501290, 0x14566A0))
    tests.append(rejected(lambda: debug_layout(0x646EAF8, fmt), "Debug relocations"))
    return dict(format_setup=setup, descriptors=tables, uses=uses, producers=e.facts)


def release(a, outer, inner, lo, jump, load, off, receiver, outer_edge=None):
    """Check guard flags, both data reads and that losing either guard edge blocks dispatch."""
    x = g(a)
    read = x.ins[a+load]
    read_vptr = x.ins[end(read)]
    checks = {inner: "mov rax, qword ptr " + lo, jump - 3: "cmp eax, 2",
              jump: f"je {a+load:#x}", load: "mov rdi, qword ptr " + receiver,
              end(read) - a: "mov rax, qword ptr [rdi]"}
    low_cmp = x.ins[end(x.ins[a+inner])]
    lower = x.ins[end(low_cmp)]
    check(low_cmp.mnemonic == "cmp" and low_cmp.op_str == "rax, 2"
          and lower.mnemonic == "jb" and end(lower) == a+jump-3, "low-tag comparison")
    if outer:
        checks[outer[0]] = outer[1]
        s, t = outer_edge
        check(x.ins[a+s].mnemonic == ("jne" if a == 0x2A978D0 else "je")
              and end(x.ins[a+s]) == a+t, "outer path polarity")
        cuts(a, off, [(s, t)])
        check(x.definitions(a+s, "rflags")[0] == [(a+outer[0], "rflags")], "outer flags")
    check(x.definitions(a+jump, "rflags")[0] == [(a+jump-3, "rflags")], "inner flags")
    check(x.definitions(a+jump-3, "rax")[0] == [(a+inner, "rax")], "inner tag")
    check(x.definitions(a+off, "rax")[0] == [(read_vptr.address, "rax")] and
          x.definitions(a+off, "rdi")[0] == [(read.address, "rdi")] and
          x.ins[a+off].op_str == "qword ptr [rax]", "receiver and vtable")
    cuts(a, off, [(jump, load)])
    ops(a, checks)
    return span(a, outer[0] if outer else inner, jump) + span(a, load, off)


def may_drop(outer, inner, archive=False):
    active = (outer & 0xFFFFFFFF) == 2 if archive else outer != 0
    return active and inner >= 2 and (inner & 0xFFFFFFFF) == 2


def slot_proof():
    scan, batch, entry = 0x3D4A1F0, 0x3D4C440, 0x3C27D10
    it, payload, vec, row = 0x3D56240, 0x3D57B50, 0x3DA4C20, 0x3D87230
    for dst, calls in {
        scan: [(entry, 0x23)], batch: [(entry, 0x1D9)],
        0x3CFB490: [(entry, 0x1FF)], 0x3D55E60: [(scan, 0x3ED), (scan, 0x413)],
        vec: [(0x3CFB490, 7), (0x3D55E60, 7)], row: [(vec, 0x8C)],
        it: [(batch, 0x1B3), (batch, 0x23D)], payload: [(it, 0x113), (scan, 0x3C6)],
    }.items():
        users(dst, *((p, k, "call") for p, k in calls))
        for p, k in calls:
            call(p, k, dst)
    decoder = 0x3D48180
    visited.add(decoder)
    chain = decoders.slot_path(b)
    chain["result"] = producers[hex(decoder)]
    check(chain["result"]["error"] == 4 and chain["result"]["success"] == 0, "slot polarity")
    # An initialized row is published by the length store after both tag writes.
    chain["scan"] = ops(scan, {
        0x14: "mov r12, rdi", 0x54: "mov qword ptr [rsp + 8], 0",
        0x5D: "mov qword ptr [rsp + 0x10], 8", 0x66: "mov qword ptr [rsp + 0x18], 0",
        0xA4: "mov qword ptr [rsp + 0xb0], r12", 0x145: "inc r14",
        0x148: "mov qword ptr [rsp + 0x18], r14", 0x2AB: "mov r14, qword ptr [rsp + 0x18]",
        0x2B0: "cmp r14, qword ptr [rsp + 8]", 0x2B5: "jne 0x3d4a2e7",
        0x2BB: "lea rdi, [rsp + 8]", 0x2C6: "jmp 0x3d4a2e7",
        0x2CB: "mov rax, qword ptr [rsp + 0x18]", 0x2D0: "mov qword ptr [rsp + 0x30], rax",
        0x305: "mov rbx, qword ptr [rsp + 0xb0]", 0x336: "mov rcx, qword ptr [rsp + 0x30]",
        0x33B: "mov qword ptr [rbx + 0x30], rcx", 0x3B6: "cmp qword ptr [rsp + 0x78], 0",
        0x3BC: "je 0x3d4a5c6", 0x3BE: "lea rdi, [rsp + 0x80]",
        0x3E8: "lea rdi, [rsp + 0x20]", 0x40E: "lea rdi, [rsp + 8]"})
    chain["growth"] = call(scan, 0x2C0, 0x43BBDB0)
    # The vector grows to max(4,2*cap) slots of size 96, alignment 8.
    # Only capacity and pointer change. The allocator contract covers bytes.
    grow, reserve = 0x43BBDB0, 0x43BD550
    chain["capacity"] = ops(grow, {
        7: "mov rbx, rdi", 0xA: "mov rsi, qword ptr [rdi]", 0xD: "lea rax, [rsi + rsi]",
        0x11: "cmp rax, 5", 0x15: "mov r14d, 4", 0x1B: "cmovae r14, rax",
        0x1F: "mov rdx, qword ptr [rdi + 8]", 0x23: "mov rdi, rsp", 0x26: "mov r8d, 8",
        0x2C: "mov r9d, 0x60", 0x32: "mov rcx, r14", 0x3A: "cmp dword ptr [rsp], 1",
        0x3E: "je 0x43bbe04", 0x40: "mov rax, qword ptr [rsp + 8]",
        0x45: "mov qword ptr [rbx + 8], rax", 0x49: "mov qword ptr [rbx], r14"})
    chain["capacity"] += [call(grow, 0x35, reserve), call(grow, 0x5E, 0x141E264)]
    chain["capacity"] += ops(reserve, {
        8: "mov rax, r9", 0xB: "mov r15, r8", 0xE: "mov r8, rdx", 0x14: "mul rcx",
        0x17: "mov r14, rax", 0x47: "test rsi, rsi", 0x4A: "je 0x43bd5d3",
        0x4C: "cmp r15, 0x11", 0x53: "cmp r15, r14", 0x5B: "jne 0x43bd5c5",
        0x75: "mov rdi, r8", 0x78: "mov rsi, r14", 0xAE: "mov rdi, r14",
        0xCA: "mov qword ptr [rbx + 8], rax", 0xD3: "xor r12d, r12d",
        0xDA: "mov qword ptr [rbx], r12"})
    chain["capacity"] += [call(reserve, 0x7B, 0x635A7A0), call(reserve, 0xB1, 0x6355830)]
    visited.update((0x635A7A0, 0x6355830))
    cuts(scan, 0x3C6, [(0x3BC, 0x3BE)])
    cuts(scan, 0x3C6, [(0x2C0, 0x3B3)])
    cuts(scan, 0x148, [(0x246, 0x24B)])
    check(g(scan).pred[scan + 0xF7] == {scan+0x2B5, scan+0x2C6}, "row append origins")
    chain["iterator"] = ops(entry, {
        0x28: "mov rax, qword ptr [rsp + 0x80]", 0x30: "mov qword ptr [rsp + 0x20], rax",
        0x82: "mov rax, qword ptr [rsp + 0x20]", 0x87: "lea rbp, [rax + rax*2]",
        0x8B: "shl rbp, 5", 0x94: "add rbp, rcx", 0x1CC: "mov qword ptr [rsp + 0x68], rbp",
        0x1FA: "lea rdi, [rsp + 0x10]"})
    for wrap in (0x3CFB490, 0x3D55E60):
        check(g(wrap).definitions(wrap+7, "rdi")[0] == [(0, "rdi")], "unchanged vector receiver")
    chain["batch"] = ops(batch, {
        0x24: "movups xmm1, xmmword ptr [r14 + 0x10]", 0x29: "movaps xmmword ptr [rsp + 0x50], xmm1",
        0x33: "mov r13, qword ptr [rsp + 0x58]", 0x3D: "cmp rax, r13",
        0x19D: "add r15, 0x60", 0x1A1: "mov rax, r15", 0x1A9: "mov qword ptr [rsp + 0x48], rax",
        0x1AE: "lea rdi, [rsp + 0x40]", 0x22F: "add r15, 0x60",
        0x233: "mov qword ptr [rsp + 0x48], r15", 0x238: "lea rdi, [rsp + 0x40]"})
    chain["batch_consumer"] = decoders.excluded(g(batch), g(batch).ins[batch + 0xD1])
    chain["iterator_cleanup"] = ops(it, {
        0xB: "mov r14, qword ptr [rdi + 8]", 0xF: "mov rcx, qword ptr [rdi + 0x18]",
        0x16: "sub rax, r14", 0x19: "movabs rdx, 0xaaaaaaaaaaaaaaab", 0x23: "mul rdx",
        0x2B: "shr rdx, 6", 0x2F: "add r14, 0xa0", 0x60: "add r14, 0x60",
        0x100: "add r14, 0x60", 0x109: "cmp qword ptr [r14 - 8], 0",
        0x10E: "je 0x3d56340", 0x110: "mov rdi, r14"})
    chain["vector_cleanup"] = ops(vec, {
        8: "mov r15, qword ptr [rdi + 0x10]", 0x11: "mov rbx, qword ptr [rdi + 8]",
        0x15: "add rbx, 0x60", 0x30: "add rbx, 0x60", 0x34: "dec r15",
        0x80: "dec r15", 0x85: "lea r12, [rbx + 0x60]", 0x89: "mov rdi, rbx",
        0x91: "mov rbx, r12"})
    chain["lsda"] = {hex(a): edges(a, e) for a, e in (
        (scan, {0x246: 0x3D3, 0x2C0: 0x3B3, 0x2EC: 0x3E5, 0x3AB: 0x401}),
        (entry, {0x7B: 0x1F5, 0x10A: 0x1F7, 0x142: 0x1F7}),
        (batch, {0xD1: 0x22C, 0x123: 0x22C, 0x150: 0x21F}),
        (it, {0x4F: 0xCD}), (vec, {0x29: 0x6F}))}
    cuts(it, 0x113, [(0x10E, 0x110)])
    cuts(it, 0x113, [(0x4F, 0xCD)])
    cuts(vec, 0x8C, [(0x29, 0x6F)])
    for a, outer, inner, source, jump, load, arg, guard in (
        (it, (0x6D, "cmp qword ptr [r14 - 0x68], 0"), 0x74, "[r14 - 0x60]",
         0x81, 0x48, "[r14 - 0x58]", (0x72, 0x74)),
        (vec, (0x39, "cmp qword ptr [rbx - 0x28], 0"), 0x40, "[rbx - 0x20]",
         0x4D, 0x22, "[rbx - 0x18]", (0x3E, 0x40)),
        (row, (0, "cmp qword ptr [rdi + 0x38], 0"), 7, "[rdi + 0x40]",
         0x14, 0x2F, "[rdi + 0x48]", (5, 7)),
        (payload, None, 0, "[rdi]", 0xC, 0x27, "[rdi + 8]", None),
    ):
        witness = release(a, outer, inner, source, jump, load, SLOTS[a], arg, guard)
        site(a, SLOTS[a], "error_drop", "excluded", [],
             dict(path="slot", guard=witness, receiver=72, inner=64, outer=56,
                  payload_only=a == payload, possible_pairs=[[0, "inactive"], [1, 4]]),
             "Scanner rows only. Assumes valid lengths, preserved initialized bytes across growth and exclusive ownership.")
    check(not may_drop(0, 2) and not may_drop(1, 4), "slot tags")
    check(may_drop(1, 2) and may_drop(1, 2 + (1 << 32)), "generic slot counterexample")
    tests.append("slot success with payload 2 skips, forged (1,2) and (1,0x100000002) reach drop")
    return chain


def spill(a, at, disp, *stores):
    check(g(a).spills(a+at, disp)[0] == [a+s for s in stores],
          f"stack +{disp:#x} before {a+at:#x}")


def origin(a, at, reg, *sources):
    check([k-a for k, _ in g(a).definitions(a + at, reg)[0]] == list(sources),
          f"register {reg} before {a+at:#x}")


def stages(worker, poll, stage):
    old = {
        0x2AB7290: (0x24, 0x77), 0x2AB9190: (0x72, 0xCE), poll: (0x164,),
        0x2B1CBC0: (0xC8, 0x1A3), worker: (0x347, 0x454, 0x4E1),
        0x2B31DE0: (0x76, 0x121, 0x182, 0x194), 0x2B39490: (0x15D, 0x283)}
    users(stage, *((a, n, "call") for a, offs in old.items() for n in offs))
    drops = {}
    for a, offsets in old.items():
        drops[hex(a)] = []
        for off in offsets:
            d = call(a, off, stage)
            d["argument"] = bindings.trace(g(a), a+off, "rdi")
            drops[hex(a)].append(d)
    # Five task-stage overwrites plus the worker publication. Each uses the
    # same destination on the normal and exceptional edge of old-stage drop.
    facts = []
    for a, field, expr, source, write, tag, replace, direct_copy, pad_copy in (
        (0x2AB9190, 0x6B, "add r14, 0x18", 8, 0x13, 2, 0x72, 0x84, 0xE5),
        (0x2B1CBC0, 0xC1, "lea r15, [rbx + 0x38]", 0x10, 0x4C, 2, 0xC8, 0xDA, 0x1EB),
        (0x2B31DE0, 0x6F, "lea r12, [r14 + 0x18]", 0x3F8, 0x13, 2, 0x76, 0x8B, 0x1DB),
        (0x2B31DE0, 0x11A, "add r14, 0x18", 0x10, 0xDC, 1, 0x121, 0x133, 0x1AB),
        (0x2B39490, 0x156, "lea r15, [rbx + 0x38]", 0x38, 0x42, 2, 0x15D, 0x16F, 0x2C8),
        (worker, 0x44D, "lea r12, [rbx + 0x38]", 0x470, 0x40C, 1, 0x454, 0x469, 0x549)):
        x = g(a)
        slot = "[rsp + " + (hex(source) if source != 8 else "8") + "]"
        values = ops(a, {field: expr, write: f"mov dword ptr {slot}, {tag}"})
        reg = "r14" if "0x18" in expr else "rbx"
        check(x.definitions(a+field, reg)[0] == [(0, "rdi")], "same task or core")
        origin(a, replace, "rdi", field)
        [pad] = [t for s, t in x.exceptional if s == a+replace]
        cuts(a, pad_copy, [(replace, pad-a)])
        for pc in (direct_copy, pad_copy):
            call(a, pc, "memcpy")
            origin(a, pc, "rdi", field)
            for key, expected in (("rsi", f"lea rsi, {slot}"), ("rdx", "mov edx, 0x3e8")):
                [(at, _)] = x.definitions(a + pc, key)[0]
                op(a, at-a, expected)
                values.append(detail(x.ins[at]))
            spill(a, pc, source, write)
            if a == 0x2B31DE0 and tag == 1:
                spill(a, pc, source+8, 0xC4)
                op(a, 0xC4, "mov qword ptr [rsp + 0x18], 3")
            if a == worker:
                spill(a, pc, source+8, 0x3CB)
                spill(a, pc, source+16, 0x3D8)
        facts.append(dict(start=hex(a), replace=hex(a+replace), tag=tag,
                          copies=hx((a+direct_copy, a+pad_copy)), writes=values,
                          value=("empty" if tag == 2 else "point output or panic" if a == worker
                                 else "cancellation (3)")))
    # Verify stack-only old drops cannot synthesize a fourth result origin.
    for a, pc, offset, write in (
        (0x2AB9190, 0xCE, 8, 0x13), (0x2B1CBC0, 0x1A3, 0x10, 0x4C),
        (0x2B31DE0, 0x182, 0x10, 0xDC), (0x2B31DE0, 0x194, 0x3F8, 0x13),
        (0x2B39490, 0x283, 0x38, 0x42), (worker, 0x4E1, 0x470, 0x40C)):
        spill(a, pc, offset, write)
    op(0x2B31DE0, 0xC4, "mov qword ptr [rsp + 0x18], 3")
    spill(0x2B31DE0, 0x182, 0x18, 0xC4)
    ops(0x2AB7290, {4: "mov rbx, rdi", 0x20: "lea rdi, [rbx + 0x38]",
                    0x73: "lea rdi, [rbx + 0x38]"})
    core = []
    for a, k, off, fn in ((worker, 0xB7, 0xBB, 0x2B31DE0),
                          (worker, 0x62A, 0x62E, 0x2AB9190), (0x2B2EA10, 0x51, 0x5B, 0x2B31DE0)):
        op(a, k, "lea rax, [rdi + 0x20]" if a != worker else "lea rdi, [rbx + 0x20]")
        origin(a, off, "rdi", k)
        core += [detail(g(a).ins[a+k]), call(a, off, fn)]
    return dict(all_stage_drops=drops, replacements=facts, core_plus_32=core)


def archive_proof():
    for panic, last in ((0x1680E60, 0xC), (0x1680BD0, 0x2E)):
        call(panic, last, 0x1680E80)
        check(g(panic).code[-1].address == panic + last and not any(
            i.mnemonic == "ret" for i in g(panic).code), "panic_fmt tail")
    flow.NO_RETURN = flow.NO_RETURN.union((0x1680E60, 0x1680BD0))
    point, worker, poll, stage, release_fn = 0x2698F40, 0x2B2BE60, 0x2B16F30, 0x2AB3C40, 0x2A978D0
    handle, join, factory, table = 0x2A191E0, 0x2E4B3D0, 0x2B3DDB0, 0x6449510
    users(release_fn, (stage, 0xB2, "jmp"), (poll, 0xC1, "call"), (worker, 0x508, "call"))
    users(join, (handle, 0x18F, "call"))
    users(table, (factory, 0xC1, "lea"))
    users(worker, (table, 0, "slot"))
    users(poll, (table + 24, 0, "slot"))
    roles = (worker, 0x2B2D620, 0x2B2CF40, poll, 0x2B1CBC0, 0x2B182B0, 0x2B2EA10)
    check(all(b.rela[table + i*8] == (8, a) for i, a in enumerate(roles)), "task callbacks")
    visited.update(roles + (handle, factory, 0x26985D0))
    chain = dict(header=bindings.point_task(b), callbacks=list(map(hex, roles)),
                 decoded=producers["0x26985d0"])
    op(factory, 0xF4, "mov dword ptr [rsp + 0xb8], 0")
    spill(factory, 0x19B, 0xB8, 0xF4)
    chain["point"] = decoders.excluded(g(point), g(point).ins[point + 0x172])
    chain["optional"] = ops(point, {
        0x11: "mov rbx, rdi", 0x47: "jno 0x2699015", 0x52: "jne 0x2699036",
        0xB8: "mov qword ptr [rbx], 2", 0xDA: "mov qword ptr [rbx], 2", 0xF6: "mov ebp, 2",
        0x130: "mov qword ptr [rbx], rbp", 0x133: "mov qword ptr [rbx + 8], r13"})
    origin(point, 0x130, "rbp", 0x89, 0xF6)
    # On every ordinary return, low32(tag)==2 implies full64(tag)==2.
    # Successful bytes from the point decoder have low32(tag)!=2. All
    # other alternatives use a literal full-width 2. The second word can
    # be uninitialized in the latter case. It is never copied as the tag.
    cuts(point, 0x16B, [(0xB8, 0xBF), (0xDA, 0xE1), (0x130, 0x133)])
    chain["worker"] = ops(worker, {
        0x11: "mov rbx, rdi", 0x77: "cmp dword ptr [rbx + 0x38], 0",
        0x208: "lea rdi, [rsp + 0x90]", 0x21D: "mov r14, qword ptr [rsp + 0x90]",
        0x225: "cmp r14, 2", 0x229: "jne 0x2b2c0a0",
        0x22B: "mov qword ptr [rsp + 8], 0", 0x240: "mov rax, qword ptr [rsp + 0x98]",
        0x248: "mov qword ptr [rsp + 8], rax", 0x29D: "mov qword ptr [rsp + 0x90], r14",
        0x2A5: "mov rax, qword ptr [rsp + 8]", 0x2AA: "mov qword ptr [rsp + 0x98], rax",
        0x2BA: "lea rdi, [rsp + 0xa8]", 0x2CA: "mov edx, 0x3c8",
        0x340: "lea r15, [rbx + 0x38]", 0x34C: "mov dword ptr [r15], 2",
        0x3CB: "mov qword ptr [rsp + 0x478], r14", 0x3D3: "mov rax, qword ptr [rsp + 8]",
        0x3D8: "mov qword ptr [rsp + 0x480], rax", 0x3F1: "lea rdi, [rsp + 0x4a0]",
        0x401: "mov edx, 0x3b8", 0x4D9: "lea rdi, [rsp + 0x470]",
        0x4EB: "mov dword ptr [r15], 2", 0x500: "lea rdi, [rsp + 0x90]",
        0x675: "mov r14d, 3", 0x67B: "mov qword ptr [rsp + 8], r13",
        0x680: "jmp 0x2b2c22b"})
    chain["worker"] += [call(worker, 0x218, point), call(worker, 0x2CF, "memcpy"),
                        call(worker, 0x406, "memcpy"), call(worker, 0x508, release_fn)]
    cuts(worker, 0x508, [(0x347, 0x4E8), (0x379, 0x4B1)])
    cuts(worker, 0x248, [(0x229, 0x240)])
    cuts(worker, 0x22B, [(0x229, 0x22B)])
    check(g(worker).pred[worker+0x3CB] == {worker+0x3C7, worker+0x680}, "normal or panic")
    origin(worker, 0x29D, "r14", 0x21D)
    origin(worker, 0x3CB, "r14", 0x21D, 0x675)
    spill(worker, 0x2A5, 8, 0x22B, 0x248)
    spill(worker, 0x3D3, 8, 0x22B, 0x248, 0x67B)
    spill(worker, 0x508, 0x90, 0x29D)
    spill(worker, 0x508, 0x98, 0x2AA)
    chain["lsda"] = edges(worker, {0x218: 0x51E, 0x297: 0x61C, 0x347: 0x4E8,
                                    0x379: 0x4B1, 0x435: 0x4D6, 0x454: 0x536})
    chain["stage"] = ops(stage, {5: "mov eax, dword ptr [rdi]", 0xB: "cmp eax, 1",
                                  0xE: "jne 0x2ab3ce3", 0x14: "cmp dword ptr [rdi + 8], 3",
                                  0x18: "jne 0x2ab3ce9", 0xA9: "add rdi, 8", 0xB2: "jmp 0x2a978d0"})
    cuts(stage, 0xB2, [(0xE, 0x14)])
    cuts(stage, 0xB2, [(0x18, 0xA9)])
    chain.update(stages(worker, poll, stage))
    chain["join"] = ops(join, {
        0x14: "mov r12, rsi", 0x1C: "mov qword ptr [rsp + 0x18], 4",
        0x8D: "mov rdi, qword ptr [r12]", 0x94: "mov rax, qword ptr [rdi + 0x10]",
        0x98: "lea rsi, [rsp + 0x18]", 0x9D: "call qword ptr [rax + 0x18]",
        0xA0: "cmp dword ptr [rsp + 0x18], 4"})
    origin(join, 0x9D, "rsi", 0x98)
    spill(join, 0x9D, 0x18, 0x1C)
    chain["poll"] = ops(poll, {
        0xE: "mov rbx, rsi", 0x29: "lea rsi, [r14 + 0x38]", 0x3B: "mov dword ptr [r14 + 0x38], 2",
        0x43: "cmp dword ptr [rsp], 1", 0x47: "jne 0x2b1701b",
        0x67: "mov rax, qword ptr [rbx]", 0x6A: "cmp rax, 4", 0x6E: "je 0x2b16ff6",
        0x70: "cmp eax, 3", 0x73: "jne 0x2b16fee", 0xBE: "mov rdi, rbx",
        0x15B: "cmp dword ptr [rsp], 1", 0x15F: "je 0x2b17099", 0x161: "mov rdi, rsp"})
    chain["poll"] += [call(poll, 0x35, "memcpy"), call(poll, 0x61, "memcpy"),
                      call(poll, 0xC1, release_fn), call(poll, 0xD6, "memcpy")]
    check(g(poll).definitions(poll + 0xC1, "rdi")[0] == [(0, "rsi")], "prior output buffer")
    cuts(poll, 0xC1, [(0x6E, 0x70)])
    cuts(poll, 0x164, [(0x15F, 0x161)])
    guard = release(release_fn, (0x10, "cmp dword ptr [rdi], 2"), 0x15, "[rbx + 8]",
                    0x26, 0x17A, 0x18E, "[rbx + 0x10]", (0x13, 0x15))
    op(release_fn, 0xD, "mov rbx, rdi")
    site(release_fn, 0x18E, "error_drop", "excluded", [], dict(
        path="archive", guard=guard, missing_pair=[2, 0], poll_prior_tag=4,
        stage_cases=["0 future", "1 output", "2 empty"], panic_or_cancel=3),
        "Point task and fresh poll slot only. Assumes exclusive stage transitions and unchanged callback header.")
    check(not may_drop(2, 0, True) and may_drop(2, 2, True)
          and may_drop(2 + (1 << 32), 2, True), "archive counterexample")
    tests.append("forged (2,2) and (0x100000002,2) violate different point-result conditions")
    tests.append(rejected(lambda: op(join, 0x1C, "mov qword ptr [rsp + 0x18], 2"),
                          "0x2e4b3ec operand check"))
    return chain


class Carrier:
    """Backward word tracing in fixed stack frames, including unaligned SIMD copies.

    Values are (base, offset) tuples. The four arithmetic results at the
    split are seeded only after checking their operands and both length
    guards. No register or stack phi may merge distinct meanings.
    """

    def __init__(self, a, seeds=None):
        self.x = g(a)
        self.a = a
        self.seeds = seeds or {}
        self.proof = set()

    def one(self, alternatives, where):
        items = set(alternatives)
        check(len(items) == 1, f"ambiguous carrier {where:#x} {items}")
        return next(iter(items))

    def address(self, pc, m):
        i = self.x.ins[pc]
        check(m.base and not (m.segment or m.index), "base and constant displacement")
        reg = flow.register(i, m.base)
        root, disp = ("stack", 0) if reg == "rsp" else self.reg(pc, reg, 0)
        return root, disp + m.disp

    @lru_cache(None)
    def reg(self, pc, reg, lane):
        def values():
            defs, copies, exceptional = self.x.definitions(pc, reg)
            self.proof.update(copies)
            check(not exceptional, "exception crossing in register origin")
            for at, key in defs:
                if not at:
                    check(lane == 0, "scalar entry")
                    yield (key, 0)
                    continue
                self.proof.add(at)
                op = self.x.ins[at]
                if at - self.a in self.seeds:
                    check(lane == 0, "seed width")
                    yield (self.seeds[at - self.a], 0)
                    continue
                check(op.mnemonic in ("lea", "mov", "movups", "movaps", "movdqu", "movdqa")
                      and op.operands[1].type == flow.MEM and lane + 8 <= op.operands[1].size,
                      f"copy source {at:#x}")
                base, k = self.address(at, op.operands[1].mem)
                if op.mnemonic == "lea":
                    yield base, k
                elif base == "stack":
                    yield self.stack(at, k + lane)
                elif base in ("rdi", "r8", "r9"):
                    yield "load_" + base, k + lane
                else:
                    raise ValueError(f"unsupported carrier origin {at:#x} {base}")
        return self.one(values(), pc)

    @lru_cache(None)
    def stack(self, pc, off):
        # Capstone versions disagree on the access flag of some SSE
        # stores. Inspect the destination operand for every SIMD copy.
        x = self.x
        seen, work, values = set(), [pc], []
        while work:
            t = work.pop()
            if t in seen:
                continue
            seen.add(t)
            check(t != self.a, "carrier has a writer")
            for s in x.pred[t] & x.live:
                i = x.ins[s]
                check((s, t) not in x.exceptional, "exception crossing in carrier")
                if self.a == 0x2957750 and s == self.a+0x2A3 and 0xC0 <= off < 0x150:
                    # Checked 144-byte whole-frame memcpy on the same-thread right edge.
                    self.proof.add(s)
                    values.append(self.stack(s, 0x10 + off - 0xC0))
                    continue
                check(i.mnemonic == "call" or "rsp" not in x.writes[s], "fixed carrier base")
                dest = i.operands[0] if i.operands else None
                if (dest and dest.type == flow.MEM and dest.mem.base == flow.cs.x86.X86_REG_RSP
                        and not dest.mem.index and (i.mnemonic.startswith("mov")
                        or dest.access & flow.cs.CS_AC_WRITE) and dest.mem.disp < off + 8
                        and off < dest.mem.disp + dest.size):
                    delta = off - dest.mem.disp
                    check(i.mnemonic in ("mov", "movups", "movaps", "movdqu", "movdqa")
                          and i.operands[1].type == flow.REG and 0 <= delta <= dest.size - 8,
                          f"whole carrier word {s:#x}")
                    self.proof.add(s)
                    reg = flow.register(i, i.operands[1].reg)
                    values.append(self.reg(s, reg, delta))
                else:
                    work.append(s)
        return self.one(values, pc)

    def block(self, before, start, expected):
        values = [self.stack(self.a + before, start + 8*j) for j in range(len(expected))]
        check(values == expected, "carrier field mismatch")
        return dict(before=hex(self.a + before), stack_offset=hex(start), words=values)

    def evidence(self):
        return [detail(self.x.ins[k]) for k in sorted(self.proof)]


def loaded(start, n):
    return [("load_rdi", start + 8*k) for k in range(n)]


def split_proof():
    top, div, join = 0x2B7F5B0, 0x29F9300, 0x2957750
    stolen, foreign, injected = 0x2A18510, 0x2959D30, 0x295D130
    first, second = 0x2A14830, 0x2A17900
    calls = {top: [(0x269A1B0, 0x644)],
             div: [(top, 0x122F), (join, 0x1B7), (join, 0x339), (stolen, 0x84)],
             WORKER: [(div, 0xC9)], join: [(div, 0x31B), (first, 0xE2), (second, 0xDC)],
             foreign: [(div, 0x42C)], injected: [(div, 0x4D6)]}
    for dst, entries in calls.items():
        users(dst, *((a, at, "call") for a, at in entries))
        for a, at in entries:
            call(a, at, dst)
    for dst, parent, off in ((first, foreign, 0x54), (second, injected, 0x71), (stolen, join, 0x109)):
        users(dst, (parent, off, "lea"))
        ref(parent, off, dst, "rbp" if dst == stolen else "rsi")
    chain = dict(launch=ops(top, {
        0x1213: "lea r8, [rsp + 0x3b8]", 0x121B: "lea r9, [rsp + 0x3d8]",
        0x1223: "mov edi, 0x3b", 0x1228: "mov ecx, 1", 0x122D: "xor esi, esi"}))
    chain["serial"] = ops(div, {
        0x11: "mov qword ptr [rsp + 8], rdi", 0x16: "mov qword ptr [rsp + 0xe0], rcx",
        0x2B: "jne 0x29f962b", 0x31: "shr rdi, 1", 0x34: "cmp rdi, rcx", 0x37: "jae 0x29f93db",
        0x5D: "mov rdx, qword ptr [r8]", 0x60: "mov rsi, qword ptr [r8 + 8]",
        0x64: "lea rsi, [rsi + rsi*2]", 0x68: "lea rsi, [rdx + rsi*8]",
        0x6C: "mov rdi, qword ptr [r8 + 0x10]", 0x70: "mov r8, qword ptr [r8 + 0x18]",
        0x74: "shl r8, 4", 0x78: "add r8, rdi", 0x9B: "mov qword ptr [rsp + 0x10], rdx",
        0xA0: "mov qword ptr [rsp + 0x18], rsi", 0xA5: "mov qword ptr [rsp + 0x20], rdi",
        0xAA: "mov qword ptr [rsp + 0x28], r8", 0xC4: "lea rdx, [rsp + 0x10]",
        0x103: "test rdx, rdx", 0x106: "je 0x29f933d"})
    chain["arithmetic"] = ops(div, {
        0x13F: "mov qword ptr [rsp + 0xe8], rdi", 0x147: "mov r13, qword ptr [r8 + 8]",
        0x14B: "sub r13, rdi", 0x14E: "jb 0x29f963d", 0x154: "mov r12, qword ptr [r8 + 0x18]",
        0x158: "sub r12, rdi", 0x15B: "jb 0x29f9656", 0x161: "mov r15, qword ptr [r8]",
        0x164: "mov r10, qword ptr [r8 + 0x10]", 0x168: "lea rax, [rdi + rdi*2]",
        0x16C: "lea rbx, [r15 + rax*8]", 0x170: "mov rbp, rdi", 0x173: "shl rbp, 4",
        0x177: "add rbp, r10", 0x314: "lea rdi, [rsp + 0x10]",
        0x427: "lea rsi, [rsp + 0x10]", 0x4D1: "lea rdx, [rsp + 0x10]"})
    for pc in (0x5D, 0x147, 0x154, 0x161, 0x164):
        check(g(div).definitions(div+pc, "r8")[0] == [(0, "r8")], "slice input")
    for pc in (0x13F, 0x14B, 0x158, 0x168, 0x170):
        origin(div, pc, "rdi", 0x31)
    words = Carrier(div, {0x31: "m", 0x14B: "n-m", 0x158: "n-m",
                          0x16C: "D+24m", 0x177: "S+16m"})
    ctl = [("load_r9", k) for k in (0, 8, 16, 24)]
    frame = [("stack", 8), ("stack", 0xE8), ("stack", 0xD8),
             ("D+24m", 0), ("n-m", 0), ("S+16m", 0), ("n-m", 0)] + ctl
    frame += [("stack", 0xE8), ("stack", 0xD8), ("load_r8", 0), ("m", 0),
              ("load_r8", 16), ("m", 0)] + ctl
    chain["split_calls"] = []
    for pc in (0x31B, 0x42C, 0x4D6):
        cuts(div, pc, [(0x37, 0xDB)])
        cuts(div, pc, [(0x14E, 0x154)])
        cuts(div, pc, [(0x15B, 0x161)])
        for slot, source in ((8, 0x11), (0xE8, 0x13F), (0xE0, 0x16)):
            spill(div, pc, slot, source)
        chain["split_calls"].append(words.block(pc, 0x10, frame))
    chain["split_ops"] = words.evidence()
    tests.append("wrong split destination stride, " + rejected(lambda: words.block(0x31B, 0x10, frame[:3]+[("D+16m", 0)]),
                          "carrier field mismatch"))
    return chain


def transport():
    join, div, stolen, push = 0x2957750, 0x29F9300, 0x2A18510, 0x5BBFE20
    payloads = []
    for a, callback, begin, source, entry, take, submit, bias, start, transfer in (
        (0x2959D30, 0x2A14830, 0x2D, "rsi", 0x37, 0x54, 0x63, 8, 0xD8, 0xE2),
        (0x295D130, 0x2A17900, 0x4B, "rdx", 0x59, 0x71, 0x7E, 0, 0xD2, 0xDC)):
        call(a, entry, "memcpy")
        call(a, submit, push)
        check(g(a).definitions(a+entry, "rsi")[0] == [(0, source)], "copied split frame")
        origin(a, submit, "rsi", take)
        if bias:
            ops(a, {begin: "lea rdi, [rsp + 0x10]", 0x32: "mov edx, 0xa8", 0x5B: "lea rdx, [rsp + 8]"})
        else:
            ops(a, {begin: "mov r14, rsp", 0x4E: "mov edx, 0xa8", 0x53: "mov rdi, r14",
                    0x7B: "mov rdx, r14"})
        op(callback, start, "lea rdi, [rsp + 0x20]")
        x = Carrier(callback)
        result = x.block(transfer, 0x20, loaded(bias, 21))
        payloads.append(dict(dispatch=span(a, begin, submit), callback=hex(callback),
                             payload_offset=bias, forward=result, loads=x.evidence()))
    publication = ops(push, {
        0xE: "mov qword ptr [rsp + 0x10], rdx", 0x13: "mov qword ptr [rsp + 8], rsi",
        0x11A: "cmp r13d, 0x3e", 0x144: "mov rax, qword ptr [rsp + 8]",
        0x149: "mov qword ptr [r15 + 0x5d8], rax", 0x150: "mov rax, qword ptr [rsp + 0x10]",
        0x155: "mov qword ptr [r15 + 0x5e0], rax", 0x15C: "lock or qword ptr [r15 + 0x5e8], 1",
        0x167: "lea rax, [r13*2]", 0x16F: "add rax, r13", 0x172: "mov rcx, qword ptr [rsp + 8]",
        0x177: "mov qword ptr [r15 + rax*8 + 8], rcx", 0x17C: "mov rcx, qword ptr [rsp + 0x10]",
        0x181: "mov qword ptr [r15 + rax*8 + 0x10], rcx",
        0x186: "lock or qword ptr [r15 + rax*8 + 0x18], 1"})
    for off in (0x144, 0x172):
        spill(push, off, 8, 0x13)
        spill(push, off + 12 if off == 0x144 else off + 10, 0x10, 0xE)
    x = Carrier(join)
    prefix = x.block(0x119, 0x10, loaded(0, 11))
    queue = ops(join, {
        0x18: "mov r12, rdi", 0x110: "mov qword ptr [rax + rsi], rbp",
        0x114: "lea r13, [rsp + 0x10]", 0x119: "mov qword ptr [rax + rsi + 8], r13",
        0x18B: "mov rax, qword ptr [r12 + 0x58]", 0x190: "mov rcx, qword ptr [r12 + 0x60]",
        0x195: "lea r8, [r12 + 0x68]", 0x19A: "mov rdi, qword ptr [rax]",
        0x19D: "mov rdx, qword ptr [rcx]", 0x1A0: "mov rcx, qword ptr [rcx + 8]",
        0x1A4: "add r12, 0x88", 0x1B4: "mov r9, r12",
        0x225: "mov rcx, r13", 0x228: "xor rcx, rdx", 0x22B: "mov rsi, rax",
        0x22E: "xor rsi, rbp", 0x231: "or rsi, rcx", 0x234: "je 0x29579e1",
        0x236: "mov rdi, rdx", 0x239: "call rax"})
    check(g(join).definitions(join+0x195, "r12")[0] == [(0, "rdi")], "left slice")
    origin(join, 0x225, "r13", 0x114)
    origin(join, 0x22E, "rbp", 0x109)
    cuts(join, 0x339, [(0x234, 0x291)])
    call(join, 0x2A3, "memcpy")
    same = ops(join, {0x291: "lea rdi, [rsp + 0xc0]", 0x299: "lea rsi, [rsp + 0x10]",
                      0x29E: "mov edx, 0x90", 0x2A9: "mov rax, qword ptr [rsp + 0xc0]",
                      0x2BA: "mov rcx, qword ptr [rsp + 0xc8]", 0x2C2: "mov rdi, qword ptr [rax]",
                      0x2C5: "sub rdi, qword ptr [rcx]", 0x2CE: "mov rax, qword ptr [rsp + 0xd0]",
                      0x2EB: "mov rdx, qword ptr [rax]", 0x2EE: "mov rcx, qword ptr [rax + 8]",
                      0x325: "lea r8, [rsp + 0xa0]", 0x32D: "lea r9, [rsp + 0x150]"})
    same_slice = x.block(0x339, 0xA0, loaded(24, 4))
    same_control = x.block(0x339, 0x150, loaded(56, 4))
    cross = ops(stolen, {0xE: "mov rbx, rdi", 0x11: "mov rdi, qword ptr [rdi]",
                         0x14: "mov rdx, qword ptr [rbx + 8]", 0x18: "mov rcx, qword ptr [rbx + 0x10]",
                         0x34: "mov rdi, qword ptr [rdi]", 0x37: "sub rdi, qword ptr [rdx]",
                         0x48: "mov rdx, qword ptr [rcx]", 0x4B: "mov rcx, qword ptr [rcx + 8]",
                         0x75: "lea r8, [rsp + 0x20]", 0x7A: "lea r9, [rsp + 0x40]",
                         0x7F: "mov esi, 1"})
    y = Carrier(stolen)
    stolen_slice = y.block(0x84, 0x20, loaded(24, 4))
    stolen_control = y.block(0x84, 0x40, loaded(56, 4))
    tests.append("right descriptor shifted by one word, " + rejected(lambda: y.block(0x84, 0x20, loaded(32, 4)), "carrier field mismatch"))
    return dict(launchers=payloads, publication=publication, right_queue=queue, queued_prefix=prefix,
                join_ops=x.evidence(), own_right=same, stolen_right=cross, stolen_ops=y.evidence(),
                right_inputs=[same_slice, same_control, stolen_slice, stolen_control])


def interval_check(start=0, count=59):
    # Include the case that recursion stops at every internal node. Any
    # prefix allowed by the stop flag is already a subset of this interval.
    todo = [(start, count)]
    intervals = []
    while todo:
        lo, n = todo.pop()
        check(0 <= lo < lo+n <= 59, "group range")
        intervals.append([lo, lo+n])
        if n == 1:
            continue
        m = n // 2
        todo += [(lo+m, n-m), (lo, m)]
    return intervals


def rayon_proof():
    data = map_root.collect(b.read, {a: r["end"] for a, r in b.image.fdes.items()},
                            {s: v for s, (k, v) in b.rela.items() if k == 8})
    old = read(GROUP / "records.json")
    check(all(data[k] == old[k] for k in data), "all prior descriptors and captures")
    rows, a = data["rows"], WORKER
    check(len(rows) == 59 and len({r["table"] for r in rows}) == 45, "descriptor counts")
    split, jobs = split_proof(), transport()
    loop = ops(a, {
        0x13: "mov r12, qword ptr [rdx]", 0x16: "mov rax, qword ptr [rdx + 8]",
        0x1A: "mov qword ptr [rsp + 0x40], rax", 0x1F: "mov rax, qword ptr [rdx + 0x10]",
        0x23: "mov rcx, qword ptr [rdx + 0x18]", 0x27: "mov qword ptr [rsp + 0x38], rcx",
        0x30: "movabs rbp, 0x8000000000000001", 0x50: "cmp r12, qword ptr [rsp + 0x40]",
        0x55: "je 0x26e17c0", 0x5B: "cmp rax, qword ptr [rsp + 0x38]", 0x60: "je 0x26e17c0",
        0x66: "lea rcx, [r12 + 0x18]", 0x6B: "mov qword ptr [rsp + 0x50], rcx",
        0x70: "lea rcx, [rax + 0x10]", 0x74: "mov qword ptr [rsp + 0x48], rcx",
        0x79: "mov rbx, qword ptr [rax]", 0x7C: "mov r15, qword ptr [rax + 8]",
        0x80: "shl r15, 4", 0x90: "add rbx, 0x10", 0x94: "mov rdi, r13",
        0x97: "mov rsi, r12", 0x9A: "call qword ptr [r14 + 0x18]", 0x9E: "add r15, -0x10",
        0xA2: "cmp al, 4", 0xA4: "jne 0x26e1742", 0xA6: "test r15, r15",
        0xA9: "je 0x26e1740", 0xAB: "mov r13, qword ptr [rbx]", 0xAE: "mov r14, qword ptr [rbx + 8]",
        0xB2: "cmp qword ptr [r12], rbp", 0xB6: "jne 0x26e16f0", 0xB8: "lea rdi, [rsp + 8]",
        0xBD: "mov rsi, r13", 0xC0: "call qword ptr [r14 + 0x20]",
        0xC4: "mov rax, qword ptr [rsp + 0x18]", 0xC9: "mov qword ptr [r12 + 0x10], rax",
        0xCE: "movups xmm0, xmmword ptr [rsp + 8]", 0xD3: "movups xmmword ptr [r12], xmm0",
        0xD8: "jmp 0x26e16f0", 0x145: "cmp r8b, 4", 0x149: "jne 0x26e17c0",
        0x14B: "movzx ecx, byte ptr [rcx]", 0x14E: "mov rax, qword ptr [rsp + 0x48]",
        0x153: "mov r12, qword ptr [rsp + 0x50]", 0x158: "test cl, cl", 0x15A: "je 0x26e16b0"})
    origin(a, 0x79, "rax", 0x1F, 0x14E)
    origin(a, 0xB2, "r12", 0x13, 0x153)
    cuts(a, 0xC0, [(0xB6, 0xB8)])
    intervals = interval_check()
    check(len(intervals) == 117 and [l for l, r in intervals if r == l+1] == list(range(59)),
          "balanced split induction")
    tests.append(rejected(lambda: interval_check(0, 60), "group range"))
    tests.append(rejected(lambda: op(a, 0xC0, "call qword ptr [r14 + 0x18]"),
                          "0x26e1720 operand check"))
    for off, method, slot, n, reg in ((0x9A, "visitor", 24, 44, "rdi"),
                                      (0xC0, "constructor", 32, 36, "rsi")):
        origin(a, off, "r14", 0xAE)
        origin(a, off, reg, 0xAB)
        targets = {v[method] for v in rows}
        check(len(targets) == n, "call targets")
        visited.update(targets)
        site(a, off, "trait_method", "bounded", targets,
             dict(path="rayon", role=method, receiver=reg, table_offset=slot,
                  requires_absent=(slot == 32), descriptors=59, unique_tables=45,
                  ordered_targets=[hex(r[method]) for r in rows]),
             "Upper bound for this launch only. Assumes valid nonaliasing slices, scoped job lifetime, "
             "queue pair fidelity and ordinary callbacks. Stops, panics and initialized children may prune visits.")
    return dict(launcher=data, split=split, transport=jobs, worker=loop, possible_intervals=intervals)


def frame_record(a):
    f = b.image.fdes[a]
    raw = b.image.body(a, f["end"]-a)
    d = dict(end=hex(f["end"]), size=len(raw), body_sha256=sha(raw),
             fde=hex(f["fde"]), fde_sha256=sha(b.image._record_bytes(f["fde"])),
             cie=hex(f["cie"]), lsda=hex(f["lsda"]) if f["lsda"] else None)
    if a in TARGETS and f["lsda"] is not None:
        sites = b.image.frame(a)["sites"]
        d["lsda_sites"] = [list(row) for row in sites] if sites else []
    return d


def counterexamples():
    from copy import copy
    # Disassemble a private copy of the slot decoder with its emitted code
    # changed from 4 to 2. Leave the pinned file and cached instructions alone.
    decoder = 0x3D48180
    ins = b.decode(decoder)
    i = next(i for i in ins if i.address == decoder+0x14D)
    check(bytes(i.bytes)[-4:] == struct.pack("<I", 4), "decoder immediate")
    [mut] = b.decoder.disasm(bytes(i.bytes)[:-4] + struct.pack("<I", 2), i.address)
    alt = copy(b)
    alt.decode = lambda a: [mut if j is i else j for j in ins] if a == decoder else b.decode(a)
    tests.append(rejected(lambda: decoders.producers(alt), f"{i.address:#x} operand check"))
    # An FDE-valid constructor is not the recorded visitor for this row.
    previous = read(GROUP / "records.json")
    first = previous["rows"][0]
    rel = {s: d for s, (k, d) in b.rela.items() if k == 8}
    rel[first["table"]+24] = first["constructor"]
    wrong = map_root.collect(b.read, b.image.fdes, rel)
    check(wrong["rows"][0]["visitor"] == first["constructor"], "negative RELA propagation")
    tests.append(rejected(lambda: check(wrong["rows"] == previous["rows"], "swapped visitor RELA"),
                          "swapped visitor RELA"))


def main():
    global b, sites, prior, tests, visited, refs, producers
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--write", action="store_true", help="replace the local record after a successful trace")
    args = p.parse_args()
    deps = read(DEP / "records.json")
    check(deps["target_sha256"] == SHA, "dependency ELF identity")
    prior = {(i["start"], i["pc"]): i for i in deps["sites"]
             if i["mechanism"] in ("error_drop", "trait_method")}
    check(len(prior) == 10 and all(r["classification"] == "dynamic" for r in prior.values()),
          "ten dependency sites")
    b = Binary(read(FP / "inputs.json"))
    check(flow.u.SHA256 == SHA, "pinned ELF")
    sites, visited, tests = [], set(), []
    tables = {}
    for a, n in ((0x7B3784, 24), (0x604944, 16)):
        raw = b.read(".rodata", a, n)
        b.tables.append(dict(id=hex(a), address=a, size=n))
        tables[hex(a)] = dict(sha256=sha(raw), size=n,
                              branch_targets=[hex(a+d) for (d,) in struct.iter_unpack("<i", raw)])
    refs = bindings.direct_users(b, TARGETS)
    producers = decoders.producers(b)
    # One more aligned formatter with the same two-arm encoding. Errors
    # checks every input and both branches on this local extension.
    errors.FORMAT += (0x5101070,)
    debug = debug_proof()
    slot = slot_proof()
    archive = archive_proof()
    rayon = rayon_proof()
    counterexamples()
    sites.sort(key=lambda i: (int(i["start"], 16), int(i["pc"], 16)))
    check(len(sites) == 10 and {(i["start"], i["pc"]) for i in sites} == set(prior), "complete keys")
    windows = {a: (z, digest) for a, z, _, _, digest in deps["functions"]}
    bodies = {hex(a): frame_record(a) for a in sorted(visited)}
    for row in sites:
        a = row["start"]
        check(windows[a] == (bodies[a]["end"], bodies[a]["body_sha256"]), "dependency window")
        r = prior[a, row["pc"]]
        check(all(r[k] == row["instruction"][k] for k in ("op", "operands")), "prior instruction")
    inputs = [DEP / "records.json", GROUP / "records.json", GROUP / "map_root.py",
              ITEMS / "RE-009-abci-freeze-snapshot-115/captures.tsv"]
    inputs += [FP / name for name in ("inputs.json", "records.json", "flow.py", "bindings.py",
                                      "errors.py", "decoders.py")]
    inputs += [TOOLS / name for name in ("unwind_compare_115.py", "byte_progress.py",
                                         "elf_index.py", "fde_extents.py", "reproduce.py")]
    stats = dict(sites=len(sites), excluded=sum(s["classification"] == "excluded" for s in sites),
                 bounded=sum(s["classification"] == "bounded" for s in sites),
                 debug_uses=len(debug["uses"]), previous_storage_cleanups=sum(
                     u["prior_storage"] for u in debug["uses"]),
                 error_tables=sum("vtable" in v for v in debug["producers"].values()),
                 stage_drops=sum(map(len, archive["all_stage_drops"].values())),
                 copies=2*len(archive["replacements"]), descriptors=len(rayon["launcher"]["rows"]),
                 intervals=len(rayon["possible_intervals"]), visitor_targets=len(sites[0]["targets"]),
                 constructor_targets=len(sites[1]["targets"]), global_open=len(sites),
                 controls=len(tests), fdes=len(bodies))
    records = dict(target_sha256=SHA, inputs={str(f.relative_to(ROOT)): sha(f.read_bytes()) for f in inputs},
                   summary=stats, sites=sites, ranges=bodies, tables=tables,
                   observed_users={hex(a): [[hex(s), hex(s+off), k] for s, off, k in refs[a]]
                                   for a in sorted(TARGETS)},
                   debug=debug, slot=slot, archive=archive, rayon=rayon, controls=tests)
    raw = (json.dumps(records, indent=2, sort_keys=True) + "\n").encode()
    out = HERE / "records.json"
    if args.write:
        out.write_bytes(raw)
    check(raw == out.read_bytes(), "record replay")
    print("ELF", SHA)
    print(json.dumps(stats, sort_keys=True))
    for r in sites:
        print(r["start"], r["pc"], r["classification"], len(r["targets"]), r["mechanism"])
    print("PASS records.json", sha(raw))


if __name__ == "__main__":
    main()
