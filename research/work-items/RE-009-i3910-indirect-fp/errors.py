"""Follow the concrete anyhow constructors, including panic cleanups."""
from bindings import direct, result, sequence, trace, verify_ops
from flow import Flow, MEM, REG, detail, register, require, via_rip

# Each leaf constructs an ErrorImpl with a vtable in its first word.
# Tuple fields are the allocation call, stack reload, heap store and stack offset.
CONSTRUCT = {
    **{a: (0x40, 0x54, 0x73, 0) for a in (0x14CC590, 0x1696070, 0x2A020B0, 0x4ECE2A0, 0x4303220)},
    0x14CC070: (0x34, 0x3F, 0x5E, 0),
    0x14CBE80: (0x30, 0x44, 0x5B, 8),
}
FORMAT = (0x150D950, 0x153DD10, 0x43034F0)
SCANS = (0x25D3F20, 0x59FFA30, 0x4468C20)


def constructor(g):
    a = g.start
    alloc, load, store, stack = CONSTRUCT[a]
    reg = "[rsp + 8]" if stack else "[rsp]"
    lea = g.ins[a + 5]
    table = via_rip(lea)
    require(lea.mnemonic == "lea" and lea.op_str.startswith("rax,"), "ErrorVTable materialization")
    reads = verify_ops(g, {0xC: "mov qword ptr " + reg + ", rax",
                           load: "movups xmm0, xmmword ptr " + reg,
                           store: "movups xmmword ptr [rax], xmm0"})
    require(g.spills(a + load, stack)[0] == [a + 0xC], "vtable spill")
    require(g.definitions(a + store, "xmm0")[0] == [(a + load, "xmm0")], "vtable copy")
    require(g.definitions(a + store, "rax")[0] == [(a + alloc, "rax")], "object allocation")
    methods = []
    for j in range(6):
        kind, target = g.binary.rela[table + 8 * j]
        require(kind == 8 and target in g.binary.image.fdes, "anyhow method")
        methods.append(target)
    facts = dict(vtable=hex(table), methods=list(map(hex, methods)), reference=detail(lea), stores=reads,
                 allocation=direct(g, alloc, 0x6355830))
    return facts, {methods[0]}


def aligned(g, pc):
    defs = g.definitions(pc, "rsi")[0]
    require(len(defs) == 1, "format arguments origin")
    lea = g.ins[defs[0][0]]
    require(lea.mnemonic == "lea" and lea.op_str.startswith("rsi, [rsp")
            and lea.operands[1].mem.index == 0 and lea.operands[1].mem.disp % 8 == 0,
            "format arguments are aligned")
    return detail(lea)


class Errors:
    def __init__(self, binary):
        self.binary = binary
        self.facts = {}
        self.memo = {}

    def resolve(self, a):
        if a in self.memo:
            return self.memo[a]
        g = Flow(self.binary, a)
        if a in CONSTRUCT:
            facts, targets = constructor(g)
        else:
            facts, targets = self.returns(g)
        require(len(targets) > 0, "no non-null constructor")
        self.facts[hex(a)] = dict(**facts, targets=list(map(hex, sorted(targets))))
        self.memo[a] = targets
        return targets

    def returns(self, g):
        a = g.start
        facts, outputs, calls = {}, [], set()
        tails = [i for i in g.code if i.mnemonic == "jmp" and i.address in g.live
                 and g.binary.dest(i) not in g.ins]
        if a in FORMAT:
            # All uses in this graph pass out-of-line format arguments.
            require([i.address for i in tails] == [a + 0x35], "format tail")
            facts["aligned_path"] = verify_ops(g, {0: "mov rdx, rsi", 6: "test dl, 1",
                                                     9: f"jne {a + 0x2c:#x}"})
        else:
            require(len(tails) == 0, "unmodeled return tail")
        for i in g.code:
            if i.mnemonic != "ret" or i.address not in g.live:
                continue
            out = trace(g, i.address, "rax")
            outputs.append(dict(pc=hex(i.address), **out))
            for pc, reg in g.definitions(i.address, "rax")[0]:
                ins = g.ins[pc]
                if ins.mnemonic == "call":
                    require(reg == "rax", "non-RAX return")
                    calls.add(pc)
                elif ins.mnemonic == "xor" and ins.operands[0].reg == ins.operands[1].reg:
                    continue
                elif a == 0x1561530 and pc == a + 0x2F5:
                    # Stale-directory retry. Previous I/O errors are dropped
                    # internally. Only the final formatted object escapes.
                    require(g.spills(pc, 16)[0] == [a + k for k in (0x13A, 0x2E6, 0x309)], "retry stores")
                    facts["retry"] = verify_ops(g, {0x13A: "mov qword ptr [rsp + 0x10], 0",
                                                    0x2E6: "mov qword ptr [rsp + 0x10], rax",
                                                    0x2F5: "mov rax, qword ptr [rsp + 0x10]",
                                                    0x309: "mov qword ptr [rsp + 0x10], 0"})
                    calls.add(a + 0x2E1)
                elif a == 0x1505DE0 and pc == a + 0x113:
                    # Sidecar copy returns a pair. The caller selects RDX
                    # exactly on the tag-one path of the retry function.
                    direct(g, 0x106, 0x15612A0)
                    facts["copy_select"] = verify_ops(g, {0x10B: "mov rcx, rax", 0x10E: "xor eax, eax",
                                                           0x110: "test cl, 1", 0x113: "cmovne rax, rdx"})
                    calls.add(a + 0x106)
                elif a == 0x15612A0 and pc == a + 0x235:
                    require(g.spills(pc, 16)[0] == [a + 0xCB, a + 0x21C], "copy tag writes")
                    facts["copy_failure"] = verify_ops(g, {0xCB: "mov qword ptr [rsp + 0x10], 0",
                        0x214: "mov r14, rax", 0x217: "mov eax, 1", 0x21C: "mov qword ptr [rsp + 0x10], rax",
                        0x225: f"jmp {a + 0x22a:#x}", 0x232: "mov rdx, r14", 0x235: "mov rax, qword ptr [rsp + 0x10]"})
                    calls.add(a + 0x20F)
                else:
                    raise ValueError(f"unmodeled return in {a:#x} at {pc:#x}")
        targets = set()
        facts["outputs"] = outputs
        facts["calls"] = []
        for pc in sorted(calls):
            dst = g.binary.dest(g.ins[pc])
            require(type(dst) is int and dst in g.binary.image.fdes, "return producer")
            row = dict(pc=hex(pc), target=hex(dst))
            if dst in FORMAT:
                row["aligned_arguments"] = aligned(g, pc)
            facts["calls"].append(row)
            targets |= self.resolve(dst)
        return facts, targets

    def directories(self, flow, i):
        # The sorted-directory helper's sole failure arm creates an I/O error.
        a = flow.start
        listing = Flow(self.binary, 0x1501290)
        chain = verify_ops(listing, {0xC0: "mov qword ptr [rbx + 8], rax", 0xC4: "mov eax, 1",
                                     0xC9: "jmp 0x150133f", 0xAF: "mov qword ptr [rbx], rax"})
        chain.insert(0, direct(listing, 0xBB, 0x14CC980))
        roots = {0x14CC980}
        if a == 0x4468C20:
            # The wrapper receives a result whose leading niche encodes
            # a failed listing or a formatted diagnostic.
            scanner = Flow(self.binary, 0x4468E30)
            chain.extend((direct(flow, 0x31, scanner.start), direct(scanner, 0x7E, listing.start)))
            chain += verify_ops(scanner, {0x84: "mov rsi, qword ptr [rsp + 0x28]",
                                           0x89: "cmp dword ptr [rsp + 0x20], 1",
                                           0x94: "mov qword ptr [r12 + 8], rsi"})
            for k in (0xF4, 0x705, 0x8B3):
                chain.append(direct(scanner, k, 0x43030C0))
                chain += verify_ops(scanner, {k + 5: "mov qword ptr [r12 + 8], rax"})
            roots.add(0x43030C0)
        else:
            chain.append(direct(flow, 0x91, listing.start))
            chain += verify_ops(flow, {0x97: "mov r15, qword ptr [rsp + 0x20]",
                0x9C: "cmp dword ptr [rsp + 0x18], 1", 0xA1: f"je {a + 0x152:#x}",
                0x67E: "mov r12, qword ptr [rsp + 0x60]", 0x683: "mov r15, qword ptr [rsp + 0x68]",
                0xA35: "movabs rax, 0x8000000000000000", 0xA3F: "cmp r12, rax",
                0xA4A: f"jne {a + 0xa56:#x}"})
            origins = flow.definitions(i.address, "rdi")[0]
            require([pc - a for pc, _ in origins] == [0x97, 0x14A, 0x683, 0x73A, 0x8E3], "directory alternatives")
            # The live vector branch supplies its pointer at +0x683.
            # Its valid allocation capacity cannot be the error niche.
            work, seen = [a + 0x683], set()
            while work:
                pc = work.pop()
                if pc in seen:
                    continue
                seen.add(pc)
                if pc != a + 0x683 and flow.writes[pc].intersection(("r12", "r15")):
                    continue
                work.extend(n for n in flow.succ[pc] if (pc, n) != (a + 0xA4A, a + 0xA4C))
            require(a + 0xA3F in seen and i.address not in seen, "success pointer excluded by niche")
            fn = self.binary.dest(flow.ins[a + 0x14A])
            for k in (0x14A, 0x73A, 0x8E3):
                chain.append(direct(flow, k, fn))
            roots.add(fn)
        return roots, chain

    def dispatch(self, flow, i):
        addr = i.address
        reg = i.reg_name(i.operands[0].mem.base)
        reads = flow.definitions(addr, reg)[0]
        require(len(reads) == 1, "single vtable read")
        load = flow.ins[reads[0][0]]
        require(load.mnemonic == "mov" and load.operands[1].type == MEM
                and load.operands[1].mem.disp == 0 and i.operands[0].mem.disp == 0,
                "anyhow receiver and method offsets")
        base = register(load, load.operands[1].mem.base)
        require(flow.definitions(load.address, base)[0] == flow.definitions(addr, "rdi")[0],
                "same object passed to drop")
        witness = dict(receiver=trace(flow, addr, "rdi"), load=detail(load), method_offset="0x0")
        if flow.start in SCANS:
            roots, witness["listing"] = self.directories(flow, i)
        else:
            roots = set()
            for pc, _ in flow.definitions(addr, "rdi")[0]:
                src = flow.ins[pc]
                if src.mnemonic == "call":
                    roots.add(self.binary.dest(src))
                    continue
                require(src.mnemonic == "mov" and src.op_str.startswith("rdi, qword ptr [rsp"),
                        "expected spilled error")
                slot = src.operands[1].mem.disp
                writes, edges = flow.spills(pc, slot)
                require(len(writes) == 1 and len(edges) == 1, "unique cleanup spill")
                store = flow.ins[writes[0]]
                require(store.mnemonic == "mov" and store.operands[0].size == 8 and
                        store.operands[1].type == REG, "whole pointer spill")
                key = store.reg_name(store.operands[1].reg)
                witness.update(store=detail(store), origin=trace(flow, store.address, key),
                               landing=[[hex(s), hex(t)] for s, t in edges])
                for k, r in flow.definitions(store.address, key)[0]:
                    call = flow.ins[k]
                    require(call.mnemonic == "call" and r == "rax", "constructor output")
                    roots.add(self.binary.dest(call))
        witness["producers"] = list(map(hex, sorted(roots)))
        targets = set().union(*(self.resolve(a) for a in roots))
        return result("static" if len(targets) == 1 else "dynamic", "anyhow_object_drop", witness, targets)
