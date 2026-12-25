"""Normal-edge certificates over complete node #115 FDEs. No emulation of captured code."""
from collections import deque
import struct

from linked import ADMIT, ARRAY, BINARY, BLOCK, BYTES, ENUM, HEADER, HEX, READER, SEALED, STRING
from flow import IMM, MEM, REG, Flow, cs, end, register, require, sha, via_rip

# Counts are in switch order. The header's final LEA precedes the dispatch loop.
SWITCHES = {
    0x26985D0: (7,), READER: (225, 18, 225, 6, 24), HEADER: (225, 18, 225, 24),
    SEALED: (225, 18, 225, 18), BLOCK: (225, 18, 225, 18), BYTES: (225, 18),
    0x3435D00: (33,), 0x341F310: (33,), 0x3427440: (33,), 0x345C8B0: (33,),
    0x22E19D0: (17,), 0x1E7A3E0: (24,), 0x4056950: (24,), 0x1DF0D80: (33,), 0x3F82FB0: (33,),
}


def h(seq):
    return [hex(k) for k in seq]


class Normal(Flow):
    def read_tables(self):
        tables = {}
        counts = SWITCHES.get(self.start, ())
        for j, i in enumerate(self.code):
            if i.mnemonic != "jmp" or i.operands[0].type != REG:
                continue
            lea, load, add = self.code[j-3:j]
            if self.start == HEADER and i.address-self.start == 0xD89:
                lea = self.ins[self.start + 0x15E]
            require((lea.mnemonic, load.mnemonic, add.mnemonic) == ("lea", "movsxd", "add"),
                    "unknown register jump")
            base, reg, ptr = via_rip(lea), lea.operands[0].reg, load.operands[1]
            require(base is not None and ptr.type == MEM and ptr.mem.base == reg and
                    ptr.mem.scale == ptr.size == 4 and not ptr.mem.disp and ptr.mem.index and
                    add.operands[1].reg == reg and i.operands[0].reg == add.operands[0].reg ==
                    load.operands[0].reg, "switch base or cell")
            n = counts[len(tables)]
            data = self.binary.read(".rodata", base, 4*n)
            targets = [base + delta for (delta,) in struct.iter_unpack("<i", data)]
            require(all(t in self.ins for t in targets), "switch landing outside FDE")
            tables[i.address] = dict(lea=lea.address, base=base, entries=targets,
                                     digest=sha(data), reg=register(lea, reg))
        require(len(counts) == len(tables), "table count")
        return tables

    def __init__(self, binary, address):
        super().__init__(binary, address)
        self.ordinary = self.walk()
        self.returns = [off for off in sorted(self.ordinary) if self.at(off).mnemonic == "ret"]
        self.proof = []
        for pc, t in self.tables.items():
            self.origins(pc-address, t["reg"], t["lea"]-address)

    def at(self, off):
        return self.ins[self.start + off]

    def record(self, check, **fields):
        self.proof.append(dict(check=check, **fields))

    def walk(self, start=0, stop=(), reverse=False, exclude=()):
        """Conservative direct and table CFG. Suppress LSDA unwinding only."""
        seen = set()
        todo = deque([start])
        while todo:
            off = todo.popleft()
            if off in seen or off in stop:
                continue
            seen.add(off)
            pc = self.start + off
            for dst in (self.pred if reverse else self.succ)[pc]:
                u, v = (dst, pc) if reverse else (pc, dst)
                if (u, v) not in self.exceptional and (u-self.start, v-self.start) not in exclude:
                    todo.append(dst-self.start)
        return seen

    def cut(self, dest, *through, start=0, exclude=()):
        require(dest in self.walk(start) and dest not in self.walk(start, through, exclude=exclude),
                f"{self.start:#x} path to +{dest:x} bypasses {h(through)}")
        self.record("cut", start=hex(start), end=hex(dest), through=h(through),
                    without=[h(pair) for pair in exclude])

    def ops(self, expected):
        for off, asm in expected.items():
            i = self.at(off)
            require(i.mnemonic + " " + i.op_str == asm, f"wrong operand at {i.address:#x}")
        self.record("instructions", ops={hex(k): v for k, v in expected.items()})

    def branch(self, off, op, goto):
        i = self.at(off)
        require(i.mnemonic == op and self.binary.dest(i) == self.start + goto, "wrong branch")
        self.record("branch", offset=hex(off), op=op, landing=hex(goto))

    def call(self, off, dest):
        i = self.at(off)
        require(i.mnemonic == "call" and self.binary.dest(i) == dest, f"callee {i.address:#x}")
        self.record("call", offset=hex(off), callee=hex(dest) if isinstance(dest, int) else dest)

    def origins(self, off, reg, *sources):
        defs = self.definitions(self.start + off, reg)[0]
        got = [pc-self.start if pc else key for pc, key in defs]
        require(got == list(sources), f"origins {self.start:#x}+{off:x}/{reg} {got} vs {sources}")
        self.record("reaching definitions", at=hex(off), reg=reg,
                    origins=[hex(k) if isinstance(k, int) else k for k in sources])

    def word(self, off, disp, *stores):
        got = [pc-self.start for pc in self.spills(self.start + off, disp)[0]]
        require(got == list(stores), f"{self.start:#x}+{off:x} stack[{disp:#x}] {h(got)}")
        self.record("direct stack writers", at=hex(off), disp=hex(disp), stores=h(stores))

    def _origin(self, pc, reg, allow_spill=True):
        result = set()
        for addr, src in self.definitions(pc, reg)[0]:
            if not addr:
                result.add(src)
                continue
            i = self.ins[addr]
            op = i.operands[-1]
            if (i.mnemonic == "lea" and op.type == MEM and register(i, op.mem.base) == "rsp"
                    and not op.mem.index):
                result.add(op.mem.disp)
            elif i.mnemonic == "mov" and op.type == IMM:
                result.add(op.imm)
            elif (i.mnemonic == "mov" and op.type == MEM and register(i, op.mem.base) == "rsp"
                  and not op.mem.index and allow_spill and op.size == 8):
                writes = self.spills(addr, op.mem.disp)[0]
                if not writes:
                    result.add(None)
                for at in writes:
                    w = self.ins[at]
                    if w.mnemonic == "mov" and w.operands[-1].type == REG and w.operands[-1].size == 8:
                        result.update(self._origin(at, register(w, w.operands[-1].reg), False))
                    else:
                        result.add(None)
            else:
                result.add(None)
        return result

    def copy(self, off, size, output, *sources):
        call = self.at(off)
        require(call.mnemonic == "call", "memcpy instruction")
        if call.operands[0].type == REG:
            reg = register(call, call.operands[0].reg)
            (definition, _), = self.definitions(call.address, reg)[0]
            i = self.ins[definition]
            require(i.mnemonic == "mov" and self.binary.rela[via_rip(i)] == (6, "memcpy"),
                    "memcpy register origin")
        else:
            require(self.binary.dest(call) == "memcpy", "memcpy GOT")
        for reg, expected in [("rdi", {output}), ("rsi", set(sources)), ("rdx", {size})]:
            got = self._origin(call.address, reg)
            require(got == expected, f"{call.address:#x} {reg} {got} vs {expected}")
        self.record("memcpy", pc=hex(call.address), length=hex(size), dst=output, src=sources)

    def region(self, start, dest, exclude=()):
        # Interior instructions until the destination, excluding repeated starts.
        left = self.walk(start, stop={dest}, exclude=exclude)
        right = self.walk(dest, stop={start}, reverse=True, exclude=exclude)
        return sorted(left & right)

    def stable(self, start, dest, disp, count, exclude=()):
        """Check stores and direct stack destinations. Callee no-alias is a stated premise."""
        require(dest in self.walk(start, exclude=exclude), "empty stable interval")
        calls = []
        for k in self.region(start, dest, exclude):
            i = self.at(k)
            if i.mnemonic == "call":
                dests = self._origin(i.address, "rdi")
                for d in dests:
                    require(not isinstance(d, int) or not disp <= d < disp+count,
                            f"possible destination {i.address:#x} aliases {disp:#x}")
                if self.binary.dest(i) == "memcpy":
                    sizes = self._origin(i.address, "rdx")
                    for d in dests:
                        for n in sizes:
                            if isinstance(d, int) and isinstance(n, int):
                                require(d+n <= disp or d >= disp+count, "overlapping memcpy")
                calls.append(k)
                continue
            for op in i.operands:
                if op.type != MEM or not (op.access & cs.CS_AC_WRITE):
                    continue
                base = register(i, op.mem.base) if op.mem.base else None
                if base == "rsp":
                    candidates = [0]
                elif base in (None, "rip"):
                    continue
                else:
                    # Follow explicit lea stack aliases. Do not confuse scalar immediates
                    # with frame addresses when a register also has unknown definitions.
                    origins = self.definitions(i.address, base)[0]
                    candidates = []
                    for pc, _ in origins:
                        if pc and self.ins[pc].mnemonic == "lea":
                            m = self.ins[pc].operands[1].mem
                            if register(self.ins[pc], m.base) == "rsp" and not m.index:
                                candidates.append(m.disp)
                for n in candidates:
                    d = n + op.mem.disp
                    require(not op.mem.index and (d+op.size <= disp or d >= disp+count),
                            f"{i.address:#x} overlaps frame word {disp:#x}")
        self.record("frame interval", start=hex(start), end=hex(dest), disp=hex(disp),
                    size=count, calls=h(calls), without=[h(pair) for pair in exclude])

    def exits(self, *writers, exclude=()):
        require(bool(self.returns), "ordinary return expected")
        for site in self.returns:
            self.cut(site, *writers, exclude=exclude)

    def metadata(self):
        image = self.binary.image
        n = image.fdes[self.start]["end"]-self.start
        return dict(address=hex(self.start), length=n, sha256=sha(image.body(self.start, n)),
                    instructions=len(self.code), ordinary=len(self.ordinary), returns=h(self.returns),
                    exception_edges=len(self.exceptional), switches=[
                        dict(pc=hex(pc), base=hex(t["base"]), cells=len(t["entries"]), sha256=t["digest"])
                        for pc, t in self.tables.items()], checks=self.proof)


def error_only(g, tag):
    """Every normal ret must be preceded by a constant failure result in the entry buffer."""
    stores = []
    for off in sorted(g.ordinary):
        i = g.at(off)
        if i.mnemonic != "mov":
            continue
        dst, src = i.operands
        if (dst.type == MEM and not dst.mem.disp and not dst.mem.index and dst.mem.base and
                src.type == IMM and src.imm == tag):
            reg = register(i, dst.mem.base)
            if g.definitions(i.address, reg)[0] == [(0, "rdi")]:
                stores.append(off)
    require(bool(stores), f"no error writers at {g.start:#x}")
    g.exits(*stores)
    for off in stores:
        i = g.at(off)
        for ret in g.returns:
            for pc in g.region(off, ret):
                op = g.at(pc)
                require(op.mnemonic != "call", "error tag followed by an unreviewed call")
                for x in op.operands:
                    if (x.type == MEM and x.access & cs.CS_AC_WRITE and x.mem.base and x.mem.disp == 0):
                        require(g.definitions(op.address, register(op, x.mem.base))[0] != [(0, "rdi")],
                                "later write to error result")
        g.record("constant failure", pc=hex(i.address), op=i.op_str, tag=tag, width=i.operands[0].size)
    return stores


def numeric(g, graph, tag):
    gates = []
    for k in sorted(g.ordinary):
        i = g.at(k)
        if i.mnemonic == "call":
            dst = g.binary.dest(i)
            g.origins(k, "rdi", "rdi")
            require(dst in g.binary.image.fdes, "unknown numeric target")
            error_only(graph(dst), tag)
            gates.append(k)
            g.call(k, dst)
        elif i.mnemonic == "mov" and i.op_str == f"qword ptr [rdi], {tag}":
            g.origins(k, "rdi", "rdi")
            gates.append(k)
    g.exits(*gates)
    return gates
