"""#115 FDE-local reaching definitions on decoded x86-64 instructions."""
from collections import defaultdict
from functools import lru_cache
import hashlib
import struct

import capstone as cs
import unwind_compare_115 as u
from unwind_compare_115 import require

REG, MEM, IMM = cs.CS_OP_REG, cs.CS_OP_MEM, cs.CS_OP_IMM
RIP = cs.x86.X86_REG_RIP
VOLATILE = frozenset("rax rcx rdx rsi rdi r8 r9 r10 r11".split())
NO_RETURN = frozenset((0x63F0A50, 0x1680CAB, 0x1680E80, 0x1680C30, 0x1680C10, 0x141E251, 0x141E264))
ALIASES = {}
for suffix in ("ax", "bx", "cx", "dx", "si", "di", "sp", "bp"):
    ALIASES["e" + suffix] = ALIASES[suffix] = "r" + suffix
    if suffix[1] == "x":
        ALIASES[suffix[0] + "l"] = ALIASES[suffix[0] + "h"] = "r" + suffix
    else:
        ALIASES[suffix + "l"] = "r" + suffix
for i in range(8, 16):
    for letter in "dwb":
        ALIASES[f"r{i}{letter}"] = f"r{i}"


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def register(inst, key):
    name = inst.reg_name(key)
    return ALIASES.get(name, name)


def end(i):
    return i.address + i.size


def via_rip(i):
    return next((end(i) + op.mem.disp for op in i.operands
                 if op.type == MEM and op.mem.base == RIP), None)


def indirect(i):
    if not (i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL)):
        return False
    op = i.operands[0]
    return op.type == REG or (op.type == MEM and op.mem.base != RIP)


def detail(i):
    return dict(pc=hex(i.address), op=i.mnemonic, operands=i.op_str)


class Binary:
    def __init__(self, inputs):
        self.image = u.load_target()
        require(inputs["target_sha256"] == u.SHA256, "target identity")
        self.decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.decoder.detail = True
        self.tables = inputs["tables"] + inputs["auxiliary_tables"]
        for table in self.tables:
            blob = self.read(".rodata", table["address"], table["size"])
            require(sha(blob) == table["target_body_sha256"], "table digest")
        self.roots = {}
        for item in inputs["roots"]:
            a, b = item["start"], item["end"]
            require(a not in self.roots and self.image.fdes[a]["end"] == b, "FDE boundary")
            require(sha(self.image.body(a, b - a)) == item["target_body_sha256"], "body digest")
            self.roots[a] = item
        self.rela = {}
        dyn = list(self.image._symtab(".dynsym", ".dynstr"))
        sec = self.image.secs[".rela.dyn"]
        records = self.image.data[sec["offset"]:sec["offset"] + sec["size"]]
        for loc, info, add in struct.iter_unpack("<QQq", records):
            kind, sym = info & 0xffffffff, info >> 32
            if kind == 8:
                require(sym == 0, "RELATIVE symbol")
                row = (kind, add)
            elif kind == 6:
                require(add == 0 and 0 < sym < len(dyn), "GLOB_DAT form")
                row = (kind, dyn[sym][0])
            else:
                continue
            require(loc not in self.rela, "unique relocation address")
            self.rela[loc] = row

    def read(self, section, a, n):
        pos = self.image._offset(section, a)
        require(self.image._offset(section, a + n - 1) == pos + n - 1, "section extent")
        return self.image.data[pos:pos + n]

    def dest(self, i):
        if i.operands[0].type == IMM:
            return i.operands[0].imm
        slot = via_rip(i)
        return self.rela.get(slot, (None, None))[1]

    @lru_cache(None)
    def decode(self, a):
        b = self.image.fdes[a]["end"]
        ins = list(self.decoder.disasm(self.image.body(a, b - a), a))
        require(ins[0].address == a and end(ins[-1]) == b and
                all(end(i) == j.address for i, j in zip(ins, ins[1:])), "full linear decode")
        return ins


class Flow:
    def __init__(self, binary, a):
        self.binary = binary
        self.start = a
        self.code = binary.decode(a)
        self.ins = {i.address: i for i in self.code}
        self.ix = {i.address: j for j, i in enumerate(self.code)}
        self.writes = {i.address: {register(i, key) for key in i.regs_access()[1]}
                       for i in self.code}
        self.tables = self.read_tables()
        self.pred = defaultdict(set)
        self.succ = defaultdict(set)
        self.exceptional = set()
        sites = binary.image.frame(a)["sites"] or []
        for i in self.code:
            pc = i.address
            if i.mnemonic in ("ret", "ud2", "int3"):
                continue
            if i.group(cs.CS_GRP_JUMP):
                if i.operands[0].type == IMM:
                    self.add(pc, i.operands[0].imm)
                elif pc in self.tables:
                    for target in self.tables[pc]["entries"]:
                        self.add(pc, target)
                if i.mnemonic == "jmp":
                    continue
            if i.mnemonic == "call":
                for lo, size, handler, _ in sites:
                    if handler and a + lo <= pc < a + lo + size:
                        self.add(pc, a + handler)
                        self.exceptional.add((pc, a + handler))
                if binary.dest(i) in NO_RETURN:
                    continue
            if end(i) in self.ins:
                self.add(pc, end(i))
        self.live = set()
        work = [a]
        while work:
            here = work.pop()
            if here not in self.live:
                self.live.add(here)
                work.extend(self.succ[here])

    def add(self, pc, dest):
        if self.start <= dest < end(self.code[-1]):
            require(dest in self.ins, f"bad instruction boundary {dest:#x}")
            self.pred[dest].add(pc)
            self.succ[pc].add(dest)

    def read_tables(self):
        candidates = {}
        for j, i in enumerate(self.code):
            if not (i.mnemonic == "jmp" and i.operands[0].type == REG
                    and j >= 3 and self.code[j - 1].mnemonic == "add"):
                continue
            lea, load, add = self.code[j - 3:j]
            require((lea.mnemonic, load.mnemonic) == ("lea", "movsxd"), "jump table form")
            base = via_rip(lea)
            reg = lea.operands[0].reg
            ptr = load.operands[1]
            require(base is not None and ptr.type == MEM and ptr.mem.base == reg and ptr.size == 4
                    and ptr.mem.scale == 4 and ptr.mem.disp == 0 and ptr.mem.index != 0, "switch index")
            require(add.operands[1].reg == reg and i.operands[0].reg == add.operands[0].reg
                    == load.operands[0].reg, "switch address")
            candidates[base] = (i.address, load.reg_name(ptr.mem.index))
        tables = {}
        for base in sorted(candidates):
            owner = [t for t in self.binary.tables if t["address"] <= base < t["address"] + t["size"]]
            require(len(owner) == 1, "unique switch storage")
            table = owner[0]
            limit = min([table["address"] + table["size"]] + [k for k in candidates if k > base])
            raw = self.binary.read(".rodata", base, limit - base)
            targets = [base + delta for (delta,) in struct.iter_unpack("<i", raw)]
            require(all(t in self.ins for t in targets), "all switch cells land at instructions")
            pc, index = candidates[base]
            tables[pc] = dict(base=base, index=index, owner=table["id"], entries=targets)
        return tables

    def definitions(self, pc, reg):
        """Find all defining writes on decoded entry-reachable paths."""
        work, seen, origins, copies, exceptional = [(pc, reg)], set(), set(), set(), set()
        while work:
            where, key = work.pop()
            if (where, key) in seen:
                continue
            seen.add((where, key))
            if where == self.start:
                origins.add((0, key))
            for prev in self.pred[where] & self.live:
                op = self.ins[prev]
                if (prev, where) in self.exceptional:
                    exceptional.add((prev, where))
                if op.mnemonic == "call":
                    if key in VOLATILE:
                        origins.add((prev, key))
                    else:
                        work.append((prev, key))
                elif key not in self.writes[prev]:
                    work.append((prev, key))
                elif op.mnemonic == "mov" and op.operands[0].size == 8 and op.operands[1].type == REG:
                    copies.add(prev)
                    work.append((prev, register(op, op.operands[1].reg)))
                else:
                    origins.add((prev, key))
        return sorted(origins), sorted(copies), sorted(exceptional)

    def spills(self, pc, offset):
        """Reaching writes to an explicit stack word in a fixed-frame region."""
        work, seen, writers, exceptional = [pc], set(), set(), set()
        while work:
            where = work.pop()
            if where in seen:
                continue
            seen.add(where)
            if where == self.start:
                writers.add(0)
            for prev in self.pred[where] & self.live:
                if (prev, where) in self.exceptional:
                    exceptional.add((prev, where))
                i = self.ins[prev]
                if i.mnemonic != "call" and "rsp" in self.writes[prev]:
                    writers.add(prev)
                    continue
                if any(op.type == MEM and op.access & cs.CS_AC_WRITE and
                       op.mem.base == cs.x86.X86_REG_RSP and op.mem.index == 0 and
                       op.mem.disp < offset + 8 and offset < op.mem.disp + op.size
                       for op in i.operands):
                    writers.add(prev)
                    continue
                work.append(prev)
        return sorted(writers), sorted(exceptional)
