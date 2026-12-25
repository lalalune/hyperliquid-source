"""Read-only Linux x86-64 node #115 observations for the lower checkpoint path."""
from functools import lru_cache
import json
from pathlib import Path
import struct
import sys

import capstone as cs

P = Path(__file__).resolve().parent
ITEM = Path("research/work-items")
sys.path.insert(0, str(ITEM / "RE-009-i3910-a-root-dispatch"))
import map_root as old

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EMPTY, LEAF = 0x8000000000000001, 0x8000000000000000
ENTRY, LAUNCH, BRIDGE, WORK = 0x269a1b0, 0x2b7f5b0, 0x29f9300, 0x26e1660
JOIN, COLD, CROSS = 0x2957750, 0x2959d30, 0x295d130
RUN_COLD, RUN_CROSS, RUN_RIGHT = 0x2a14830, 0x2a17900, 0x2a18510
REG, IMM, MEM = cs.CS_OP_REG, cs.CS_OP_IMM, cs.CS_OP_MEM
RIP = cs.x86.X86_REG_RIP


def require(x, label):
    if not x:
        raise ValueError(label)


def eq(x, y, label):
    require(x == y, label)


def one(parts):
    (x,) = parts
    return x


def prior(folder):
    return json.loads((ITEM / folder / "records.json").read_bytes())


def literal(x):
    return x if x < 10 else hex(x)


def ref(i):
    return next((i.address + i.size + v.mem.disp for v in i.operands
                 if v.type == MEM and v.mem.base == RIP), None)


class Image:
    def __init__(self):
        eq(old.SHA, TARGET, "pinned image")
        self.read, self.ends, self.slots = old.read_image()
        self.cs = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.cs.detail = True
        self.raw = {}
        self.seen = set()
        self.words = set()
        self.base = prior("RE-009-i3910-traits35")
        eq(self.base["target_sha256"], TARGET, "transport target")
        self.rows = self.launcher()

    def launcher(self):
        plan = old.collect(self.read, self.ends, self.slots)
        eq(plan, self.base["rayon"]["launcher"], "launcher and transport")
        return plan["rows"]

    def body(self, a):
        self.seen.add(a)
        if a not in self.raw:
            self.raw[a] = self.read(".text", a, self.ends[a] - a)
        return self.raw[a]

    @lru_cache(None)
    def code(self, a):
        op = list(self.cs.disasm(self.body(a), a))
        eq(op[-1].address + op[-1].size, self.ends[a], f"incomplete FDE {a:#x}")
        return op

    @lru_cache(None)
    def index(self, a):
        return {i.address-a:i for i in self.code(a)}

    def edge(self, i):
        if i.mnemonic not in ("jmp", "call"):
            return None
        if i.operands[0].type == IMM:
            return i.operands[0].imm
        return self.slots.get(ref(i))

    def terminal(self, a):
        code = self.code(a)
        if len(code) == 1:
            i = code[0]
            t = self.edge(i)
            require(i.mnemonic == "jmp" and i.size in (5, 6) and t in self.ends, "tail method")
            require(len(self.code(t)) != 1, "extra jump")
            return t
        return a

    def verify(self, a, wanted):
        for off, expected in wanted.items():
            i = self.index(a)[off]
            eq((i.mnemonic + " " + i.op_str).strip(), expected, f"operands at {a+off:#x}")
            self.words.add((a,off))

    def match(self, a, pc, *steps):
        """Match consecutive instructions from an exact instruction boundary."""
        for step in steps:
            i = self.index(a)[pc]
            if isinstance(step, tuple):
                eq((i.mnemonic,self.edge(i)), step, f"call at {a+pc:#x}")
                self.words.add((a,pc))
            else:
                self.verify(a,{pc:step})
            pc += i.size
        return pc

    def table(self,t):
        hdr = struct.unpack("<5Q",self.read(".data.rel.ro",t,40))
        drop = self.slots.get(t,0)
        require(hdr[0]==hdr[3]==hdr[4]==0 and not t%8 and hdr[2] and not hdr[2]&(hdr[2]-1)
                and (not drop or drop in self.ends) and t+8 not in self.slots
                and t+16 not in self.slots, "descriptor layout")
        visit,new = self.slots[t+24], self.slots[t+32]
        require(visit in self.ends and new in self.ends and visit != new, "method pair")
        return hdr[1],hdr[2],visit,new

    def witness(self):
        return [f"{hex(a)}\t{hex(a+off)}\t{bytes(i.bytes).hex()}\t{i.mnemonic} {i.op_str}".rstrip()
                for a,off in sorted(self.words) for i in [self.index(a)[off]]]

    def check_prior(self):
        runs = self.base["ranges"]
        for a in self.seen:
            if hex(a) in runs:
                r = runs[hex(a)]
                eq((hex(self.ends[a]),old.sha(self.body(a))), (r["end"],r["body_sha256"]), "transport FDE")
