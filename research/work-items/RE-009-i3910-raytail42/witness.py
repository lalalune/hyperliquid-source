"""Exterior method, vtable and call observations for nine checkpoint visitors."""

from bisect import bisect_right
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

import capstone as cs

sys.path.insert(0, "tools")
import unwind_compare_115 as u  # noqa: E402

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROLES = "bf94c9706c6210c4a921e53ec9ac057eac1e85c9a54e2c303ef4404a77c4db10"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return sha256(data).hexdigest()


def encode(record):
    return (json.dumps(record, indent=2) + "\n").encode()


def roles():
    data = (HERE / "roles.json").read_bytes()
    require(sha(data) == ROLES, "compiler operand positions")
    return {int(q["start"], 16): q for q in json.loads(data)}


def one(values, label):
    hits = list(values)
    require(len(hits) == 1, f"{label} has {len(hits)} candidates")
    return hits[0]


def destination(i):
    if i.mnemonic in ("call", "jmp") and i.operands[0].type == cs.CS_OP_IMM:
        return i.imm_offset, i.operands[0].imm
    if any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands):
        return i.disp_offset, i.address + i.size + i.disp
    return None


class Exterior:
    """No accesses to held text, even after replacing it with a constant."""

    def __init__(self, fill):
        e = u.load_target()
        require(u.SHA256 == TARGET and fill in (0, 204), "wrong ELF or fill")
        self.held = {a: q["length"] for a, q in roles().items()}
        self.held[0x2600AE0] = 101  # adjacent specialization, no voting
        buf = bytearray(e.data)
        for a, n in self.held.items():
            require(a + n == e.fdes[a]["end"], "full FDE holdout")
            pos = e._offset(".text", a)
            buf[pos:pos+n] = bytes([fill]) * n
        e.data = bytes(buf)
        del buf
        self.e = e
        self.starts = sorted(e.fdes)
        self.by_size = defaultdict(list)
        for a in self.starts:
            if a not in self.held:
                self.by_size[self.n(a)].append(a)
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.md.detail = True
        self.frames = {}
        self.visited = set()
        self.tables = set()
        self.rel = {}
        self.pointers = defaultdict(list)
        for at, info, val in struct.iter_unpack("<QQq", self.section(".rela.dyn")):
            if info == 8:
                require(at not in self.rel, "duplicate RELATIVE slot")
                self.rel[at] = val
                self.pointers[val].append(at)
        self.vt = self.descriptors()
        require(len(self.vt) == 2662, "vtable-shaped population")

    def section(self, name):
        require(name in (".rela.dyn", ".text"), "invalid section")
        s = self.e.secs[name]
        return self.e.data[s["offset"]:s["offset"] + s["size"]]

    def n(self, a):
        return self.e.fdes[a]["end"] - a if a in self.e.fdes else -1

    def descriptors(self):
        s = self.e.secs[".data.rel.ro"]
        lo, hi = s["address"], s["address"] + s["size"]
        out = {}
        for p, visit in self.rel.items():
            a = p - 24
            if not (lo <= a and a + 40 <= hi and visit in self.e.fdes
                    and self.rel.get(p + 8) in self.e.fdes):
                continue
            zero, size, align = struct.unpack_from("<3Q", self.e.data, self.e._offset(".data.rel.ro", a))
            if (a in self.rel and self.rel[a] not in self.e.fdes) or (a not in self.rel and zero):
                continue
            if align in (1, 2, 4, 8, 16, 32, 64) and size <= 0x20000:
                out[a] = (size, align, self.rel.get(a, 0), visit, self.rel[p + 8])
        return out

    def table(self, a):
        self.tables.add(a)
        return self.vt[a]

    def run(self, widths):
        def matches(a):
            return all(self.vt.get(a + 40 * k, (-1,))[0] == w for k, w in enumerate(widths))
        start = one((a for a in self.vt if matches(a)), f"run {widths}")
        return [start + 40 * i for i in range(len(widths))]

    def body(self, a):
        require(a in self.e.fdes and a not in self.held, f"non-exterior FDE {a:#x}")
        return self.e.body(a, self.n(a))

    def frame(self, a):
        if a not in self.frames:
            b = self.body(a)
            ins = list(self.md.disasm(b, a))
            require(bool(ins) and ins[-1].address + ins[-1].size == a + len(b),
                    f"short decode at {a:#x}")
            self.frames[a] = ins
        return self.frames[a]

    def uses(self, a, record=True):
        if record:
            self.visited.add(a)
        return [(i.address - a, i.mnemonic, d[1]) for i in self.frame(a)
                if (d := destination(i)) and not a <= d[1] < a + self.n(a)]

    def targets(self, a):
        return [p for _, _, p in self.uses(a)]

    def methods(self, a):
        out = [p for _, op, p in self.uses(a) if op == "lea" and p in self.vt]
        self.tables.update(out)
        return out

    def call_at(self, a, offset):
        return one((p for o, op, p in self.uses(a) if op == "call" and o == offset), "call PC")

    def flat(self, a):
        """Erase exterior rel32 values only. Retain all intraprocedural branch targets."""
        b = bytearray(self.body(a))
        for i in self.frame(a):
            d = destination(i)
            if not d or a <= d[1] < a + len(b):
                continue
            at = i.address - a + d[0]
            require(d[0] > 0 and at + 4 <= len(b), "displacement bounds")
            b[at:at+4] = bytes(4)
        return bytes(b)

    def mates(self, a):
        shape = self.flat(a)
        return [p for p in self.by_size[len(shape)] if p != a
                and self.body(p)[:2] == self.body(a)[:2] and self.flat(p) == shape]

    def outside_calls(self, candidates):
        """Conservative E8/E9 scan. Spurious interior opcodes only reject candidates."""
        start = self.e.secs[".text"]["address"]
        text = self.section(".text")
        hits = defaultdict(list)
        for m in re.compile(b"[\xe8\xe9]").finditer(text, 0, len(text)-4):
            site = start + m.start()
            dest = site + 5 + struct.unpack_from("<i", text, m.start() + 1)[0]
            if dest in candidates:
                a = self.starts[bisect_right(self.starts, site)-1]
                if a not in self.held and a <= site and site + 5 <= a + self.n(a):
                    hits[dest].append((a, site-a))
        return hits

    def transcript(self):
        return {
            "target": TARGET,
            "erased": {hex(a): n for a, n in sorted(self.held.items())},
            "calls": {hex(a): [sha(self.body(a)), self.uses(a, False)] for a in sorted(self.visited)},
            "tables": {hex(p): self.vt[p] for p in sorted(self.tables)},
        }
