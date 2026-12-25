"""Packet-local machine for whole #115 transactions: tools/x86_115.py's decoder and interpreter over a paged memory
(image with RELATIVE relocations applied, writable .data/.bss, thread-local block, heap, stack), plus the instruction
forms that module refuses and this code path needs. The binary is never executed."""
import struct
import sys
from pathlib import Path

for up in Path(__file__).resolve().parents:
    if (up / "tools" / "x86_115.py").exists():
        ROOT = up
        break
sys.path.insert(0, str(ROOT / "tools"))
import capstone  # noqa: E402
import x86_115 as X  # noqa: E402
from x86_115 import EvidenceError, Halt, MASK, RAX, RBX, RCX, RDI, RDX, RSI, RSP, R8, R9  # noqa: E402,F401

STACK_TOP, STACK_LOW = 0x7FF000000, 0x7FF000000 - 0x100000
HEAP, HEAP_END = 0x600000000, 0x640000000
TLS_BASE = 0x500010000          # fs base; the thread-local block ends here
IMPORT_MARK = 0x7700000000
PAGE = 4096
FILL = 0xA5


class Paged:
    """Pages appear on first touch: image bytes, zero (.bss, TLS) or a fill byte (stack, heap)."""

    def __init__(self, image, relative):
        self.image, self.pages = image, {}
        self.reloc = {}
        for slot, value in relative.items():
            self.reloc.setdefault(slot & ~4095, []).append((slot, value))
        self.sections = [(s["address"], s["address"] + s["size"], s["offset"], n == ".bss" or n == ".tbss")
                         for n, s in image.named.items() if s["address"]]

    def page(self, base):
        at = self.pages.get(base)
        if at is None:
            at = self.pages[base] = self.load(base)
        return at

    def load(self, base):
        if STACK_LOW <= base < STACK_TOP or HEAP <= base < HEAP_END:
            return bytearray([FILL]) * PAGE
        if TLS_BASE - 0x10000 <= base < TLS_BASE + 0x1000:
            return bytearray(PAGE)
        data, hit = bytearray(PAGE), False
        for low, high, offset, zero in self.sections:
            a, b = max(low, base), min(high, base + PAGE)
            if a < b:
                hit = True
                if not zero:
                    data[a - base:b - base] = self.image.blob[offset + a - low:offset + b - low]
        if not hit:
            raise Halt("access outside every mapping: %#x" % base)
        for slot, value in self.reloc.get(base, ()):
            data[slot - base:slot - base + 8] = struct.pack("<Q", value)
        return data

    def bytes_at(self, addr, count):
        base, at = addr & ~4095, addr & 4095
        if at + count <= PAGE:
            return bytes(self.page(base)[at:at + count])
        out = bytearray()
        while count:
            base, at = addr & ~4095, addr & 4095
            n = min(count, PAGE - at)
            out += self.page(base)[at:at + n]
            addr, count = addr + n, count - n
        return bytes(out)

    def put_bytes(self, addr, data):
        base, at = addr & ~4095, addr & 4095
        count = len(data)
        if at + count <= PAGE:
            self.page(base)[at:at + count] = data
            return
        done = 0
        while done < count:
            base, at = (addr + done) & ~4095, (addr + done) & 4095
            n = min(count - done, PAGE - at)
            self.page(base)[at:at + n] = data[done:done + n]
            done += n

    def read(self, addr, count):
        at = addr & 4095
        if at + count <= PAGE:
            page = self.pages.get(addr - at) or self.page(addr - at)
            return int.from_bytes(page[at:at + count], "little")
        return int.from_bytes(self.bytes_at(addr, count), "little")

    def write(self, addr, count, value):
        value &= (1 << (8 * count)) - 1
        at = addr & 4095
        if at + count <= PAGE:
            page = self.pages.get(addr - at) or self.page(addr - at)
            page[at:at + count] = value.to_bytes(count, "little")
        else:
            self.put_bytes(addr, value.to_bytes(count, "little"))

    def copy(self, dst, src, count):
        self.put_bytes(dst, self.bytes_at(src, count))


CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


class Extra:
    """An instruction the shared decoder refuses, executed by Machine.extra()."""
    __slots__ = ("va", "size", "op", "a", "b", "width", "cc", "target", "next", "cs")

    def __init__(self, va, cs):
        self.va, self.size, self.next, self.cs = va, cs.size, va + cs.size, cs
        self.op, self.a, self.b, self.width, self.cc, self.target = "extra", None, None, 8, None, None


class Tx(X.Machine):
    def __init__(self, image):
        super().__init__(image)
        self.relative = image.relative()
        self.memory = Paged(image, self.relative)
        self.at = HEAP + 0x1000
        self.sizes, self.trace, self.unknown = {}, None, {}
        self.imports = {}
        self.slots, self.calls = {}, {}
        text = image.named[".text"]
        self.text = (text["address"], text["address"] + text["size"])
        self.memory.write(TLS_BASE, 8, TLS_BASE)
        self.hook(self.relative[0x64DF480], self.h_alloc)
        self.hook(self.relative[0x64DF4A0], lambda m: None)
        self.hook(self.relative[0x64DF598], self.h_calloc)
        self.hook(0x635A7A0, self.h_realloc)

    def hook(self, target, fn):
        self.slots[target] = fn

    def import_slot(self, slot, fn):
        mark = IMPORT_MARK + 0x10 * len(self.imports)
        self.imports[slot] = mark
        self.memory.write(slot, 8, mark)
        self.slots[mark] = fn

    # -- allocator and libc
    def bump(self, size, align=16):
        at = (self.at + align - 1) & ~(align - 1)
        self.at = at + max(size, 1)
        self.sizes[at] = size
        if self.at >= HEAP_END:
            raise Halt("arena exhausted")
        return at

    def h_alloc(self, m):
        m.regs[RAX] = self.bump(m.regs[RDI])

    def h_calloc(self, m):
        size = m.regs[RDI] * m.regs[RSI]
        m.regs[RAX] = self.bump(size)
        m.memory.put_bytes(m.regs[RAX], bytes(size))

    def h_realloc(self, m):
        old, size = m.regs[RDI], m.regs[RSI]
        new = self.bump(size)
        m.memory.copy(new, old, min(size, self.sizes.get(old, 0)))
        m.regs[RAX] = new

    # -- execution
    def read_code(self, va, count):
        data = bytearray(self.memory.bytes_at(va, count))
        for i in range(count):
            if va + i in self.patches:
                data[i] = self.patches[va + i]
        return data

    def fetch(self, pc):
        raw = self.read_code(pc, 16)
        if raw[0] == 0x64:
            row = X.decode(lambda va, n: (bytes(raw[1:]) + b"\0" * 16)[:n], pc)
            fix = lambda o: ("m", o[1], o[2], o[3], o[4] + TLS_BASE, o[5]) if o and o[0] == "m" else o  # noqa: E731
            row.a, row.b, row.size, row.next = fix(row.a), fix(row.b), row.size + 1, row.next + 1
            if row.target is not None:
                raise Halt("fs branch")
            return row
        try:
            return X.decode(self.read_code, pc)
        except EvidenceError:
            pass
        cs = next(CS.disasm(bytes(raw), pc, 1), None)
        if cs is None:
            raise Halt("undecodable at %#x: %s" % (pc, bytes(raw).hex()))
        return Extra(pc, cs)

    def go(self, entry, stops=(), limit=60_000_000):
        pc, cache = entry, self.cache
        step, seen = self.step, self.seen
        n = 0
        while pc not in stops:
            row = cache.get(pc)
            if row is None:
                row = cache[pc] = self.fetch(pc)
                seen.add(pc)
            n += 1
            if n > limit:
                raise Halt("step limit")
            self.last = pc
            op = row.op
            if op == "extra":
                pc = self.extra(row)
            elif op == "call" or op == "calli":
                target = row.target if op == "call" else self.get(row.a, 8)
                self.push(row.next)
                pc = self.enter(target)
            elif op == "jmpi":
                pc = self.enter(self.get(row.a, 8))
            elif op == "jmp" and row.target in self.slots:
                pc = self.enter(row.target)
            elif op == "bsr" and self.get(row.b, row.width) == 0:
                self.zf = True              # destination unchanged, as AMD documents and Intel implements
                self.unsupported_flags.discard("zf")
                pc = row.next
            else:
                pc = step(row)
        self.steps += n
        return pc

    def enter(self, target):
        hook = self.slots.get(target)
        if hook is None:
            if not self.text[0] <= target < self.text[1]:
                raise Halt("call outside .text: %#x from %#x" % (target, self.last))
            return target
        self.stub(hook)
        return self.pop()

    def call(self, entry, *args, sp=None, **regs):
        """SysV call with POISON in every other register."""
        saved = self.regs[:]
        sp = sp or self.regs[RSP]
        self.regs = [X.POISON] * 16
        self.regs[RSP] = (sp - 0x100) & ~15
        for reg, value in zip((RDI, RSI, RDX, RCX, R8, R9), args):
            self.regs[reg] = value
        self.push(X.RETURN_SENTINEL)
        self.go(entry, (X.RETURN_SENTINEL,))
        rax, rdx = self.regs[RAX], self.regs[RDX]
        self.regs = saved
        return rax, rdx

    # -- instruction forms the shared module refuses
    def ea(self, op):
        m = op.mem
        value = m.disp
        if m.base:
            name = CS.reg_name(m.base)
            value += self._next if name == "rip" else self.regs[REG[name][0]]
        if m.index:
            value += self.regs[REG[CS.reg_name(m.index)][0]] * m.scale
        if m.segment and CS.reg_name(m.segment) == "fs":
            value += TLS_BASE
        return value & MASK[8]

    def rd(self, op):
        if op.type == capstone.x86.X86_OP_IMM:
            return op.imm & ((1 << (8 * op.size)) - 1)
        if op.type == capstone.x86.X86_OP_MEM:
            return self.memory.read(self.ea(op), op.size)
        name = CS.reg_name(op.reg)
        if name.startswith("xmm"):
            return self.xmm[int(name[3:])]
        reg, width, high = REG[name]
        return self.regs[reg] >> 8 & 0xFF if high else self.regs[reg] & MASK[width]

    def wr(self, op, value):
        if op.type == capstone.x86.X86_OP_MEM:
            self.memory.write(self.ea(op), op.size, value)
            return
        name = CS.reg_name(op.reg)
        if name.startswith("xmm"):
            self.xmm[int(name[3:])] = value & ((1 << 128) - 1)
            return
        reg, width, high = REG[name]
        if high:
            self.regs[reg] = self.regs[reg] & ~0xFF00 | (value & 0xFF) << 8
        elif width >= 4:
            self.regs[reg] = value & MASK[width]
        else:
            self.regs[reg] = self.regs[reg] & ~MASK[width] | value & MASK[width]

    def extra(self, row):
        cs = row.cs
        self._next = row.next
        name = cs.mnemonic.replace("lock ", "").replace(" ", "_")
        fn = getattr(self, "x_" + name, None)
        if fn is None:
            raise Halt("unmodelled %#x %s %s" % (row.va, cs.mnemonic, cs.op_str))
        out = fn(cs.operands)
        return row.next if out is None else out

    def x_push(self, ops):                  # an immediate, sign-extended, or memory
        self.push(ops[0].imm & MASK[8] if ops[0].type == capstone.x86.X86_OP_IMM else self.rd(ops[0]))

    def x_prefetcht0(self, ops):
        pass

    # flags left by these forms are set where the ISA defines them and marked undefined otherwise
    def undef(self, *names):
        self.unsupported_flags.update(names)

    def x_pextrw(self, o):
        self.wr(o[0], self.rd(o[1]) >> 16 * (o[2].imm & 7) & 0xFFFF)

    def x_pinsrw(self, o):
        at = 16 * (o[2].imm & 7)
        self.wr(o[0], self.rd(o[0]) & ~(0xFFFF << at) | (self.rd(o[1]) & 0xFFFF) << at)

    def x_xadd(self, o):
        width = o[0].size
        old, add = self.rd(o[0]), self.rd(o[1])
        total = self.add_sub(old, add, 0, width, False)
        self.wr(o[1], old)
        self.wr(o[0], total)

    def lanes(self, value, size):
        return [value >> 8 * size * i & (1 << 8 * size) - 1 for i in range(16 // size)]

    def join(self, lanes, size):
        return sum((v & (1 << 8 * size) - 1) << 8 * size * i for i, v in enumerate(lanes))

    def packed(self, o, size, fn):
        self.wr(o[0], self.join([fn(a, b) for a, b in zip(self.lanes(self.rd(o[0]), size),
                                                         self.lanes(self.rd(o[1]), size))], size))

    def packs(self, o, size, low, high):
        sign = lambda v: v - (1 << 8 * size) if v >> 8 * size - 1 else v  # noqa: E731
        both = self.lanes(self.rd(o[0]), size) + self.lanes(self.rd(o[1]), size)
        self.wr(o[0], self.join([max(low, min(high, sign(v))) for v in both], size // 2))

    def x_packsswb(self, o):
        self.packs(o, 2, -128, 127)

    def x_packssdw(self, o):
        self.packs(o, 4, -32768, 32767)

    def x_packuswb(self, o):
        self.packs(o, 2, 0, 255)

    def unpack(self, o, size, high):
        a, b = self.lanes(self.rd(o[0]), size), self.lanes(self.rd(o[1]), size)
        half = len(a) // 2
        a, b = (a[half:], b[half:]) if high else (a[:half], b[:half])
        self.wr(o[0], self.join([v for pair in zip(a, b) for v in pair], size))

    def x_shufps(self, o):
        a, b, i = self.lanes(self.rd(o[0]), 4), self.lanes(self.rd(o[1]), 4), o[2].imm
        self.wr(o[0], self.join([a[i & 3], a[i >> 2 & 3], b[i >> 4 & 3], b[i >> 6 & 3]], 4))

    def x_shufpd(self, o):
        a, b, i = self.lanes(self.rd(o[0]), 8), self.lanes(self.rd(o[1]), 8), o[2].imm
        self.wr(o[0], self.join([a[i & 1], b[i >> 1 & 1]], 8))

    def x_pshuflw(self, o):
        v, i = self.lanes(self.rd(o[1]), 2), o[2].imm
        self.wr(o[0], self.join([v[i >> 2 * k & 3] for k in range(4)] + v[4:], 2))

    def x_pshufhw(self, o):
        v, i = self.lanes(self.rd(o[1]), 2), o[2].imm
        self.wr(o[0], self.join(v[:4] + [v[4 + (i >> 2 * k & 3)] for k in range(4)], 2))

    def x_pandn(self, o):
        self.wr(o[0], ~self.rd(o[0]) & self.rd(o[1]))

    x_andnps = x_andnpd = x_pandn

    def x_orps(self, o):
        self.wr(o[0], self.rd(o[0]) | self.rd(o[1]))

    def x_andps(self, o):
        self.wr(o[0], self.rd(o[0]) & self.rd(o[1]))

    def shift(self, o, size, fn):
        count = (o[1].imm & 0xFF) if o[1].type == capstone.x86.X86_OP_IMM else self.rd(o[1]) & MASK[8]
        self.wr(o[0], self.join([fn(v, count) for v in self.lanes(self.rd(o[0]), size)], size))

    def x_pslldq(self, o):
        self.wr(o[0], self.rd(o[0]) << 8 * min(o[1].imm & 0xFF, 16))

    def x_psrldq(self, o):
        self.wr(o[0], self.rd(o[0]) >> 8 * min(o[1].imm & 0xFF, 16))

    def x_movmskpd(self, o):
        v = self.rd(o[1])
        self.wr(o[0], v >> 63 & 1 | v >> 126 & 2)

    def x_cpuid(self, o):
        """A processor with no optional feature: only leaf 0 and 1 exist."""
        leaf = self.regs[RAX] & MASK[4]
        self.regs[RAX], self.regs[RBX], self.regs[RCX], self.regs[RDX] = (1 if leaf == 0 else 0), 0, 0, 0


for _name, _size, _high in (("bw", 1, 0), ("wd", 2, 0), ("dq", 4, 0), ("qdq", 8, 0)):
    setattr(Tx, "x_punpckl" + _name, lambda self, o, _s=_size: self.unpack(o, _s, False))
    setattr(Tx, "x_punpckh" + _name, lambda self, o, _s=_size: self.unpack(o, _s, True))
Tx.x_unpcklpd = Tx.x_punpcklqdq
Tx.x_unpckhpd = Tx.x_punpckhqdq
Tx.x_unpcklps = Tx.x_punpckldq
Tx.x_unpckhps = Tx.x_punpckhdq
for _name, _size in (("w", 2), ("d", 4), ("q", 8)):
    setattr(Tx, "x_psll" + _name, lambda self, o, _s=_size: self.shift(o, _s, lambda v, c: v << c if c < 8 * _s else 0))
    setattr(Tx, "x_psrl" + _name, lambda self, o, _s=_size: self.shift(o, _s, lambda v, c: v >> c if c < 8 * _s else 0))
for _name, _size, _fn in (
        ("paddb", 1, lambda a, b: a + b), ("paddw", 2, lambda a, b: a + b), ("paddd", 4, lambda a, b: a + b),
        ("paddq", 8, lambda a, b: a + b), ("psubb", 1, lambda a, b: a - b), ("psubw", 2, lambda a, b: a - b),
        ("psubd", 4, lambda a, b: a - b), ("psubq", 8, lambda a, b: a - b),
        ("pcmpeqw", 2, lambda a, b: -(a == b)), ("pcmpeqd", 4, lambda a, b: -(a == b)),
        ("pminub", 1, min), ("pmaxub", 1, max),
        ("pcmpgtb", 1, lambda a, b: -((a ^ 0x80) > (b ^ 0x80))),
        ("pcmpgtw", 2, lambda a, b: -((a ^ 0x8000) > (b ^ 0x8000))),
        ("pcmpgtd", 4, lambda a, b: -((a ^ 1 << 31) > (b ^ 1 << 31))),
        ("pmuludq", 8, lambda a, b: (a & 0xFFFFFFFF) * (b & 0xFFFFFFFF)),
        ("pmullw", 2, lambda a, b: a * b)):
    setattr(Tx, "x_" + _name, lambda self, o, _s=_size, _f=_fn: self.packed(o, _s, _f))


REG = {}
for i, (q, d, w, b) in enumerate((("rax", "eax", "ax", "al"), ("rcx", "ecx", "cx", "cl"), ("rdx", "edx", "dx", "dl"),
                                  ("rbx", "ebx", "bx", "bl"), ("rsp", "esp", "sp", "spl"), ("rbp", "ebp", "bp", "bpl"),
                                  ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"))):
    REG[q], REG[d], REG[w], REG[b] = (i, 8, 0), (i, 4, 0), (i, 2, 0), (i, 1, 0)
for i in range(8, 16):
    REG["r%d" % i], REG["r%dd" % i], REG["r%dw" % i], REG["r%db" % i] = (i, 8, 0), (i, 4, 0), (i, 2, 0), (i, 1, 0)
for i, h in enumerate(("ah", "ch", "dh", "bh")):
    REG[h] = (i, 1, 1)
