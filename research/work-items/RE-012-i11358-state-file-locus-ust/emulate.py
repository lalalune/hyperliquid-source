"""Interpret the #115 reader of Locus field 4 `ust`, 0x30afe30, on one value.

Offline: the ELF bytes are only read and interpreted with tools/x86_115.py; the
binary is never executed. The reader is called directly, as the Locus record
reader 0x332c430 calls it (rdi = result, rsi = the rmp_serde Deserializer,
edx = 0; 0x332cb71..0x332cb7e), on a Deserializer over the value alone (the
layout of RE-012-i11358-state-file-scalars: input pointer +0x10, length
+0x18, no peeked marker +0x20, depth budget 0x20 at +0x22).

What the interpreter is given beyond that harness:

- R_X86_64_RELATIVE pointers and the libc slots as in the scalars and times
  packets (memcmp; the chrono ParseError stub 0x30464c0 and the error drop
  0x30273d0 of the times packet).
- The jemalloc slots 0x64df480 / 0x64df590 / 0x64df588 / 0x64df580 /
  0x64df4a0 are a bump allocator (as in the multi-sig-tracker packet),
  memcpy/memmove (0x64df508 / 0x64df568) copy and memset (0x64df750) fills.
- `std::hash::RandomState::new` in the IndexMap visitor 0x4704120 reads the
  thread-local KEYS with fs-prefixed instructions (0x470414f, 0x470415b,
  0x4704160). They are decoded without the prefix and their memory operand
  is moved to a fake thread-local block, initialised with fixed keys. The
  keys only choose the hash table layout; the entries keep insertion order.
- psllq xmm, imm8 (66 0f 73 /6) is done here, as in the multi-sig-tracker
  packet, and cvtss2sd xmm, xmm as in the scalars packet (an f32 shown in an
  `invalid type` error), where reached.
"""
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from x86_115 import RAX, RDI, RDX, RSI, RSP  # noqa: E402


def _load(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / "emulate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


times = _load("times_emulate", "RE-012-i11358-state-file-times")
base = times.base

UST = 0x30AFE30
ALLOC, ALIGNED, DEALLOC, REALLOC, AREALLOC, UNEXPECTED = 0x64DF480, 0x64DF590, 0x64DF4A0, 0x64DF588, 0x64DF580, 0x64DF490
MEMCPY, MEMMOVE, MEMSET, MEMCMP = 0x64DF508, 0x64DF568, 0x64DF750, 0x64DFB50
FAKE = 0x7E0000000
FS_BASE = X.HEAP_BASE + 0x80000
KEYS_TLS = -0x450               # fs:[-0x450] k0, k1; +0x10 initialised flag (0x470414f)
KEYS = (0x0123456789ABCDEF, 0x0FEDCBA987654321)
BUMP = X.HEAP_BASE + 0x100000
DE, BUF, OUT = X.HEAP_BASE + 0x1000, X.HEAP_BASE + 0x2000, X.HEAP_BASE + 0x8000


class Run:
    pass


def _fs_row(m, pc):
    """An fs-prefixed instruction: the rest decoded at pc, its memory operand moved to FS_BASE."""
    row = X.decode(lambda va, n: m.read_code(va + 1, n), pc)

    def fix(op):
        if op and op[0] == "m":
            if op[5]:
                raise X.Halt("rip-relative fs operand at %#x" % pc)
            return ("m", op[1], op[2], op[3], op[4] + FS_BASE, False)
        return op
    row.a, row.b = fix(row.a), fix(row.b)
    row.size += 1
    row.next = pc + row.size
    return row


def _psllq(m, pc):
    raw = bytes(m.read_code(pc, 5))
    if raw[3] >> 6 != 3 or raw[3] >> 3 & 7 != 6:
        raise X.Halt("66 0f 73 other than psllq at %#x" % pc)
    reg, n = raw[3] & 7, raw[4]
    v = m.xmm[reg]
    lanes = [0 if n > 63 else ((v >> s & X.MASK[8]) << n) & X.MASK[8] for s in (0, 64)]
    m.xmm[reg] = lanes[0] | lanes[1] << 64
    return pc + 5


class Reader:
    def __init__(self, image):
        self.im = image
        self.rel = image.relative()
        self.syms = base._symbols(image)

    def run(self, value, limit=6000000, patches=None, reader=UST):
        im, rel = self.im, self.rel
        m = X.Machine(im, patches)
        mem = m.memory
        mem.reset()
        mem.statics.update(rel)
        res = Run()
        res.format = res.custom = res.error = None
        res.kinds, res.drops, res.allocs, res.frees, res.calls, res.fs = [], 0, [], [], [], []
        bump = [BUMP]

        def alloc(mm):
            at = (bump[0] + 15) & ~15
            size = mm.regs[RDI]
            bump[0] = at + max(size, 1)
            res.allocs.append((at, size))
            mm.regs[RAX] = at

        def realloc(mm):
            old, new = mm.regs[RDI], mm.regs[RSI]
            at = (bump[0] + 15) & ~15
            bump[0] = at + max(new, 1)
            mem.copy(at, old, new)
            res.allocs.append((at, new))
            mm.regs[RAX] = at

        def dealloc(mm):
            res.frees.append(mm.regs[RDI])

        def unexpected(mm):
            raise X.Halt("allocator slot 0x64df490")

        def memcpy(mm):
            mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
            mm.regs[RAX] = mm.regs[RDI]

        def memset(mm):
            mem.put_bytes(mm.regs[RDI], bytes([mm.regs[RSI] & 0xFF]) * mm.regs[RDX])
            mm.regs[RAX] = mm.regs[RDI]

        for slot, hook in ((ALLOC, alloc), (ALIGNED, alloc), (DEALLOC, dealloc),
                           (REALLOC, realloc), (AREALLOC, realloc), (UNEXPECTED, unexpected)):
            mem.statics[slot] = rel[slot]
            m.slots[rel[slot]] = hook
        for n, (slot, hook) in enumerate(((MEMCPY, memcpy), (MEMMOVE, memcpy), (MEMSET, memset), (MEMCMP, base._memcmp))):
            mem.statics[slot] = FAKE + 0x100 * n
            m.slots[FAKE + 0x100 * n] = hook

        def fmt_error(mm):
            args = mm.regs[RDX]
            unexp = mem.read(args, 8)
            res.format = (mm.regs[RSI], mem.bytes_at(unexp, 0x18), mem.read(args + 0x18, 8))
            res.args = mem.bytes_at(args, 0x20)
            mem.write(mm.regs[RDI], 1, 6)
        for fn in base.FORMAT_ERRORS:
            m.calls[fn] = fmt_error

        def str_error(mm):
            res.custom = mem.bytes_at(mm.regs[RSI], mm.regs[RDX]).decode()
            mem.write(mm.regs[RDI], 1, 6)
        m.calls[base.STR_ERROR] = str_error

        def parse_error(mm):
            res.kinds.append(mm.regs[RSI] & 0xFF)
            mem.write(mm.regs[RDI], 1, 6)
        m.calls[times.PARSE_ERROR] = parse_error

        def drop(mm):
            res.drops += 1
        m.calls[times.DROP_ERROR] = drop

        mem.write(FS_BASE + KEYS_TLS, 8, KEYS[0])
        mem.write(FS_BASE + KEYS_TLS + 8, 8, KEYS[1])
        mem.write(FS_BASE + KEYS_TLS + 0x10, 1, 1)
        mem.put_bytes(BUF, value)
        mem.put_bytes(DE, bytes(0x30))
        mem.write(DE + 0x10, 8, BUF)
        mem.write(DE + 0x18, 8, len(value))
        mem.write(DE + 0x20, 1, 1)
        mem.write(DE + 0x22, 2, 0x20)
        m.regs = [X.POISON] * 16
        for r in X.CALLEE_SAVED:
            m.regs[r] = 0x1111111111111100 + r
        m.regs[RDI], m.regs[RSI], m.regs[RDX] = OUT, DE, 0
        m.regs[RSP] = X.STACK_TOP - 0x100
        m.push(X.RETURN_SENTINEL)
        top = m.regs[RSP]
        pc, steps, real = reader, 0, set()
        res.status = None
        while pc != X.RETURN_SENTINEL:
            raw = bytes(m.read_code(pc, 3))
            if raw == b"\x66\x0f\x73":
                pc = _psllq(m, pc)
                continue
            four = bytes(m.read_code(pc, 4))
            if four[:3] == b"\xf3\x0f\x5a" and four[3] >> 6 == 3:      # cvtss2sd xmm, xmm (scalars packet)
                d, src = four[3] >> 3 & 7, four[3] & 7
                m.set_low(d, base.f32_to_f64_bits(m.xmm[src] & 0xFFFFFFFF))
                pc += 4
                continue
            row = m.cache.get(pc)
            if row is None:
                try:
                    if raw[0] == 0x64:
                        row = _fs_row(m, pc)
                        res.fs.append(pc)
                    else:
                        row = X.decode(m.read_code, pc)
                except X.EvidenceError as e:
                    res.status = "halt: %s" % e
                    break
                m.cache[pc] = row
            target = None
            if row.op == "calli":
                target = m.get(row.a, 8)
                if target == 0 and row.a[0] == "m":
                    slot = m.address(row.a)
                    target = rel.get(slot, 0)
                    if target:
                        mem.statics[slot] = target
                    elif self.syms.get(slot) in base.LIBC:
                        target = 0x7600002000 + 16 * list(base.LIBC).index(self.syms[slot])
                        mem.statics[slot] = target
                        m.slots[target] = base.LIBC[self.syms[slot]]
                if target and target not in m.slots:
                    real.add(target)
            elif row.op == "call":
                target = row.target
                if target not in m.calls:
                    real.add(target)
            if target:
                res.calls.append((pc, target))
            m.real = frozenset(real)
            try:
                pc = m.step(row)
            except X.Halt as e:
                res.status = "halt: %s at %#x" % (e, pc)
                break
            steps += 1
            if steps > limit:
                res.status = "step limit"
                break
        if res.status is None:
            if m.regs[RSP] != top + 8:
                res.status = "unbalanced stack"
            elif mem.read(OUT, 8) == 1 << 63:
                res.status = "returned"
                res.error = (mem.read(OUT + 8, 1), mem.bytes_at(OUT + 8, 0x18))
            else:
                res.status = "accepted"
        res.m, res.steps = m, steps
        res.out = mem.bytes_at(OUT, 0x48)
        res.left = mem.read(DE + 0x18, 8)
        return res


ENTRY = 0x60          # IndexMap bucket: hash, value (0x40), User key


def entries(res):
    """(key, value bytes) of each IndexMap entry in insertion order, and the table's item count."""
    cap, ptr, n = struct.unpack_from("<QQQ", res.out, 0)
    items = struct.unpack_from("<Q", res.out, 0x30)[0]
    mem = res.m.memory
    rows = []
    for i in range(n):
        e = mem.bytes_at(ptr + ENTRY * i, ENTRY)
        rows.append((e[0x48:0x5C], e[0x08:0x48]))
    return rows, items
