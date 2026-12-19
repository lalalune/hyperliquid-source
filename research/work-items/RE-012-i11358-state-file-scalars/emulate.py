"""Interpret #115 Exchange map reader 0x2fd7260 on a one-entry map {name: value}.

Offline: the ELF bytes are only read and interpreted with tools/x86_115.py; the
binary is never executed. The key is a real MessagePack str, read by the
reader's inline marker code and the real name matcher 0x3bdb2b0; the value is
read by the reader's own field arm and the real helpers it calls. The run
stops at 0x2fda834 (map count exhausted, before the absent-field checks), when
a helper called from the reader returns an error tag (not 9), or when the
reader returns. Stubbed: memcmp/bcmp (libc), and the four error constructors
that allocate (they record their template and arguments and write rmp_serde
error tag 6). Not modelled by the shared interpreter and done here: 32-bit
cvtsi2sd, cvtss2sd and the andps/orps block of 0x3423163.
"""
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X
from x86_115 import Machine, Halt, RDI, RSI, RDX, RCX, RAX, RSP

READER, READER_END = 0x2fd7260, 0x2fe66a2
LOOP_EXIT = 0x2fda834      # map count exhausted: all entries read
DISPATCH = 0x2fd78bf       # jmp through field table 0x655820
OUT = 0xb38                # helper result buffer rsp+0xb38 (tag byte, payload at +8)

class Run:
    """Outcome of one interpreted read."""

def _symbols(im):
    ds, st = im.named[".dynsym"], im.named[".dynstr"]
    out = {}
    for slot, kind, addend, sym in im.relocations():
        if sym:
            off = struct.unpack_from("<I", im.blob, ds["offset"] + 24 * sym)[0]
            end = im.blob.index(b"\0", st["offset"] + off)
            out[slot] = im.blob[st["offset"] + off:end].decode()
    return out

def _memcmp(m):
    a, b, n = m.regs[RDI], m.regs[RSI], m.regs[RDX]
    r = 0
    for p, q in zip(m.memory.bytes_at(a, n), m.memory.bytes_at(b, n)):
        if p != q:
            r = (p - q) & 0xFFFFFFFF
            break
    m.regs[RAX] = r

LIBC = {"memcmp": _memcmp, "bcmp": _memcmp}

# rmp_serde Error::Syntax(format!(template, args)), two codegen copies: each writes tag 6 at (rdi)
FORMAT_ERRORS = (0x3046740, 0x14A9620)
STR_ERROR = 0x30466C0      # Error::Syntax(String::from(&str rsi, len rdx)): tag 6
NTL_ERROR = 0x41FB020      # format!(0x43d029 "invalid value {} for NtlPriv when visiting i64", *rsi) -> Error::Syntax
NTL_TEMPLATE = 0x43D029

def f32_to_f64_bits(bits):
    """cvtss2sd: exact widening; a NaN keeps sign and payload and gets the quiet bit."""
    sign, exp, frac = bits >> 31, bits >> 23 & 0xFF, bits & 0x7FFFFF
    if exp == 0xFF and frac:
        return sign << 63 | 0x7FF << 52 | 1 << 51 | frac << 29
    return X.to_bits(struct.unpack("<f", struct.pack("<I", bits))[0])

def _f32_block(m, row):
    """0x3423163..0x3423191: movd xmm0, edx; edx = ~edx >> 31; cvtss2sd; xmm1 = [0x456510 + 8*edx];
    xmm1 &= [0x4559c0]; xmm0 &= [0x450180]; [rsi+0x18] = rax; xmm0 |= xmm1 (the andps/orps/cvtss2sd forms are not in
    the shared interpreter). The table and masks are read from the image."""
    bits = m.regs[RDX] & 0xFFFFFFFF
    idx = (~bits & 0xFFFFFFFF) >> 31
    m.regs[RDX] = idx
    wide = f32_to_f64_bits(bits)
    table = m.memory.read(0x456510 + 8 * idx, 8)
    sign_mask = m.memory.read(0x4559C0, 8)
    abs_mask = m.memory.read(0x450180, 8)
    m.set_low(1, table & sign_mask)
    m.set_low(0, wide & abs_mask | table & sign_mask)
    m.regs[RCX] = 0x456510
    m.memory.write(m.regs[RSI] + 0x18, 8, m.regs[RAX])   # 0x342318a mov [rsi+0x18], rax
    return 0x3423191

PC_HOOKS = {0x3423163: _f32_block}

class Reader:
    def __init__(self, image):
        self.im = image
        self.rel = image.relative()
        self.syms = _symbols(image)

    def key(self, name):
        n = name.encode()
        return (bytes([0xA0 | len(n)]) if len(n) < 32 else bytes([0xD9, len(n)])) + n

    def run(self, name, value, limit=400000, patches=None):
        im = self.im
        m = Machine(im, patches)
        mem = m.memory
        mem.reset()
        data = self.key(name) + value
        de, buf, acc, out = X.HEAP_BASE + 0x1000, X.HEAP_BASE + 0x2000, X.HEAP_BASE + 0x3000, X.HEAP_BASE + 0x4000
        mem.put_bytes(buf, data)
        mem.put_bytes(de, bytes(0x30))
        mem.write(de + 0x10, 8, buf)
        mem.write(de + 0x18, 8, len(data))
        mem.write(de + 0x20, 1, 1)          # no peeked marker
        mem.write(de + 0x22, 2, 0x20)       # depth budget
        mem.write(acc, 8, de)
        mem.write(acc + 8, 4, 1)            # one map entry
        def fmt_error(mm):
            args = mm.regs[RDX]
            unexpected = mem.read(args, 8)
            res.format = (mm.regs[RSI], mem.bytes_at(unexpected, 0x18), mem.read(args + 0x18, 8))
            mem.write(mm.regs[RDI], 1, 6)
        for fn in FORMAT_ERRORS:
            m.calls[fn] = fmt_error
        def str_error(mm):
            res.custom = mem.bytes_at(mm.regs[RSI], mm.regs[RDX]).decode()
            mem.write(mm.regs[RDI], 1, 6)
        m.calls[STR_ERROR] = str_error
        def ntl_error(mm):
            res.custom = "ntl_i64:%d" % (mem.read(mm.regs[RSI], 8) - (1 << 64) if mem.read(mm.regs[RSI], 8) >> 63 else mem.read(mm.regs[RSI], 8))
            res.format = (NTL_TEMPLATE, mem.bytes_at(mm.regs[RSI], 8), mem.read(0x64E0BC8, 8))
            mem.write(mm.regs[RDI], 1, 6)
        m.calls[NTL_ERROR] = ntl_error
        m.regs = [X.POISON] * 16
        for r in X.CALLEE_SAVED:
            m.regs[r] = 0x1111111111111100 + r
        m.regs[RDI], m.regs[RSI] = out, acc
        m.regs[RSP] = X.STACK_TOP - 0x100
        m.push(X.RETURN_SENTINEL)
        res = Run()
        res.helpers, res.writes, res.error, res.status, res.calls, res.format, res.custom = [], {}, None, None, [], None, None
        frame = None
        dispatched = False
        pending = None   # (return address, helper target)
        pc = READER
        real = set()
        orig_write = mem.write
        def write(addr, count, val):
            if dispatched and READER <= m_pc[0] < READER_END and frame is not None and frame <= addr < frame + 0x6400:
                res.writes[addr - frame] = (count, val & X.MASK.get(count, (1 << 8 * count) - 1))
            orig_write(addr, count, val)
        mem.write = write
        m_pc = [pc]
        steps = 0
        while True:
            if pc == X.RETURN_SENTINEL:
                # The reader returned before the map ended: Result tag 2 = Err, the error at +8.
                res.status = "returned"
                res.error = (mem.read(out + 8, 1), mem.bytes_at(out + 8, 0x18))
                res.result_tag = mem.read(out, 8)
                break
            if pc == LOOP_EXIT:
                res.status = "accepted"
                break
            if pending and pc == pending[0]:
                tag = mem.read(frame + OUT, 1)
                res.helpers.append((pending[1], tag))
                if tag != 9:
                    res.status = "rejected"
                    res.error = (tag, mem.bytes_at(frame + OUT, 0x18))
                    break
                pending = None
            row = m.cache.get(pc)
            if row is None and pc not in PC_HOOKS and bytes(m.read_code(pc, 3)) not in (b"\xf3\x0f\x5a", b"\xf2\x0f\x2a"):
                row = X.decode(m.read_code, pc)
                m.cache[pc] = row
            if pc in PC_HOOKS:
                pc = PC_HOOKS[pc](m, row)
                continue
            raw = bytes(m.read_code(pc, 4))
            if raw[:3] == b"\xf3\x0f\x5a" and raw[3] >> 6 == 3:      # cvtss2sd xmm, xmm
                d, src = raw[3] >> 3 & 7, raw[3] & 7
                m.set_low(d, f32_to_f64_bits(m.xmm[src] & 0xFFFFFFFF))
                pc += 4
                continue
            if raw[:3] == b"\xf2\x0f\x2a" and raw[3] >> 6 == 3:      # cvtsi2sd xmm, r32 (no REX)
                d, src = raw[3] >> 3 & 7, raw[3] & 7
                v = m.regs[src] & 0xFFFFFFFF
                m.set_low(d, X.to_bits(float(v - (1 << 32) if v & 0x80000000 else v)))
                pc += 4
                continue
            if pc == DISPATCH:
                dispatched = True
                frame = m.regs[RSP]
                res.arm = None
            target = None
            if row.op == "calli":
                target = m.get(row.a, 8)
                if target == 0 and row.a[0] == "m":
                    slot = m.address(row.a)
                    target = self.rel.get(slot, 0)
                    if target:
                        mem.statics[slot] = target
                    elif self.syms.get(slot) in LIBC:
                        target = 0x7600002000 + 16 * list(LIBC).index(self.syms[slot])
                        mem.statics[slot] = target
                        m.slots[target] = LIBC[self.syms[slot]]
                if target and target not in m.slots:
                    real.add(target)
            elif row.op == "call":
                target = row.target
                if target not in m.calls:
                    real.add(target)
            if target:
                res.calls.append((pc, target))
            m.real = frozenset(real)
            if target and dispatched and READER <= pc < READER_END and m.regs[RDI] == frame + OUT and m.slots.get(target) is None:
                pending = (row.next, target)
            m_pc[0] = pc
            was = pc
            try:
                pc = m.step(row)
                if was == DISPATCH:
                    res.arm = pc
            except Halt as e:
                res.status = "halt: %s at %#x" % (e, pc)
                break
            steps += 1
            if steps > limit:
                res.status = "step limit"
                break
        res.frame = frame
        res.m = m
        res.consumed = mem.read(de + 0x10, 8) - buf
        res.left = mem.read(de + 0x18, 8)
        return res
