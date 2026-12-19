"""Interpret the #115 Exchange record reader 0x32caf70 on one encoded value.

Offline: the ELF bytes are only read and interpreted with tools/x86_115.py; the
binary is never executed. 0x32caf70 is the rmp_serde `deserialize_struct` the
root visitor calls for `exchange` (0x3266b02 map path, 0x3266e6b array path).
It reads the marker itself, calls the map reader 0x2fd7260 for a map, the
byte-sequence reader 0x2fe66b0 for a bin, and reads an array inline.

Every direct call is followed for real, except the stubs below. Indirect calls
go to the target the image's RELATIVE relocation of the slot names (followed
for real) or to a libc import modelled here (memcpy, memmove, memset, bcmp,
memcmp). cvtss2sd (register form) is done here; the shared interpreter lacks it.
Stubbed, because they allocate: the two rmp_serde
`Error::Syntax(format!(..))` copies and the `Error::Syntax(String::from(..))`
constructor. Each records its template, its first argument and the
`&dyn Expected` (data, vtable) of its second, and writes rmp_serde error tag 6
at (rdi). A run that reaches any other allocation halts and is
reported as such; none of the recorded runs does.
"""
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from x86_115 import RAX, RDI, RDX, RSI, RSP  # noqa: E402

# 0x32caf70 reserves 0xdc18 bytes and calls readers with frames of their own.
X.STACK_SIZE = 0x40000

EXCHANGE = 0x32CAF70
MAP_READER = 0x2FD7260
BYTES_READER = 0x2FE66B0
LOCUS_READER = 0x332C430
FORMAT_ERRORS = (0x3046740, 0x14A9620)
STR_ERROR = 0x30466C0
TEXT_END = 0x6400000
FAKE = 0x7600002000


def symbols(im):
    ds, st = im.named[".dynsym"], im.named[".dynstr"]
    out = {}
    for slot, kind, addend, sym in im.relocations():
        if sym:
            off = struct.unpack_from("<I", im.blob, ds["offset"] + 24 * sym)[0]
            end = im.blob.index(b"\0", st["offset"] + off)
            out[slot] = im.blob[st["offset"] + off:end].decode()
    return out


def _memcpy(m):
    m.memory.copy(m.regs[RDI], m.regs[RSI], m.regs[RDX])
    m.regs[RAX] = m.regs[RDI]


def _memset(m):
    m.memory.put_bytes(m.regs[RDI], bytes([m.regs[RSI] & 0xFF]) * m.regs[RDX])
    m.regs[RAX] = m.regs[RDI]


def _memcmp(m):
    a, b, n = m.regs[RDI], m.regs[RSI], m.regs[RDX]
    r = 0
    for p, q in zip(m.memory.bytes_at(a, n), m.memory.bytes_at(b, n)):
        if p != q:
            r = (p - q) & 0xFFFFFFFF
            break
    m.regs[RAX] = r


LIBC = {"memcpy": _memcpy, "memmove": _memcpy, "memset": _memset, "memcmp": _memcmp, "bcmp": _memcmp}


def f32_to_f64_bits(bits):
    """cvtss2sd: exact widening; a NaN keeps sign and payload and gets the quiet bit."""
    sign, exp, frac = bits >> 31, bits >> 23 & 0xFF, bits & 0x7FFFFF
    if exp == 0xFF and frac:
        return sign << 63 | 0x7FF << 52 | 1 << 51 | frac << 29
    return X.to_bits(struct.unpack("<f", struct.pack("<I", bits))[0])


class Real:
    """Direct and relocated targets inside .text are followed, stubs are not."""

    def __init__(self, stubs):
        self.stubs = stubs

    def __contains__(self, target):
        return 0x1000 <= target < TEXT_END and target not in self.stubs


class Run:
    pass


class Reader:
    def __init__(self, image):
        self.im = image
        self.rel = image.relative()
        self.syms = symbols(image)

    def run(self, data, depth=0x20, limit=3000000, watch=(), byte_24=0, flag=0, patches=None):
        im = self.im
        m = X.Machine(im, patches)
        mem = m.memory
        res = Run()
        res.formats, res.custom, res.calls, res.status = [], [], [], None
        de, buf, out = X.HEAP_BASE + 0x1000, X.HEAP_BASE + 0x2000, X.HEAP_BASE + 0x100000
        mem.put_bytes(buf, data)
        mem.put_bytes(de, bytes(0x30))
        mem.write(de + 0x10, 8, buf)
        mem.write(de + 0x18, 8, len(data))
        mem.write(de + 0x20, 1, 1)          # no peeked marker
        mem.write(de + 0x22, 2, depth)      # depth budget (word_22)
        mem.write(de + 0x24, 1, byte_24)    # 0 in the #115 loader (restore.rs decode_loaded)

        def fmt_error(mm):
            args = mm.regs[RDX]
            unexpected = mem.read(args, 8)
            try:    # one-argument templates (missing field) have no second argument
                fat = mem.read(args + 0x10, 8)
                expected = (mem.read(fat, 8), mem.read(fat + 8, 8))
            except X.Halt:
                expected = (None, None)
            value = mem.bytes_at(unexpected, 0x18)
            if value[0] in (5, 6):  # Str / Bytes: (ptr, len) into the input
                ptr, n = struct.unpack_from("<QQ", value, 8)
                value = value[:1] + mem.bytes_at(ptr, n)
            res.formats.append((mm.regs[RSI], value, mem.read(args + 0x18, 8)) + expected)
            mem.write(mm.regs[RDI], 1, 6)

        def str_error(mm):
            res.custom.append(mem.bytes_at(mm.regs[RSI], mm.regs[RDX]))
            mem.write(mm.regs[RDI], 1, 6)

        for fn in FORMAT_ERRORS:
            m.calls[fn] = fmt_error
        m.calls[STR_ERROR] = str_error
        m.real = Real(set(m.calls))
        for slot, target in self.rel.items():
            mem.statics[slot] = target
        for i, (slot, name) in enumerate(sorted(self.syms.items())):
            if name in LIBC:
                mem.statics[slot] = FAKE + 16 * i
                m.slots[FAKE + 16 * i] = LIBC[name]
        m.regs = [X.POISON] * 16
        for r in X.CALLEE_SAVED:
            m.regs[r] = 0x1111111111111100 + r
        m.regs[RDI], m.regs[RSI], m.regs[RDX] = out, de, flag   # both callers: xorl %edx, %edx
        m.regs[RSP] = X.STACK_TOP - 0x100
        m.push(X.RETURN_SENTINEL)
        pc, steps = EXCHANGE, 0
        watch = set(watch)
        while pc != X.RETURN_SENTINEL:
            raw = bytes(m.read_code(pc, 4))
            if raw[:3] == b"\xf3\x0f\x5a" and raw[3] >> 6 == 3:      # cvtss2sd xmm, xmm (not in x86_115)
                m.set_low(raw[3] >> 3 & 7, f32_to_f64_bits(m.xmm[raw[3] & 7] & 0xFFFFFFFF))
                pc += 4
                continue
            row = m.cache.get(pc)
            if row is None:
                row = X.decode(m.read_code, pc)
                m.cache[pc] = row
            if row.op == "call" and row.target in watch:
                res.calls.append(row.target)
            try:
                pc = m.step(row)
            except X.Halt as e:
                res.status = "halt: %s at %#x" % (e, row.va)
                break
            steps += 1
            if steps > limit:
                res.status = "step limit"
                break
        if res.status is None:
            res.status = "returned"
        res.tag = mem.read(out, 8)
        res.error = mem.bytes_at(out + 8, 0x20)
        res.consumed = mem.read(de + 0x10, 8) - buf
        res.depth = mem.read(de + 0x22, 2)
        res.steps = steps
        return res


if __name__ == "__main__":
    r = Reader(X.load_image())
    for hexdata in sys.argv[1:]:
        res = r.run(bytes.fromhex(hexdata), watch=(MAP_READER, BYTES_READER, LOCUS_READER))
        print(hexdata, res.status, res.tag, res.error.hex(), [hex(c) for c in res.calls],
              [(hex(f[0]), f[1].hex(), hex(f[2])) for f in res.formats], res.custom, res.consumed, res.steps)
