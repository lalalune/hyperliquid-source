#!/usr/bin/env python3
"""Run the text output of `DecodeError` in #115: `Display` 0x1609a70, `Debug` 0x16087a0 and every field formatter below.

The error is laid out in memory as the decoders of the message packet return it. The formatter's writer is a double that
keeps the text and can fail at the n-th call; all of `core::fmt` (padding, the indenting adapter, number, string and
duration output, the format-template interpreter) is target code. The drop of the inner I/O error runs too.

Columns: `kind` is `display:<options>` or `debug:<options>` with the options of a Rust format string, or `drop`. `input` is the value
(see `pack`), `refuse` the number of the writer call that fails, `output` the text with backslash, newline, tab, carriage
return and NUL escaped, `writes` the number of writer calls (for drop: the calls made).

  verify.py            regenerate and compare vectors.tsv and verification.json
  verify.py --write    write both
"""
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = ("RE-005-i3907-message-decode-emulation", "6b9998e87e6229d4f33253cd20ea54f891d179e85d4e78bf25f834973cf15cde")

path = ROOT / "research/work-items" / PACKET[0] / "verify.py"
if hashlib.sha256(path.read_bytes()).hexdigest() != PACKET[1]:
    raise SystemExit("harness digest changed: %s" % path)
spec = importlib.util.spec_from_file_location("i3907_MS", path)
MS = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MS)
GR, KM, X = MS.GR, MS.KM, MS.X

DISPLAY, DEBUG, DROP = 0x1609A70, 0x16087A0, 0x1609960
SCOPE = {
    DISPLAY: "Display for DecodeError", DEBUG: "Debug for DecodeError", DROP: "drop of io::Error",
    0x1607C70: "Debug for u32, field min", 0x1607E10: "Debug for usize or u64, first fields", 0x1607FC0: "Debug for &usize, last field",
    0x1608170: "Debug for &u32", 0x1608320: "Debug for &&str, EmptyEnum", 0x1608340: "Debug for [u8; 4]", 0x1608670: "Debug for u8",
    0x16090F0: "Debug for &Duration", 0x1609100: "Debug for &AllowedEnumVariants", 0x1609310: "Debug for &str, type_name",
    0x1609330: "Debug for Option<u8>", 0x1609490: "Debug for u64, OutsideUsizeRange", 0x1609640: "Debug for &[u32]",
    0x1609850: "Debug for Utf8Error", 0x1609930: "Debug for &IntegerType", 0x1609A40: "Debug for IntegerType",
}
RELATIVE = {  # import slots, then the formatters named by the vtables of the fields and of the indenting writer
    0x64DF6F0: 0x1680500, 0x64DF700: 0x1689750, 0x64DF720: 0x167FA70, 0x64DFA00: 0x167E9D0, 0x64DFAD0: 0x167D950,
    0x64E00A0: 0x1686BD0, 0x64E0A98: 0x1689420, 0x64E1598: 0x16892A0, 0x64E1878: 0x5CA7EA0, 0x64E1EA0: 0x1682BF0,
    0x64E1EA8: 0x1681AA0, 0x6403160: 0x1607E10, 0x6403180: 0x1609330, 0x64031A0: 0x16090F0, 0x64031C0: 0x1608170,
    0x64031E0: 0x1607FC0, 0x6403200: 0x1609A40, 0x6403220: 0x1609930, 0x6403240: 0x1609310, 0x6403260: 0x1609100,
    0x6403280: 0x1609850, 0x64032A0: 0x1608320, 0x64032C0: 0x1607E10, 0x64032E0: 0x5CA5610, 0x6403300: 0x1607C70,
    0x6407910: 0x1686BD0, 0x6407918: 0x1686B70, 0x64C3FF0: 0x5CAAB70, 0x64C4030: 0x5CA6CE0,
}
NAMES = (0x6403308, 0x6403370, 0x64C4390, 0x64C44E0)  # pointers to the names of the integer types and of the I/O error kinds
DISCOVERED = (  # core::fmt, then Debug for std's I/O error
    0x1680500, 0x167D950, 0x167E9D0, 0x1686260, 0x1686BD0, 0x1686B70, 0x1689750, 0x167D1F0, 0x1681AA0, 0x1682BF0, 0x16864B0,
    0x167CB20, 0x1687590, 0x1689420, 0x5CA5610, 0x5CAAB70, 0x5CA6CE0,
)
HEADER = "case\tkind\tinput\tlimit\trefuse\tstatus\toutput\twrites"
WRITE_STR, WRITE_CHAR, DROP_INNER = 0xF0003000, 0xF0003010, 0xF0003020
ERROR, SLOT, FORMATTER, VTABLE, SIDE = (MS.RES + k for k in (0, 0x40, 0x60, 0x80, 0x100))
# Formatter options: fill in bits 0-20, + 21, # 23, 0 24, x? 25, X? 26, width 27, precision 28, alignment 29-30 (3: none).
PLAIN = 0x6000_0020
OPTIONS = {
    "": (PLAIN, 0, 0), "#": (PLAIN | 1 << 23, 0, 0), "x": (PLAIN | 1 << 25, 0, 0), "X": (PLAIN | 1 << 26, 0, 0),
    "#x": (PLAIN | 5 << 23, 0, 0), "#X": (PLAIN | 9 << 23, 0, 0), "+": (PLAIN | 1 << 21, 0, 0),
    "7": (PLAIN | 1 << 27, 7, 0), "<7": (0x20 | 1 << 27, 7, 0), "^7": (0x20 | 2 << 29 | 1 << 27, 7, 0),
    "*>7": (0x2A | 1 << 29 | 1 << 27, 7, 0), "07": (PLAIN | 1 << 24 | 1 << 27, 7, 0),
    "#09x": (PLAIN | 7 << 23 | 1 << 27, 9, 0), ".2": (PLAIN | 1 << 28, 0, 2), "12.1": (PLAIN | 3 << 27, 12, 1),
}
MAX = (1 << 64) - 1
NUMBERS = (0, 1, 9, 10, 99, 100, 999, 1000, 9999, 10000, 12345678, (1 << 32) - 1, 1 << 32, MAX)
TEXTS = ("", "ClientBlockWireOrTx", "a \"quoted\" 'text' \\ \t\r\n\0\x1b\x7f", "\u00e9\u200b\u0301\U0001f600\ue000")


def pack(tag, *fields):
    """One tag octet, then numbers as eight little-endian bytes and texts as a number and their UTF-8 bytes."""
    out = bytes([tag])
    for f in fields:
        out += struct.pack("<Q", f) if isinstance(f, int) else struct.pack("<Q", len(f.encode())) + f.encode()
    return out


# Three instructions that the shared interpreter lacks: two of the character count, one of the number output
plain_decode = X.decode
EXTRA = {b"\x66\x0f\x64": "pcmpgtb", b"\x66\x0f\xd4": "paddq"}


def decode_more(read, va):
    code = bytes(read(va, 4))
    name = EXTRA.get(code[:3])
    if not name:
        return plain_decode(read, va)
    if code[3] < 0xC0:
        raise X.EvidenceError("memory operand of %s at %#x" % (name, va))
    row = plain_decode(lambda at, n: (code[:2] + b"\x66" + code[3:] + bytes(16))[at - va:at - va + n], va)  # as pcmpgtd
    row.op = name
    return row


X.decode = decode_more


class Machine(X.Machine):
    def step(self, row):
        if row.op == "movzx" and row.cc == 1 and row.b[0] == "r" and 4 <= row.b[1] <= 7 and not self.encoding_rex(row):
            self.put(row.a, row.width, self.regs[row.b[1] - 4] >> 8 & 0xFF)  # ah, ch, dh or bh
            return row.next
        if row.op not in EXTRA.values():
            return super().step(row)
        size = 1 if row.op == "pcmpgtb" else 8
        left, right = (self.xmm[r[1]].to_bytes(16, "little") for r in (row.a, row.b))
        out = b""
        for at in range(0, 16, size):
            a, b = (int.from_bytes(v[at:at + size], "little", signed=size == 1) for v in (left, right))
            out += (b"\xff" if a > b else b"\0") if size == 1 else (a + b & MAX).to_bytes(8, "little")
        self.xmm[row.a[1]] = int.from_bytes(out, "little")
        return row.next


class Fields:
    def __init__(self, raw):
        self.raw, self.at = raw, 1

    def n(self):
        self.at += 8
        return struct.unpack_from("<Q", self.raw, self.at - 8)[0]

    def text(self):
        n = self.n()
        self.at += n
        return self.raw[self.at - n:self.at]


class Harness(MS.Harness):
    def __init__(self, img, patches=None):
        super().__init__(img, patches, None)
        self.m.__class__ = Machine
        self.m.real |= frozenset((*SCOPE, *DISCOVERED))
        self.m.memory.statics.update(RELATIVE)
        self.m.memory.statics.update({s: t for s, t in img.relative().items() if NAMES[0] <= s < NAMES[1] or NAMES[2] <= s < NAMES[3]})
        self.m.slots.update({WRITE_STR: self.write_str, WRITE_CHAR: self.write_char, DROP_INNER: self.drop_inner})

    def start(self, stop_at):
        self.m.memory.reset(0x20000)
        self.events, self.sizes, self.count, self.bump = [], {}, 0, KM.ARENA
        self.writes, self.text, self.stop_at = 0, b"", stop_at

    def put(self, text):
        self.writes += 1
        if self.writes == self.stop_at:
            return 1
        self.text += text
        return 0

    def write_str(self, m):
        if m.regs[X.RDI] != SIDE:
            raise X.Halt("writer pointer")
        n = m.regs[X.RDX]
        m.regs[X.RAX] = self.put(m.memory.bytes_at(m.regs[X.RSI], n) if n else b"")

    def write_char(self, m):
        if m.regs[X.RDI] != SIDE:
            raise X.Halt("writer pointer")
        m.regs[X.RAX] = self.put(chr(m.regs[X.RSI] & 0xFFFFFFFF).encode())

    def drop_inner(self, m):
        self.events.append("drop_inner(%#x)" % (m.regs[X.RDI] - KM.ARENA))

    def io_error(self, f):
        """The one-word io::Error: 0 static message, 1 boxed, 2 operating system, 3 kind only."""
        mem, repr_ = self.m.memory, f.n()
        if repr_ == 3:
            return f.n() << 32 | 3
        if repr_ == 2:
            return f.n() << 32 | 2
        if repr_ == 0:
            text, kind = f.text(), f.n()
            mem.put_bytes(SIDE + 0x80, text)
            mem.put_bytes(SIDE + 0x60, struct.pack("<QQB", SIDE + 0x80, len(text), kind))
            return SIDE + 0x60
        size, align, has_drop = f.n(), f.n(), f.n()
        inner = self.alloc(size) if size else align
        box = self.alloc(0x18)
        mem.put_bytes(SIDE + 0x60, struct.pack("<QQQ", DROP_INNER if has_drop else 0, size, align))
        mem.put_bytes(box, struct.pack("<QQQ", inner, SIDE + 0x60, 40))
        return box + 1

    def lay_out(self, raw):
        """A DecodeError of 0x20 bytes at ERROR; what the variant does not use keeps a marker."""
        mem, f, tag = self.m.memory, Fields(raw), raw[0]
        at = bytearray(b"\x5a" * 0x20)
        at[0] = tag

        def word(offset, value):
            struct.pack_into("<Q", at, offset, value)

        def text(offset, side):
            data = f.text()
            mem.put_bytes(side, data or b"\x5a")
            word(offset, side)
            word(offset + 8, len(data))
        if tag in (0, 10, 14):
            word(8, f.n())
        elif tag == 3:
            at[1], at[2] = f.n(), f.n()
        elif tag in (4, 8):
            at[1] = f.n()
        elif tag == 5:
            text(8, SIDE + 0x20)
            struct.pack_into("<I", at, 4, f.n())
            word(0x18, SIDE + 0x100)
            if f.n():
                low, high = f.n(), f.n()
                mem.put_bytes(SIDE + 0x100, struct.pack("<QII", 0, low, high))
            else:
                rows = [f.n() for _ in range(f.n())]
                mem.put_bytes(SIDE + 0x120, struct.pack("<%dI" % len(rows), *rows) or b"\x5a")
                mem.put_bytes(SIDE + 0x100, struct.pack("<QQ", SIDE + 0x120, len(rows)))
        elif tag == 6:
            word(8, f.n())
            length = f.n()
            at[0x10:0x12] = bytes([length != 0, length or 0x5A])
        elif tag == 7:
            at[1:5] = bytes(f.n() for _ in range(4))
        elif tag == 9:
            word(8, f.n())
            word(0x10, f.n())
        elif tag == 11 or tag == 16:
            text(8, SIDE + 0x20)
        elif tag in (12, 13):
            word(8, f.n())
            struct.pack_into("<I", at, *((4, f.n()) if tag == 12 else (0x10, f.n())))
        elif tag == 15:
            word(8, f.n())
            word(0x10, self.io_error(f))
        elif tag == 17:
            text(0x10, SIDE + 0x20)
            word(8, struct.unpack_from("<Q", at, 0x18)[0])
        if f.at != len(raw):
            raise X.Halt("value not used up")
        mem.put_bytes(ERROR, bytes(at))
        return bytes(at)


# inputs ------------------------------------------------------------------------------------------------
def values():
    out = [pack(1), pack(2)]
    for n in NUMBERS:
        out += [pack(0, n), pack(10, n), pack(14, n), pack(9, n, MAX - n)]
    for k in range(13):
        out += [pack(3, k, 12 - k), pack(4, k)]
    for text in TEXTS:
        out += [pack(11, text), pack(16, text), pack(17, text), pack(5, text, 7, 1, 0, 1)]
    for found in (0, 100, (1 << 32) - 1):
        out += [pack(5, "T", found, 1, 5, (1 << 32) - 1), pack(5, "T", found, 0, 0), pack(5, "T", found, 0, 1, 3),
                pack(5, "T", found, 0, 3, 1, 20, 300)]
    out += [pack(5, "T", 1, 1, low, 1) for low in (10, 99, 100, 1000, 12345678, (1 << 32) - 1)]
    out += [pack(6, *v) for v in ((0, 1), (3, 1), (2, 0), (0, 3), (10, 2), (256, 0))]
    out += [pack(7, 0, 0, 0, 0), pack(7, 255, 1, 10, 100)]
    out += [pack(8, v) for v in (0, 2, 10, 100, 255)]
    out += [pack(12, *v) for v in ((0, 10**9), (MAX, (1 << 32) - 1), (12, 1999999999))]
    out += [pack(13, *v) for v in ((0, 0), (0, 1), (0, 1000), (0, 999999), (0, 1500000), (0, 999999999), (1, 0), (3, 100000000),
                                   (59, 999999999), (99, 995000000), (MAX, 999999999))]
    out += [pack(15, 4, 3, kind) for kind in range(42)] + [pack(15, 0, 0, "failed to fill whole buffer", 37), pack(15, MAX, 0, "", 40)]
    return out


def cases():
    out, seen = [], set()
    for raw in values():
        out += [(kind, raw, None, None) for kind in ("display", "display:#", "display:12.1")]
        out += [("debug:" + o, raw, None, None) for o in OPTIONS]
    for i, raw in enumerate(values()):
        shape = (raw[0], raw[18:] if raw[:18] == pack(5, "T", 0) else raw[9:17] if raw[0] == 15 else b"")
        if shape not in seen:
            seen.add(shape)
            for kind in ("display", "debug:", "debug:#", "debug:12.1", "debug:#09x"):
                out += [("%s/%d" % (kind, i), raw, None, n) for n in range(1, 80)]
    for error in ((3, 7), (2, 11), (0, "text", 40), (1, 0, 1, 0), (1, 0, 1, 1), (1, 24, 8, 1), (1, 24, 8, 0), (1, 32, 16, 1),
                  (1, 64, 32, 1), (1, 8, 16, 1), (1, 1, 1, 1)):
        out.append(("drop", pack(15, 0, *error), None, None))
    return out


def escape(raw):
    text = raw.decode()
    for a, b in (("\\", "\\\\"), ("\n", "\\n"), ("\t", "\\t"), ("\r", "\\r"), ("\0", "\\0")):
        text = text.replace(a, b)
    return "".join(ch if 0x20 <= ord(ch) < 0x7F else "\\x%02x" % ord(ch) for ch in text)


def run_job(img, plain, job, patches=None):
    kind, raw, _, refuse = job
    h, mem = plain, plain.m.memory
    h.start(refuse)
    before = h.lay_out(raw)
    mem.put_bytes(SLOT, struct.pack("<Q", ERROR))
    mem.put_bytes(VTABLE, struct.pack("<6Q", 0, 1, 1, WRITE_STR, WRITE_CHAR, 0))
    what = kind.split("/")[0]
    if what == "drop":
        h.go("drop", DROP, {X.RDI: ERROR + 0x10})
        if h.sizes:
            raise X.Halt("not freed")
        status, output, writes = "ok", "", ";".join(h.events) or "-"
    else:
        options, width, precision = OPTIONS[what.partition(":")[2]]
        mem.put_bytes(FORMATTER, struct.pack("<QQIHH", SIDE, VTABLE, options, width, precision))
        start, argument = (DISPLAY, ERROR) if what.startswith("display") else (DEBUG, SLOT)
        failed = h.go("format", start, {X.RDI: argument, X.RSI: FORMATTER}) & 0xFF
        if failed not in (0, 1) or failed != (refuse is not None and h.writes >= refuse) or h.events or h.sizes:
            raise X.Halt("result %d after %d writes" % (failed, h.writes))
        status, output, writes = ("err", "stopped(%s)" % escape(h.text), h.writes) if failed else ("ok", escape(h.text), h.writes)
    if mem.bytes_at(ERROR, 0x20) != before:
        raise X.Halt("the error changed")
    return status, "\t".join((kind, raw.hex(), "-", "-" if refuse is None else str(refuse), status, output, str(writes)))


if __name__ == "__main__":
    raise SystemExit(GR.start(sys.modules[__name__]))
