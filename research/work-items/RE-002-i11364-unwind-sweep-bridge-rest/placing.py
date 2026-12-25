"""Compiled functions against node #115: which relocation field leads where, and on what ground that is known.

The compiled body and its relocations come from compiled.json (written by the build). Only relocation fields are read from
#115; every other byte of the result is the compiler's. A field counts as `content` when the constant that the compiler put behind
the operand equals the bytes of #115 at the destination (and the texts its pointers lead to), as `shape` when the constant also has
pointers to code or other objects, whose targets are not compared, else as `read`.
"""
import hashlib
import struct
from pathlib import Path

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WIDTH = {1: 8, 2: 4, 4: 4, 9: 4, 10: 4, 11: 4, 41: 4, 42: 4}


def need(ok, why):
    if not ok:
        raise ValueError(why)


class Node:
    """The mapped bytes of #115, its relative relocations and its function starts. It is read, never run."""

    def __init__(self, path):
        self.f = f = Path(path).read_bytes()
        need(hashlib.sha256(f).hexdigest() == SHA, 'not node #115')
        at, n = struct.unpack_from('<Q', f, 32)[0], struct.unpack_from('<H', f, 56)[0]
        self.load = [struct.unpack_from('<IIQQQQQQ', f, at + 56 * i) for i in range(n)]
        at, n = struct.unpack_from('<Q', f, 40)[0], struct.unpack_from('<H', f, 60)[0]
        self.sections = [struct.unpack_from('<IIQQQQIIQQ', f, at + 64 * i) for i in range(n)]
        table = next(s for s in self.sections if s[1] == 4)
        lo, hi = 0, table[5] // 24  # the relative ones come first, sorted by address
        while lo < hi:
            m = (lo + hi) // 2
            lo, hi = (m + 1, hi) if struct.unpack_from('<QQ', f, table[4] + 24 * m)[1] == 8 else (lo, m)
        self.rela = table[4], lo

    def read(self, a, n):
        for t, _, o, v, _, size, mem, _ in self.load:
            if t == 1 and v <= a and a + n <= v + size:
                return self.f[o + a - v:o + a - v + n]
        return None

    def pointer(self, a):
        """The relative relocation at `a`; the table is sorted by address."""
        o, n = self.rela
        lo, hi = 0, n
        while lo < hi:
            m = (lo + hi) // 2
            lo, hi = (m + 1, hi) if struct.unpack_from('<Q', self.f, o + 24 * m)[0] < a else (lo, m)
        va, _, add = struct.unpack_from('<QQq', self.f, o + 24 * min(lo, n - 1))
        return add if va == a else None

    def executable(self, a):
        return any(t == 1 and flags & 1 and v <= a < v + mem for t, flags, _, v, _, _, mem, _ in self.load)


def decode(kind, body, off, addend, start):
    """Where the field at `off` leads: S of the ABI formula, for a GOT kind the slot."""
    if kind == 1:
        return struct.unpack_from('<Q', body, off)[0] - addend
    v = struct.unpack_from('<i', body, off)[0]
    return v - addend if kind in (10, 11) else (v - addend + start + off) & (1 << 64) - 1


def encode(kind, dest, addend, start, off):
    if kind == 1:
        return struct.pack('<Q', dest + addend)
    return struct.pack('<i', dest + addend if kind in (10, 11) else dest + addend - start - off)


def same_content(node, content, dest):
    """The compiled constant [hex, [[offset, text, symbol]]] against #115 at dest. A pointer to something other than a text
    of known length must be a relative relocation there too, and code must lead to code; which function it is stays open."""
    raw, pointers = bytes.fromhex(content[0]), content[1]
    there = node.read(dest, len(raw)) if raw else None
    if not there:
        return False
    holes = {p for x, _, _ in pointers for p in range(x, x + 8)}
    if any(p != q for i, (p, q) in enumerate(zip(raw, there)) if i not in holes):
        return False
    known = len(raw) - len(holes) - sum(8 for _, t, _ in pointers if t)  # a length alone is no content
    for x, text, _ in pointers:
        to = node.pointer(dest + x)
        if to is None or text and node.read(to, len(text.encode())) != text.encode():
            return False
        known += len(text)
    return known > 0


def place(node, row):
    """Fill the relocation fields of one compiled row; returns the body and one line for each field."""
    start, body, lines = row['start'], bytearray.fromhex(row['body']), []
    there = node.read(start, len(body))
    fields = set()
    for off, kind, symbol, addend, content in row['relocations']:
        dest = decode(kind, there, off, addend, start)
        got = kind in (9, 41, 42)
        shown = node.pointer(dest) if got else dest
        need(got or node.read(dest, 1) is not None or any(t == 1 and v <= dest <= v + mem for t, _, _, v, _, _, mem, _ in node.load), 'field leads nowhere')
        need(kind != 4 or node.executable(dest), 'call to data')
        ground = 'read'
        if content and same_content(node, content, dest + addend + 4):
            ground = 'shape' if any(not text for _, text, _ in content[1]) else 'content'
        body[off:off + WIDTH[kind]] = encode(kind, dest, addend, start, off)
        fields |= set(range(off, off + WIDTH[kind]))
        lines.append([hex(start), off, kind, addend, hex(dest), 'slot' if got and shown is None else hex(shown), ground, symbol])
    names = {}
    for line in lines:  # one symbol cannot stand for two places, but #115 may hold two copies of a constant; then each must have the compiled content
        need(line[6] == 'content' or names.setdefault((line[7], line[2] in (9, 41, 42)), line[4]) == line[4] or line[2] == 2 and line[7].startswith('.rodata.'), 'two destinations of ' + line[7])
    raw = bytes.fromhex(row['body'])
    outside = [i for i in range(len(body)) if i not in fields and raw[i] != there[i]]
    return bytes(body), lines, outside, bytes(body) == there
