"""Just enough ELF: the addresses, relative relocations and panic Locations of #115, and functions of relocatable objects."""
from bisect import bisect_left
import mmap
import struct


def sections(d):
    start, = struct.unpack_from('<Q', d, 0x28)
    size, count, names = struct.unpack_from('<HHH', d, 0x3a)
    s = [struct.unpack_from('<IIQQQQIIQQ', d, start + i * size) for i in range(count)]
    text = lambda p: bytes(d[p:d.find(b'\0', p)]).decode()
    return s, [text(s[names][4] + x[0]) for x in s], text


def place(raw, path):
    """(path, line, column) of a Location with these 24 bytes; `path(length)` gives the text."""
    _, n, line, column = struct.unpack('<QQII', raw)
    if not 0 < n < 400:
        return None
    try:
        t = bytes(path(n) or b'').decode()
    except UnicodeDecodeError:
        return None
    return (t, line, column) if t.endswith('.rs') else None


class Node:
    cache = {}

    def __new__(cls, path):
        if path not in cls.cache:
            cls.cache[path] = super().__new__(cls)
            cls.cache[path].load(path)
        return cls.cache[path]

    def load(self, path):
        with open(path, 'rb') as f:
            self.d = d = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        self.s, names, _ = sections(d)
        r = self.s[names.index('.rela.dyn')]
        table = [(o, a) for o, i, a in struct.iter_unpack('<QQq', d[r[4]:r[4] + r[5]]) if i == 8]
        table.sort()
        self.at, self.to = [o for o, _ in table], [a for _, a in table]

    def read(self, address, n):
        for s in self.s:
            if s[3] and s[3] <= address and address + n <= s[3] + s[5] and s[1] != 8:
                return self.d[s[4] + address - s[3]:s[4] + address - s[3] + n]
        return None

    def location(self, address):
        k = bisect_left(self.at, address)
        raw = self.read(address, 24)
        if raw is None or k == len(self.at) or self.at[k] != address:
            return None
        return place(raw, lambda n: self.read(self.to[k], n))


class Object:
    def __init__(self, d):
        self.d = d
        self.s, self.names, text = sections(d)
        t = next(x for x in self.s if x[1] == 2)
        strings = self.s[t[6]][4]
        self.symbols = [struct.unpack_from('<IBBHQQ', d, p) for p in range(t[4], t[4] + t[5], 24)]
        self.name = lambda y: text(strings + y[0])
        self.relocations = {}
        for r in self.s:
            if r[1] == 4:
                self.relocations.setdefault(r[7], []).extend(struct.unpack_from('<QQq', d, p) for p in range(r[4], r[4] + r[5], 24))

    def functions(self):
        """(name, bytes, [(offset, type, symbol, addend)])"""
        for y in self.symbols:
            if y[1] & 15 == 2 and y[5]:
                b = self.s[y[3]][4] + y[4]
                yield self.name(y), self.d[b:b + y[5]], sorted((o - y[4], i & 0xffffffff, i >> 32, a)
                    for o, i, a in self.relocations.get(y[3], ()) if y[4] <= o < y[4] + y[5])

    def location(self, symbol, addend):
        y = self.symbols[symbol]
        if not 0 < y[3] < 0xff00:
            return None
        s, at = self.s[y[3]], y[4] + addend
        if s[1] == 8 or at < 0 or at + 24 > s[5]:
            return None
        p = [(self.symbols[i >> 32], a) for o, i, a in self.relocations.get(y[3], ()) if o == at]
        if len(p) != 1 or not 0 < p[0][0][3] < 0xff00:
            return None
        (z, a), = p
        b = self.s[z[3]][4] + z[4] + a
        return place(self.d[s[4] + at:s[4] + at + 24], lambda n: self.d[b:b + n])


def fields(relocations):
    """[[offset, width]] of what a link fills in. A thread-local GOTTPOFF may also change the three bytes before it."""
    out = []
    for o, kind, _, _ in relocations:
        width = 8 if kind in (1, 24, 25) else 4
        out.append([o - 3, 7] if kind == 22 else [o, width])
    return out
