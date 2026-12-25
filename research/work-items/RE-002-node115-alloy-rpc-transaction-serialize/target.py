"""Read-only view of the node #115 ELF: bytes, dynamic relocations, function extents."""
import bisect, struct

PATH = 'artifacts/node/115/hl-node'


class Target:
    def __init__(self, path=PATH):
        d = self.d = open(path, 'rb').read()
        po, = struct.unpack_from('<Q', d, 0x20)
        pn, = struct.unpack_from('<H', d, 0x38)
        ph = [struct.unpack_from('<IIQQQQQQ', d, po + 56 * i) for i in range(pn)]
        self.load = sorted((p[3], p[5], p[2]) for p in ph if p[0] == 1)
        dyn = next(p for p in ph if p[0] == 2)
        tags, at = {}, dyn[2]
        while True:
            t, v = struct.unpack_from('<qQ', d, at)
            if t == 0:
                break
            tags[t] = v
            at += 16
        symtab = tags[6]
        self.rel, self.imp = {}, {}
        for base, size in ((tags[7], tags[8]), (tags.get(23), tags.get(2, 0))):
            for k in range(size // 24):
                o, info, add = struct.unpack_from('<QQq', d, self.off(base) + 24 * k)
                si = info >> 32
                if info & 0xffffffff == 8:
                    self.rel[o] = add
                elif si:
                    nm, _, _, sh, val, _ = struct.unpack_from('<IBBHQQ', d, self.off(symtab) + 24 * si)
                    s = self.off(tags[5]) + nm
                    self.imp[o] = d[s:d.index(b'\0', s)].decode()
                    if sh:
                        self.rel[o] = val + add
        eh = next(p for p in ph if p[0] == 0x6474e550)
        base, at = eh[3], eh[2]
        assert d[at:at + 4] == b'\x01\x1b\x03\x3b'
        n, = struct.unpack_from('<I', d, at + 8)
        self.fde = {}
        for k in range(n):
            loc, f = struct.unpack_from('<ii', d, at + 12 + 8 * k)
            size, = struct.unpack_from('<I', d, self.off(base + f) + 12)
            self.fde[base + loc] = base + loc + size
        self.starts = sorted(self.fde)

    def off(self, va):
        for v, n, o in self.load:
            if v <= va < v + n:
                return va - v + o
        raise ValueError(hex(va))

    def mapped(self, va, n):
        return any(v <= va and va + n <= v + m for v, m, _ in self.load)

    def bytes(self, va, n):
        o = self.off(va)
        return self.d[o:o + n]

    def i32(self, va):
        return struct.unpack('<i', self.bytes(va, 4))[0]

    def masked(self, va, n, fields):
        b = bytearray(self.bytes(va, n))
        for o, w in fields:
            b[o:o + w] = bytes(w)
        return bytes(b)
