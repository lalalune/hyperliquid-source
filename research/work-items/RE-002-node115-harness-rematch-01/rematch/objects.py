"""Relocatable x86-64 ELF objects: complete functions, their relocations and what each relocation refers to."""
import struct


class Obj:
    def __init__(self, data):
        self.d = data
        shoff = struct.unpack_from("<Q", data, 40)[0]
        entsize, num, stridx = struct.unpack_from("<HHH", data, 58)
        first = struct.unpack_from("<IIQQQQIIQQ", data, shoff)
        num, stridx = num or first[5], first[6] if stridx == 0xFFFF else stridx
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * entsize) for i in range(num)]
        sy = next(s for s in self.sh if s[1] == 2)
        st = self.sh[sy[6]][4]
        xs = next((s for s in self.sh if s[1] == 18), None)
        xs = struct.unpack_from("<%dI" % (xs[5] // 4), data, xs[4]) if xs else None
        self.sym = []
        for i in range(sy[5] // 24):
            nm, info, _, sec, val, size = struct.unpack_from("<IBBHQQ", data, sy[4] + 24 * i)
            if sec == 0xFFFF and xs:
                sec = xs[i]
            elif sec >= 0xFF00:
                sec = 0
            o = st + nm
            self.sym.append((data[o:data.index(b"\0", o)].decode("utf-8", "replace"), info & 15, info >> 4, sec, val, size))
        ns = self.sh[stridx][4]
        self.name = [data[ns + s[0]:data.index(b"\0", ns + s[0])].decode("latin1") for s in self.sh]
        self.rela = {s[7]: s for s in self.sh if s[1] == 4}
        self._r = {}

    def rels(self, sec):
        if sec not in self._r:
            s = self.rela.get(sec)
            self._r[sec] = [] if s is None else [
                (o, i & 0xFFFFFFFF, a, i >> 32) for o, i, a in struct.iter_unpack("<QQq", self.d[s[4]:s[4] + s[5]])]
        return self._r[sec]

    def body(self, sec):
        s = self.sh[sec]
        return b"" if s[1] == 8 else self.d[s[4]:s[4] + s[5]]

    def functions(self):
        """(names, section) for every section filled by one STT_FUNC."""
        by = {}
        for n, t, b, sec, v, size in self.sym:
            if t == 2 and size and sec and v == 0 and size == self.sh[sec][5] and self.sh[sec][2] & 4:
                by.setdefault(sec, []).append(n)
        return [(sorted(v), k) for k, v in by.items()]
