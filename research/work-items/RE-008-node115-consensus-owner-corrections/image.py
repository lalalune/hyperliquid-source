"""Read-only view of the node #115 ELF: sections, relocations, unwind extents, references."""
import bisect
import re
import struct

SOURCE_RE = re.compile(rb"(?:^|/)((?:l1|node|base|net_utils|info_server|evm_rpc|db)/src/[a-z0-9_/]+\.rs)$")


class Image:
    def __init__(self, raw):
        self.raw = raw
        shoff = struct.unpack_from("<Q", raw, 40)[0]
        size, count, names = struct.unpack_from("<HHH", raw, 58)
        rows = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i * size) for i in range(count)]
        base = rows[names][4]
        self.sec = {}
        for r in rows:
            end = raw.index(b"\0", base + r[0])
            self.sec[raw[base + r[0]:end].decode()] = (r[3], r[4], r[5])
        self.rel = {}
        va, off, n = self.sec[".rela.dyn"]
        for r, info, add in struct.iter_unpack("<QQq", raw[off:off + n]):
            if info & 0xffffffff == 8:
                self.rel[r] = add
        self.fde = self._fdes()
        self.starts = sorted(self.fde)

    def read(self, va, n):
        for name in (".rodata", ".text", ".data.rel.ro"):
            base, off, size = self.sec[name]
            if base <= va < base + size:
                return self.raw[off + va - base:off + va - base + n]
        return b""

    def _fdes(self):
        base, off, size = self.sec[".eh_frame_hdr"]
        ebase, eoff, _ = self.sec[".eh_frame"]
        out = {}
        for i in range(struct.unpack_from("<I", self.raw, off + 8)[0]):
            start, rec = struct.unpack_from("<ii", self.raw, off + 12 + 8 * i)
            length = struct.unpack_from("<i", self.raw, eoff + rec + base - ebase + 12)[0]
            out[start + base] = start + base + length
        return out

    def owner(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return self.starts[i] if i >= 0 and va < self.fde[self.starts[i]] else None

    def refs(self, start):
        """Functions and data named by rel32 branches, RIP-relative lea and GOT operands."""
        code = self.read(start, self.fde[start] - start)
        direct, lea = set(), set()
        got, _, gsize = self.sec[".got"]
        for i in range(2, len(code) - 3):
            t = start + i + 4 + struct.unpack_from("<i", code, i)[0]
            a, b = code[i - 2], code[i - 1]
            if t in self.fde and (b in (0xe8, 0xe9) or (a == 0x0f and b & 0xf0 == 0x80)):
                direct.add(t)
            elif b & 0xc7 == 5:
                if a == 0x8d:
                    lea.add(t)
                    if t in self.fde:
                        direct.add(t)
                elif got <= t < got + gsize and self.rel.get(t) in self.fde:
                    direct.add(self.rel[t])
        return direct, lea

    def sources(self, start):
        out = set()
        for t in self.refs(start)[1]:
            blob = self.read(t, 24) if t in self.rel and t + 8 not in self.rel else b""
            if len(blob) == 24 and 4 < struct.unpack_from("<Q", blob, 8)[0] < 200:
                m = SOURCE_RE.search(self.read(self.rel[t], struct.unpack_from("<Q", blob, 8)[0]))
                if m:
                    out.add(m.group(1).decode())
        return out
