"""Place compiled .rodata/.data.rel.ro/.data input sections of node #115 through the relocations of a matched function."""
import bisect, hashlib, json, re, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve()
while not (ROOT / "tools/byte_progress.py").is_file():
    ROOT = ROOT.parent
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, what):
    if not ok:
        raise ValueError(what)


class Elf:
    def __init__(self, data):
        self.data = data
        require(data[:6] == b"\x7fELF\x02\x01", "ELF64")
        shoff = struct.unpack_from("<Q", data, 40)[0]
        es, n, sx = struct.unpack_from("<HHH", data, 58)
        if n == 0 and shoff:
            n = struct.unpack_from("<Q", data, shoff + 32)[0]
        if sx == 0xffff:
            sx = struct.unpack_from("<I", data, shoff + 40)[0]
        raw = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * es) for i in range(n)]
        base = raw[sx][4]
        self.secs = [(self._s(base + s[0]),) + s[1:] for s in raw]

    def _s(self, o):
        return self.data[o:self.data.index(b"\0", o)].decode()


class Obj(Elf):
    """Relocatable object: sections, symbols, relocations by section."""
    def __init__(self, path):
        super().__init__(Path(path).read_bytes())
        self.path = str(path)
        self.syms, self.rels = [], {}
        for i, s in enumerate(self.secs):
            if s[1] == 2:
                st = self.secs[s[6]][4]
                for o in range(s[4], s[4] + s[5], 24):
                    nm, info, oth, shndx, val, size = struct.unpack_from("<IBBHQQ", self.data, o)
                    self.syms.append((self._s(st + nm), info & 15, info >> 4, shndx, val, size))
            elif s[1] == 4:
                self.rels[s[7]] = [(o, i & 0xffffffff, i >> 32, a) for o, i, a in
                                   struct.iter_unpack("<QQq", self.data[s[4]:s[4] + s[5]])]
        self.defs = {s[0]: k for k, s in enumerate(self.syms) if 0 < s[3] < 0xff00 and s[0]}

    def body(self, sec):
        s = self.secs[sec]
        return bytes(s[5]) if s[1] == 8 else self.data[s[4]:s[4] + s[5]]


class Node(Elf):
    def __init__(self):
        super().__init__(TARGET.read_bytes())
        self.ranges = [(s[3], s[3] + s[5], s[4], s[0], s[1]) for s in self.secs if s[3]]
        self.rel = {}
        for s in self.secs:
            if s[0] == ".rela.dyn":
                for o, i, a in struct.iter_unpack("<QQq", self.data[s[4]:s[4] + s[5]]):
                    self.rel[o] = (i & 0xffffffff, a)

    def section(self, va):
        return next((r[3] for r in self.ranges if r[0] <= va < r[1]), None)

    def read(self, va, n):
        for lo, hi, off, _, ty in self.ranges:
            if lo <= va and va + n <= hi:
                return bytes(n) if ty == 8 else self.data[off + va - lo:off + va - lo + n]
        return None


class Pool:
    """Objects of one build, with anonymous globals resolved between codegen units."""
    def __init__(self, paths):
        self.objs = [Obj(p) for p in paths]
        self.where = {}
        for o in self.objs:
            for name, k in o.defs.items():
                if o.syms[k][2]:
                    self.where.setdefault(name, (o, k))

    def resolve(self, obj, k):
        s = obj.syms[k]
        if 0 < s[3] < 0xff00:
            return obj, k
        return self.where.get(s[0], (None, None))

    def functions(self, pattern=None):
        for o in self.objs:
            for k, s in enumerate(o.syms):
                if s[1] == 2 and 0 < s[3] < 0xff00 and (pattern is None or re.search(pattern, s[0])):
                    yield o, k


FIELD = {1: 8, 2: 4, 4: 4, 9: 4, 10: 4, 11: 4, 26: 4, 41: 4, 42: 4, 22: 4, 23: 4, 20: 4, 19: 4}


def masked_equal(obj, k, node, va, size):
    s = obj.syms[k]
    if s[5] != size:
        return None
    body = bytearray(obj.body(s[3])[s[4]:s[4] + size])
    want = bytearray(node.read(va, size))
    rows = []
    for off, kind, sym, add in obj.rels.get(s[3], ()):
        if s[4] <= off < s[4] + size:
            w = FIELD[kind]
            p = off - s[4]
            rows.append((p, kind, sym, add))
            body[p:p + w] = want[p:p + w] = bytes(w)
            if kind in (41, 42, 9) and p >= 2 and want[p-2:p] != body[p-2:p]:
                return None
    return rows if body == want else None


class Placer:
    def __init__(self, node):
        self.node = node
        self.found = {}      # va -> dict(size, body, relocs, kind, users)
        self.fail = []
        self.funcs = {}      # symbol name -> set of VAs from bound call/lea fields

    def extent(self, obj, sec, inner, symsize):
        """Extent of the object that holds section offset `inner`: (start in section, size, basis)."""
        name, typ, flags, _, _, size, _, _, align, ent = obj.secs[sec]
        if flags & 0x30 == 0x30:            # MERGE | STRINGS
            whole = obj.body(sec)
            begin = whole.rfind(b"\0", 0, inner) + 1
            return begin, whole.index(b"\0", inner) + 1 - begin, "mergeable string entry"
        if flags & 0x10 and ent:
            return inner // ent * ent, ent, "mergeable constant entry"
        return 0, size, "whole input section"

    def bind(self, pool, obj, k, va, user):
        """Bind every data field of one matched function; returns the number of data fields placed."""
        size = obj.syms[k][5]
        rows = masked_equal(obj, k, self.node, va, size)
        require(rows is not None, f"{va:#x} body differs from {obj.syms[k][0]}")
        n = 0
        for p, kind, sym, add in rows:
            if kind not in (2, 4, 9, 41, 42):
                continue
            disp = struct.unpack("<i", self.node.read(va + p, 4))[0]
            symva = va + p + disp - add
            o2, k2 = pool.resolve(obj, sym)
            if kind != 2 and not (kind == 4):
                got = self.node.rel.get(symva)
                if got and got[0] == 8 and obj.syms[sym][0]:
                    self.funcs.setdefault(obj.syms[sym][0], set()).add(got[1])
                continue
            if o2 is None:
                continue
            s2 = o2.syms[k2]
            if o2.secs[s2[3]][2] & 4:
                if kind == 4 or s2[1] == 2:
                    self.funcs.setdefault(s2[0], set()).add(symva)
                continue
            # section symbol: inner offset is value + addend + 4 (+ immediate width); use the addend as emitted
            base = symva - s2[4]
            if s2[1] == 3:
                inner = max(0, s2[4] + add + 4)
                inner = min(inner, o2.secs[s2[3]][5] - 1)
            else:
                inner = s2[4]
            n += self.place(pool, o2, s2[3], base, inner, user)
        return n

    def place(self, pool, obj, sec, base, inner, user, depth=0):
        begin, size, basis = self.extent(obj, sec, inner, 0)
        cells = []
        start = base + begin
        name, typ, flags, *_ , align, ent = obj.secs[sec]
        body = bytearray(obj.body(sec)[begin:begin + size])
        compiled = bytes(body)
        want = self.node.read(start, size)
        where = self.node.section(start)
        if want is None or start % max(align, 1):
            self.fail.append((start, size, name, user, "outside or misaligned"))
            return 0
        relocs, links, kinds = [], [], set()
        for off, kind, sym, add in obj.rels.get(sec, ()):
            if not begin <= off < begin + size:
                continue
            p = off - begin
            o2, k2 = pool.resolve(obj, sym)
            if kind == 2:                      # relative jump table cell
                if o2 is None or not (o2.secs[o2.syms[k2][3]][2] & 4):
                    self.fail.append((start, size, name, user, "PC32 cell symbol"))
                    return 0
                kinds.add("jump table")
                links.append((p, 2, o2, k2, add))
            elif kind == 1:
                kinds.add("pointer")
                links.append((p, 1, o2 or obj, k2 if o2 else sym, add))
            else:
                self.fail.append((start, size, name, user, f"relocation kind {kind}"))
                return 0
        for p, kind, o2, k2, add in links:
            s2 = o2.syms[k2]
            if kind == 2:
                fva = [f for f in self.owner if self.owner[f] == (id(o2), s2[3])]
                if len(fva) != 1:
                    self.fail.append((start, size, name, user, "jump table owner"))
                    return 0
                cells.append([p, s2[4], add])
                struct.pack_into("<i", body, p, fva[0] + s2[4] + add - (start + p))
            else:
                row = self.node.rel.get(start + p)
                if not row or row[0] not in (8,):
                    self.fail.append((start, size, name, user, f"no RELATIVE at +{p}"))
                    return 0
                relocs.append(dict(offset=p, width=8, kind=8, addend=row[1]))
        if bytes(body) != want:
            self.fail.append((start, size, name, user, "bytes differ"))
            return 0
        old = self.found.get(start)
        if old and old["size"] >= size:
            old["users"].add(user)
            return 1
        rec = dict(size=size, body=bytes(body), raw=compiled, cells=cells, align=max(align, 1), flags=flags,
                   symbols=[[p, kind, (o2.syms[k2][0] or o2.secs[o2.syms[k2][3]][0]), add] for p, kind, o2, k2, add in links], relocs=relocs, basis=basis, section=where, input=name,
                   kinds=sorted(kinds), users={user}, obj=obj.path, links=[])
        self.found[start] = rec
        for p, kind, o2, k2, add in links:
            if kind != 1:
                continue
            s2 = o2.syms[k2]
            dest = self.node.rel[start + p][1]
            if 0 < s2[3] < 0xff00 and not (o2.secs[s2[3]][2] & 4):       # pointer to data: follow it
                ok = self.place(pool, o2, s2[3], dest - add - s2[4], s2[4] + (add if s2[1] == 3 else 0),
                                f"{start:#x}+{p}", depth + 1)
                rec["links"].append([p, "data", dest, bool(ok)])
                if not ok:
                    del self.found[start]
                    self.fail.append((start, size, name, user, f"pointed data at {dest:#x}"))
                    return 0
            else:
                rec["links"].append([p, s2[0], dest, (o2, k2) if 0 < s2[3] < 0xff00 else None])
        return 1

    def run(self, pool, jobs):
        """jobs: [(va, size, symbol regex)]"""
        self.owner = {}
        todo = []
        for va, size, pat in jobs:
            hits = [(o, k) for o, k in pool.functions(pat) if o.syms[k][5] == size
                    and masked_equal(o, k, self.node, va, size) is not None]
            if not hits:
                near = [(o.syms[k][0][:100], o.syms[k][5]) for o, k in pool.functions(pat)][:6] if pat else []
                self.fail.append((va, size, "", va, f"no compiled function equals it {near}"))
                continue
            todo.append((va, *hits[0]))
            for o, k in hits:
                if not o.syms[k][4]:
                    self.owner[va] = (id(o), o.syms[k][3])
        for va, o, k in todo:
            self.owner[va] = (id(o), o.syms[k][3])
        for va, o, k in todo:
            self.bind(pool, o, k, va, va)
        return self.found
