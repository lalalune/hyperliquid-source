"""ELF relocatable objects and rlib members, with functions and their relocations."""
import bisect, collections, re, struct
from pathlib import Path

class Obj:
    def __init__(self, data, name):
        self.d, self.name = data, name
        off, = struct.unpack_from("<Q", data, 40); es, n, _ = struct.unpack_from("<HHH", data, 58)
        s0 = struct.unpack_from("<IIQQQQIIQQ", data, off); n = n or s0[5]
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", data, off + i * es) for i in range(n)]
        st = next((s for s in self.sh if s[1] == 2), None); self.sym = []; self.rel = collections.defaultdict(list)
        if st is None: return
        xs = next((s for s in self.sh if s[1] == 18), None); sb = self.sh[st[6]][4]
        for i in range(st[5] // 24):
            nm, info, _, sx, val, size = struct.unpack_from("<IBBHQQ", data, st[4] + 24 * i)
            if sx == 0xffff and xs: sx = struct.unpack_from("<I", data, xs[4] + 4 * i)[0]
            o = sb + nm
            self.sym.append((data[o:data.index(b"\0", o)].decode("utf8", "replace"), info & 15, sx, val, size))
        for s in self.sh:
            if s[1] == 4:
                for p in range(s[4], s[4] + s[5], 24):
                    o, i, a = struct.unpack_from("<QQq", data, p)
                    self.rel[s[7]].append((o, i & 0xffffffff, i >> 32, a))
        for v in self.rel.values(): v.sort()

    def sec(self, i):
        s = self.sh[i]
        return b"\0" * s[5] if s[1] == 8 else self.d[s[4]:s[4] + s[5]]

    def code(self, i):
        return 0 < i < len(self.sh) and bool(self.sh[i][2] & 4)

    def funcs(self):
        for k, (nm, t, sx, val, size) in enumerate(self.sym):
            if t == 2 and size and self.code(sx):
                rs = self.rel.get(sx, [])
                i = bisect.bisect_left(rs, (val,)); j = bisect.bisect_left(rs, (val + size,))
                yield k, nm, self.sec(sx)[val:val + size], [(o - val, t2, s, a) for o, t2, s, a in rs[i:j]]

def members(path):
    p = Path(path)
    if p.is_dir():
        for q in sorted(p.rglob("*")):
            if q.is_file() and (q.name.endswith(".o") or q.suffix == ".rlib"): yield from members(q)
        return
    d = p.read_bytes()
    if d[:4] == b"\x7fELF":
        yield Obj(d, p.name); return
    if d[:8] != b"!<arch>\n": return
    pos = 8; names = b""
    while pos + 60 <= len(d):
        h = d[pos:pos + 60]; size = int(h[48:58]); nm = h[:16].decode().strip()
        b = d[pos + 60:pos + 60 + size]; pos += 60 + size + (size & 1)
        if nm == "//": names = b; continue
        if nm.startswith("/") and nm[1:].isdigit():
            o = int(nm[1:]); nm = names[o:names.index(b"/\n", o)].decode()
        if b[:4] == b"\x7fELF": yield Obj(b, p.name + ":" + nm)

def strip(n): return re.sub(r"\.llvm\.\d+$", "", n)

SUB = (("$LT$", "<"), ("$GT$", ">"), ("$C$", ","), ("$u20$", " "), ("$RF$", "&"), ("$BP$", "*"), ("$u5b$", "["),
       ("$u5d$", "]"), ("$u3b$", ";"), ("$u7b$", "{"), ("$u7d$", "}"), ("$LP$", "("), ("$RP$", ")"),
       ("$u27$", chr(39)), ("$u3d$", "="), ("$u2b$", "+"), ("..", "::"))

def demangle(sym):
    m = re.match(r"^_ZN(.*)E$", strip(sym))
    if not m: return strip(sym)
    r, parts = m.group(1), []
    while r:
        n = re.match(r"\d+", r)
        if not n: return sym
        k = int(n.group()); r = r[n.end():]; parts.append(r[:k]); r = r[k:]
    if parts and re.fullmatch(r"h[0-9a-f]{16}", parts[-1]): parts.pop()
    s = "::".join(p[1:] if p.startswith("_$") else p for p in parts)
    for a, b in SUB: s = s.replace(a, b)
    return s
