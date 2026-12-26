"""Walk a compiled function and #115 side by side from one window."""
import collections
import re
import struct

from capture import engine, digest
EQUAL, FOLDER, PATHLINE, BODY, NAME, DIFFERS = ("equal", "same file, line and column, other folder", "other path or line", "other function body", "name only", "differs")
TYPE = "other type"  # compiled for a type that #115 does not have there (types.tsv), whether the code is equal or not
RANK = {EQUAL: 0, NAME: 1, FOLDER: 2, PATHLINE: 3, BODY: 4, TYPE: 5, DIFFERS: 6}


def place(at):
    """A Location without the folder of the vendored libraries and without the version in the crate's folder name."""
    path = re.sub(r"^.*/(?:z_vendor|vendor|index\.crates\.io-\w+)/", "", at[0])
    return re.sub(r"^([^/]*?)-\d[^/]*/", r"\1/", path), at[1], at[2]


class Walk:
    def __init__(self, image, nodes, types=()):
        """types: address -> [(type in words, pattern of the right symbol, pattern of a symbol that names a type at all)]"""
        self.i, self.nodes, self.types, self.memo, self.ops, self.closed = image, nodes, dict(types), {}, {}, {}

    def operands(self, a):
        if a not in self.ops:
            size = self.i.starts[a]; code = self.i.read(a, size)
            self.ops[a] = {off: a + end + struct.unpack_from("<i", code, off)[0] for off, (form, end, _) in engine.decode(code, a)[0].items() if form in ("rip", "branch")}
        return self.ops[a]

    def same(self, n, a):
        name, size, holes, sha, _ = self.nodes[n]
        return self.i.starts.get(a) == size and digest(self.i.read(a, size), holes) == sha

    def location(self, va):
        t = self.i.relative(va)
        if t is None: return None
        size, line, col = struct.unpack("<QII", self.i.read(va + 8, 16))
        path = self.i.read(t, size) if 3 < size < 400 else b""
        return (path.decode("utf-8", "replace"), line, col) if path.endswith(b".rs") else None

    def judge(self, d, va, start, below):
        """(class, note) of a referent; functions that are equal outside their operands are put on `below`."""
        k, i = d[0], self.i
        slot = i.got.get(va) if i.section(va) == ".got" else i.plt.get(va, va)
        if k == "ext":
            if isinstance(slot, str): return (EQUAL, "") if slot == "import:" + d[1] else (DIFFERS, "%s, compiled %s" % (slot, d[1]))
            return NAME, d[1]
        if k == "got":
            return self.judge(d[1], slot, start, below) if isinstance(slot, int) else (DIFFERS, str(slot))
        if k == "fn":
            if slot not in i.starts: return DIFFERS, "no function at %s" % slot
            if self.same(d[1], slot):
                below.append((d[1], slot)); return EQUAL, ""
            n, contrary = self.nodes[d[1]], self.contrary(d[1], slot)
            if contrary: return TYPE, contrary
            return BODY, "%s: %d B compiled, %#x has %d B" % (n[0], n[1], slot, i.starts[slot])
        if k in ("bss", "tls"):
            return (EQUAL, "") if i.section(va) in (".bss", ".tbss") else (DIFFERS, "section")
        try:
            if k == "bytes":
                raw = bytes.fromhex(d[1]); have = i.read(va, len(raw))
                return (EQUAL, "") if have == raw else (DIFFERS, "%r, compiled %r" % (have[:60], raw[:60]))
            if k == "table":
                cells = struct.unpack("<%di" % len(d[1]), i.read(va, 4 * len(d[1])))
                return (EQUAL, "") if [va + c - start for c in cells] == d[1] else (DIFFERS, "jump table")
            if len(d[1]) == 48 and [o for o, _ in d[2]] == [0] and d[2][0][1][0] == "bytes":
                size, line, col = struct.unpack("<QII", bytes.fromhex(d[1])[8:]); path = bytes.fromhex(d[2][0][1][1])[:size]
                if line and col and path.endswith(b".rs"):
                    have, want = self.location(va), (path.decode(), line, col)
                    if have is None: return DIFFERS, "not a Location"
                    if have == want: return EQUAL, ""
                    return FOLDER if place(have) == place(want) else PATHLINE, "%s:%d:%d, compiled %s:%d:%d" % (have + want)
            raw, holes, worst = bytes.fromhex(d[1]), {o for o, _ in d[2]}, (EQUAL, "")
            have = i.read(va, len(raw))
            for o in range(0, len(raw) & ~7, 8):
                if o not in holes and (i.relative(va + o) is not None or have[o:o + 8] != raw[o:o + 8]): return DIFFERS, "word at +%d" % o
            for idx in range(len(raw) & ~7, len(raw)):
                if idx not in {p for o, _ in d[2] for p in range(o, o + 8)} and (i.relative(va + idx) is not None or have[idx] != raw[idx]):
                    return DIFFERS, "tail byte at +%d" % idx
            for o, sub in d[2]:
                to = i.relative(va + o)
                if to is None: return DIFFERS, "no pointer at +%d" % o
                if sub[0] == "bytes" and o + 16 <= len(raw) and o + 8 not in holes:
                    sub = ["bytes", sub[1][:2 * struct.unpack_from("<Q", raw, o + 8)[0]] or sub[1]]
                got = self.judge(sub, to, start, below)
                if RANK[got[0]] > RANK[worst[0]]: worst = got[0], "+%d: %s" % (o, got[1])
            return worst
        except (ValueError, struct.error, engine_error):
            return DIFFERS, "unmapped"

    def step(self, n, a):
        """[(offset, class, note, functions below)] of one pair of equal functions."""
        if (n, a) not in self.memo:
            f, out = self.nodes[n][4], []
            for off, kind, d in f or ():
                below = []; va = self.operands(a).get(off)
                c = (DIFFERS, "no operand") if va is None else self.judge(d, va, a, below)
                out.append((off, *c, below))
            self.memo[n, a] = out if f is not None else None
        return self.memo[n, a]

    def under(self, n, a):
        """What lies below one pair of functions of equal code, for this pair by itself: Under(pairs reached, differences, not followed, only named).

        The memo keeps the result. A pair that two operands reach is therefore booked for both, and not only for the first."""
        if (n, a) not in self.closed:
            seen, deep, stop, named, q = {(n, a)}, [], [], 0, collections.deque([(n, a, ())])
            while q:
                m, b, path = q.popleft()
                contrary = self.contrary(m, b)
                if contrary: deep.append((path, TYPE, contrary))
                s = self.step(m, b)
                if s is None: stop.append((m, b)); continue
                for off, c, note, below in s:
                    if c == NAME: named += 1
                    if c != EQUAL: deep.append((path + (off,), c, note))
                    for p in below:
                        if p not in seen:
                            seen.add(p); q.append((*p, path + (off,)))
            self.closed[n, a] = Under(seen, deep, stop, named)
        return self.closed[n, a]

    def contrary(self, n, a):
        """Why compiled function n is not of the type that #115 shows at address a (types.tsv), or an empty text."""
        name = self.nodes[n][0]
        for kind, wanted, refused in self.types.get(a, ()):
            if re.search(refused, name) and not re.search(wanted, name): return "%s at %#x, compiled %s" % (kind, a, name[:160])
        return ""

    def named(self, n, a):
        """Does the symbol of n name the type that types.tsv gives for a? Without a row in types.tsv there is nothing to name."""
        return all(re.search(wanted, self.nodes[n][0]) for _, wanted, _ in self.types.get(a, ()))

    def walk(self, n, a):
        """One Operand per compiled operand of n, each judged down to the callees below it, whatever the others reached."""
        out = []
        for off, c, note, below in self.step(n, a):
            seen, deep, stop, named = set(), {}, set(), 0
            for m, b in below:
                u = self.under(m, b)
                seen |= u.pairs; stop |= set(u.stop); named += u.named
                deep.update({((off, *p), k): t for p, k, t in u.deep})
            out.append(Operand(off, c, note, seen, [(p, k, t) for (p, k), t in deep.items()], stop, named))
        return out


Under = collections.namedtuple("Under", "pairs deep stop named")
Operand = collections.namedtuple("Operand", "offset verdict note pairs deep stop named")


def contradicted(x):
    """What below an operand differs from #115: another body, text, table, line or type. A name alone or another folder does not count."""
    return [d for d in x.deep if d[1] not in (NAME, FOLDER)]


def refuted(x):
    """What below an operand shows that the callee is not the one of #115: another type, text, table or constant."""
    return [d for d in x.deep if d[1] in (TYPE, DIFFERS)]


def reached(rows, a):
    """Addresses of #115 whose code the compiled function reaches equal."""
    return {a} | {b for x in rows for _, b in x.pairs}


engine_error = KeyError
