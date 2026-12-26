"""Walk a compiled function and #115 side by side from one window (RE-011-i3917-bridge-compiled-instances/judge.py; new: ALLOCATOR, and the bytes behind the last whole word)."""
import collections
import re
import struct

from capture import engine, digest
EQUAL, FOLDER, PATHLINE, BODY, NAME, DIFFERS = ("equal", "same file, line and column, other folder", "other path or line", "other function body", "name only", "differs")
# The harness asks a stand-in for memory; its functions are compared by name. Addresses: the registered tikv-jemalloc-sys windows.
ALLOCATOR = {"_rjem_je_malloc": 0x6355830, "_rjem_je_calloc": 0x6355900, "_rjem_je_mallocx": 0x63577f0, "_rjem_je_rallocx": 0x635a790,
             "_rjem_je_realloc": 0x635a7a0, "_rjem_je_sdallocx": 0x635de30}
RANK = {EQUAL: 0, NAME: 1, FOLDER: 2, PATHLINE: 3, BODY: 4, DIFFERS: 5}


def place(at):
    """A Location without the folder of the vendored libraries and without the version in the crate's folder name."""
    path = re.sub(r"^.*/(?:z_vendor|vendor|index\.crates\.io-\w+)/", "", at[0])
    return re.sub(r"^([^/]*?)-\d[^/]*/", r"\1/", path), at[1], at[2]


class Walk:
    def __init__(self, image, nodes):
        self.i, self.nodes, self.memo, self.ops = image, nodes, {}, {}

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
            n = self.nodes[d[1]]
            if n[0] in ALLOCATOR: return (NAME, n[0]) if slot == ALLOCATOR[n[0]] else (DIFFERS, "%s at %#x" % (n[0], slot))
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
            if have[len(raw) & ~7:] != raw[len(raw) & ~7:]: return DIFFERS, "last bytes"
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

    def walk(self, n, a):
        """(first-level rows, targets reached whose code is equal, differences below as [path, class, note], pairs not followed)"""
        rows, seen, deep, stop, q = self.step(n, a), {(None, n, a)}, [], 0, collections.deque()
        for off, c, note, below in rows: q += [(p, (off,)) for p in below]
        while q:
            (m, b), path = q.popleft()
            if (path[0], m, b) in seen: continue
            seen.add((path[0], m, b)); s = self.step(m, b)
            if s is None: stop += 1; continue
            for off, c, note, below in s:
                if c != EQUAL: deep.append((path + (off,), c, note))
                q += [(p, path + (off,)) for p in below]
        return rows, {b for _, _, b in seen}, deep, stop
engine_error = KeyError

