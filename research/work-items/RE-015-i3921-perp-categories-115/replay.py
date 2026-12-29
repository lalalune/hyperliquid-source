#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: what node #115 answers for perpCategories and perpConciseAnnotations.

Static reading of the pinned ELF plus the shared offline interpreter tools/x86_115.py; the target
is never executed. The machine, allocator, registry model and annotation layout are those of
RE-015-i3921-perp-annotation-115/replay.py (imported), which imports
RE-015-i3921-dex-refusal-115/replay.py. Two parts per state:

1. The readers 0x2cf9fd0 (perpCategories, FDE 0x2cf9fd0..0x2cfa1d2) and 0x2cfa1e0
   (perpConciseAnnotations, FDE 0x2cfa1e0..0x2cfa3e2) run from #115 bytes on the modelled state
   with everything they reach: the collectors 0x2375e90 / 0x237eb90 (the zip of the annotation
   store, 0x200-byte rows at state +0x4638 with count +0x4640, and the PerpDexs registry,
   0x510-byte rows at +0x1338 with count +0x1340), the small sorts 0x26d25e0 / 0x26d1af0, the
   large sorts 0x4f3b300 / 0x4f36980 (GOT 0x64e7fa8 / 0x64e7fb0), the reductions 0x231ab80 /
   0x2319d50 and the VecDeque / BTreeMap builders. Only the length-mismatch recorder 0x4524e40
   (GOT 0x64e4ea8, location l1/src/dex_registry/dex_registry.rs) is a recording stub.
2. The reader's 0x20-byte result is handed, as the service hands it (reply tag 0x2e at
   0x2974812 and 0x2f at 0x297511a), to the reply selector 0x2f00c30, run from #115 bytes:
   status and body bytes.

Writes observations.txt (stdout), vectors.tsv and inputs.tsv (the states' annotation entries).
"""
import importlib.util
import pathlib
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "perp_annotation_115", ROOT / "research/work-items/RE-015-i3921-perp-annotation-115/replay.py")
P = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(P)
D, R = P.D, P.R

cs = Cs(CS_ARCH_X86, CS_MODE_64)
H = X.HEAP_BASE
I64_MIN = P.I64_MIN
STATE = P.STATE
STORE = H + 0x6000                                       # up to 8 store rows of 0x200 bytes
ROUT = H + 0x7C00                                        # reader output (0x20 bytes)
SROW, MAP, ELEM, VAL = P.SROW, P.MAP, P.ELEM, P.VAL
READERS = {"perpCategories": (0x2CF9FD0, 0x2E), "perpConciseAnnotations": (0x2CFA1E0, 0x2F)}
LARGE_SORT = {"perpCategories": 0x4F3B300, "perpConciseAnnotations": 0x4F36980}
RECORDER = 0x4524E40                                     # via GOT 0x64e4ea8
MEMCMP_SLOT, FAKE_MEMCMP = 0x64DFB50, 0xFEED6000
PARENT, PARENT_IDX = 0x4D0, 0x530                        # B-tree node: parent, parent index u16


def require(ok, label):
    if not ok:
        raise SystemExit(f"FAILED: {label}")


A = {  # annotation values: (category, description, keywords, displayName)
    "l1": (b"Layer 1", b'Bitcoin "digital gold"', [b"pow", b"store"], b"BTC"),
    "empty": (b"", b"", [], None),
    "x": (b"x", b"y\n", [], b""),
    "ai": (b"AI", b"desc", [b"k1"], None),
    "esc": (b'q"b\\n\nt\t\xc3\xa9\x01', b"d", [b'a"b', b""], b"\xe2\x82\xac"),
    "meme": (b"Meme", b"", [b"dog"], b"DOGE"),
}

# A state: registry rows (name or None for the niche row) with their perp names, and store rows,
# each ("deque", keys, cap, head), ("tree", root keys, leaf key lists) or ("noroot",).
# `ann` maps asset -> annotation label; `store_rows` overrides the store count.
REG4 = [None, b"abc", b"xyz", None]
BASE_NAMES = {0: [b"BTC", b"ETH", b"SOL"], 1: [b"abc:FOO", b"abc:BAR", b"abc:x:y"], 2: [b"xyz:QQ"], 3: []}


def many(n, step):
    """n main-DEX perps named out of lexical order (P(i*step % n))."""
    return [b"P%02d" % ((i * step) % n) for i in range(n)]


STATES = {
    "base": dict(reg=REG4, names=BASE_NAMES,
                 store=[("deque", [0, 2], 3, 2), ("tree", [10001], [[10000], [10002]]), ("noroot",), ("deque", [], 0, 0)],
                 ann={0: "l1", 2: "empty", 10000: "x", 10001: "ai", 10002: "meme"}),
    "all four DEXs": dict(reg=REG4, names={**BASE_NAMES, 3: [b"z"]},
                          store=[("deque", [1], 2, 1), ("deque", [10002, 10001], 2, 0),
                                 ("deque", [20000], 1, 0), ("tree", [30000], [])],
                          ann={1: "esc", 10001: "meme", 10002: "x", 20000: "ai", 30000: "l1"}),
    "unresolved assets": dict(reg=REG4, names=BASE_NAMES,
                              store=[("deque", [0, 5, 10001], 4, 3), ("deque", [], 0, 0),
                                     ("deque", [20000, 20001], 2, 0), ("deque", [], 0, 0)],
                              ann={0: "l1", 5: "ai", 10001: "x", 20000: "meme", 20001: "empty"}),
    "same coin in two DEXs": dict(reg=REG4, names={**BASE_NAMES, 2: [b"BTC"]},
                                  store=[("deque", [0], 1, 0), ("deque", [], 0, 0),
                                         ("deque", [20000], 1, 0), ("deque", [], 0, 0)],
                                  ann={0: "l1", 20000: "meme"}),
    "store shorter (2 of 4)": dict(reg=REG4, names=BASE_NAMES, store_rows=2,
                                   store=[("deque", [0], 1, 0), ("deque", [10000], 1, 0),
                                          ("deque", [20000], 1, 0), ("deque", [], 0, 0)],
                                   ann={0: "l1", 10000: "x", 20000: "ai"}),
    "store longer (5 of 4)": dict(reg=REG4, names=BASE_NAMES,
                                  store=[("deque", [0], 1, 0), ("deque", [], 0, 0), ("deque", [], 0, 0),
                                         ("deque", [], 0, 0), ("deque", [40000], 1, 0)],
                                  ann={0: "l1", 40000: "ai"}),
    "empty store": dict(reg=REG4, names=BASE_NAMES,
                        store=[("deque", [], 0, 0), ("noroot",), ("deque", [], 0, 0), ("noroot",)], ann={}),
    "30 rows": dict(reg=[None], names={0: many(30, 7)}, store=[("deque", list(range(30)), 32, 20)],
                    ann={i: ("l1", "empty", "x", "ai", "esc", "meme")[i % 6] for i in range(30)}),
    "64 rows": dict(reg=[None], names={0: many(64, 5)}, store=[("deque", list(range(64)), 64, 0)],
                    ann={i: ("l1", "empty", "x", "ai", "esc", "meme")[i % 6] for i in range(64)}),
    "30 rows, 5 unresolved": dict(reg=[None], names={0: many(25, 7)}, store=[("deque", list(range(30)), 30, 9)],
                                  ann={i: ("l1", "empty", "x", "ai", "esc", "meme")[i % 6] for i in range(30)}),
    "65 rows": dict(reg=[None, b"abc"], names={0: many(64, 5), 1: [b"abc:A"]},
                    store=[("deque", list(range(64)), 64, 0), ("deque", [10000], 1, 0)],
                    ann={**{i: ("l1", "empty", "x", "ai", "esc", "meme")[i % 6] for i in range(64)}, 10000: "x"}),
}


class Run(P.Run):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        self.recorded = []
        self.m.calls[RECORDER] = self.m.slots[RECORDER] = self.record
        self.m.real = self.m.real - {RECORDER}
        self.m.memory.statics[MEMCMP_SLOT] = FAKE_MEMCMP
        self.m.slots[FAKE_MEMCMP] = self.memcmp

    def memcmp(self, m):
        n = m.regs[X.RDX]                    # a zero length reads nothing (empty names: ptr 1)
        a = m.memory.bytes_at(m.regs[X.RDI], n) if n else b""
        b = m.memory.bytes_at(m.regs[X.RSI], n) if n else b""
        d = next((x - y for x, y in zip(a, b) if x != y), 0)
        m.regs[X.RAX] = d & 0xFFFFFFFF

    def bcmp(self, m):
        n = m.regs[X.RDX]
        a = m.memory.bytes_at(m.regs[X.RDI], n) if n else b""
        b = m.memory.bytes_at(m.regs[X.RSI], n) if n else b""
        m.regs[X.RAX] = 0 if a == b else 1

    def record(self, m):
        self.recorded.append((m.regs[X.RDI] & 0xFF, m.regs[X.RSI]))

    def build(self, st):
        mem = self.m.memory
        self.registry(st["reg"])
        for row in range(len(st["reg"])):
            names = st["names"].get(row, [])
            vec = self.heap.take(0x20 * max(len(names), 1))
            for i, name in enumerate(names):
                text = self.heap.take(len(name))
                mem.put_bytes(text, name)
                mem.put_bytes(vec + 0x20 * i, struct.pack("<4Q", len(name), text, len(name), 0x77))
            base = P.ROWS + P.ROW * row
            mem.write(base + 8, 8, vec)
            mem.write(base + 0x10, 8, len(names))
            mem.write(base + 0x50, 8, row)
        saved = P.ANNOTATIONS
        P.ANNOTATIONS = {k: A[v] for k, v in st["ann"].items()}
        try:
            mem.put_bytes(STORE, b"\0" * (SROW * len(st["store"])))
            for i, spec in enumerate(st["store"]):
                row = STORE + SROW * i
                if spec[0] == "deque":
                    _, keys, cap, head = spec
                    self.deque(row, keys, cap, head, self.heap.take(ELEM * max(cap, 1)))
                elif spec[0] == "tree":
                    _, root_keys, leaves = spec
                    root = self.heap.take(P.EDGES + (8 * 12 if leaves else 0))
                    self.node(root, root_keys, None)
                    for j, leaf_keys in enumerate(leaves):
                        leaf = self.heap.take(P.EDGES)
                        self.node(leaf, leaf_keys)
                        mem.write(leaf + PARENT, 8, root)
                        mem.write(leaf + PARENT_IDX, 2, j)
                        mem.write(root + P.EDGES + 8 * j, 8, leaf)
                    n = len(root_keys) + sum(len(x) for x in leaves)
                    for k, v in enumerate((I64_MIN, root, 1 if leaves else 0, n)):
                        mem.write(row + MAP + 8 * k, 8, v)
                else:
                    for k, v in enumerate((I64_MIN, 0, 0, 0)):
                        mem.write(row + MAP + 8 * k, 8, v)
        finally:
            P.ANNOTATIONS = saved
        mem.write(STATE + P.STORE_PTR, 8, STORE)
        mem.write(STATE + P.STORE_LEN, 8, st.get("store_rows", len(st["store"])))
        self.state_blocks = dict(self.heap.live)


def run_state(img, kind, name, patches=None):
    st = STATES[name]
    reader, tag = READERS[kind]
    run = Run(img, patches)
    run.m.step_limit = 20_000_000
    run.build(st)
    mem = run.m.memory
    mem.put_bytes(ROUT, b"\0" * 0x20)
    run.m.run(reader, {X.RDI: ROUT, X.RSI: STATE})
    store = [run.read(ROUT + 8 * k) for k in range(4)]
    require(all(a in run.heap.live and run.heap.live[a] == s for a, s in run.state_blocks.items()),
            "state blocks untouched")
    mem.put_bytes(R.REPLY, b"\0" * 0x100)
    mem.write(R.REPLY, 8, tag)
    for k, v in enumerate(store):
        mem.write(R.REPLY + 8 + 8 * k, 8, v)
    mem.put_bytes(R.OUT, b"\0" * 0x90)
    rax = run.m.run(R.SELECTOR, {X.RDI: R.OUT, X.RSI: R.REPLY})
    require(rax == R.OUT, "selector return")
    rd = lambda o: run.read(R.OUT + o)  # noqa: E731
    status = run.read(R.OUT + R.STATUS, 2)
    body = mem.bytes_at(rd(R.BODY_PTR), rd(R.BODY_LEN)).decode()
    tree = store[0] == I64_MIN
    info = {"rows": store[3], "tree": tree, "large": LARGE_SORT[kind] in run.m.seen,
            "recorded": list(run.recorded)}
    return info, status, body


# ---- the rule this packet reads from #115 (and info-api implements for resolvable coins)
def jstr(b):
    out = ['"']
    for ch in b.decode():
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def model_rows(st):
    """(coin, annotation label) rows: store row i paired with registry row i up to the shorter
    count; per entry in key order, asset / 10000 must equal the row's DEX index and asset % 10000
    must index its perp names, else the coin is empty; sorted by coin bytes (stable); of equal
    coins the last one is kept."""
    rows = [(coin or b"", st["ann"][k]) for _i, k, coin, paired in store_entries(st) if paired]
    rows.sort(key=lambda t: t[0])
    out = {}
    for coin, label in rows:
        out[coin] = label
    return sorted(out.items())


def store_entries(st):
    """(store row, asset, coin or None if unresolved, paired?) in store order, keys ascending."""
    n = min(st.get("store_rows", len(st["store"])), len(st["reg"]))
    for i, spec in enumerate(st["store"]):
        if spec[0] == "deque":
            keys = sorted(spec[1])
        elif spec[0] == "tree":
            keys = sorted(spec[1] + [k for leaf in spec[2] for k in leaf])
        else:
            keys = []
        names = st["names"].get(i, [])
        for k in keys:
            q, r = divmod(k, 10000)
            yield i, k, (names[r] if q == i and r < len(names) else None), i < n


def inputs_tsv():
    """The annotation entries of every state, for the info-api test: strings as hex."""
    out = ["state\trow\tasset\tcoin\tcategory\tdescription\tdisplayName\tkeywords"]
    for name, st in STATES.items():
        for i, k, coin, paired in store_entries(st):
            cat, desc, kw, dn = A[st["ann"][k]]
            c = "-" if not paired else ("?" if coin is None else coin.hex())
            out.append("\t".join([name, str(i), str(k), c, cat.hex(), desc.hex(),
                                   "-" if dn is None else dn.hex(),
                                   ",".join(x.hex() for x in kw) if kw else "-"]))
    return "\n".join(out) + "\n"


def concise(label):
    cat, _desc, kw, dn = A[label]
    s = '{"category":' + jstr(cat)
    if dn is not None:
        s += ',"displayName":' + jstr(dn)
    if kw:
        s += ',"keywords":[' + ",".join(jstr(k) for k in kw) + "]"
    return s + "}"


def model_body(kind, st):
    rows = model_rows(st)
    if kind == "perpCategories":
        return "[" + ",".join(f"[{jstr(c)},{jstr(A[lbl][0])}]" for c, lbl in rows) + "]"
    return "[" + ",".join(f"[{jstr(c)},{concise(lbl)}]" for c, lbl in rows) + "]"


def vectors(img, patches=None):
    out = []
    for kind in READERS:
        for name in STATES:
            info, status, body = run_state(img, kind, name, patches)
            out.append((kind, name, info["rows"], info["tree"], info["large"], len(info["recorded"]), status, body))
    return out


def anchors(img, lines):
    def ins(va):
        off = img.offset(va)
        i = next(cs.disasm(img.blob[off:off + 16], va))
        return f"{i.mnemonic} {i.op_str}".strip(), i.bytes.hex()

    rows = [
        (0x2974812, "mov r13d, 0x2e", "service: perpCategories reply tag (selector index 44)"),
        (0x297511A, "mov r13d, 0x2f", "service: perpConciseAnnotations reply tag (selector index 45)"),
        (0x22B4675, "cmp rdx, qword ptr [rsi + 0x50]", "categories iterator: asset / 10000 == DEX index ..."),
        (0x22B4685, "cmp rcx, qword ptr [rsi + 0x10]", "... and asset % 10000 < perp count, else empty coin"),
        (0x22B5A43, "cmp rdx, qword ptr [rdi + 0x50]", "concise iterator: asset / 10000 == DEX index ..."),
        (0x22B5A53, "cmp rcx, qword ptr [rdi + 0x10]", "... and asset % 10000 < perp count, else empty coin"),
        (0x22B5AAA, "call qword ptr [rip + 0x422f328]", "concise iterator: concise copy (GOT 0x64e4dd8)"),
    ]
    for base, collect, small, gotsort, reduce_, tree, deque in [
            (0x2CF9FD0, 0x2375E90, 0x26D25E0, 0x64E7FA8, 0x231AB80, 0x23B3ED0, 0x24D8C60),
            (0x2CFA1E0, 0x237EB90, 0x26D1AF0, 0x64E7FB0, 0x2319D50, 0x23B71A0, 0x24D1B80)]:
        d = base - 0x2CF9FD0
        rows += [
            (0x2CF9FE0 + d, "mov rcx, qword ptr [rsi + 0x4640]", "store count"),
            (0x2CF9FEA + d, "cmp rcx, qword ptr [rsi + 0x1340]", "... against the registry count"),
            (0x2CF9FFF + d, "call qword ptr [rip + 0x37eaea3]" if d == 0 else "call qword ptr [rip + 0x37eac93]",
             "mismatch: recorder 0x4524e40 (GOT 0x64e4ea8), then continue"),
            (0x2CFA038 + d, "cmovb rax, rcx", "zip length = the shorter count"),
            (0x2CFA09C + d, f"call {collect:#x}", "collect the rows"),
            (0x2CFA0B0 + d, "cmp rsi, 2", "sort when 2 rows or more"),
            (0x2CFA178 + d, "cmp rsi, 0x15", "small sort below 21 rows ..."),
            (0x2CFA188 + d, f"call {small:#x}", "... small sort"),
            (0x2CFA0BF + d, f"call {reduce_:#x}", "merge equal coins"),
            (0x2CFA0D3 + d, "cmp rdx, 0x40", "up to 64 rows ..."),
            (0x2CFA137 + d, f"call {deque:#x}", "... VecDeque store"),
            (0x2CFA102 + d, f"call {tree:#x}", "above: BTreeMap store"),
        ]
    bad = []
    for va, want, note in rows:
        got, raw = ins(va)
        if got != want:
            bad.append(f"{va:#x}: {got!r} != {want!r}")
        lines.append(f"{va:#x} {raw} {got} ; {note}")
    require(not bad, "anchors: " + "; ".join(bad))
    rel = img.relative()
    for slot, target in [(0x64E4EA8, RECORDER), (0x64E7FA8, 0x4F3B300), (0x64E7FB0, 0x4F36980),
                         (0x64E4DD8, 0x2F05140)]:
        require(rel.get(slot) == target, f"GOT {slot:#x}")
        lines.append(f"GOT {slot:#x} -> {target:#x}")
    dynsym, dynstr = img.named[".dynsym"], img.named[".dynstr"]
    for slot, kind, _, sym in img.relocations():
        if kind in (6, 7) and sym:
            at = struct.unpack_from("<I", img.blob, dynsym["offset"] + 24 * sym)[0] + dynstr["offset"]
            if img.blob[at:img.blob.index(b"\0", at)] == b"memcmp":
                require(slot == MEMCMP_SLOT, f"memcmp slot {slot:#x}")
                lines.append(f"GOT {slot:#x} -> memcmp (served)")
    loc = rel.get(0x648B978)
    path = bytes(img.blob[img.offset(loc):img.offset(loc) + 35])
    line, col = struct.unpack_from("<II", img.blob, img.offset(0x648B978) + 16)
    require(path == b"l1/src/dex_registry/dex_registry.rs", "recorder location")
    lines.append(f"recorder location 0x648b978: {path.decode()}:{line}:{col}")
    for va in (0x2CF9FD0, 0x2CFA1E0, 0x2375E90, 0x237EB90, 0x22B45C0, 0x22B5990, 0x231AB80, 0x2319D50, 0x26D25E0, 0x26D1AF0,
               0x24D8C60, 0x24D1B80, 0x23B3ED0, 0x23B71A0):
        start, end = img.exact_fde(va)
        require(start == va, f"FDE {va:#x}")
        lines.append(f"FDE {start:#x}..{end:#x} ({end - start} B)")


CONTROLS = [  # (label, patches): each must change the recorded vectors or fail the run
    ("categories: zip cmovb -> cmova", {0x2CFA03A: 0x47}),
    ("concise: zip cmovb -> cmova", {0x2CFA24A: 0x47}),
    ("categories iterator: DEX index jne -> je", {0x22B4679: 0x74}),
    ("categories iterator: perp index jae -> jb", {0x22B4689: 0x72}),
    ("concise iterator: DEX index jne -> je", {0x22B5A47: 0x74}),
    ("concise iterator: perp index jae -> jb", {0x22B5A57: 0x72}),
    ("categories: sort threshold 2 -> 0x7f", {0x2CFA0B3: 0x7F}),
    ("concise: sort threshold 2 -> 0x7f", {0x2CFA2C3: 0x7F}),
    ("categories: deque/tree threshold 0x40 -> 0x7f", {0x2CFA0D6: 0x7F}),
    ("concise: deque/tree threshold 0x40 -> 0x7f", {0x2CFA2E6: 0x7F}),
]


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}", "# static anchors"]
    anchors(img, lines)
    vec = vectors(img)
    tsv = ["kind\tstate\tcoins\tstatus\tbody"]
    for kind, name, rows, tree, large, recorded, status, body in vec:
        st = STATES[name]
        want_rows = model_rows(st)
        require(rows == len(want_rows), f"{kind} {name}: {rows} rows, model {len(want_rows)}")
        require(tree == (rows > 64), f"{kind} {name}: tree store exactly above 64 rows")
        collected = sum(1 for e in store_entries(st) if e[3])
        require(large == (collected > 20), f"{kind} {name}: large sort exactly above 20 collected rows")
        n = min(st.get("store_rows", len(st["store"])), len(st["reg"]))
        require(recorded == int(st.get("store_rows", len(st["store"])) != len(st["reg"])),
                f"{kind} {name}: recorder called exactly on a count mismatch")
        require(status == 200 and body == model_body(kind, st), f"{kind} {name}: body {body}")
        coins = ",".join(c.decode() for c, _ in want_rows)
        lines.append(f"{kind:22} {name:24} rows {rows} (zip {n}){' BTreeMap' if tree else ''}"
                     f"{' large-sort' if large else ''}{' recorder' if recorded else ''}; reply {status} {body}")
        tsv.append(f"{kind}\t{name}\t{coins}\t{status}\t{body}")
    (HERE / "vectors.tsv").write_text("\n".join(tsv) + "\n", encoding="utf-8")
    (HERE / "inputs.tsv").write_text(inputs_tsv(), encoding="utf-8")
    lines.append("# mutation controls")
    for label, patches in CONTROLS:
        try:
            changed = vectors(img, patches) != vec
            how = "vectors differ" if changed else "UNCHANGED"
        except (SystemExit, X.Halt, R.Fail, X.EvidenceError, X.Panicked, P.PanicCalled) as err:
            changed, how = True, f"run failed: {str(err)[:60]}"
        require(changed, f"control {label}")
        lines.append(f"control {label}: rejected ({how})")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
