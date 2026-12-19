#!/usr/bin/env python3
"""RE-007: run the #115 daily-price roll of begin_block on recorded vectors.

The pinned binary is read as data only (SHA-256 checked by tools/x86_115.load_image) and
interpreted by the shared offline interpreter tools/x86_115.py. Each vector runs, live from
the #115 bytes, the slice of one begin_block copy that starts at the second day test and ends
where the three paths (same day, no perp dex, rows done) join:

* 0x2bdf8f0 (called from State::begin_block 0x2bdf270): 0x2be254c .. 0x2be28ee
* 0x54b66b0 (called from 0x5483850):                   0x54b934c .. 0x54b96d3
* 0x54a9c70 (called from 0x5483f50):                   0x54acba9 .. 0x54acdf4

The slice contains no call. Its inputs are the begin_block state pointer (r14 and stack
+0x18; stack +0x118 is restored into rbx), the two packed chrono dates at state +0x6c and
+0x60, and the perp-dex Vec (pointer, length) at state +0x7c8/+0x7d0 (+0x1338/+0x1340 in
0x54a9c70) of 0x510-byte clearinghouses whose oracle rows Vec is at +0x150 (pointer) and
+0x158 (length). Every byte of every clearinghouse and row is compared after the run.

    python3 emulate.py              # rebuild vectors.tsv and compare with the committed copy
    python3 emulate.py --write      # rewrite vectors.tsv
    python3 emulate.py --self-test  # also run the instruction-mutation controls
"""

import hashlib
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, STACK_TOP, Halt, Machine, decode, load_image, R14, RBX, RSP,
)

# copy -> (slice entry, join, state offset of the perp-dex Vec pointer, of its length)
COPIES = {
    0x2BDF8F0: (0x2BE254C, 0x2BE28EE, 0x7C8, 0x7D0),
    0x54B66B0: (0x54B934C, 0x54B96D3, 0x7C8, 0x7D0),
    0x54A9C70: (0x54ACBA9, 0x54ACDF4, 0x1338, 0x1340),
}
PRIMARY = 0x2BDF8F0
CH = 0x510      # clearinghouse stride
ROW = 0x60      # oracle row stride
STATE_SIZE = 0x1400
RBX_TOKEN = 0x5EED0000000000BB
STEP_LIMIT = 20000
MASK32 = 0xFFFFFFFF


def row_word(dex, row, word):
    """Initial word `word` (0..11) of row `row` of dex `dex`; all distinct and non-zero."""
    return 0x1000_0000_0000 * (dex + 1) + 0x100 * (row + 1) + word + 1


class World:
    def __init__(self, image, copy, patches=None):
        self.copy = copy
        self.entry, self.join, self.vec_ptr, self.vec_len = COPIES[copy]
        self.m = Machine(image, patches=patches)
        self.top = HEAP_BASE

    def alloc(self, size):
        at = self.top
        self.top += (size + 0x3F) & ~0x3F
        return at

    def put(self, addr, value, width=8):
        self.m.memory.write(addr, width, value)

    def get(self, addr, width=8):
        return self.m.memory.read(addr, width)

    def run(self, v):
        m = self.m
        m.memory.reset()
        self.top = HEAP_BASE
        state = self.alloc(STATE_SIZE)
        for off in range(0, STATE_SIZE, 8):
            self.put(state + off, 0x5A5A_0000_0000_0000 | off)
        self.put(state + 0x60, v["today"] & MASK32, 4)
        self.put(state + 0x6C, v["last"] & MASK32, 4)
        dexes = v["rows"]
        chs = self.alloc(CH * max(1, len(dexes)))
        for d, n in enumerate(dexes):
            ch = chs + CH * d
            for off in range(0, CH, 8):
                self.put(ch + off, 0xC0C0_0000_0000_0000 | (d << 16) | off)
            rows = self.alloc(ROW * max(1, n))
            for r in range(n):
                for w in range(12):
                    self.put(rows + ROW * r + 8 * w, row_word(d, r, w))
            self.put(ch + 0x148, n)
            self.put(ch + 0x150, rows)
            self.put(ch + 0x158, n)
        self.put(state + self.vec_ptr, chs)
        self.put(state + self.vec_len, len(dexes))
        before = bytes(m.memory.heap[:self.top - HEAP_BASE])

        m.regs = [0x7777_0000_0000_0000 | k for k in range(16)]
        rsp = STACK_TOP - 0x1000
        m.regs[RSP] = rsp
        m.regs[R14] = state
        self.put(rsp + 0x18, state)
        self.put(rsp + 0x118, RBX_TOKEN)
        pc, steps = self.entry, 0
        while pc != self.join:
            steps += 1
            if steps > STEP_LIMIT:
                raise Halt("step limit")
            pc = m.step(decode(m.read_code, pc))
        # 0x2bdf8f0 and 0x54b66b0 reload rbx from stack +0x118 on every path to the join;
        # 0x54a9c70 does not (its remainder loop leaves a row word in rbx).
        if m.regs[RSP] != rsp or (self.copy != 0x54A9C70 and m.regs[RBX] != RBX_TOKEN):
            raise Halt("frame not restored at the join")

        after = bytes(m.memory.heap[:self.top - HEAP_BASE])
        changed = [i for i in range(len(after)) if after[i] != before[i]]
        out = []
        for d, n in enumerate(dexes):
            base = self.get(chs + CH * d + 0x150)
            out.append([[self.get(base + ROW * r + 8 * w) for w in range(12)] for r in range(n)])
        # Every changed byte must lie in a row's words 1, 5 or 9 (the daily prices).
        allowed = set()
        for d, n in enumerate(dexes):
            base = self.get(chs + CH * d + 0x150) - HEAP_BASE
            for r in range(n):
                for w in (1, 5, 9):
                    allowed.update(range(base + ROW * r + 8 * w, base + ROW * r + 8 * w + 8))
        stray = [i for i in changed if i not in allowed]
        return {"rows": out, "stray": len(stray), "steps": steps,
                "copied": sum(1 for d in out for r in d for k in (0, 4, 8) if r[k + 1] == r[k])}


def vectors():
    vs = []

    def add(name, last, today, rows):
        vs.append({"name": name, "last": last, "today": today, "rows": rows})

    D = 0xFD1A71  # 2024-03-07 style packed word; only compared
    # Day test (signed i32 compare of the two packed words).
    add("same-day", D, D, [3])
    add("new-day", D - 0x10, D, [3])
    add("earlier-today", D, D - 0x10, [3])
    add("new-year", 0xFD0B6E, 0xFD2016, [2])
    add("neg-last", -0x2000, 0x10, [2])          # year -1 vs year 0
    add("neg-today", 0x10, -0x2000, [2])
    add("signed-edge", 0x7FFFFFFF, -0x80000000, [2])   # unsigned order would roll
    add("signed-edge-rev", -0x80000000, 0x7FFFFFFF, [2])
    add("min-vs-min+1", -0x80000000, -0x7FFFFFFF, [1])
    add("by-one", 0x41, 0x42, [1])
    add("by-one-rev", 0x42, 0x41, [1])
    add("zero-zero", 0, 0, [1])
    # Perp-dex Vec shapes and row counts (remainder pre-loop and the 4-row unrolled loop).
    add("no-dex", D - 1, D, [])
    for n in range(0, 14):
        add("rows%d" % n, D - 1, D, [n])
    add("rows17", D - 1, D, [17])
    add("rows4-same", D, D, [4])
    add("dex2", D - 1, D, [3, 5])
    add("dex2-empty-first", D - 1, D, [0, 6])
    add("dex2-empty-last", D - 1, D, [7, 0])
    add("dex3", D - 1, D, [1, 4, 9])
    add("dex3-same", D, D, [1, 4, 9])
    add("dex4-empty", D - 1, D, [0, 0, 0, 0])
    add("dex5", D - 1, D, [2, 0, 5, 8, 1])
    return vs


COLUMNS = ["name", "copy", "last", "today", "rows", "rolled", "copied", "stray", "digest"]


def digest(rows):
    h = hashlib.sha256()
    for d in rows:
        h.update(b"D%d;" % len(d))
        for r in d:
            h.update(",".join("%x" % w for w in r).encode() + b";")
    return h.hexdigest()[:16]


def rolled(v, rows):
    """1 when every row's words 1, 5, 9 equal words 0, 4, 8; 0 when all rows are unchanged."""
    total = sum(len(d) for d in rows)
    if total == 0:
        return "-"
    same = all(r[k + 1] == r[k] for d in rows for r in d for k in (0, 4, 8))
    untouched = all(r[w] == row_word(di, ri, w) for di, d in enumerate(rows)
                    for ri, r in enumerate(d) for w in range(12))
    if same:
        return "1"
    if untouched:
        return "0"
    return "partial"


def table(image, patches=None, copies=COPIES):
    out = []
    for copy in copies:
        w = World(image, copy, patches)
        for v in vectors():
            r = w.run(v)
            out.append([v["name"], "%#x" % copy, "%d" % v["last"], "%d" % v["today"],
                        ",".join(str(n) for n in v["rows"]) or "-", rolled(v, r["rows"]),
                        str(r["copied"]), str(r["stray"]), digest(r["rows"])])
    return out


def render(rows):
    return "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)


# Instruction mutations: (name, copy, {va: byte}). Each must change at least one row.
MUTATIONS = [
    # jge (0f 8d) -> jl (0f 8c) at the day test of 0x2bdf8f0.
    ("day-test-jl", PRIMARY, {0x2BE255D: 0x8C}),
    # signed jge -> unsigned jae (0f 83) at the same site.
    ("day-test-unsigned", PRIMARY, {0x2BE255D: 0x83}),
    # daily store of slot 1 in the remainder loop: [rax+0x28] -> [rax+0x30] (stamp word).
    ("rem-store-disp", PRIMARY, {0x2BE260E: 0x30}),
    # 4-row loop: word 9 of the fourth row [rax+0x168] -> [rax+0x160].
    ("unrolled-store-disp", PRIMARY, {0x2BE26CB: 0x60}),
    # clearinghouse stride 0x510 -> 0x518 in the advance.
    ("dex-stride", PRIMARY, {0x2BE25A3: 0x18}),
    # same day test in the twins
    ("twin-day-test-jl", 0x54B66B0, {0x54B935D: 0x8C}),
    ("twin2-day-test-jl", 0x54A9C70, {0x54ACBB5: 0x8C}),
]


def self_test(image, base_rows):
    base = {(r[0], r[1]): r for r in base_rows}
    lines = []
    ok = True
    for name, copy, patch in MUTATIONS:
        try:
            rows = table(image, patch, copies=[copy])
            diff = sum(1 for r in rows if base[(r[0], r[1])] != r)
            note = "%d rows differ" % diff
        except Halt as exc:
            diff = -1
            note = "halts: %s" % exc
        good = diff != 0
        ok &= good
        lines.append("mutation %-20s %s %s" % (name, "OK " if good else "BAD", note))
    return ok, lines


# ---------------------------------------------------------------------------------------------
# Block sequences through State::begin_block 0x2bdf270 and the roll slice of 0x2bdf8f0.
#
# 0x2bdf270 runs live from its entry with rdi = state, rsi = the block's 12-byte time, rdx =
# a height word and cl = a flag byte, until the first of: 0x2bdf482 (the bucket advanced; the
# next calls are Instant::now 0x5c842e0 and begin_block 0x2bdf8f0), 0x2bdf819 (the bucket did
# not advance: begin_block is not called) or 0x2bdf889 (simulate_panic). No call is made
# before these stops. When the body is due, the roll slice of 0x2bdf8f0 runs on the same state
# (every phase of begin_block before it is skipped; none of them reads or writes +0x60, +0x6c
# or the oracle rows in the vectors' world).

WRAPPER, BODY_DUE, BODY_SKIPPED, SIM_PANIC = 0x2BDF270, 0x2BDF482, 0x2BDF819, 0x2BDF889
SEQ_STATE = 0x4200
DAY_MS = 86_400_000


def packed(year, ordinal):
    """chrono packed date word with zero year flags (neither slice reads bits 0..3)."""
    return ((year << 13) | (ordinal << 4)) & MASK32


def px_word(block, dex, row, slot):
    return 1_000_000 * (block + 1) + 10_000 * (dex + 1) + 100 * (row + 1) + slot


class Sequence(World):
    def __init__(self, image, patches=None):
        super().__init__(image, PRIMARY, patches)

    def setup(self, s):
        m = self.m
        m.memory.reset()
        self.top = HEAP_BASE
        st = self.state = self.alloc(SEQ_STATE)
        for off in range(0, SEQ_STATE, 8):
            self.put(st + off, 0x5A5A_0000_0000_0000 | off)
        self.put(st + 0x28, 7)              # block counter (saturating +1)
        self.put(st + 0x39B0, 0)            # simulate_panic flag bit clear
        self.put(st + 0x4198, s["period"])  # bucket length, ms
        self.put(st + 0x41A0, s["last_bucket"])
        for off, t in ((0x60, s["cur"]), (0x6C, s["prev"])):
            for k in range(3):
                self.put(st + off + 4 * k, t[k] & MASK32, 4)
        self.dexes = s["rows"]
        chs = self.alloc(CH * max(1, len(self.dexes)))
        self.rows = []
        for d, n in enumerate(self.dexes):
            ch = chs + CH * d
            rows = self.alloc(ROW * max(1, n))
            for r in range(n):
                for w in range(12):
                    self.put(rows + ROW * r + 8 * w, row_word(d, r, w))
            self.put(ch + 0x148, n)
            self.put(ch + 0x150, rows)
            self.put(ch + 0x158, n)
            self.rows.append(rows)
        self.put(st + 0x7C8, chs)
        self.put(st + 0x7D0, len(self.dexes))
        self.tbuf = self.alloc(16)

    def until(self, entry, stops, regs, stack=()):
        m = self.m
        m.regs = [0x7777_0000_0000_0000 | k for k in range(16)]
        rsp = STACK_TOP - 0x1000
        m.regs[RSP] = rsp
        for off, value in stack:
            self.put(rsp + off, value)
        for reg, value in regs.items():
            m.regs[reg] = value
        pc, steps = entry, 0
        while pc not in stops:
            steps += 1
            if steps > STEP_LIMIT:
                raise Halt("step limit")
            pc = m.step(decode(m.read_code, pc))
        return pc, rsp

    def block(self, index, t):
        from x86_115 import RDI, RSI, RDX, RCX
        st = self.state
        # Prices move before every block (inputs here; the write loop is RE-007 price-write).
        for d, n in enumerate(self.dexes):
            for r in range(n):
                for k in range(3):
                    self.put(self.rows[d] + ROW * r + 0x20 * k, px_word(index, d, r, k))
        for k in range(3):
            self.put(self.tbuf + 4 * k, t[k] & MASK32, 4)
        stop, _ = self.until(WRAPPER, {BODY_DUE, BODY_SKIPPED, SIM_PANIC},
                             {RDI: st, RSI: self.tbuf, RDX: 0x4E1 + index, RCX: 0})
        if stop == SIM_PANIC:
            raise Halt("simulate_panic reached")
        body = stop == BODY_DUE
        if body:
            stop, rsp = self.until(self.entry, {self.join}, {R14: st},
                                   ((0x18, st), (0x118, RBX_TOKEN)))
            if self.m.regs[RSP] != rsp or self.m.regs[RBX] != RBX_TOKEN:
                raise Halt("frame not restored at the join")
        cur = tuple(self.get(st + 0x60 + 4 * k, 4) for k in range(3))
        prev = tuple(self.get(st + 0x6C + 4 * k, 4) for k in range(3))
        daily = [[[self.get(self.rows[d] + ROW * r + 0x20 * k + 8) for k in range(3)]
                  for r in range(n)] for d, n in enumerate(self.dexes)]
        return {"body": int(body), "cur": cur, "prev": prev,
                "last_bucket": self.get(st + 0x41A0), "daily": daily}


def ms(y, o, secs, millis):
    return (packed(y, o), secs, millis * 1_000_000)


def sequences():
    Y, O = 2025, 100
    out = []

    def add(name, period, cur, prev, last_bucket, rows, times):
        out.append({"name": name, "period": period, "cur": cur, "prev": prev,
                    "last_bucket": last_bucket, "rows": rows, "times": times})

    start = ms(Y, O, 86399, 0)
    first_ms = None
    # 1 s buckets: the first block after midnight rolls; the next one does not.
    add("cross-1s", 1000, start, start, 0, [2, 1],
        [ms(Y, O, 86399, 500), ms(Y, O + 1, 0, 200), ms(Y, O + 1, 1, 0), ms(Y, O + 1, 2, 0)])
    # A block whose time does not advance keeps prev and cur and skips the body.
    add("stalled", 1000, start, start, 0, [3],
        [ms(Y, O + 1, 0, 100), ms(Y, O + 1, 0, 50), ms(Y, O + 1, 0, 100), ms(Y, O + 1, 5, 0)])
    # 7 s buckets do not divide a day: the first block after midnight shares the bucket of the
    # last block before it, so the body is skipped there and the next body sees prev == cur's day.
    add("missed-7s", 7000, start, start, 0, [2],
        [ms(Y, O, 86399, 900), ms(Y, O + 1, 0, 300), ms(Y, O + 1, 9, 0), ms(Y, O + 2, 0, 0)])
    # 1 h buckets, blocks a day apart, a year boundary, and a 2-day gap.
    add("hourly", 3_600_000, start, start, 0, [1, 0, 4],
        [ms(Y, 365, 3600, 0), ms(Y + 1, 1, 7200, 0), ms(Y + 1, 1, 7300, 0), ms(Y + 1, 3, 10, 0)])
    # Stored last bucket ahead of the clock: no body until the clock passes it.
    add("bucket-ahead", 1000, start, start, 1 << 60, [1],
        [ms(Y, O + 1, 0, 0), ms(Y, O + 2, 0, 0)])
    # Stored previous day already earlier: the first due body rolls even without a midnight.
    add("stale-prev", 1000, ms(Y, O, 50, 0), ms(Y, O - 3, 50, 0), 0, [2],
        [ms(Y, O, 51, 0), ms(Y, O, 52, 0)])
    # Same second, later nanos only: time advances (prev := cur) but the bucket does not.
    add("sub-ms", 1000, ms(Y, O, 10, 0), ms(Y, O - 1, 10, 0), 0, [1],
        [ms(Y, O, 10, 0)[:2] + (1,), ms(Y, O, 11, 0)])
    return out


SEQ_COLUMNS = ["name", "period", "block", "time", "body", "cur", "prev", "last_bucket", "daily"]


def fmt_t(t):
    return "%d:%d:%d" % (t[0] - (1 << 32) if t[0] >> 31 else t[0], t[1], t[2])


def seq_table(image, patches=None):
    out = []
    w = Sequence(image, patches)
    for s in sequences():
        w.setup(s)
        daily = "|".join(";".join(",".join("%d" % row_word(d, r, 4 * k + 1) for k in range(3))
                                  for r in range(n)) for d, n in enumerate(s["rows"]))
        out.append([s["name"], str(s["period"]), "init", "-", "-", fmt_t(s["cur"]),
                    fmt_t(s["prev"]), str(s["last_bucket"]), daily or "-"])
        for i, t in enumerate(s["times"]):
            r = w.block(i, t)
            daily = "|".join(";".join(",".join("%d" % x for x in row) for row in d)
                             for d in r["daily"])
            out.append([s["name"], str(s["period"]), str(i), fmt_t(t), str(r["body"]),
                        fmt_t(r["cur"]), fmt_t(r["prev"]), str(r["last_bucket"]), daily or "-"])
    return out


def seq_render(rows):
    return "\t".join(SEQ_COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)


SEQ_MUTATIONS = [
    # `ja 0x2bdf2c1` (77 06) at 0x2bdf2b9 -> `jae`: equal times then replace cur and prev.
    ("time-ja-jae", {0x2BDF2B9: 0x73}),
    # bucket `jbe 0x2bdf819` (0f 86) at 0x2bdf47c -> `jb`: an equal bucket runs the body.
    ("bucket-jbe-jb", {0x2BDF47D: 0x82}),
    # prev store [rbx+0x6c] -> [rbx+0x70] at 0x2bdf2ce.
    ("prev-store-disp", {0x2BDF2D1: 0x70}),
]


def main(argv):
    image = load_image()
    rows = table(image)
    text = render(rows)
    path = HERE / "vectors.tsv"
    if "--write" in argv:
        path.write_text(text)
        print("wrote", path, len(rows), "rows")
    elif path.read_text() != text:
        print("vectors.tsv differs from the re-emulated table")
        return 1
    by_copy = {}
    for r in rows:
        by_copy.setdefault(r[1], []).append(r[:1] + r[2:])
    same = len({tuple(map(tuple, v)) for v in by_copy.values()}) == 1
    stray = sum(int(r[7]) for r in rows)
    print("vectors: %d per copy, %d copies, copies identical: %s, stray bytes: %d"
          % (len(vectors()), len(COPIES), same, stray))
    print("rolled: %d, unchanged: %d, no rows: %d (primary copy)" % tuple(
        sum(1 for r in rows if r[1] == "%#x" % PRIMARY and r[5] == k) for k in ("1", "0", "-")))
    ok = same and stray == 0 and not any(r[5] == "partial" for r in rows)
    if "--self-test" in argv:
        good, lines = self_test(image, rows)
        print("\n".join(lines))
        ok &= good
    srows = seq_table(image)
    stext = seq_render(srows)
    spath = HERE / "sequences.tsv"
    if "--write" in argv:
        spath.write_text(stext)
        print("wrote", spath, len(srows), "rows")
    elif spath.read_text() != stext:
        print("sequences.tsv differs from the re-emulated table")
        return 1
    blocks = [r for r in srows if r[2] != "init"]
    print("sequences: %d, blocks: %d, bodies: %d" % (len(sequences()), len(blocks),
                                                    sum(int(r[4]) for r in blocks)))
    if "--self-test" in argv:
        for name, patch in SEQ_MUTATIONS:
            try:
                diff = sum(1 for a, b in zip(seq_table(image, patch), srows) if a != b)
                note = "%d rows differ" % diff
            except Halt as exc:
                diff, note = -1, "halts: %s" % exc
            ok &= diff != 0
            print("mutation %-20s %s %s" % (name, "OK " if diff else "BAD", note))
    print("vectors sha256", hashlib.sha256(text.encode()).hexdigest())
    print("sequences sha256", hashlib.sha256(stext.encode()).hexdigest())
    print("OK" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
