#!/usr/bin/env python3
"""RE-007: emulate the #115 oracle price write loop 0x2d193f0 on recorded vectors.

The pinned binary is read as data only (SHA-256 checked by tools/x86_115.load_image) and
interpreted by the shared offline interpreter tools/x86_115.py. These run live from #115
bytes: the write loop 0x2d193f0, the mark-override pass 0x38bb330, f64 round 0x63efe40, the
ring search 0x24c5280, the B-tree key search 0x1d66a60 and the set drop 0x2478180. Hooked,
each with a recorded contract:

* 0x38b97a0 (slot 0x64e8088), the per-entry price computation: returns the vector's `out`
  value for the entry and records its argument block;
* 0x38bb870 (slot 0x64e8080), the batch pass that only runs when the reference config is
  absent: writes the vector's `held` key set as its result;
* 0x38ba5d0 (slot 0x64e80a0), the post-loop pass over slot +0x40: records its call;
* 0x141e3a0 (slot 0x64df6e8), fmt::format: records template and argument values, returns a
  String descriptor;
* allocator calls (0x635de30 free, 0x43bbbf0 grow of 0x38bb330's local Vec, 0x5c8b150 grow of
  the caller's message Vec) and 0x162a290 (the call made when messages exist and the
  reference config is absent);
* panic entries 0x1680c10 and 0x1681e40 stop the run with the decoded Location.

    python3 emulate.py              # rebuild vectors.tsv and compare with the committed copy
    python3 emulate.py --write      # rewrite vectors.tsv
    python3 emulate.py --self-test  # also run the instruction-mutation controls

Every vector also runs on the twin 0x5180e40 (callers 0x5aeb8e0, 0x5aebac0) with its own copies
of the ring search and set drop; its rows must equal those of 0x2d193f0.
"""

import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, Machine, Panicked, Halt, load_image,
    RAX, RDI, RSI, RDX, RCX, R8, R9,
)

LOOP = 0x2D193F0
# The twin 0x5180e40 has its own copies of the ring search (0x57f47c0, 0x57fb910) and of the set
# drop (0x51b50f0), and inlines the key search; the hooked slots are shared.
TWIN = 0x5180E40
LIVE = frozenset({LOOP, 0x38BB330, 0x63EFE40, 0x24C5280, 0x1D66A60, 0x2478180,
                  TWIN, 0x57F47C0, 0x57FB910, 0x51B50F0})
COMPUTE, BATCH, POST = 0x38B97A0, 0x38BB870, 0x38BA5D0
FORMAT, FREE, GROW_LOCAL, GROW_MSG, NOTIFY = 0x141E3A0, 0x635DE30, 0x43BBBF0, 0x5C8B150, 0x162A290
PANICS = (0x1680C10, 0x1681E40)
TEMPLATES = {0x436AA3: "far", 0x438D39: "clamped"}
MIN = 1 << 63
DAY0 = (0xF6401A, 0, 0)  # chrono packed 1970-01-01T00:00:00
NOW = (0xF64ABA, 3723, 5)  # a later date, secs, nanos: only copied, never interpreted
U64 = (1 << 64) - 1


def fbits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def ffrom(bits):
    return struct.unpack("<d", struct.pack("<Q", bits))[0]


class Emu:
    def __init__(self, image, patches=None, entry=LOOP):
        self.image = image
        self.entry = entry
        self.m = Machine(image, patches=patches)
        self.m.real = LIVE
        rel = image.relative()
        self.got = {slot: target for slot, target in rel.items() if 0x64DF000 <= slot < 0x64F0000}
        self.rel = rel
        hooks = {
            COMPUTE: self.h_compute, BATCH: self.h_batch, POST: self.h_post, FORMAT: self.h_format,
            FREE: self.h_free, GROW_LOCAL: self.h_grow_local, GROW_MSG: self.h_grow_msg,
            NOTIFY: self.h_notify,
        }
        for va in PANICS:
            hooks[va] = self.h_panic
        for va, hook in hooks.items():
            self.m.slots[va] = hook
            self.m.calls[va] = hook

    # ---- memory helpers
    def reset(self):
        self.m.memory.reset()
        self.m.memory.statics.clear()
        self.m.memory.statics.update(self.got)
        self.next = HEAP_BASE + 0x1000
        self.log = []

    def alloc(self, size):
        out = (self.next + 15) & ~15
        self.next = out + max(size, 16)
        self.m.memory.put_bytes(out, bytes(max(size, 16)))
        return out

    def put(self, addr, fmt, *values):
        self.m.memory.put_bytes(addr, struct.pack(fmt, *values))

    def get(self, addr, fmt):
        return struct.unpack(fmt, self.m.memory.bytes_at(addr, struct.calcsize(fmt)))

    def u64_map(self, base, form, entries, value_bits=lambda k: 0):
        """L1Map<u64, 8-byte value>: ring (cap, ptr, head, len) of 16-byte rows or tag MIN + one B-tree leaf."""
        keys = sorted(entries)
        if form == "ring":
            cap = max(len(keys) + 2, 4)
            head = 1 if keys else 0
            buf = self.alloc(cap * 16)
            for i, key in enumerate(keys):
                self.put(buf + ((head + i) % cap) * 16, "<QQ", key, value_bits(key))
            self.put(base, "<QQQQ", cap, buf, head, len(keys))
            return
        assert len(keys) <= 11
        if not keys:
            self.put(base, "<QQQQ", MIN, 0, 0, 0)
            return
        leaf = self.alloc(0xC0)
        for i, key in enumerate(keys):
            self.put(leaf + 8 + 8 * i, "<Q", key)
            self.put(leaf + 0x60 + 8 * i, "<Q", value_bits(key))
        self.put(leaf + 0xBA, "<H", len(keys))
        self.put(base, "<QQQQ", MIN, leaf, 0, len(keys))

    # ---- hooks
    def h_panic(self, m):
        loc = m.regs[RDI]
        try:
            path, line, col = self.image.location(loc, self.rel)
            raise Panicked("%s:%d:%d" % (path.rsplit("/", 1)[-1], line, col))
        except Panicked:
            raise
        except Exception:
            raise Panicked("panic %#x" % loc)

    def h_compute(self, m):
        block = m.regs[RDI]
        asset, px = self.get(block, "<QQ")
        mode, kind = self.get(block + 0x38, "<BB")
        ptrs = self.get(block + 0x10, "<QQQQQ")
        expect = (self.oracle + 0x18, 0x77, self.meta, self.oracle + 0xB0, self.oracle + 0x150)
        if ptrs != expect or mode != self.v["mode"]:
            raise Halt("compute argument block differs: %r vs %r" % (ptrs, expect))
        self.log.append(("compute", kind, asset, px))
        m.regs[RAX] = self.v["out"].get((kind, asset, px), px)

    def h_batch(self, m):
        out = m.regs[RDI]
        self.log.append(("batch",))
        held = sorted(self.v["held"])
        if not held:
            self.put(out, "<QQQ", 0, 0, 0)
            return
        # One B-tree leaf of 16-byte keys at node +0 (tag byte 1, kind byte, asset u64 at +8),
        # len u16 at +0xba. 0x1d66a60 orders keys by tag, then asset, then kind.
        held = sorted(held, key=lambda e: (e[1], e[0]))
        assert len(held) <= 11
        leaf = self.alloc(0xC0)
        for i, (kind, asset) in enumerate(held):
            self.put(leaf + 16 * i, "<BB6xQ", 1, kind, asset)
        self.put(leaf + 0xBA, "<H", len(held))
        self.put(out, "<QQQ", leaf, 0, len(held))

    def h_post(self, m):
        self.log.append(("post", m.regs[RDI] == self.oracle, m.regs[RSI] & 0xFF))

    def h_format(self, m):
        out, template, args = m.regs[RDI], m.regs[RSI], m.regs[RDX]
        name = TEMPLATES.get(template)
        if name is None:
            raise Halt("unknown template %#x" % template)
        count = 5 if name == "far" else 6
        ptrs = [self.get(args + 16 * i, "<Q")[0] for i in range(count)]
        asset = self.get(ptrs[0], "<I")[0]
        kind = self.get(ptrs[1], "<B")[0]
        values = [self.get(p, "<Q")[0] for p in ptrs[2:]]
        self.messages.append((name, asset, kind, tuple(values)))
        token = len(self.messages)
        self.put(out, "<QQQ", 100 + token, 0x5100 + token, 200 + token)

    def h_free(self, m):
        pass

    def h_grow_local(self, m):
        vec = m.regs[RDI]
        cap, ptr, length = self.get(vec, "<QQQ")
        new = max(4, cap * 2)
        buf = self.alloc(new * 16)
        if length:
            self.m.memory.copy(buf, ptr, length * 16)
        self.put(vec, "<QQ", new, buf)

    def h_grow_msg(self, m):
        raise Halt("message Vec grow (capacity is preallocated)")

    def h_notify(self, m):
        self.log.append(("notify",))

    # ---- one vector
    def run(self, v):
        self.reset()
        self.v = v
        self.messages = []
        n = v["rows"]
        rows = self.alloc(n * 0x60)
        for i in range(n):
            for k in range(3):
                px, daily = v["init"][i][k]
                self.put(rows + i * 0x60 + 0x20 * k, "<QQIII", px, daily, *DAY0)
        oracle = self.oracle = self.alloc(0x200)
        self.put(oracle, "<QQQ", n, rows, n)
        self.u64_map(oracle + 0x130, v["ovr_form"], v["override"], lambda k: v["override"][k])
        meta = self.meta = self.alloc(0x60)
        entries = self.alloc(max(len(v["sz"]), 1) * 0x20)
        for i, sz in enumerate(v["sz"]):
            self.put(entries + 0x20 * i + 0x1D, "<B", sz)
        self.put(meta + 8, "<QQ", entries, len(v["sz"]))
        self.put(meta + 0x50, "<Q", v["dex"])
        ref = self.alloc(0x100)
        self.put(ref, "<Q", MIN if v["band"] == "absent" else 0)
        self.put(ref + 0x90, "<Q", MIN + 1 if v["band"] == "noexempt" else 0)
        self.u64_map(ref + 0xB0, v["ex_form"], {a: 0 for a in v["exempt"]})
        self.put(ref + 0xF8, "<Q", v["factor"])
        lists = self.alloc(3 * 24)
        for k in range(3):
            items = v["lists"][k]
            buf = self.alloc(max(len(items), 1) * 16)
            for j, (asset, px) in enumerate(items):
                self.put(buf + 16 * j, "<QQ", asset, px)
            self.put(lists + 24 * k, "<QQQ", len(items), buf if items else 8, len(items))
        msgs = self.alloc(24)
        mbuf = self.alloc(32 * 24)
        self.put(msgs, "<QQQ", 32, mbuf, v["pre"])
        first, last = v["window"]
        self.put(oracle + 0x198, "<III", *((first, 1, 2) if first else (0, 0, 0)))
        self.put(oracle + 0x1A4, "<III", *((last, 3, 4) if last else (0, 0, 0)))
        inp = self.inp = self.alloc(0x78)
        self.put(inp, "<QQQ", 0, 8, 0)
        self.put(inp + 0x38, "<QQQQ", lists, ref, meta, 0x77)
        self.put(inp + 0x60, "<QIIIB", msgs, *NOW, v["mode"])
        try:
            self.m.run(self.entry, {RDI: oracle, RSI: inp})
            status = "ok"
        except Panicked as exc:
            status = "panic " + str(exc)
        out_rows = []
        for i in range(n):
            out_rows.append(tuple(
                (self.get(rows + i * 0x60 + 0x20 * k, "<Q")[0],
                 1 if self.get(rows + i * 0x60 + 0x20 * k + 0x10, "<III") == NOW else 0)
                for k in range(3)))
        pushed = self.get(msgs + 16, "<Q")[0] - v["pre"] if status == "ok" else len(self.messages)
        if status == "ok" and pushed != len(self.messages):
            raise Halt("pushed %d of %d messages" % (pushed, len(self.messages)))
        window = tuple(self.get(oracle + off, "<III") for off in (0x198, 0x1A4))
        return {
            "window": window,
            "status": status,
            "rows": out_rows,
            "messages": list(self.messages),
            "calls": [e for e in self.log],
        }


# ---------------------------------------------------------------- vectors
def base(**kw):
    v = {
        "rows": 4,
        "init": [[(1000, 1000)] * 3 for _ in range(4)],
        "lists": [[], [], []],
        "out": {},
        "held": set(),
        "override": {},
        "ovr_form": "tree",
        "band": "check",
        "factor": 10,
        "exempt": set(),
        "ex_form": "tree",
        "sz": [0, 2, 4, 6],
        "dex": 0,
        "mode": 0,
        "pre": 0,
        "window": (0, 0),
    }
    v.update(kw)
    return v


def vectors():
    out = []

    def add(name, **kw):
        v = base(**kw)
        v["name"] = name
        out.append(v)

    # Plain writes per kind; band absent, disabled, checked.
    for band in ("absent", "noexempt", "check"):
        for k in range(3):
            lists = [[], [], []]
            lists[k] = [(1, 1005), (2, 990)]
            add("write-%s-k%d" % (band, k), band=band, lists=lists)
    # Daily band edges: factor 10, daily 1000 -> [100, 10000] accepted.
    for k in range(3):
        for px in (99, 100, 101, 1000, 9999, 10000, 10001, 0):
            lists = [[], [], []]
            lists[k] = [(1, px)]
            add("band-k%d-p%d" % (k, px), lists=lists,
                init=[[(px if k != 1 else 1000, 1000)] * 3 for _ in range(4)])
    # Mark (kind 1) clamp: previous 1000; 1% edge and beyond.
    for px in (989, 990, 991, 1009, 1010, 1011, 1020, 500, 5000, 1, 1500):
        add("mark-clamp-p%d" % px, lists=[[], [(2, px)], []], factor=100)
    # Mark clamp with the band absent and disabled: no clamp when absent.
    for band in ("absent", "noexempt"):
        add("mark-%s-p1500" % band, band=band, lists=[[], [(2, 1500)], []], factor=100)
    # Previous zero and huge.
    add("mark-prev0", lists=[[], [(1, 5)], []], factor=100,
        init=[[(1000, 1000), (0, 1000), (1000, 1000)] for _ in range(4)])
    add("mark-prev0-new0", lists=[[], [(1, 0)], []], factor=100,
        init=[[(1000, 1000), (0, 0), (1000, 1000)] for _ in range(4)])
    add("mark-prev-max", lists=[[], [(1, U64)], []], factor=0xFFFFFFFF,
        init=[[(1000, 1000), (U64 - 5, U64), (1000, 1000)] for _ in range(4)])
    add("mark-round-half", lists=[[], [(1, 1011)], []], factor=100,
        init=[[(1000, 1000), (50, 1000), (1000, 1000)] for _ in range(4)])
    add("mark-round-down", lists=[[], [(1, 2000)], []], factor=100,
        init=[[(1000, 1000), (149, 1000), (1000, 1000)] for _ in range(4)])
    add("mark-tiny-prev", lists=[[], [(1, 3)], []], factor=100,
        init=[[(1000, 1000), (1, 1), (1000, 1000)] for _ in range(4)])
    # Daily zero.
    for px in (0, 7):
        add("daily0-k0-p%d" % px, lists=[[(1, px)], [], []],
            init=[[(1000, 0)] * 3 for _ in range(4)])
    # Factor zero and one.
    for f in (0, 1):
        for px in (999, 1000, 1001):
            add("factor%d-p%d" % (f, px), factor=f, lists=[[(1, px)], [], []])
    # With the exempt option empty (+0x90 = i64::MIN + 1) the band applies even to listed assets.
    add("noexempt-listed", band="noexempt", exempt={1}, lists=[[(1, 50000)], [(1, 50000)], []])
    # Exempt set (tree and ring forms) skips the band.
    for form in ("tree", "ring"):
        add("exempt-%s-hit" % form, exempt={1}, ex_form=form, lists=[[(1, 50000)], [(1, 50000)], []])
        add("exempt-%s-miss" % form, exempt={2, 3}, ex_form=form, lists=[[(1, 50000)], [], []])
        add("exempt-%s-empty" % form, exempt=set(), ex_form=form, lists=[[(1, 50000)], [], []])
    # Mark override map (tree and ring forms): kind 1 skipped for these assets; 0x38bb330 writes them.
    for form in ("tree", "ring"):
        add("override-%s" % form, ovr_form=form, override={1: 777, 3: 1234},
            lists=[[(1, 1001)], [(1, 1002), (2, 1003)], [(1, 1004)]])
    add("override-out-of-range", override={9: 5}, lists=[[], [(2, 1003)], []])
    add("override-meta-short", override={3: 5}, sz=[0, 0, 0], lists=[[], [(2, 1003)], []])
    add("override-dex-mismatch", override={2: 5}, dex=1, lists=[[], [], []])
    add("override-sz7", override={2: 5}, sz=[0, 0, 7, 0], lists=[[], [], []])
    add("override-dex1", override={10002: 5, 3: 9}, dex=1, lists=[[], [(10002, 7), (10001, 1003)], []])
    # Rows bound: index >= rows skipped, no panic.
    add("row-bound", rows=2, init=[[(1000, 1000)] * 3 for _ in range(2)], sz=[0, 0],
        lists=[[(1, 1001), (2, 1002), (7, 1003)], [], []])
    # Meta bound and dex mismatch: panics only on paths that check them.
    add("meta-short-checked", sz=[0], lists=[[(2, 1001)], [], []])
    add("meta-short-absent", sz=[0], band="absent", lists=[[(2, 1001)], [], []])
    add("dex-mismatch-checked", dex=1, lists=[[(2, 1001)], [], []])
    add("dex-mismatch-absent", dex=1, band="absent", lists=[[(2, 1001)], [], []])
    add("dex1", dex=1, lists=[[(10002, 1001)], [(10003, 2000)], [(10001, 50)]], factor=100)
    add("dex1-far", dex=1, lists=[[(10002, 50000)], [], []])
    # szDecimals 7 on a message path.
    add("sz7-far", sz=[0, 7, 0, 0], lists=[[(1, 50000)], [], []])
    add("sz7-quiet", sz=[0, 7, 0, 0], lists=[[(1, 1001)], [], []])
    # Batch-held keys (band absent): held entries only refresh their time.
    add("held", band="absent", held={(0, 1), (2, 3)},
        lists=[[(1, 1001), (2, 1002)], [(1, 1003)], [(3, 1004), (1, 1005)]])
    add("held-other-kind", band="absent", held={(1, 2)}, lists=[[(2, 1001)], [], [(2, 1002)]])
    # Duplicates in one list: in order, each sees the previous write.
    add("dup-mark", factor=100, lists=[[], [(1, 1020), (1, 1040), (1, 1000)], []])
    add("dup-spot", lists=[[(1, 1020), (1, 50000), (1, 1040)], [], []])
    # Computation hook returns a different price than the input.
    add("computed", lists=[[(1, 5)], [(1, 7)], [(1, 9)]], out={(0, 1, 5): 1003, (1, 1, 7): 1004, (2, 1, 9): 1005})
    # Mode byte reaches the computation and the post pass.
    add("mode2", mode=2, lists=[[(1, 1001)], [], []])
    # Many messages in one update.
    add("many", factor=2, lists=[[(0, 9000), (1, 1001), (2, 100)], [(0, 1100), (1, 900), (3, 1005)],
                                 [(2, 3000), (3, 499), (3, 500)]])
    # Issue window at +0x198 / +0x1a4: cleared without messages, set (first kept) with messages and no config.
    for band in ("absent", "check"):
        for pre in (0, 2):
            for window in ((0, 0), (7, 8)):
                add("window-%s-pre%d-%s" % (band, pre, "set" if window[0] else "none"), band=band, pre=pre,
                    window=window, lists=[[(1, 1001)], [], []])
    add("window-check-far", window=(7, 8), lists=[[(1, 50000)], [], []])
    return out


# ---------------------------------------------------------------- formatting
def fmt_rows(rows):
    return ";".join(",".join("%d:%d" % slot for slot in row) for row in rows)


def fmt_messages(msgs):
    if not msgs:
        return "-"
    return ";".join("%s/%d/%d/%s" % (n, a, k, ",".join("%016x" % b for b in vals)) for n, a, k, vals in msgs)


def fmt_init(init):
    return ";".join(",".join("%d:%d" % s for s in row) for row in init)


def fmt_lists(lists):
    return "|".join(",".join("%d:%d" % e for e in items) for items in lists)


def fmt_set(s, pair=False):
    if not s:
        return "-"
    if pair:
        return ",".join("%d:%d" % e for e in sorted(s))
    return ",".join(str(e) for e in sorted(s))


def fmt_out(out):
    if not out:
        return "-"
    return ",".join("%d:%d:%d:%d" % (k, a, p, r) for (k, a, p), r in sorted(out.items()))


def fmt_override(ovr):
    if not ovr:
        return "-"
    return ",".join("%d:%d" % kv for kv in sorted(ovr.items()))


COLUMNS = ["id", "band", "factor", "exempt", "ex_form", "override", "ovr_form", "held", "dex", "sz", "mode",
           "pre", "window", "init", "lists", "out", "status", "rows", "messages", "post", "notify", "window_out"]


def row_of(v, r):
    post = [c for c in r["calls"] if c[0] == "post"]
    return [
        v["name"], v["band"], str(v["factor"]), fmt_set(v["exempt"]), v["ex_form"], fmt_override(v["override"]),
        v["ovr_form"], fmt_set(v["held"], pair=True), str(v["dex"]), ",".join(map(str, v["sz"])), str(v["mode"]),
        str(v["pre"]), "%d:%d" % v["window"],
        fmt_init(v["init"]), fmt_lists(v["lists"]), fmt_out(v["out"]), r["status"], fmt_rows(r["rows"]),
        fmt_messages(r["messages"]), "-" if not post else "%d:%d" % (int(post[0][1]), post[0][2]),
        str(sum(1 for c in r["calls"] if c[0] == "notify")),
        ";".join(",".join(map(str, w)) for w in r["window"]),
    ]


def table(rows):
    return "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)


# ---------------------------------------------------------------- mutation controls
def mutation_patches(image):
    """Instruction edits (byte, expected old value, new value); each must change at least one vector."""
    def byte(va):
        return image.blob[image.offset(va)]

    controls = []

    def put(label, *edits, entry=LOOP):
        patch = {}
        for va, old, new in edits:
            if byte(va) != old:
                raise SystemExit("mutation %s: byte at %#x is %#x, expected %#x" % (label, va, byte(va), old))
            patch[va] = new
        controls.append((label, patch, entry))

    # Clamp upper bound: `minsd %xmm1, %xmm0` (f2 0f 5d c1) at 0x2d19b60 -> maxsd (5f).
    put("clamp-min-to-max", (0x2D19B62, 0x5D, 0x5F))
    # Clamp kind: `cmpb $0x1, 0x16(%rsp)` at 0x2d19aa7 -> compare with 2.
    put("clamp-kind", (0x2D19AAB, 0x01, 0x02))
    # Band mask: `cmpl $0x3, %eax` at 0x2d19a69 -> `cmpl $0x1` (lower bound alone).
    put("band-mask", (0x2D19A6B, 0x03, 0x01))
    # Time store: `movl %eax, 0x14(%rsi)` at 0x2d1a032 -> offset 0x1c.
    put("time-offset", (0x2D1A034, 0x14, 0x1C))
    # Mark-override skip: `cmpb $0x1, %dl` at 0x2d1967f -> `cmpb $0x0, %dl`.
    put("override-kind", (0x2D19681, 0x01, 0x00))
    # Rows bound: `jae` (0f 83) at 0x2d1976b -> `jb` (0f 82).
    put("rows-bound", (0x2D1976C, 0x83, 0x82))
    # Minimum of one: `cmpq $0x1, %rbp` at 0x2d19c15 -> `cmpq $0x0, %rbp`.
    put("min-one", (0x2D19C18, 0x01, 0x00))
    # Band failure keeps the previous price: `movq %r14, %rdx` (4c 89 f2) at 0x2d19df7 -> `movq %rbp, %rdx`.
    put("far-stores-new", (0x2D19DF7, 0x4C, 0x48), (0x2D19DF9, 0xF2, 0xEA))
    # Twin: rows bound `jae` (0f 83) at 0x51811b6 -> `jb`; clamp kind `cmpb $0x1, 0x17(%rsp)` -> 2.
    put("twin-rows-bound", (0x51811B7, 0x83, 0x82), entry=TWIN)
    put("twin-clamp-kind", (0x5181545, 0x01, 0x02), entry=TWIN)
    return controls


ROUND = 0x63EFE40
ROUND_CASES = [0.5, 1.5, 2.5, -0.5, -2.5, -0.4, 0.49999999999999994, 2.4999999999999996, 1010.5, 50.50000000000001,
               4503599627370495.5, 4503599627370497.0, 1e300, -1e-300, 0.0, -0.0, float("inf"), float("nan")]


def half_away(x):
    """Round half away from zero, sign kept (f64::round)."""
    if x != x or x in (float("inf"), float("-inf")):
        return x
    import math
    f = math.floor(x)
    diff = x - f
    r = f + 1 if diff > 0.5 or (diff == 0.5 and x > 0) else f
    return math.copysign(r, x)


def round_checks(image):
    """Run 0x63efe40 (the f64 round reached through slot 0x64e1890) on ROUND_CASES."""
    m = Machine(image)
    m.real = frozenset({ROUND})
    bad = 0
    for x in ROUND_CASES:
        m.xmm[0] = fbits(x)
        m.run(ROUND, {})
        got = ffrom(m.xmm[0] & U64)
        want = half_away(x)
        same = (got != got and want != want) or fbits(got) == fbits(want)
        bad += not same
    print("round 0x63efe40: %d cases, %d differ from round-half-away-from-zero" % (len(ROUND_CASES), bad))
    return bad


def main(argv):
    write = "--write" in argv
    self_test = "--self-test" in argv
    image = load_image()
    status = 1 if round_checks(image) else 0
    emu = Emu(image)
    vs = vectors()
    results = [emu.run(v) for v in vs]
    text = table(row_of(v, r) for v, r in zip(vs, results))
    path = HERE / "vectors.tsv"
    if write:
        path.write_text(text)
        print("wrote %s (%d vectors)" % (path.name, len(vs)))
    else:
        committed = path.read_text() if path.exists() else ""
        if committed != text:
            print("vectors.tsv differs from the emulation")
            status = 1
        else:
            print("vectors: %d equal to vectors.tsv" % len(vs))
    twin = Emu(image, entry=TWIN)
    twin_text = table(row_of(v, twin.run(v)) for v in vs)
    if twin_text != text:
        print("twin %#x differs from %#x" % (TWIN, LOOP))
        status = 1
    else:
        print("twin %#x: %d vectors equal to %#x" % (TWIN, len(vs), LOOP))
    kinds = {}
    for r in results:
        key = r["status"].split(" ", 1)[0] if r["status"] != "ok" else ("msg" if r["messages"] else "ok")
        kinds[key] = kinds.get(key, 0) + 1
    print("outcomes:", ", ".join("%s %d" % kv for kv in sorted(kinds.items())))
    if self_test:
        base_rows = [row_of(v, r) for v, r in zip(vs, results)]
        for label, patch, entry in mutation_patches(image):
            mutant = Emu(image, patches=patch, entry=entry)
            changed = 0
            for v, b in zip(vs, base_rows):
                try:
                    got = row_of(v, mutant.run(v))
                except Halt as exc:
                    got = ["halt " + str(exc)]
                if got != b:
                    changed += 1
            print("mutation %-20s changes %d of %d vectors%s" % (label, changed, len(vs), "" if changed else "  NOT DETECTED"))
            if not changed:
                status = 1
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
