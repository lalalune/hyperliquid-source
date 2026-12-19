#!/usr/bin/env python3
"""RE-007: emulate the #115 oracle price computation 0x38b97a0 on recorded vectors.

0x38b97a0 is reached only through slot 0x64e8088, from the oracle price write loop 0x2d193f0
(call 0x2d198ac) and its twin 0x5180e40 (call 0x5181364), once per `(kind, asset, px)` entry.
The pinned binary is read as data only (SHA-256 checked by tools/x86_115.load_image) and
interpreted by the shared offline interpreter tools/x86_115.py. These run live from #115 bytes:
0x38b97a0 itself, the two 16-byte-key map lookups 0x3cc68e0 and 0x3cc6240 with their ring
(0x455bfa0, 0x4558710) and B-tree (0x35bde50, 0x35bf030) searches, the premium ring search
0x455cc40, the set ring search 0x45547e0, the f64 round 0x63efe40 (slot 0x64e1890), the slice
copy 0x3dbb010, the median 0x452aec0 and the discarded collector 0x3d6f370. Hooked, each with a
recorded contract:

* 0x38d26a0 (slot 0x64e4e78), the book price (RE-010-node115-reference-marks): returns the
  vector's book price for the row and checks that the row pointer is books + 0x120 * index;
* 0x3671530 (slot 0x64e8cd0): records its arguments (mode byte, key, metadata pointer, the
  24-byte merged configuration, r8); its f64 result is not read by the caller (the interpreter
  poisons every xmm register after a hooked call);
* the allocator (0x6355830 slot 0x64df480, 0x63577f0 slot 0x64df590, free 0x635de30), Vec grow
  0x43bbcd0 (slot 0x64e9510) and libc memcpy (GLOB_DAT 0x64df508);
* the panic entries 0x1680c10 (slot 0x64df830) and 0x1680cbf (slot 0x64df620) stop the run with
  the decoded Location.

    python3 emulate.py              # rebuild vectors.tsv and compare with the committed copy
    python3 emulate.py --write      # rewrite vectors.tsv
    python3 emulate.py --self-test  # also run the instruction-mutation controls
"""

import math
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, Machine, Panicked, Halt, load_image,
    RAX, RDI, RSI, RDX, RCX, R8,
)

COMPUTE = 0x38B97A0
LIVE = frozenset({COMPUTE, 0x3CC68E0, 0x3CC6240, 0x455BFA0, 0x4558710, 0x35BDE50, 0x35BF030,
                  0x455CC40, 0x45547E0, 0x63EFE40, 0x3DBB010, 0x452AEC0, 0x3D6F370})
BOOK_PRICE, SIDE = 0x38D26A0, 0x3671530
ALLOC, ALLOC_ALIGNED, FREE, GROW = 0x6355830, 0x63577F0, 0x635DE30, 0x43BBCD0
MEMCPY_SLOT, MEMCPY = 0x64DF508, 0x7E000000
PANICS = (0x1680C10, 0x1680CBF)
MIN = 1 << 63
U64 = (1 << 64) - 1
ROW = 0x120


def fbits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def ffrom(bits):
    return struct.unpack("<d", struct.pack("<Q", bits))[0]


class Emu:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = Machine(image, patches=patches)
        self.m.real = LIVE
        rel = image.relative()
        self.got = {slot: target for slot, target in rel.items() if 0x64DF000 <= slot < 0x64F0000}
        self.got[MEMCPY_SLOT] = MEMCPY
        self.rel = rel
        hooks = {
            BOOK_PRICE: self.h_book, SIDE: self.h_side, ALLOC: self.h_alloc,
            ALLOC_ALIGNED: self.h_alloc, FREE: self.h_free, GROW: self.h_grow, MEMCPY: self.h_memcpy,
        }
        hooks[PANICS[0]] = lambda m: self.h_panic(m.regs[RDI])
        hooks[PANICS[1]] = lambda m: self.h_panic(m.regs[RDX], m.regs[RDI], m.regs[RSI])
        for va, hook in hooks.items():
            self.m.slots[va] = hook
            self.m.calls[va] = hook

    # ---- memory helpers
    def reset(self):
        self.m.memory.reset()
        self.m.memory.statics.clear()
        self.m.memory.statics.update(self.got)
        self.m.seen = set()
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

    def key_map(self, base, form, entries, vsize, pack):
        """Map keyed by the 16-byte enum key (tag 1, kind byte, asset u64 at +8).

        Ring: (cap, buf, head, len) of 16 + vsize byte rows; B-tree: tag i64::MIN, one leaf with
        keys at +0x10*i, values at +0xb8 + vsize*i and the u16 length after the parent index.
        Keys are ordered by (tag, asset, kind), the order of the searches 0x35bde50/0x35bf030."""
        keys = sorted(entries, key=lambda e: (e[1], e[0]))
        if form == "ring":
            cap = max(len(keys) + 2, 4)
            head = 1 if keys else 0
            stride = 16 + vsize
            buf = self.alloc(cap * stride)
            for i, (kind, asset) in enumerate(keys):
                at = buf + ((head + i) % cap) * stride
                self.put(at, "<BB6xQ", 1, kind, asset)
                self.m.memory.put_bytes(at + 16, pack(entries[(kind, asset)]))
            self.put(base, "<QQQQ", cap, buf, head, len(keys))
            return
        assert len(keys) <= 11
        if not keys:
            self.put(base, "<QQQQ", MIN, 0, 0, 0)
            return
        leaf = self.alloc(0xB8 + 11 * vsize + 8)
        for i, (kind, asset) in enumerate(keys):
            self.put(leaf + 16 * i, "<BB6xQ", 1, kind, asset)
            self.m.memory.put_bytes(leaf + 0xB8 + vsize * i, pack(entries[(kind, asset)]))
        self.put(leaf + 0xB8 + 11 * vsize + 2, "<H", len(keys))
        self.put(base, "<QQQQ", MIN, leaf, 0, len(keys))

    def premium_map(self, base, form, entries):
        """asset -> 48-byte value (f64 num, f64 den, f64 window, u64 count); 0x38-byte ring rows
        or one B-tree leaf (values at +0x30*i, keys at +0x218, length u16 at +0x272)."""
        keys = sorted(entries)
        pack = lambda v: struct.pack("<QQQQ", fbits(v[0]), fbits(v[1]), fbits(v[2]), v[3]) + bytes(16)
        if form == "ring":
            cap = max(len(keys) + 2, 4)
            head = 1 if keys else 0
            buf = self.alloc(cap * 0x38)
            for i, key in enumerate(keys):
                at = buf + ((head + i) % cap) * 0x38
                self.put(at, "<Q", key)
                self.m.memory.put_bytes(at + 8, pack(entries[key]))
            self.put(base, "<QQQQ", cap, buf, head, len(keys))
            return
        assert len(keys) <= 11
        if not keys:
            self.put(base, "<QQQQ", MIN, 0, 0, 0)
            return
        leaf = self.alloc(0x278)
        for i, key in enumerate(keys):
            self.m.memory.put_bytes(leaf + 0x30 * i, pack(entries[key]))
            self.put(leaf + 0x218 + 8 * i, "<Q", key)
        self.put(leaf + 0x272, "<H", len(keys))
        self.put(base, "<QQQQ", MIN, leaf, 0, len(keys))

    def u64_set(self, base, form, keys):
        """Set of u64 in the L1Map form read by 0x45547e0 (ring of 16-byte rows) or inline
        (one leaf, keys at +8, length u16 at +0xba)."""
        keys = sorted(keys)
        if form == "ring":
            cap = max(len(keys) + 2, 4)
            head = 1 if keys else 0
            buf = self.alloc(cap * 16)
            for i, key in enumerate(keys):
                self.put(buf + ((head + i) % cap) * 16, "<QQ", key, 0)
            self.put(base, "<QQQQ", cap, buf, head, len(keys))
            return
        if not keys:
            self.put(base, "<QQQQ", MIN, 0, 0, 0)
            return
        leaf = self.alloc(0xC0)
        for i, key in enumerate(keys):
            self.put(leaf + 8 + 8 * i, "<Q", key)
        self.put(leaf + 0xBA, "<H", len(keys))
        self.put(base, "<QQQQ", MIN, leaf, 0, len(keys))

    # ---- hooks
    def h_panic(self, loc, index=None, length=None):
        """0x1680c10 takes the Location in rdi; 0x1680cbf (bounds check) takes index, length, Location."""
        try:
            path, line, col = self.image.location(loc, self.rel)
        except Exception:
            raise Panicked("panic %#x" % loc)
        extra = "" if index is None else " index %d len %d" % (index, length)
        raise Panicked("%s:%d:%d%s" % (path.rsplit("/", 1)[-1], line, col, extra))

    def h_book(self, m):
        row = m.regs[RDI]
        idx, rem = divmod(row - self.books, ROW)
        if rem or not 0 <= idx < self.v["books"]:
            raise Halt("book price row %#x is not a row" % row)
        self.log.append(("book", idx))
        m.regs[RAX] = self.v["book"].get(idx, 0)

    def h_side(self, m):
        mode = m.regs[RDI] & 0xFF
        key = self.m.memory.bytes_at(m.regs[RSI], 16)
        cfg = self.m.memory.bytes_at(m.regs[RCX], 24)
        tag, kind, asset = struct.unpack("<BB6xQ", key)
        u, f, cmode, b1, b2 = struct.unpack("<QQBBB5x", cfg)
        self.log.append(("side", mode, tag, kind, asset, m.regs[RDX] == self.meta, u, f, cmode, b1, b2,
                         m.regs[R8] & 0xFF))

    def h_alloc(self, m):
        m.regs[RAX] = self.alloc(m.regs[RDI])

    def h_free(self, m):
        pass

    def h_grow(self, m):
        vec = m.regs[RDI]
        cap, ptr, length = self.get(vec, "<QQQ")
        new = max(4, cap * 2)
        buf = self.alloc(new * 8)
        if length:
            self.m.memory.copy(buf, ptr, length * 8)
        self.put(vec, "<QQ", new, buf)

    def h_memcpy(self, m):
        dst, src, n = m.regs[RDI], m.regs[RSI], m.regs[RDX]
        if n:
            self.m.memory.copy(dst, src, n)
        m.regs[RAX] = dst

    # ---- one vector
    def run(self, v):
        self.reset()
        self.v = v
        nb = v["books"]
        books_vec = self.alloc(24)
        self.books = self.alloc(max(nb, 1) * ROW)
        self.put(books_vec, "<QQQ", nb, self.books, nb)
        oracle = self.alloc(0x200)
        ch = oracle + 0x18
        # map B at +0x18 (value 0x38 bytes, word +0x30 read), map A at +0x58 (value 0x28 bytes),
        # defaults at +0x78: u64, f64, mode byte, two bytes.
        self.key_map(ch, v["ex_form"], v["extra"], 0x38,
                     lambda w: bytes(0x30) + struct.pack("<Q", w))

        def pack_cfg(c):
            u, f, b1, b2, mode = c
            return struct.pack("<B7xQB7xQBBB5x", u is not None, u or 0, f is not None,
                               fbits(f) if f is not None else 0, b1, b2, mode)
        self.key_map(ch + 0x40, v["cfg_form"], v["cfg"], 0x28, pack_cfg)
        du, df, dmode, d1, d2 = v["default"]
        self.put(ch + 0x60, "<QQBBB", du, fbits(df), dmode, d1, d2)
        self.premium_map(oracle + 0xB0, v["prem_form"], v["premium"])
        self.u64_set(oracle + 0x150, v["set_form"], v["set"])
        meta = self.meta = self.alloc(0x60)
        entries = self.alloc(max(v["meta_len"], 1) * 0x20)
        self.put(meta + 8, "<QQ", entries, v["meta_len"])
        self.put(meta + 0x50, "<Q", v["dex"])
        block = self.alloc(0x40)
        self.put(block, "<QQQQQQQBB", v["asset"], v["px"], ch, books_vec, meta, oracle + 0xB0,
                 oracle + 0x150, v["mode"], v["kind"])
        before = self.m.memory.bytes_at(oracle, 0x200)
        try:
            out = self.m.run(COMPUTE, {RDI: block})
            status = "ok %d" % out
        except Panicked as exc:
            status = "panic " + str(exc)
        if self.m.memory.bytes_at(oracle, 0x200) != before:
            raise Halt("oracle record written")
        seen = self.m.seen
        return {
            "status": status,
            "book": [e[1] for e in self.log if e[0] == "book"],
            "side": [e[1:] for e in self.log if e[0] == "side"],
            "median": 0x452AEC0 in seen,
            "collect": 0x3D6F370 in seen,
            "scaled": 0x63EFE40 in seen,
        }


# ---------------------------------------------------------------- vectors
DEFAULT = (500, 0.25, 0, 0, 1)  # u64, f64, mode, two bytes (oracle +0x78..+0x8a)


def base(**kw):
    v = {
        "asset": 1, "px": 1000, "kind": 1, "mode": 0,
        "books": 4, "book": {0: 1100, 1: 1200, 2: 1300, 3: 1400},
        "cfg": {}, "cfg_form": "tree", "default": DEFAULT,
        "extra": {}, "ex_form": "tree",
        "premium": {}, "prem_form": "tree",
        "set": set(), "set_form": "tree",
        "meta_len": 4, "dex": 0,
    }
    v.update(kw)
    return v


def vectors():
    out = []

    def add(name, **kw):
        v = base(**kw)
        v["name"] = name
        out.append(v)

    # Effective mode: default mode byte, and per-key override (3 = use default).
    for dmode in (0, 1, 2, 7):
        for kind in (0, 1, 2):
            add("dmode%d-k%d" % (dmode, kind), kind=kind, default=(500, 0.25, dmode, 0, 1))
    for omode in (0, 1, 2, 3):
        for dmode in (0, 1):
            add("omode%d-d%d" % (omode, dmode), default=(500, 0.25, dmode, 0, 1),
                cfg={(1, 1): (None, None, 2, 2, omode)})
    # Override fields replace the defaults one by one (seen in the 0x3671530 argument).
    add("ovr-u64", cfg={(1, 1): (77, None, 2, 2, 3)})
    add("ovr-f64", cfg={(1, 1): (None, 0.75, 2, 2, 3)})
    add("ovr-bytes", cfg={(1, 1): (None, None, 1, 0, 3)})
    add("ovr-all", cfg={(1, 1): (9, -1.5, 0, 1, 0)})
    add("ovr-other-kind", cfg={(0, 1): (9, 2.5, 1, 1, 1), (2, 1): (8, 3.5, 1, 1, 2)})
    add("ovr-other-asset", cfg={(1, 2): (9, 2.5, 1, 1, 1), (1, 0): (8, 3.5, 1, 1, 2)})
    add("ovr-ring", cfg_form="ring", cfg={(1, 1): (77, 0.5, 1, 0, 1), (0, 1): (1, 1.5, 1, 1, 0),
                                          (1, 3): (2, 2.5, 0, 0, 2)})
    add("ovr-ring-miss", cfg_form="ring", cfg={(0, 1): (1, 1.5, 1, 1, 1), (1, 3): (2, 2.5, 0, 0, 2)})
    add("ovr-tree-many", cfg={(k, a): (a * 10 + k, a + k / 4, 1, 0, 0 if (a + k) % 2 else 1)
                              for k in range(3) for a in (1, 2, 3)}, asset=2, kind=2)
    # Median of [px, book] and the optional third value from map B (+0x30, nonzero only).
    for px, bk in ((1000, 1100), (1100, 1000), (1000, 1001), (0, 1100), (1000, 0), (0, 0), (0, 1), (U64, U64 - 1),
                   (U64, 1)):
        add("median-%d-%d" % (px % 100000, bk % 100000), px=px, book={1: bk})
    for extra in (0, 1, 1050, 5000, 900):
        add("extra-%d" % extra, extra={(1, 1): extra})
    add("extra-other-kind", extra={(0, 1): 5000, (2, 1): 6000})
    add("extra-ring", ex_form="ring", extra={(1, 1): 1150, (1, 2): 9, (0, 1): 8})
    add("extra-px0", px=0, extra={(1, 1): 1150})
    add("extra-zero-median", px=0, book={1: 0}, extra={(1, 1): 7})
    add("extra-mode1", default=(500, 0.25, 1, 0, 1), extra={(1, 1): 1150})
    # Kind 0: book price scaled by 1 / (1 + clamp(premium, -1, 1)) when |-r/(1+r)| < 0.5.
    for r in (0.0, 0.1, -0.1, 0.5, 0.999, 1.0, 2.0, -0.25, -1 / 3, -0.3333333, -0.34, -0.9, -1.0, -5.0):
        add("prem-%r" % r, kind=0, premium={1: (r * 4.0, 4.0, 10.0, 10)})
    add("prem-missing", kind=0, premium={2: (1.0, 4.0, 10.0, 10)})
    add("prem-few", kind=0, premium={1: (0.4, 4.0, 10.0, 9)})
    add("prem-window-edge", kind=0, premium={1: (0.4, 4.0, 10.0, 10)})
    add("prem-den-tiny", kind=0, premium={1: (1e-17, 1e-16, 1.0, 1)})
    add("prem-den-edge", kind=0, premium={1: (1e-16, 1e-15, 1.0, 1)})
    add("prem-num-inf", kind=0, premium={1: (float("inf"), 4.0, 1.0, 1)})
    add("prem-num-nan", kind=0, premium={1: (float("nan"), 4.0, 1.0, 1)})
    add("prem-quot-inf", kind=0, premium={1: (1e300, 1e-15, 1.0, 1)})
    add("prem-ring", kind=0, prem_form="ring", premium={0: (1.0, 2.0, 1.0, 1), 1: (0.4, 4.0, 1.0, 1),
                                                       3: (0.2, 1.0, 1.0, 1)})
    add("prem-ring-miss", kind=0, prem_form="ring", premium={0: (1.0, 2.0, 1.0, 1), 3: (0.2, 1.0, 1.0, 1)})
    add("prem-kind1-ignored", kind=1, premium={1: (0.4, 4.0, 1.0, 1)})
    add("prem-kind2-ignored", kind=2, premium={1: (0.4, 4.0, 1.0, 1)})
    add("prem-round-half", kind=0, book={1: 3}, premium={1: (1.0, 1.0, 1.0, 1)})
    add("prem-round-1.5", kind=0, book={1: 3}, premium={1: (0.0, 1.0, 1.0, 1)}, px=5)
    add("prem-floor-one", kind=0, book={1: 1}, premium={1: (0.9, 1.0, 1.0, 1)}, px=1)
    add("prem-book0", kind=0, book={1: 0}, premium={1: (0.1, 1.0, 1.0, 1)})
    add("prem-book0-px1", kind=0, px=1, book={1: 0}, premium={1: (0.1, 1.0, 1.0, 1)})
    add("prem-book-max", kind=0, book={1: U64}, px=U64, premium={1: (-0.2, 1.0, 1.0, 1)})
    add("prem-mode1", kind=0, default=(500, 0.25, 1, 0, 1), premium={1: (0.4, 4.0, 1.0, 1)})
    add("prem-extra", kind=0, premium={1: (0.25, 1.0, 1.0, 1)}, extra={(0, 1): 900})
    # Bounds: book row index (books.rs:14:16) before any metadata check; metadata (perp_meta.rs
    # 163:38) only on the kind-0 path.
    add("books-short", books=1, book={0: 1100})
    add("books-short-mode2", books=1, book={0: 1100}, default=(500, 0.25, 2, 0, 1))
    add("meta-short-k0", kind=0, meta_len=1)
    add("meta-short-k1", kind=1, meta_len=1)
    add("dex-mismatch-k0", kind=0, dex=1)
    add("dex-mismatch-k2", kind=2, dex=1)
    add("dex1-k0", kind=0, dex=1, asset=10002, book={2: 2000}, premium={10002: (0.1, 1.0, 1.0, 1)})
    add("dex1-k1", kind=1, dex=1, asset=10003, book={3: 2000}, extra={(1, 10003): 1500})
    add("asset-big", asset=10 ** 12 + 3, book={3: 2000})
    # Mode byte (+0x38) 2 builds and drops a Vec of the nonzero (px, extra), except assets 125, 135.
    for mode in (0, 1, 2, 3):
        add("mbyte%d" % mode, mode=mode, extra={(1, 1): 1150})
    for asset in (125, 135, 126):
        add("mbyte2-a%d" % asset, mode=2, asset=asset, meta_len=200, books=200,
            book={asset: 999}, extra={(1, asset): 1150})
    add("mbyte2-px0", mode=2, px=0)
    # Kind 2 looks the asset up in the set at oracle +0x150; the result is not used.
    for form in ("tree", "ring"):
        add("set-%s-hit" % form, kind=2, set={1, 5}, set_form=form)
        add("set-%s-miss" % form, kind=2, set={0, 5}, set_form=form)
    add("set-k1-hit", kind=1, set={1})
    return out


# ---------------------------------------------------------------- formatting
def fmt_cfg(cfg):
    if not cfg:
        return "-"
    parts = []
    for (k, a), (u, f, b1, b2, mode) in sorted(cfg.items()):
        parts.append("%d:%d=%s/%s/%d/%d/%d" % (k, a, "-" if u is None else u,
                                              "-" if f is None else "%016x" % fbits(f), b1, b2, mode))
    return ",".join(parts)


def fmt_pairs(d):
    if not d:
        return "-"
    return ",".join("%d:%d=%d" % (k, a, w) for (k, a), w in sorted(d.items()))


def fmt_prem(p):
    if not p:
        return "-"
    return ",".join("%d=%016x/%016x/%016x/%d" % (a, fbits(n), fbits(d), fbits(w), c)
                    for a, (n, d, w, c) in sorted(p.items()))


def fmt_side(side):
    if not side:
        return "-"
    return ";".join("%d/%d/%d/%d/%d/%d/%016x/%d/%d/%d/%d" % (mode, tag, kind, asset, int(meta), u, f, cm, b1, b2, r8)
                    for mode, tag, kind, asset, meta, u, f, cm, b1, b2, r8 in side)


COLUMNS = ["id", "asset", "px", "kind", "mode", "books", "book", "default", "cfg", "cfg_form", "extra",
           "ex_form", "premium", "prem_form", "set", "set_form", "meta_len", "dex",
           "status", "book_calls", "side", "median", "collect", "scaled"]


def row_of(v, r):
    du, df, dmode, d1, d2 = v["default"]
    return [
        v["name"], str(v["asset"]), str(v["px"]), str(v["kind"]), str(v["mode"]), str(v["books"]),
        ",".join("%d=%d" % kv for kv in sorted(v["book"].items())) or "-",
        "%d/%016x/%d/%d/%d" % (du, fbits(df), dmode, d1, d2),
        fmt_cfg(v["cfg"]), v["cfg_form"], fmt_pairs(v["extra"]), v["ex_form"],
        fmt_prem(v["premium"]), v["prem_form"],
        ",".join(map(str, sorted(v["set"]))) or "-", v["set_form"], str(v["meta_len"]), str(v["dex"]),
        r["status"], ",".join(map(str, r["book"])) or "-", fmt_side(r["side"]),
        str(int(r["median"])), str(int(r["collect"])), str(int(r["scaled"])),
    ]


def table(rows):
    return "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)


# ---------------------------------------------------------------- mutation controls
def mutation_patches(image):
    """Instruction edits (byte, expected old value, new value); each must change at least one vector."""
    def byte(va):
        return image.blob[image.offset(va)]

    controls = []

    def put(label, *edits):
        patch = {}
        for va, old, new in edits:
            if byte(va) != old:
                raise SystemExit("mutation %s: byte at %#x is %#x, expected %#x" % (label, va, byte(va), old))
            patch[va] = new
        controls.append((label, patch))

    # Override mode sentinel: `cmpb $0x3, %dil` (40 80 ff 03) at 0x38b981a -> 2.
    put("mode-sentinel", (0x38B981D, 0x03, 0x02))
    # Mode 1 test: `cmpl $0x1, %eax` (83 f8 01) at 0x38b988d -> 2.
    put("mode-one", (0x38B988F, 0x01, 0x02))
    # Kind-0 scaling switch: `testb %bl, %bl; je` at 0x38b991c/0x38b991e: je (74) -> jne (75).
    put("scale-kind", (0x38B991E, 0x74, 0x75))
    # Sample count test: `ucomisd %xmm1, %xmm2; ja` at 0x38b9a75: ja (77) -> jb (72).
    put("count-test", (0x38B9A75, 0x77, 0x72))
    # Clamp lower bound: `maxsd %xmm0, %xmm3` (f2 0f 5f d8) at 0x38b9b02 -> minsd (5d).
    put("clamp-max", (0x38B9B04, 0x5F, 0x5D))
    # Negation of the clamped premium: `xorpd 0x4559c0(%rip), %xmm1` (66 0f 57 0d) at 0x38b9b4a -> andpd (54).
    put("negate", (0x38B9B4C, 0x57, 0x54))
    # Apply limit: `ucomisd %xmm1, %xmm2; jbe` at 0x38b9b94 (0f 86) -> jb (0f 82).
    put("limit-edge", (0x38B9B95, 0x86, 0x82))
    # Floor of one: `cmpq $0x1, %rcx` (48 83 f9 01) at 0x38b9c42 -> 0.
    put("floor-one", (0x38B9C45, 0x01, 0x00))
    # Extra value presence: `testq %rbx, %rbx; je` at 0x38b9cb5/0x38b9cb8: je (74) -> jne (75).
    put("extra-zero", (0x38B9CB8, 0x74, 0x75))
    # Report skip asset 135: `cmpq $0x87, %r13` (49 81 fd 87 00 00 00) at 0x38b9d12 -> 0x88.
    put("skip-135", (0x38B9D15, 0x87, 0x88))
    # Median fallback: `cmovneq %rbx, %r15` (4c 0f 45 fb) at 0x38b9dd8 -> cmove (44).
    put("median-zero", (0x38B9DDA, 0x45, 0x44))
    # Book row bound: `jae` (0f 83) at 0x38b98ff -> jb (0f 82).
    put("books-bound", (0x38B9900, 0x83, 0x82))
    # Metadata dex compare: `cmpq 0x50(%r12), %r15; jne` at 0x38b9ae9: jne (0f 85) -> je (0f 84).
    put("meta-dex", (0x38B9AEA, 0x85, 0x84))
    return controls


def main(argv):
    write = "--write" in argv
    self_test = "--self-test" in argv
    image = load_image()
    status = 0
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
    kinds = {}
    for r in results:
        key = r["status"].split(" ", 1)[0] if not r["status"].startswith("panic") else r["status"]
        kinds[key] = kinds.get(key, 0) + 1
    print("outcomes:", ", ".join("%s %d" % kv for kv in sorted(kinds.items())))
    if self_test:
        base_rows = [row_of(v, r) for v, r in zip(vs, results)]
        for label, patch in mutation_patches(image):
            mutant = Emu(image, patches=patch)
            changed = 0
            for v, b in zip(vs, base_rows):
                try:
                    got = row_of(v, mutant.run(v))
                except Halt as exc:
                    got = ["halt " + str(exc)]
                if got != b:
                    changed += 1
            print("mutation %-14s changes %d of %d vectors%s" % (label, changed, len(vs),
                                                                  "" if changed else "  NOT DETECTED"))
            if not changed:
                status = 1
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
