#!/usr/bin/env python3
"""RE-007: emulate the #115 perp price-band gate 0x4488e00 on recorded vectors.

The pinned binary is read as data only (SHA-256 checked by tools/x86_115.load_image)
and interpreted by the shared offline interpreter tools/x86_115.py. Every callee on
the measured paths runs live from #115 bytes: the timed-price lookup 0x38bb170 and its
chrono helpers (0x15ed960, 0x162a9a0, 0x16290d0), the ring-buffer search
0x4551d60 and the margin-table resolver 0x3c43150 with its search 0x4556c50. Only the
panic entry points are hooked, and they stop the run with their label.

    python3 emulate.py            # rebuild vectors.tsv and compare with the committed copy
    python3 emulate.py --write    # rewrite vectors.tsv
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
    RDI, RSI, RDX, RCX, R8, R9,
)

GATE = 0x4488E00
LIVE = frozenset({
    GATE, 0x38BB170, 0x4551D60, 0x3C43150, 0x4556C50,
    0x15ED960, 0x162A9A0, 0x16290D0,
})
PANICS = {
    0x1680C10: "unwrap_none",
    0x1680C30: "unwrap_err",
    0x1680CBF: "bounds",
    0x1680E60: "unreachable",
    0x5C87D50: "panic_fmt",
    0x1681DA0: "overflow",
    0x1681E40: "overflow2",
}
BUILTIN_TIERS_BSS = 0x64FB8F0
BUILTIN_LOCK_BSS = 0x64FD8F0
I64_MIN = 1 << 63
CUSTOM_TABLE = 60
DAY0 = 0xF6401A  # chrono packed 1970-01-01, as in src/exchange/tests/trading.rs

# Field offsets in the clearinghouse record passed in rdi.
META_PTR, META_LEN = 0x8, 0x10
DEX_INDEX = 0x50
ORACLE_PTR, ORACLE_LEN = 0x150, 0x158
WIDTH_MAPS = {"normal": 0x318, "primary": 0x338, "secondary": 0x358}
MAIN_TAG = 0x378


class GateMachine(Machine):
    """The shared interpreter stops on 32-bit cvtsi2sd; 0x4489276 converts the tier byte with it.

    Only that encoding is added here, with the x86 rule: the low 32 bits of the source are a signed
    integer, exactly representable as a double. Everything else defers to tools/x86_115.py.
    """

    def step_vector(self, row, op):
        if op == "cvtsi2sd" and not self.encoding_rex(row) & 8:
            value = self.get(row.b, 4)
            value = value - (1 << 32) if value & 0x80000000 else value
            self.set_low(row.a[1], struct.unpack("<Q", struct.pack("<d", float(value)))[0])
            return
        super().step_vector(row, op)


def fbits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class Emu:
    def __init__(self, image, patches=None):
        self.m = GateMachine(image, patches=patches)
        self.m.real = LIVE
        got = image.relative()
        self.got = {slot: target for slot, target in got.items() if target in LIVE or target in PANICS}
        for va, label in PANICS.items():
            def hook(_m, label=label):
                raise Panicked(label)
            self.m.slots[va] = hook
            self.m.calls[va] = hook

    def reset(self):
        self.m.memory.reset()
        self.m.memory.statics.clear()
        self.m.memory.statics.update(self.got)
        self.m.memory.statics[BUILTIN_LOCK_BSS] = 0
        self.next = HEAP_BASE + 0x1000

    def alloc(self, size):
        out = (self.next + 15) & ~15
        self.next = out + max(size, 16)
        self.m.memory.put_bytes(out, bytes(max(size, 16)))
        return out

    def put(self, addr, fmt, *values):
        self.m.memory.put_bytes(addr, struct.pack(fmt, *values))

    def width_map(self, base, form, entries):
        """L1Map<u64, f64>: ring buffer (cap, ptr, head, len) of 16-byte rows or tag i64::MIN + B-tree."""
        keys = sorted(entries)
        if form == "deque":
            cap = max(len(keys) + 2, 4)
            head = 1 if keys else 0
            buf = self.alloc(cap * 16)
            for i, key in enumerate(keys):
                self.put(buf + ((head + i) % cap) * 16, "<QQ", key, fbits(entries[key]))
            self.put(base, "<QQQQ", cap, buf, head, len(keys))
            return
        # B-tree: leaf = parent +0, keys +0x8, vals +0x60, len u16 +0xba; internal edges +0xc0.
        if len(keys) <= 11:
            leaf = self.alloc(0xC0)
            for i, key in enumerate(keys):
                self.put(leaf + 8 + 8 * i, "<Q", key)
                self.put(leaf + 0x60 + 8 * i, "<Q", fbits(entries[key]))
            self.put(leaf + 0xBA, "<H", len(keys))
            self.put(base, "<QQQQ", I64_MIN, leaf, 0, len(keys))
            return
        raise ValueError("only single-leaf trees are built")

    def width_tree_two_levels(self, base, left, sep, right):
        """Root with one separator and two leaf children (height 1)."""
        leaves = []
        for part in (left, right):
            leaf = self.alloc(0xC0)
            for i, key in enumerate(sorted(part)):
                self.put(leaf + 8 + 8 * i, "<Q", key)
                self.put(leaf + 0x60 + 8 * i, "<Q", fbits(part[key]))
            self.put(leaf + 0xBA, "<H", len(part))
            leaves.append(leaf)
        root = self.alloc(0xD0)
        (key, value), = sep.items()
        self.put(root + 8, "<Q", key)
        self.put(root + 0x60, "<Q", fbits(value))
        self.put(root + 0xBA, "<H", 1)
        self.put(root + 0xC0, "<QQ", leaves[0], leaves[1])
        self.put(base, "<QQQQ", I64_MIN, root, 1, len(left) + len(right) + 1)

    def margin_tables(self, house, table_id, tiers):
        """Store fields read by 0x3c43150 at rsi+0x30 (ring of 72-byte rows) and +0x58."""
        for tid in range(1, 50):
            buf = self.alloc(4 * 40)
            self.put(buf, "<QQQQB7x", 0, 0, 0, 0, tid)
            slot = BUILTIN_TIERS_BSS + tid * 32
            for k, v in enumerate((4, buf, 0, 1)):
                self.m.memory.statics[slot + 8 * k] = v
        rows = self.alloc(4 * 72)
        tcap = max(len(tiers), 4)
        tbuf = self.alloc(tcap * 40)
        for j, (lb, ded, lev) in enumerate(tiers):
            self.put(tbuf + j * 40, "<QQQQB7x", lb, 0, 0, ded, lev)
        self.put(rows, "<I4xQQQQQQQQ", CUSTOM_TABLE, 0, 8, 0, tcap, tbuf, 0, len(tiers), 0)
        self.put(house + 0x30, "<QQQQ", 4, rows, 0, 1)
        self.put(house + 0x58, "<Q", 777)

    def run(self, v):
        self.reset()
        house = self.alloc(0x380)
        meta = self.alloc(max(v["meta_len"], 1) * 0x20)
        for i in range(v["meta_len"]):
            self.put(meta + i * 0x20 + 0x18, "<IB", v["table"], v["flag"])
        self.put(house + META_PTR, "<QQ", meta, v["meta_len"])
        self.put(house + DEX_INDEX, "<Q", v["house_dex"])
        rows = self.alloc(max(v["oracle_len"], 1) * 0x60)
        for i in range(v["oracle_len"]):
            r = rows + i * 0x60
            self.put(r, "<Q", v["mark"])
            self.put(r + 0x20, "<Q", v["oracle"])
            self.put(r + 0x40, "<Q", v["timed_px"])
            self.put(r + 0x50, "<III", *v["stamp"])
        self.put(house + 0x148, "<QQQ", max(v["oracle_len"], 1), rows, v["oracle_len"])
        asset = v["dex"] * 10000 + v["local"]
        for name, base in WIDTH_MAPS.items():
            hit = v[name]
            if v["form"] in ("tree2", "tree2sep"):
                left = {asset - 1: 9.0}
                if v["form"] == "tree2":
                    if hit is not None:
                        left[asset] = hit
                    sep, right = {asset + 1: 9.0}, {asset + 2: 9.0}
                else:
                    sep = {asset: hit} if hit is not None else {asset + 1: 9.0}
                    right = {asset + 2: 9.0}
                self.width_tree_two_levels(house + base, left, sep, right)
                continue
            entries = {} if hit is None else {asset: hit}
            if v["crowd"]:
                entries.update({asset + 1: 9.0, asset + 2: 9.0})
            self.width_map(house + base, v["form"], entries)
        self.margin_tables(house, CUSTOM_TABLE, v["tiers"])
        self.put(house + MAIN_TAG, "<Q", I64_MIN if v["main"] else 0)
        now = self.alloc(12)
        self.put(now, "<III", *v["now"])
        try:
            out = self.m.run(GATE, {RDI: house, RSI: 0, RDX: asset, RCX: v["side"], R8: v["price"], R9: now})
        except Panicked as error:
            return "panic:%s" % error
        return "allow" if out & 0xFF == 1 else "deny" if out & 0xFF == 0 else "bad:%#x" % out


COLUMNS = ("id main dex house_dex local meta_len oracle_len side price mark oracle timed_px stamp now "
           "flag normal primary secondary form crowd table tiers result").split()


def base(**kw):
    v = dict(main=True, dex=0, house_dex=None, local=0, meta_len=2, oracle_len=2, side=0, price=100,
             mark=100, oracle=100, timed_px=0, stamp=(DAY0, 0, 0), now=(DAY0, 100, 0), flag=0,
             normal=None, primary=None, secondary=None, form="deque", crowd=False,
             table=CUSTOM_TABLE, tiers=[(0, 0, 10)])
    v.update(kw)
    if v["house_dex"] is None:
        v["house_dex"] = v["dex"]
    return v


def vectors(emu):
    out = []

    def add(name, **kw):
        v = base(**kw)
        v["id"] = name
        out.append(v)

    # Main, not flagged: mark reference with the normal width, else the first-tier width.
    for side in (0, 1):
        for price in (75, 76, 100, 124, 125, 126, 1, 0, 10 ** 6):
            add("main-normal-s%d-p%d" % (side, price), side=side, price=price, normal=0.25, oracle=7)
    for lev in (0, 1, 5, 6, 10, 40, 255):
        edge = 100 + 100 // (lev if lev >= 6 else 5)
        for price in sorted({edge - 1, edge + 1, 120, 121}):
            add("main-tier-l%d-p%d" % (lev, price), tiers=[(0, 0, lev), (10 ** 9, 0, 1)], price=price)
    add("main-tier-empty-p120", tiers=[], price=120)
    add("main-tier-empty-p121", tiers=[], price=121)
    add("main-builtin-20-p105", table=20, price=105)
    add("main-builtin-20-p106", table=20, price=106)
    add("main-builtin-3-p120", table=3, price=120)
    add("main-builtin-3-p121", table=3, price=121)
    for form in ("deque", "btree"):
        for crowd in (False, True):
            add("main-%s-c%d-hit" % (form, crowd), form=form, crowd=crowd, normal=0.01, price=102)
            add("main-%s-c%d-miss" % (form, crowd), form=form, crowd=crowd, price=102)
    for form in ("tree2", "tree2sep"):
        add("main-%s-hit" % form, form=form, local=1, normal=0.01, price=102)
        add("main-%s-miss" % form, form=form, local=1, price=102)
    add("main-normal-local1", local=1, normal=0.05, price=105)
    add("main-normal-local1-out", local=1, normal=0.05, price=106)
    # Timed prices: 60 s on Main. Stamp 1500 s + 500 ns, deadline 1560 s + 500 ns.
    stamp = (DAY0, 1500, 500)
    for now, tag in (((DAY0, 1560, 499), "before"), ((DAY0, 1560, 500), "equal"),
                     ((DAY0, 1560, 501), "after"), ((DAY0, 1499, 0), "earlier"),
                     ((DAY0 + 0x10, 0, 0), "nextday")):
        for side in (0, 1):
            add("main-timed-%s-s%d" % (tag, side), timed_px=35000, stamp=stamp, now=now, side=side,
                price=50000, mark=50000, oracle=1, normal=0.1)
    add("main-timed-zero-px", timed_px=0, stamp=stamp, now=(DAY0, 1501, 0), price=50000, mark=50000, normal=0.1)
    # Deadline across midnight: 86399 s + 0.9 s on day 1 -> day 2, 59 s + 0.9 s.
    late = (DAY0, 86399, 900_000_000)
    for now, tag in (((DAY0 + 0x10, 59, 900_000_000), "equal"), ((DAY0 + 0x10, 59, 900_000_001), "after"),
                     ((DAY0 + 0x10, 58, 0), "before")):
        add("main-timed-midnight-%s" % tag, timed_px=35000, stamp=late, now=now, price=50000,
            mark=50000, normal=0.1)
    # Leap-second stamp (nanos >= 1e9 at second 59 of the minute).
    leap = (DAY0, 86399, 1_500_000_000)
    for now, tag in (((DAY0 + 0x10, 59, 500_000_000), "equal"), ((DAY0 + 0x10, 59, 500_000_001), "after"),
                     ((DAY0 + 0x10, 60, 0), "later")):
        add("main-timed-leap-%s" % tag, timed_px=35000, stamp=leap, now=now, price=50000,
            mark=50000, normal=0.1)
    # Main, flagged: first check against oracle (or timed) with primary, then mark with secondary.
    for primary in (None, 0.1):
        for secondary in (None, 0.3):
            for price in (100, 109, 111, 149, 151, 159, 161, 240, 260):
                for side in (0, 1):
                    add("dual-p%s-s%s-%d-s%d" % (primary, secondary, price, side), flag=1, primary=primary,
                        secondary=secondary, price=price, oracle=100, mark=80, side=side, normal=9.0)
    add("dual-timed-fresh", flag=1, timed_px=200, stamp=stamp, now=(DAY0, 1559, 0), price=250, oracle=100, mark=100)
    add("dual-timed-stale", flag=1, timed_px=200, stamp=stamp, now=(DAY0, 1561, 0), price=250, oracle=100, mark=100)
    add("dual-tree-hit", flag=1, form="btree", primary=0.01, secondary=0.01, price=101, crowd=True)
    add("dual-tree2-hit", flag=1, form="tree2", local=1, primary=0.01, secondary=0.0, price=101)
    add("dual-tree2sep-hit", flag=1, form="tree2sep", local=1, primary=0.01, secondary=0.0, price=101)
    # HIP-3 DEX: oracle reference, 1800 s timed window, the flag is ignored.
    for flag in (0, 1):
        for price, side in ((120, 0), (121, 0), (79, 1), (80, 1), (125, 1)):
            add("hip3-f%d-%d-s%d" % (flag, price, side), main=False, dex=1, flag=flag, price=price, side=side,
                oracle=100, mark=10 ** 6, primary=0.0, secondary=0.0)
        add("hip3-f%d-normal" % flag, main=False, dex=1, flag=flag, normal=0.5, price=150, oracle=100, mark=1)
    for now, tag in (((DAY0, 3300, 500), "equal"), ((DAY0, 3300, 501), "after"), ((DAY0, 1561, 0), "past60")):
        add("hip3-timed-%s" % tag, main=False, dex=1, timed_px=35000, stamp=stamp, now=now, price=50000,
            oracle=50000, mark=50000, normal=0.1)
    # IEEE edges: zero references, NaN and negative widths, large u64 values.
    for side in (0, 1):
        add("zero-mark-s%d" % side, side=side, mark=0, normal=0.5)
        add("zero-both-s%d" % side, side=side, mark=0, price=0, normal=0.5)
        add("nan-width-s%d" % side, side=side, normal=float("nan"))
        add("neg-width-s%d" % side, side=side, normal=-0.5, price=40)
        add("inf-width-s%d" % side, side=side, normal=float("inf"), price=(1 << 64) - 1)
        add("big-mark-s%d" % side, side=side, mark=(1 << 63) + 2048, price=(1 << 63), normal=0.0)
        add("big-price-s%d" % side, side=side, mark=(1 << 53) + 1, price=(1 << 53), normal=0.0)
        add("hip3-zero-oracle-s%d" % side, main=False, dex=1, side=side, oracle=0, normal=0.5)
    # Panics (no Rust counterpart: #115 indexes state that the model looks up).
    add("panic-meta-oob", local=2, oracle_len=3)
    add("panic-dex-mismatch", house_dex=1)
    add("panic-oracle-oob", oracle_len=0, normal=0.1)
    add("panic-oracle-oob-tier", oracle_len=0)
    assert len({v["id"] for v in out}) == len(out), "duplicate vector id"
    for v in out:
        v["result"] = emu.run(v)
    return out


def fmt(v, key):
    x = v[key]
    if key in ("normal", "primary", "secondary"):
        return "-" if x is None else "%016x" % fbits(x)
    if key in ("stamp", "now"):
        return ",".join(str(w) for w in x)
    if key == "tiers":
        return ";".join("%d,%d,%d" % t for t in x) or "-"
    if isinstance(x, bool):
        return str(int(x))
    return str(x)


def table(rows):
    lines = ["\t".join(COLUMNS)]
    lines += ["\t".join(fmt(v, k) for k in COLUMNS) for v in rows]
    return "\n".join(lines) + "\n"


def mutation_patches(image):
    """Return {name: {va: byte}} built from the decoded instruction bytes."""
    def byte(va):
        return image.blob[image.offset(va)]
    p = {}
    # 0x4488e69: 0f 81 rel32 (jno) -> 0f 80 (jo).
    assert byte(0x4488E69) == 0x0F and byte(0x4488E6A) == 0x81
    p["main_tag_jno_to_jo"] = {0x4488E6A: 0x80}
    # 0x4488eb1: 0f 84 rel32 (je) -> 0f 85 (jne): flagged vs. not flagged.
    assert byte(0x4488EB1) == 0x0F and byte(0x4488EB2) == 0x84
    p["flag_je_to_jne"] = {0x4488EB2: 0x85}
    # 0x44891b6: cmp al, 6 (3c 06) -> cmp al, 7: first-tier leverage threshold (ring-buffer tiers).
    assert byte(0x44891B6) == 0x3C and byte(0x44891B7) == 0x06
    p["tier_cmp_6_to_7"] = {0x44891B7: 0x07}
    # 0x448948f: je (74 08) -> jne: the side negation of the single check.
    assert byte(0x448948F) == 0x74
    p["side_je_to_jne"] = {0x448948F: 0x75}
    # 0x4489570: jb (0f 82) -> jae (0f 83): the secondary mark check.
    assert byte(0x4489570) == 0x0F and byte(0x4489571) == 0x82
    p["secondary_jb_to_jae"] = {0x4489571: 0x83}
    # 0x44891ce: test r12, r12 / jne (0f 85) -> je (0f 84): timed price vs. oracle.
    assert byte(0x44891CE) == 0x0F and byte(0x44891CF) == 0x85
    p["timed_jne_to_je"] = {0x44891CF: 0x84}
    # 0x4489408: test r12,r12; jne short (75) -> je (74): timed price vs. mark.
    assert byte(0x448940B) == 0x75
    p["mark_timed_jne_to_je"] = {0x448940B: 0x74}
    # 0x38bb2c8: setle dl (0f 9e) -> setge (0f 9d): deadline date comparison when the dates differ.
    assert byte(0x38BB2C8) == 0x0F and byte(0x38BB2C9) == 0x9E
    p["deadline_date_setle_to_setge"] = {0x38BB2C9: 0x9D}
    # 0x38bb305: ja (77) -> jae (73): the nanosecond equality at the deadline.
    assert byte(0x38BB305) == 0x77
    p["deadline_nanos_ja_to_jae"] = {0x38BB305: 0x73}
    # 0x4489354: cmp byte [rsp+0x10], 0 -> 1: the side of the dual first check.
    assert image.blob[image.offset(0x4489354):image.offset(0x4489354) + 5].hex() == "807c241000"
    p["dual_side_cmp_0_to_1"] = {0x4489358: 0x01}
    # movsd loads of the f64 constants: retarget the rip-relative displacement to another constant.
    def retarget(va, old, new):
        assert image.blob[image.offset(va):image.offset(va) + 4].hex() == "f20f1005"
        disp = int.from_bytes(image.blob[image.offset(va) + 4:image.offset(va) + 8], "little", signed=True)
        assert va + 8 + disp == old
        raw = (disp + new - old).to_bytes(4, "little", signed=True)
        return {va + 4 + i: raw[i] for i in range(4)}
    # 0x38bb1b9 loads the Main timed-price TTL 60.0 (0x459718); point it at 1800.0 (0x4592f8).
    p["ttl_main_60_to_1800"] = retarget(0x38BB1B9, 0x459718, 0x4592F8)
    # 0x4489227 loads the default primary width 0.5 (0x459490); point it at 0.2 (0x4592d8).
    p["primary_default_0p5_to_0p2"] = retarget(0x4489227, 0x459490, 0x4592D8)
    # 0x44894c7 loads the default secondary width 2.0 (0x458eb0); point it at 0.5 (0x459490).
    p["secondary_default_2_to_0p5"] = retarget(0x44894C7, 0x458EB0, 0x459490)
    return p


def main(argv):
    image = load_image()
    rows = vectors(Emu(image))
    text = table(rows)
    path = HERE / "vectors.tsv"
    if "--write" in argv:
        path.write_text(text)
    elif path.read_text() != text:
        print("vectors.tsv differs from the emulation")
        return 1
    counts = {}
    for v in rows:
        key = v["result"].split(":")[0]
        counts[key] = counts.get(key, 0) + 1
    print("vectors %d %s" % (len(rows), " ".join("%s=%d" % kv for kv in sorted(counts.items()))))
    seen = Emu_seen(image, rows)
    print("live FDEs entered: %s" % " ".join("%#x" % va for va in sorted(LIVE) if va in seen))
    print("live FDEs not entered: %s" % (" ".join("%#x" % va for va in sorted(LIVE) if va not in seen) or "none"))
    print("instructions executed (distinct addresses): %d" % len(seen))
    if "--self-test" in argv:
        failed = 0
        for name, patch in mutation_patches(image).items():
            emu = Emu(image, patches=patch)
            changed = 0
            for v in rows:
                try:
                    got = emu.run(v)
                except Halt as error:
                    got = "halt:%s" % error
                changed += got != v["result"]
            print("mutation %-30s changed %d" % (name, changed))
            failed += changed == 0
        if failed:
            print("FAIL: %d mutations changed nothing" % failed)
            return 1
    return 0


def Emu_seen(image, rows):
    emu = Emu(image)
    for v in rows:
        emu.run(v)
    return emu.m.seen


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
