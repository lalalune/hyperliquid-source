#!/usr/bin/env python3
"""Run the node #115 new-DEX registration chain offline: creation 0x4469de0,
asset step 0x38b3f90 and commit 0x38b4550, composed as 0x2c46270 composes them.

0x2c46270 calls the constructor through GOT 0x64e7c28 with RSI -> {exchange
+0x3ac0, exchange +0x7c0} (0x2c46bb4..0x2c46d22), passes the returned
(selector, box, registry) words to 0x38b3f90 through GOT 0x64e7c38 with RDX ->
exchange +0x60 (12 bytes), RCX -> a copy of the 0x38-byte asset argument, R8D
0 and R9 -> {exchange +0x42ae, exchange +0xb9a} (0x2c46d65..0x2c46dc7), and
passes the three words it returns to 0x38b4550 through GOT 0x64e7c48
(0x2c46ddd..0x2c46e1a). This run makes the same three calls in the same
order on one machine. Every call into .text runs from the pinned binary's
bytes; only the jemalloc entry points and libc memcpy/memmove/memset/bcmp are
Python stubs. The binary is never executed.

The round-5 harness (RE-007-i3920-dex-creation-success) supplies the
registry, the exchange block and the packet-local %fs handling. This run adds
the four %fs instructions of 0x38cca40 (the asset step's 0x120-byte entry
constructor) to the same prefix swap, and makes the two registry vectors real
allocations (capacity = length + spare) so the commit's growth path runs.

    python3 -B research/work-items/RE-007-i3920-dex-registration-commit/verify.py --check
    python3 -B research/work-items/RE-007-i3920-dex-registration-commit/verify.py --write
    python3 -B research/work-items/RE-007-i3920-dex-registration-commit/verify.py --self-test
"""
from __future__ import annotations

import argparse
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / "research/work-items" / rel / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


S = _load("creation_success_115", "RE-007-i3920-dex-creation-success")
V = S.V
IMG = S.IMG
ORACLE = HERE / "oracle.tsv"
FDES = {
    "asset_step": (0x38B3F90, 0x38B4546),
    "commit": (0x38B4550, 0x38B46FD),
    "admission": (0x447D760, 0x447DB37),
    "apply": (0x446BF60, 0x446C1FA),
    "metadata": (0x3C42130, 0x3C4265D),
    "entry_push": (0x3F10940, 0x3F109B2),
    "entry": (0x38CCA40, 0x38CCC1D),
}
GOT = {0x64E7C28: V.CTOR[0], 0x64E7C38: FDES["asset_step"][0], 0x64E7C48: FDES["commit"][0]}
ENTRY_FS = (0x38CCABE, 0x38CCB63, 0x38CCB69, 0x38CCBE2)
H = X.HEAP_BASE
ROUTE, OUT2, ROUTE2, OUT3, TIME, SPEC, FLAGS = (H + 0x60000 + 0x100 * i for i in range(7))
COIN, PX, MAIN_NAMES, MAIN_ASSETS = H + 0x61000, H + 0x61100, H + 0x61200, H + 0x61400
CH_STORE = H + 0x2C0000
STATE, ROW = S.STATE_SIZE, S.ROW
STAMP = bytes.fromhex("e91a1f00100e0000a0860100")  # 12 arbitrary bytes at exchange +0x60


class Chain(S.Run):
    def __init__(self, patches=None):
        fs = {}
        for va in ENTRY_FS:
            if IMG.blob[IMG.offset(va)] != 0x64:
                raise SystemExit("%#x is not an %%fs-prefixed instruction" % va)
            fs[va] = 0x2E
        fs.update(patches or {})
        super().__init__(fs)
        self.vm.step_limit = 8_000_000
        self.reallocs = []
        grow = self.grow

        def tracked_grow(vm):
            self.reallocs.append(vm.regs[X.RDI])
            grow(vm)
        self.vm.slots[V.REALLOC] = self.vm.calls[V.REALLOC] = tracked_grow

    # -- fixture -------------------------------------------------------------
    def build(self, case, fresh=True):
        super().build(case, fresh)
        m = self.mem
        n, spare = case["perp_count"], case["spare"]
        cap = n + spare
        # Rows: V.build wrote n rows at V.ROWS; make the vector a real allocation.
        self.q(V.ROWS_VEC, cap)
        self.live[V.ROWS] = ROW * cap
        # Clearinghouse states: n patterned 0x200-byte states (never read by the chain).
        for i in range(n):
            m.put_bytes(CH_STORE + STATE * i, bytes([0x30 + (i & 0x3F)]) * STATE)
        self.q(V.CH_VEC, cap), self.q(V.CH_VEC + 8, CH_STORE), self.q(V.CH_VEC + 16, n)
        self.live[CH_STORE] = STATE * cap
        # Main row (+0x00 vector of 0x20-byte asset records) for the ss lookup.
        names = case["main_assets"]
        cursor = MAIN_NAMES
        m.put_bytes(MAIN_ASSETS, bytes(0x20 * len(names)))
        for i, nm in enumerate(names):
            m.put_bytes(cursor, nm)
            self.q(MAIN_ASSETS + 0x20 * i + 0x08, cursor), self.q(MAIN_ASSETS + 0x20 * i + 0x10, len(nm))
            cursor += 0x20
        self.q(V.ROWS + 0x00, len(names)), self.q(V.ROWS + 0x08, MAIN_ASSETS if names else 8)
        self.q(V.ROWS + 0x10, len(names))
        # Exchange words 0x2c46270 forwards: +0x60 stamp, +0x42ae and +0xb9a flags.
        m.put_bytes(TIME, STAMP)
        m.write(FLAGS, 1, case["flag_42ae"]), m.write(FLAGS + 1, 1, case["b9a_asset"])
        # The 0x38-byte asset argument: coin String, oracle-price String, u32 +0x30, u8 +0x34, u8 +0x35.
        coin, px = case["coin"], case["px"]
        m.put_bytes(SPEC, bytes(0x38))
        for at, text, field in ((COIN, coin, 0), (PX, px, 0x18)):
            m.put_bytes(at, text)
            self.q(SPEC + field, len(text)), self.q(SPEC + field + 8, at if text else 1), self.q(SPEC + field + 16, len(text))
            if text:
                self.live[at] = len(text)
        m.write(SPEC + 0x30, 4, case["mt"]), m.write(SPEC + 0x34, 1, case["iso"]), m.write(SPEC + 0x35, 1, case["szd"])

    def registry(self, case):
        """Logical registry contents: rows and states through the live vector headers, plus every other region."""
        m = self.mem
        out = {}
        for key, vec, size in (("rows", V.ROWS_VEC, ROW), ("states", V.CH_VEC, STATE)):
            cap, ptr, n = (m.read(vec + 8 * i, 8) for i in range(3))
            out[key] = [m.bytes_at(ptr + size * i, size) for i in range(n)]
            out[key + "_cap"] = cap
        n = len(case["main_assets"])
        out["main_assets"] = m.bytes_at(MAIN_ASSETS, 0x20 * n) + m.bytes_at(MAIN_NAMES, 0x20 * n) if n else b""
        out["other"] = b"".join(m.bytes_at(at, n) for at, n in S.Run.registry_regions(self, case)[3:] if n)
        return out

    # -- one chain -----------------------------------------------------------
    def chain(self, case, between=None):
        self.build(case)
        m = self.mem
        live0 = dict(self.live)
        before = self.registry(case)
        self.vm.run(V.CTOR[0], {X.RDI: V.OUT, X.RSI: V.ARGS, X.RDX: V.CREATE})
        status = m.read(V.OUT, 2)
        if status != 0x1A2:
            raise X.Halt("constructor status %#x" % status)
        route = [m.read(V.OUT + 8 * i, 8) for i in (1, 2, 3)]
        box = route[1]
        if route[0] != 0 or route[2] != V.ARGS:
            raise X.Halt("route %r" % route)
        for i, w in enumerate(route):
            self.q(ROUTE + 8 * i, w)
        self.vm.seen.clear()
        self.vm.run(FDES["asset_step"][0], {X.RDI: OUT2, X.RSI: ROUTE, X.RDX: TIME, X.RCX: SPEC, X.R8: 0, X.R9: FLAGS})
        stage = "apply" if FDES["apply"][0] in self.vm.seen else "check"
        res = dict(asset=("%#x" % m.read(OUT2, 2)), stage=stage)
        mid = self.registry(case)
        if mid != before:
            raise X.Halt("the asset step changed the registry")
        consumed = {COIN, PX, V.NAME, V.FULL}
        if m.read(OUT2, 2) != 0x1A2:
            res["detail"] = self.detail(OUT2)
            if box in self.live:
                raise X.Halt("rejected asset step kept the box")
            # The rejection record (0x70 bytes at OUT2) is returned to the caller with what it owns.
            owned = {p for p in (m.read(OUT2 + o, 8) for o in range(8, 0x70, 8)) if p in self.live}
            if owned:
                res["detail"] += " owns=" + ",".join("%d" % self.live[p] for p in sorted(owned))
            self.leak_check(live0, consumed | owned)
            res.update(commit="-", pdi="-", registry="same" if self.registry(case) == before else "CHANGED",
                       grown="-", entry="-", record="-", lanes="-", tracked="-", ss="-", freed="-")
            return res
        route2 = [m.read(OUT2 + 8 * i, 8) for i in (1, 2, 3)]
        if route2 != route:
            raise X.Halt("asset step returned %r" % route2)
        row, state = box + STATE, box
        res.update(self.box_view(row, state))
        box_row, box_state = m.bytes_at(row, ROW), m.bytes_at(state, STATE)
        for i, w in enumerate(route2):
            self.q(ROUTE2 + 8 * i, w)
        if between:
            between(self)
            before = self.registry(case)
        self.freed, self.reallocs = [], []
        self.vm.run(FDES["commit"][0], {X.RDI: OUT3, X.RSI: ROUTE2})
        cstat = m.read(OUT3, 2)
        res["commit"] = "%#x" % cstat
        res["pdi"] = str(m.read(OUT3 + 8, 8)) if cstat == 0x1A2 else "-"
        after = self.registry(case)
        grown = []
        for key, vec in (("rows", V.ROWS_VEC), ("states", V.CH_VEC)):
            if after[key + "_cap"] != before[key + "_cap"]:
                grown.append("%s:%d->%d" % (key, before[key + "_cap"], after[key + "_cap"]))
        res["grown"] = ",".join(grown) or "-"
        if after == before:
            res["registry"] = "same"
        elif (after["rows"] == before["rows"] + [box_row] and after["states"] == before["states"] + [box_state]
              and after["other"] == before["other"] and after["main_assets"] == before["main_assets"]):
            res["registry"] = "append"
        else:
            res["registry"] = "CHANGED"
        names = {box: "box", V.ROWS: "rows-buffer", CH_STORE: "states-buffer"}
        res["freed"] = ",".join(names.get(p, "%#x" % p) for p in self.freed) or "-"
        res["reallocs"] = ",".join(names.get(p, "%#x" % p) for p in self.reallocs) or "-"
        if cstat != 0x1A2:
            self.leak_check(live0, consumed)
        return res

    def leak_check(self, live0, consumed):
        """After a rejection every allocation of the chain is freed, except the .data-owned Once table."""
        static = {p for p, _ in self.static_owned()}
        left = set(self.live) - set(live0) - static - consumed
        gone = (set(live0) - set(self.live)) - consumed
        stale = set(self.live) & consumed & set(live0)
        if left or stale:
            raise X.Halt("leak after rejection: %s" % sorted(hex(p) for p in left | stale))
        if gone - {V.ROWS, CH_STORE}:
            raise X.Halt("freed fixture %s" % sorted(hex(p) for p in gone))

    def detail(self, out):
        m = self.mem
        status = m.read(out, 2)
        if status == 0xF0:
            return "msg=" + m.bytes_at(m.read(out + 0x10, 8), m.read(out + 0x18, 8)).decode()
        w8 = m.read(out + 8, 8)
        return "w8=" + ("SPEC" if w8 == SPEC else "%x" % w8)

    def box_view(self, row, state):
        m = self.mem
        out = {}
        cap, ptr, n = (m.read(state + 8 * i, 8) for i in range(3))
        out["entry"] = ";".join("%x,%x,%x" % tuple(m.read(ptr + 0x120 * i + o, 8) for o in (0x108, 0x110, 0x118))
                                for i in range(n)) or "-"
        cap, ptr, n = (m.read(row + 8 * i, 8) for i in range(3))
        recs = []
        for i in range(n):
            e = ptr + 0x20 * i
            name = m.bytes_at(m.read(e + 8, 8), m.read(e + 0x10, 8))
            if m.read(e, 8) != len(name):
                raise X.Halt("record name capacity")
            recs.append("%s/%d/%d/%d" % (name.decode(), m.read(e + 0x18, 4), m.read(e + 0x1C, 1), m.read(e + 0x1D, 1)))
        out["record"] = ";".join(recs) or "-"
        cap, ptr, n = (m.read(row + 0x148 + 8 * i, 8) for i in range(3))
        lanes = []
        for i in range(n):
            e = ptr + 0x60 * i
            lanes.append("|".join("%x,%x,%s" % (m.read(e + 0x20 * j, 8), m.read(e + 0x20 * j + 8, 8),
                                                m.bytes_at(e + 0x20 * j + 0x10, 12).hex()) for j in range(3)))
        out["lanes"] = ";".join(lanes) or "-"
        root, height, length = (m.read(row + 0x4C8 + 8 * i, 8) for i in range(3))
        if root and height == 0:
            # BTreeSet<u64> leaf: keys at +0x08, u16 length at +0x62 (0x446bff5 / 0x446bfd1).
            out["tracked"] = ",".join("%x" % m.read(root + 0x08 + 8 * k, 8) for k in range(m.read(root + 0x62, 2)))
        else:
            out["tracked"] = "root=%x h=%d n=%d" % (root, height, length)
        out["tracked"] += "/n=%d" % length
        if m.read(row + 0x408, 8) == 0x8000000000000001:
            out["ss"] = "absent"
        else:
            out["ss"] = self.ss_view(row)
        return out

    def ss_view(self, row):
        """row +0x428: (cap, ptr, head, len) ring of 16-byte (key, value) pairs; cap 1<<63 selects a tree (0x3cdfc0b)."""
        m = self.mem
        cap, ptr, head, n = (m.read(row + 0x428 + 8 * i, 8) for i in range(4))
        if cap == 1 << 63:
            return "tree"
        pairs = [(m.read(ptr + 16 * ((head + k) % cap), 8), m.read(ptr + 16 * ((head + k) % cap) + 8, 8))
                 for k in range(n)]
        return "map:" + (",".join("%x:%x" % kv for kv in pairs) or "-")


# -- vectors -----------------------------------------------------------------
def case(**kw):
    full = dict(spare=0, main_assets=[b"BTC", b"ETH"], flag_42ae=0, b9a_asset=0, coin=b"xyz:TEST", px=b"10.5",
                mt=1, iso=1, szd=2)
    asset = {k: kw.pop(k) for k in list(kw) if k in full}
    c = S.case(**kw)
    c.update(full)
    c.update(asset)
    # 0x2c46270 reads exchange +0xb9a once (0x2c46bdd) for creation +0x80 and the asset step's kind byte.
    c["b9a"] = c["b9a_asset"]
    return c


def vectors():
    out = []

    def add(tag, c):
        out.append((tag, c))

    add("base", case())
    add("base-spare", case(spare=1))
    for n in (1, 3, 40):
        for spare in (0, 2):
            add("pdi-%d-spare-%d" % (n, spare), case(rows=V.fillers(n), perp_count=n, spare=spare))
    add("oracle-updater", case(oracle=V.addr(0x0A)))
    add("ss-main-hit", case(flag_4d=1, coin=b"xyz:ETH"))
    add("ss-main-hit-first", case(flag_4d=1, coin=b"xyz:BTC"))
    add("ss-main-miss", case(flag_4d=1, coin=b"xyz:SOL"))
    add("ss-main-empty", case(flag_4d=1, coin=b"xyz:BTC", main_assets=[]))
    for coin in (b"xyz:A", b"xyz:ABCDEFGHI", b"xyz:ABCDEFGHIJ", b"xyz:", b"xyz:test", b"xyz:TE-ST", b"xyz:T1",
                 b"xyzTEST", b"abc:TEST", b"TEST", b"xy:TEST", b"XYZ:TEST", b"xyz::A", b"xyz:" + b"A" * 96,
                 b"xyz:" + b"A" * 97):
        add("coin-%s" % (coin.decode() if len(coin) < 20 else "len%d" % len(coin)), case(coin=coin))
    for szd in (0, 6, 7, 255):
        add("szd-%d" % szd, case(szd=szd))
    for mt in (0, 49, 50, 51, 0xFFFFFFFF):
        add("mt-%d" % mt, case(mt=mt))
    for iso, flag in ((0, 0), (0, 1), (1, 1), (2, 1)):
        add("iso-%d-flag-%d" % (iso, flag), case(iso=iso, flag_42ae=flag))
    for kind in (1, 2, 3):
        add("kind-%d" % kind, case(b9a_asset=kind))
    for px in (b"1", b"0.0001", b"0.00001", b"1.00005", b"1.00015", b"0", b"-1", b"abc", b"", b" 1",
               b"922337203685477", b"922337203685478", b"922337203685477.5806", b"922337203685477.5807", b"x" * 100, b"1" * 101):
        add("px-%s" % (px.decode() if len(px) <= 24 else "len%d" % len(px)), case(px=px))
    # Scaled to 6 - szDecimals digits, ties to even (0x3c426e4 passes mode 2).
    for szd, px in ((0, b"0.0000005"), (0, b"0.0000015"), (0, b"0.0000025"), (6, b"2.5"), (6, b"3.5")):
        add("round-%d-%s" % (szd, px.decode()), case(szd=szd, px=px))
    return out


COLUMNS = ("tag", "perp_count", "rows", "spare", "flag_4d", "oracle", "main_assets", "flag_42ae", "b9a", "coin", "px", "mt",
           "iso", "szd", "asset", "stage", "detail", "commit", "pdi", "registry", "grown", "reallocs", "freed", "entry",
           "record", "lanes", "tracked", "ss")


def row_of(tag, c, r):
    return [tag, str(c["perp_count"]), V.compress_rows(c["rows"]), str(c["spare"]), str(c["flag_4d"]), c["oracle"].hex() if c["oracle"] else "-",
            ",".join(n.decode() for n in c["main_assets"]) or "-", str(c["flag_42ae"]), str(c["b9a_asset"]),
            c["coin"].hex() or "-", c["px"].hex() or "-", str(c["mt"]), str(c["iso"]), str(c["szd"]),
            r["asset"], r["stage"], r.get("detail", "-"), r["commit"], r["pdi"], r["registry"], r["grown"],
            r.get("reallocs", "-"), r["freed"], r["entry"], r["record"], r["lanes"], r["tracked"], r["ss"]]


def oracle_rows(runner, only=None):
    rows = []
    for tag, c in vectors():
        if only and tag != only:
            continue
        try:
            r = runner.chain(c)
        except X.Halt as exc:
            raise SystemExit("%s: %s" % (tag, exc))
        rows.append(row_of(tag, c, r))
    return rows


def render(rows):
    return "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)


def check_extents():
    for name, (lo, hi) in FDES.items():
        if IMG.fde(lo) != (lo, hi):
            raise SystemExit("%s FDE %#x..%#x does not match %r" % (name, lo, hi, IMG.fde(lo)))
    rel = IMG.relative()
    for slot, target in GOT.items():
        if rel.get(slot) != target:
            raise SystemExit("GOT %#x does not hold %#x" % (slot, target))
    for va in ENTRY_FS:
        if not FDES["entry"][0] <= va < FDES["entry"][1]:
            raise SystemExit("%%fs site %#x outside 0x38cca40" % va)


def stale_controls(runner):
    """Commit input controls: change the row-vector length between the asset step and the commit."""
    out = []
    for label, delta in (("rows+1", 1), ("rows-1", -1)):
        c = case(spare=2)

        def between(r, delta=delta):
            n = r.mem.read(V.ROWS_VEC + 16, 8)
            r.q(V.ROWS_VEC + 16, n + delta)
        r = runner.chain(c, between)
        if r["commit"] != "0x194" or r["registry"] != "same" or r["freed"].split(",")[-1] != "box":
            raise SystemExit("stale control %s: %r" % (label, r))
        out.append("stale %s: commit 0x194, registry unchanged, %d frees ending with the box, no allocation left"
                   % (label, len(r["freed"].split(","))))
    # Selector 1 (existing pair): the commit returns the stored index and touches nothing.
    c = case()
    runner.build(c)
    before = runner.registry(c)
    for k in (0, 1, 7):
        runner.q(ROUTE2, 1), runner.q(ROUTE2 + 8, k), runner.q(ROUTE2 + 16, V.ARGS)
        runner.freed = []
        runner.vm.run(FDES["commit"][0], {X.RDI: OUT3, X.RSI: ROUTE2})
        got = (runner.mem.read(OUT3, 2), runner.mem.read(OUT3 + 8, 8))
        if got != (0x1A2, k) or runner.registry(c) != before or runner.freed:
            raise SystemExit("selector-1 commit %d gave %r" % (k, got))
    out.append("selector 1: commit returns 0x1a2 and the stored index (0, 1, 7), registry unchanged, nothing freed")
    return out


# (label, address, original byte, patched byte, case, compared columns)
MUTANTS = (
    ("commit stale check jne -> je at 0x38b45ba", 0x38B45BB, 0x85, 0x84, "base", "commit"),
    ("suffix bound 0xa -> 0xb at 0x447d920", 0x447D923, 0x0A, 0x0B, "coin-xyz:ABCDEFGHIJ", "asset"),
    ("szDecimals bound 6 -> 7 at 0x3c4224a", 0x3C4224E, 0x06, 0x07, "szd-7", "asset"),
    ("margin-table bound 0x32 -> 0x31 at 0x3c4226b", 0x3C4226E, 0x32, 0x31, "mt-49", "asset"),
    ("initial-lane stamp source 0x7bd538 -> 0x7bd539 at 0x446c15d", 0x446C160, None, None, "base", "lanes"),
)


def self_test(runner, rows):
    by_tag = {r[0]: r for r in rows}
    cases = dict(vectors())
    for label, va, old, new, tag, col in MUTANTS:
        if old is None:  # disp32 + 1
            disp = struct.unpack_from("<i", IMG.blob, IMG.offset(va))[0]
            patch = dict(zip(range(va, va + 4), struct.pack("<i", disp + 1)))
        else:
            if IMG.blob[IMG.offset(va)] != old:
                raise SystemExit("mutant %s: byte at %#x is not %#x" % (label, va, old))
            patch = {va: new}
        try:
            got = row_of(tag, cases[tag], Chain(patch).chain(cases[tag]))
            changed = got[COLUMNS.index(col)] != by_tag[tag][COLUMNS.index(col)]
            what = got[COLUMNS.index(col)]
        except (X.Halt, SystemExit) as exc:
            changed, what = True, "halt: %s" % exc
        if not changed:
            raise SystemExit("mutant %s did not change %s %s" % (label, tag, col))
        print("mutant %-60s changes %s %s -> %s" % (label, tag, col, what[:60]))
    bad = [list(r) for r in rows]
    bad[0][COLUMNS.index("entry")] = bad[0][COLUMNS.index("entry")].replace("4e20", "4e21")
    if render(bad) == render(rows):
        raise SystemExit("corrupted oracle row was not detected")
    print("oracle corruption control: detected")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args()
    check_extents()
    runner = Chain()
    rows = oracle_rows(runner, args.only)
    if args.only:
        for col, val in zip(COLUMNS, rows[0]):
            print("%-12s %s" % (col, val))
        return
    for r in rows:
        ok = r[COLUMNS.index("asset")] == "0x1a2"
        want = ("0x1a2", "append") if ok else ("-", "same")
        got = (r[COLUMNS.index("commit")], r[COLUMNS.index("registry")])
        if got != want:
            raise SystemExit("%s: commit/registry %r, expected %r" % (r[0], got, want))
    for line in stale_controls(runner):
        print(line)
    text = render(rows)
    if args.self_test:
        self_test(runner, rows)
    if args.write:
        ORACLE.write_text(text, encoding="utf-8")
    elif args.check:
        if ORACLE.read_text(encoding="utf-8") != text:
            raise SystemExit("oracle.tsv differs from the #115 run")
    else:
        sys.stdout.write(text)
    ok = sum(r[COLUMNS.index("commit")] == "0x1a2" for r in rows)
    print("%d chains: %d committed (one row and one state appended, nothing else changed), %d rejected by the asset "
          "step (registry unchanged, no allocation left)" % (len(rows), ok, len(rows) - ok), file=sys.stderr)


if __name__ == "__main__":
    main()
