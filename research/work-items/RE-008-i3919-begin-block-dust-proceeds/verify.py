#!/usr/bin/env python3
"""RE-008 #3919 begin_block: the split of the dust proceeds 0x3bfaec0 (slot 0x64e78f0).

begin_block 0x54a9c70 calls slot 0x64e78f0 after the spot system order has sold
the dust of a group, as (out, spot = exchange + 0x80, &users, total): `users` is
the group's BTreeMap or ring of (user, amount), `total` the quote balance of the
system address 0xee x 20. This runs 0x3bfaec0 (FDE 0x3bfaec0..0x3bfb644) from its
entry with what it reaches as target code: the collection 0x3d72aa0 with the
iterator 0x37c4430, the proportional split 0x3bfd3c0 with 0x3d5e540 and its sort,
the hold reservation 0x3bf4b00 (GOT 0x64e5af8), the user and token entries, the
record insert 0x3c003c0 (spot +0x590) and the insert 0x3708fc0 into the returned
BTreeSet. Stand-ins: those of the gather packet (jemalloc, libc mem*/bcmp, the
panic entry with its Location, the alert 0x4524e40 with its argument recorded),
the clock reads 0x5c842e0 / 0x5c84210 (their result is only written to the
frame) and the formatter behind 0x64df6e8 (the text of an error is not made).
The Once word 0x64f01d8 is 0, the initialized state.

Each line: tag, users argument (form:user/amount), total, users before, records
before, then the calls (split = 0x3bfd3c0, hold = 0x3bf4b00, record = 0x3c003c0),
users after, records after, the returned set, alerts, status. The binary is read
as data and never executed.

  python3 -B research/work-items/RE-008-i3919-begin-block-dust-proceeds/verify.py [--save|--check] [--self-test]
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location(
    "dust_gather_115", ROOT / "research/work-items/RE-008-node115-begin-block-spot-dust-gather/verify.py")
G = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(G)
T, X, IMG = G.T, G.X, G.IMG

VECTORS = ROOT / "src/exchange/tests/data/begin_block_spot_dust_proceeds_115.tsv"
MAX = 2 ** 64 - 1
EXB, ARG, OUT = T.EXB, G.ARG, G.ARG + 0x100
ONCE, FORMAT = 0x64F01D8, 0x64DF6E8
CLOCKS = (0x5C842E0, 0x5C84210)
MAP_LEAF, SET_LEAF = 0x140, 0xE8

FDES = {k: v for k, v in G.FDES.items() if k not in ("gather", "ring_remove", "tree_collect", "tree_drain", "delta")}
FDES.update({
    "proceeds": (0x3BFAEC0, 0x3BFB644),
    "split": (0x3BFD3C0, 0x3BFDB3C),
    "shares": (0x3D5E540, 0x3D5E817),
    "collect": (0x3D72AA0, 0x3D72DCF),
    "hold": (0x3BF4B00, 0x3BF4C25),
    "set_insert": (0x3708FC0, 0x37090D5),
})
GOT = {0x64E78F0: 0x3BFAEC0, 0x64E5AF8: 0x3BF4B00, 0x64E4EA8: 0x4524E40}
SITES = {  # (va, bytes, meaning)
    0x3BFAFE9: ("f2 0f 10 05 bf e2 85 fc", "claw-back fraction from 0x4592b0"),
    0x3BFAFF7: ("31 c9", "no smallest share"),
    0x3BFB143: ("0f 28 05 c6 5d 85 fc", "the payer is 0x450f10 = 0xee x 16"),
    0x3BFB15F: ("31 d2", "token 0"),
    0x3BFB16C: ("0f 84 98 03 00 00", "a refused hold ends the loop"),
    0x3BFB263: ("48 29 d8", "system total - share"),
    0x3BFB273: ("48 29 d8", "system hold - share"),
    0x3BFB372: ("e8 49 50 00 00", "record (user, 0) at spot +0x590"),
    0x3BFB37D: ("48 01 d8", "user total + share"),
}


class Proceeds(G.Gather):
    def __init__(self, patches=None):
        super().__init__(patches)
        vm = self.vm
        self.mem.statics[ONCE] = 0

        def clock(vm):
            vm.regs[X.RAX] = vm.regs[X.RDX] = 0

        def text(vm):
            out = vm.regs[X.RDI]
            for k, v in enumerate((0, 1, 0)):
                self.q(out + 8 * k, v)
        hooks = {CLOCKS[0]: clock, CLOCKS[1]: clock, self.rel.get(FORMAT, FORMAT): text}
        vm.slots.update(hooks)
        vm.calls.update(hooks)
        vm.real = T.L.Text(frozenset(vm.calls))
        inner = vm.step

        def step(row):
            if row.va == FDES["split"][0]:
                self.order.append("split")
            return inner(row)
        vm.step = step

    def argument(self, s):
        """The (user, amount) map: a ring of 32-byte rows, one leaf, or a root and two leaves."""
        m, users, form = self.mem, s["arg"], s["form"]
        if form == "ring":
            cap, head = s["cap"] or len(users), s["head"]
            ptr = self.own(32 * cap) if cap else 8
            for i, (who, amount) in enumerate(users):
                at = ptr + 32 * ((head + i) % cap)
                m.put_bytes(at, T.ADDR[who]), self.q(at + 0x18, amount)
            words = (cap, ptr, head, len(users))
        else:
            def node(rows, size, parent=(0, 0)):
                at = self.own(size)
                self.q(at, parent[0])
                for i, (who, amount) in enumerate(rows):
                    self.q(at + 8 + 8 * i, amount), m.put_bytes(at + 0x60 + 20 * i, T.ADDR[who])
                m.write(at + 0x13C, 2, parent[1]), m.write(at + 0x13E, 2, len(rows))
                return at
            if form == "leaf":
                words = (1 << 63, node(users, MAP_LEAF) if users else 0, 0, len(users))
            else:
                mid = len(users) // 2
                root = node(users[mid:mid + 1], MAP_LEAF + 12 * 8)
                self.q(root + 0x140, node(users[:mid], MAP_LEAF, (root, 0)))
                self.q(root + 0x148, node(users[mid + 1:], MAP_LEAF, (root, 1)))
                words = (1 << 63, root, 1, len(users))
        for k, v in enumerate(words):
            self.q(ARG + 8 * k, v)

    def returned(self, refs):
        """The BTreeSet {root, height, len} at out +8, in order."""
        m = self.mem
        root, height, count = (m.read(OUT + 8 + 8 * k, 8) for k in range(3))
        found = []

        def walk(node, level):
            refs.add(node)
            n = m.read(node + 0xE6, 2)
            for i in range(n + 1):
                if level:
                    walk(m.read(node + 0xE8 + 8 * i, 8), level - 1)
                if i < n:
                    found.append(m.bytes_at(node + 8 + 20 * i, 20))
        if root:
            walk(root, height)
        if len(found) != count or found != sorted(set(found)):
            raise X.Halt("returned set")
        return ",".join(T.NAME_OF[k] for k in found) or "-"

    def run(self, s):
        self.build(dict(s, payer="E", token=0, price=0, reserve=1, ctx=False))
        m = self.mem
        self.records_in(s["records"])
        self.argument(s)
        m.put_bytes(OUT, bytes(0x70))
        owned = {at: m.bytes_at(at, n) for at, n in self.live.items()}
        arg0 = m.bytes_at(ARG, 32)
        users0, _, refs0 = self.state()
        rec0 = self.records_out(refs0)
        exb0 = m.bytes_at(EXB, T.EXB_SIZE)
        live0 = dict(self.live)
        self.alerts, self.order, self.event = [], [], "-"
        self.vm.seen.clear()
        refs = set()
        try:
            self.vm.run(FDES["proceeds"][0], {X.RDI: OUT, X.RSI: EXB + 0x80, X.RCX: ARG, X.R8: s["total"]})
            code = m.read(OUT, 2)
            status, paid = "%#x" % code, "-"
            if code == 0x1A2:
                paid = self.returned(refs)
            else:
                cap, ptr, n = (m.read(OUT + 8 + 8 * k, 8) for k in range(3))
                if cap:
                    refs.add(ptr)
                    status += ":" + m.bytes_at(ptr, n).decode()
        except T.Panic as exc:
            status, paid = "panic:%s" % exc, "-"
        users1, _, refs1 = self.state()
        rec1 = self.records_out(refs1)
        exb1 = m.bytes_at(EXB, T.EXB_SIZE)
        for lo, hi in ((0, 0x3F0), (0x3F0 + 0x48, 0x610), (0x630, T.EXB_SIZE)):
            if exb0[lo:hi] != exb1[lo:hi]:
                raise X.Halt("exchange bytes %#x..%#x changed" % (lo, hi))
        if m.bytes_at(ARG, 32) != arg0:
            raise X.Halt("users argument changed")
        for at in set(owned) - refs0:
            if self.live.get(at) != live0[at] or m.bytes_at(at, live0[at]) != owned[at]:
                raise X.Halt("users argument rows changed")
        if not status.startswith("panic"):
            new = set(self.live) - set(live0)
            if new - refs1 - refs:
                raise X.Halt("leak: %s" % sorted(map(hex, new - refs1 - refs)))
            if (set(live0) - set(self.live)) - refs0:
                raise X.Halt("freed a buffer the state did not own")
        return dict(status=status, order=",".join(self.order) or "-", users0=T.fmt_users(users0),
                    users=T.fmt_users(users1), rec0=rec0, rec=rec1, paid=paid,
                    alerts=",".join(self.alerts) or "-")


u = G.u


def sc(tag, arg, total, users=(), form="ring", records=(), cap=0, head=0, tokens=G.S.TOKS):
    return dict(tag=tag, arg=sorted(arg, key=lambda e: T.ADDR[e[0]]), total=total, users=list(users), form=form,
                records=list(records), cap=cap, head=head, fees=("deque", [], {}), tokens=tokens)


def vectors():
    def sys(total, hold=0):
        return u("E", [(0, total, hold, 0)])
    base = [sys(1000), u("D", [(0, 5, 2, 0), (2, 7, 0, 0)])]
    pair = [("D", 3), ("O", 1)]
    nine = [(w, 10 + i * i) for i, w in enumerate("OPQRSTUVD")]
    big = [("O", 2 ** 63 + 12345), ("P", 2 ** 62 + 999), ("D", 2 ** 61 + 77)]
    return [
        sc("pair", pair, 1000, base),
        sc("pair-remainder", pair, 1002, [sys(1002)]),
        sc("one-user", [("D", 9)], 1000, base),
        sc("equal-amounts", [("D", 7), ("O", 7), ("P", 7)], 1000, base),
        sc("equal-below-larger", [("D", 7), ("O", 7), ("P", 8)], 1000, base),
        sc("small-share-0", [("D", 1), ("O", 100_000)], 1000, base),
        sc("zero-amount", [("D", 0), ("O", 4)], 1000, base),
        sc("total-0", pair, 0, [sys(0)]),
        sc("total-0-no-system", pair, 0, [u("D", [(0, 5, 0, 0)])]),
        sc("total-0-no-tokens", pair, 0, [sys(0)], tokens=[]),
        sc("total-1", pair, 1, base),
        sc("empty", [], 1000, base),
        sc("empty-leaf", [], 1000, base, form="leaf"),
        sc("amounts-0", [("D", 0), ("O", 0)], 1000, base),
        sc("amounts-wrap", [("D", MAX), ("O", 1)], 1000, base),
        sc("amounts-max", [("D", MAX - 1), ("O", 1)], 1000, base),
        # the system balance does not cover the split: the loop stops
        sc("short-second", pair, 1000, [sys(800)]),
        sc("short-first", pair, 1000, [sys(700)]),
        sc("held-second", pair, 1000, [sys(1000, 100)]),
        sc("held-kept", pair, 1000, [sys(1100, 100)]),
        sc("hold-wraps", pair, 1000, [sys(MAX, MAX - 10)]),
        sc("no-system-row", pair, 1000, [u("D", [(0, 5, 0, 0)])]),
        sc("no-system-token", pair, 1000, [u("E", [(2, 5, 0, 0)])]),
        sc("no-tokens", pair, 1000, [sys(1000)], tokens=[]),
        # the credit
        sc("credit-saturates", pair, 1000, [sys(1000), u("D", [(0, MAX - 10, 0, 0)])]),
        sc("credit-exact-max", pair, 1000, [sys(1000), u("D", [(0, MAX - 750, 0, 0)])]),
        sc("credit-ntl-kept", pair, 1000, [sys(1000), u("D", [(0, 1, 9, 77)])]),
        sc("credit-btree", pair, 1000, [sys(1000), u("D", [(t, 10, 0, 1) for t in range(5)], form="btree")]),
        sc("system-in-group", [("D", 3), ("E", 1)], 1000, base),
        sc("system-first", [("D", 1), ("E", 3)], 1000, base),
        sc("records", pair, 1000, base, records=[("O", {3}), ("D", {0, 2}), ("E", set())]),
        # the rounding of the shares
        sc("large-amounts", big, 2 ** 60 + 1, [sys(2 ** 61)]),
        sc("near-half", [("D", 2 ** 53 + 1), ("O", 2 ** 53 + 1), ("P", 1)], 2 ** 60 - 1, [sys(2 ** 61)]),
        sc("above-by-1", pair, 2 ** 60 - 1, [sys(2 ** 61)]),
        sc("above-by-1-one", [("D", 9)], 2 ** 60 - 1, [sys(2 ** 61)]),
        sc("total-max", pair, MAX, [sys(MAX)]),
        sc("total-max-one", [("D", 5)], MAX, [sys(MAX)]),
        sc("total-2-63", [("D", 5), ("O", 2)], 2 ** 63 + 1025, [sys(MAX)]),
        sc("thirds", [("D", 1), ("O", 1), ("P", 1)], 2 ** 62 - 1, [sys(MAX)]),
        sc("sevenths", list(zip("OPQRSTU", [1] * 7)), 2 ** 61 - 1, [sys(MAX)]),
        # forms of the argument
        sc("wrapped", [("D", 1), ("O", 2), ("P", 5)], 1000, base, cap=4, head=2),
        sc("leaf", pair, 1000, base, form="leaf"),
        sc("nine", nine, 12_345, [sys(20_000)]),
        sc("nine-tree", nine, 12_345, [sys(20_000)], form="tree"),
    ]


COLUMNS = ("tag", "arg", "total", "users_before", "records_before", "order", "users_after", "records_after",
           "paid", "alerts", "status")


def run_one(runner, s):
    r = runner.run(s)
    arg = s["form"] + ":" + ",".join("%s/%d" % e for e in s["arg"])
    tag = s["tag"] + ("" if s["tokens"] else "*")
    return [tag, arg, str(s["total"]), r["users0"], r["rec0"], r["order"], r["users"], r["rec"], r["paid"],
            r["alerts"], r["status"]]


def rows(runner=None):
    runner = runner or Proceeds()
    out = []
    for s in vectors():
        try:
            out.append(run_one(runner, s))
        except X.Halt as exc:
            raise SystemExit("%s: %s" % (s["tag"], exc))
    return out


def render(table):
    return "# a tag with * has an empty token list\n" + "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in table)


def check_static():
    for name, (lo, hi) in FDES.items():
        if IMG.fde(lo) != (lo, hi):
            raise SystemExit("%s FDE %#x..%#x does not match %r" % (name, lo, hi, IMG.fde(lo)))
    for va, (text, what) in SITES.items():
        want = bytes.fromhex(text)
        got = IMG.blob[IMG.offset(va):IMG.offset(va) + len(want)]
        if got != want:
            raise SystemExit("%#x (%s): %s, expected %s" % (va, what, got.hex(" "), text))
    rel = IMG.relative()
    for slot, target in GOT.items():
        if rel.get(slot) != target:
            raise SystemExit("GOT %#x does not hold %#x" % (slot, target))


MUTANTS = (  # (label, address, original bytes, patched bytes, scenario tag)
    ("the smallest share 0 (xor ecx -> mov cl, 1)", 0x3BFAFF7, "31 c9", "b1 01", "small-share-0"),
    ("a refused hold ends the loop (test al, al -> or al, 1)", 0x3BFB16A, "84 c0", "0c 01", "held-second"),
    ("system hold - share (sub -> nop)", 0x3BFB273, "48 29 d8", "0f 1f 00", "pair"),
    ("the record call 0x3c003c0 (-> nop)", 0x3BFB372, "e8 49 50 00 00", "0f 1f 44 00 00", "pair"),
    ("the carry of the credit (jb -> jae)", 0x3BFB380, "0f 82", "0f 83", "credit-saturates"),
    ("the share taken back from the first user (sub -> nop)", 0x3BFD64C, "4c 29 f8", "0f 1f 00", "above-by-1"),
)


def self_test(table):
    by = {r[0]: r for r in table}
    cases = {s["tag"]: s for s in vectors()}
    for label, va, old, new, tag in MUTANTS:
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        if IMG.blob[IMG.offset(va):IMG.offset(va) + len(old)] != old:
            raise SystemExit("mutant %s: bytes at %#x differ" % (label, va))
        try:
            got = run_one(Proceeds({va + k: b for k, b in enumerate(new)}), cases[tag])
            what = "%s | %s" % (got[COLUMNS.index("users_after")][:60], got[-1])
        except (X.Halt, SystemExit) as exc:
            got, what = None, "halt: %s" % str(exc)[:60]
        if got == by[tag]:
            raise SystemExit("mutant %s did not change %s" % (label, tag))
        print("mutant %#x %s changes %s -> %s" % (va, label, tag, what))
    bad = [list(r) for r in table]
    bad[0][COLUMNS.index("paid")] += "x"
    if render(bad) == render(table):
        raise SystemExit("corrupted row was not detected")
    print("vector corruption control: detected")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--save", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    check_static()
    print("static: %d FDE extents, %d instruction sites, %d GOT slots match" % (len(FDES), len(SITES), len(GOT)))
    table = rows()
    text = render(table)
    if args.self_test:
        self_test(table)
    if args.save:
        VECTORS.write_text(text)
    elif args.check:
        if VECTORS.read_text() != text:
            raise SystemExit("%s differs from the #115 run" % VECTORS.relative_to(ROOT))
    else:
        sys.stdout.write(text)
    print("%d runs: %d paid, %d errors; vectors sha256 %s" % (
        len(table), sum(r[-1] == "0x1a2" for r in table), sum(r[-1].startswith("0x109") for r in table),
        hashlib.sha256(text.encode()).hexdigest()))


if __name__ == "__main__":
    main()
