#!/usr/bin/env python3
"""RE-008 #3919 begin_block: the dust collection 0x3bfc7e0 (slot 0x64e78d8).

begin_block 0x54a9c70 calls slot 0x64e78d8 (relocated to 0x3bfc7e0, FDE
0x3bfc7e0..0x3bfcf57) as (spot = exchange + 0x80, token, &users, px) for a
dust group, at 0x54ad620 on the zero-lot path (px from 0x3bf61d0 at
0x54ad602), before the sweep 0x3bfc100 (RE-008-node115-begin-block-spot-dust-
sweep). This runs 0x3bfc7e0 from its entry with everything it reaches as
target code: the user hash 0x4717440, probe 0x3ee69c0 and or_default
0x4717fb0, the token entry 0x3ccabb0 / 0x3f16820, the ring search 0x45584b0
and removal 0x456e750, the B-tree to vector conversion 0x3dbe740 / 0x3905a40
(reached from the entry functions), and the credit 0x3bfa910 with the record
insert 0x3c003c0 (spot +0x590) and the notional 0x434f660. Stand-ins as in
the sweep packet (jemalloc, libc mem*/bcmp, panic entry with Location, alert
0x4524e40 with its argument recorded).

The users argument is a VecDeque of 32-byte rows (user at +0, the selected
amount at +0x18), also wrapped; its B-tree form (iterator 0x37c4430) is not
run. Not reached either: the B-tree branch after the second user lookup
(0x3bfcbfc..0x3bfcc2d with the removal 0x3902db0) and the conversion at
0x3bfcd5b, because the token entry 0x3ccabb0 has already put a row of up to
five entries (the largest fixture) in vector form. The record map at spot +0x590 (exchange +0x610) starts as a VecDeque of
48-byte rows (user at +0, a BTreeSet of tokens {root, height, len} at
+0x18, leaves of 0x68 bytes: keys at +8, length u16 at +0x62).

Each line: tag, token, px, users argument, users before, records before,
then the callees reached (update = 0x3bfa910, record = 0x3c003c0, price =
0x434f660), users after, records after, alerts, status. The binary is read
as data and never executed.

  python3 -B research/work-items/RE-008-node115-begin-block-spot-dust-gather/verify.py [--save|--check] [--self-test]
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
    "dust_sweep_115", ROOT / "research/work-items/RE-008-node115-begin-block-spot-dust-sweep/verify.py")
S = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(S)
T, X, IMG = S.T, S.X, S.IMG

VECTORS = ROOT / "src/exchange/tests/data/begin_block_spot_dust_gather_115.tsv"
MAX = 2 ** 64 - 1
EXB = T.EXB
RECORDS = EXB + 0x610           # spot +0x590
ARG = T.H + 0x8000              # the users argument header
ROW, REC_ROW, SET_LEAF = 32, 48, 0x68

FDES = dict(S.FDES)
FDES.update({
    "gather": (0x3BFC7E0, 0x3BFCF57),
    "ring_remove": (0x456E750, 0x456E9C3),
    "tree_collect": (0x3DBE740, 0x3DBEA01),
    "tree_drain": (0x3905A40, 0x3905DEA),
    "record": (0x3C003C0, 0x3C007FD),
})
del FDES["sweep"], FDES["hold"], FDES["fees_entry"], FDES["fees_or_insert"]
GOT = {0x64E78D8: 0x3BFC7E0, 0x64E4EA8: 0x4524E40}
SITES = {  # (va, bytes, meaning)
    0x3BFC80E: ("48 8b 02", "gather: users argument word 0 (2^63 = B-tree form)"),
    0x3BFCAD4: ("4c 8b 20", "gather: the user's total"),
    0x3BFCADA: ("49 01 ef", "gather: sum + total"),
    0x3BFCAE7: ("48 89 e8", "gather: hold copied for hold + total at 0x3bfcaea"),
    0x3BFCAFB: ("4c 29 e1", "gather: total - total"),
    0x3BFCC4B: ("e8 60 b8 95 00", "gather: ring search for the token, then removal 0x456e750"),
    0x3BFCC10: ("e8 9b 61 d0 ff", "gather: B-tree removal 0x3902db0 (not reached: the row is in vector form by then)"),
    0x3BFCD5B: ("49 83 fd 1f", "gather: a B-tree of at most 31 entries goes back to vector form"),
    0x3BFCEF5: ("c7 44 24 20 ee ee ee ee", "gather: credit to 0xee x 20"),
    0x3BFCF0F: ("31 c9", "gather: 0x3bfa910 credit (flag 0)"),
    0x3BFCF14: ("4c 8b 8c 24 80 01 00 00", "gather: 0x3bfa910 r9 = px (fourth argument)"),
    0x3BFAA3D: ("49 8d bf 90 05 00 00", "update: credit records (user, token) at spot +0x590"),
}


class Gather(S.Sweep):
    def __init__(self, patches=None):
        super().__init__(patches)
        inner = self.vm.step

        def step(row):
            if row.va == FDES["record"][0]:
                self.order.append("record")
            return inner(row)
        self.vm.step = step

    def records_in(self, rows):
        m = self.mem
        cap = len(rows)
        ptr = self.own(REC_ROW * cap) if cap else 8
        for i, (who, tokens) in enumerate(rows):
            at = ptr + REC_ROW * i
            m.put_bytes(at, T.ADDR[who])
            leaf = self.own(SET_LEAF) if tokens else 0
            for k, t in enumerate(sorted(tokens)):
                self.q(leaf + 8 + 8 * k, t)
            if leaf:
                m.write(leaf + 0x62, 2, len(tokens))
            self.q(at + 0x18, leaf), self.q(at + 0x20, 0), self.q(at + 0x28, len(tokens))
        for k, v in enumerate((cap, ptr, 0, cap)):
            self.q(RECORDS + 8 * k, v)

    def records_out(self, refs):
        m = self.mem
        cap, ptr, head, n = (m.read(RECORDS + 8 * k, 8) for k in range(4))
        if cap == 1 << 63:
            raise X.Halt("record map in B-tree form")
        if cap:
            refs.add(ptr)
        out = []
        for i in range(n):
            at = ptr + REC_ROW * ((head + i) % cap)
            who = T.NAME_OF.get(m.bytes_at(at, 20), "?")
            root, height, count = (m.read(at + 0x18 + 8 * k, 8) for k in range(3))
            if count and (height or not root or m.read(root + 0x62, 2) != count):
                raise X.Halt("record set shape")
            if root:
                refs.add(root)
            out.append("%s{%s}" % (who, ",".join(str(m.read(root + 8 + 8 * k, 8)) for k in range(count))))
        return ";".join(out) or "-"

    def run(self, s):
        self.build(dict(s, payer="E", price=0, reserve=1, ctx=False))
        m = self.mem
        self.records_in(s["records"])
        users, cap, head = s["arg"], s["cap"] or len(s["arg"]), s["head"]
        ptr = self.own(ROW * cap) if cap else 8
        for i, (who, amount) in enumerate(users):
            at = ptr + ROW * ((head + i) % cap)
            m.put_bytes(at, T.ADDR[who]), self.q(at + 0x18, amount)
        for k, v in enumerate((cap, ptr, head, len(users))):
            self.q(ARG + 8 * k, v)
        arg0 = m.bytes_at(ARG, 32) + (m.bytes_at(ptr, ROW * cap) if cap else b"")
        users0, _fees0, refs0 = self.state()
        rec0 = self.records_out(refs0)
        exb0 = m.bytes_at(EXB, T.EXB_SIZE)
        tok0 = m.bytes_at(T.TOKENS, 0x158 * len(s["tokens"]))
        live0 = dict(self.live)
        self.alerts, self.order, self.event = [], [], "-"
        self.vm.seen.clear()
        try:
            self.vm.run(FDES["gather"][0], {X.RDI: EXB + 0x80, X.RSI: s["token"], X.RDX: ARG, X.RCX: s["px"]})
            status = "ok"
        except T.Panic as exc:
            status = "panic:%s" % exc
        users1, fees1, refs1 = self.state()
        rec1 = self.records_out(refs1)
        exb1 = m.bytes_at(EXB, T.EXB_SIZE)
        for lo, hi in ((0, 0x3F0), (0x3F0 + 0x48, 0x610), (0x630, T.EXB_SIZE)):
            if exb0[lo:hi] != exb1[lo:hi]:
                raise X.Halt("exchange bytes %#x..%#x changed" % (lo, hi))
        if m.bytes_at(T.TOKENS, len(tok0)) != tok0:
            raise X.Halt("token rows changed")
        if m.bytes_at(ARG, 32) + (m.bytes_at(ptr, ROW * cap) if cap else b"") != arg0:
            raise X.Halt("users argument changed")
        if status == "ok":
            new = set(self.live) - set(live0)
            if new - refs1:
                raise X.Halt("leak: %s" % sorted(map(hex, new - refs1)))
            if (set(live0) - set(self.live)) - refs0:
                raise X.Halt("freed a buffer the state did not own")
        if self.event != "-":
            raise X.Halt("an event was emitted")
        order = ",".join("update" if o == "debit" else o for o in self.order) or "-"
        return dict(status=status, order=order, users0=T.fmt_users(users0), users=T.fmt_users(users1),
                    rec0=rec0, rec=rec1, alerts=",".join(self.alerts) or "-")


def sc(tag, arg, users=(), token=2, px=0, records=(), cap=0, head=0):
    return dict(tag=tag, arg=list(arg), users=list(users), token=token, px=px, records=list(records),
                cap=cap, head=head, fees=("deque", [], {}), tokens=S.TOKS)


u = S.u


def vectors():
    two = [u("D", [(2, 500, 7, 40)]), u("O", [(2, 30, 0, 0), (0, 9, 0, 0)])]
    arg2 = [("D", 111), ("O", 222)]
    many = [(t, 10 * t + 1, 0, t) for t in range(5)]
    nine = [u(w, [(2, 3 + i, 0, 0)]) for i, w in enumerate("OPQRSTUVD")]
    return [
        sc("two", arg2, two),
        sc("two-px-small", arg2, two, px=3),
        sc("two-px", arg2, two, px=2_000_000),
        sc("amounts-ignored", [("D", 1), ("O", MAX)], two),
        sc("system-has-token", arg2, two + [u("E", [(2, 100, 0, 50)])], px=2_000_000),
        sc("system-held", arg2, two + [u("E", [(2, 100, 60, 0)])]),
        sc("system-other-token", arg2, two + [u("E", [(0, 100, 0, 0)])]),
        sc("system-in-group", [("E", 1), ("D", 1)], [u("E", [(2, 100, 0, 9)]), u("D", [(2, 50, 0, 0)])], px=1_000_000),
        sc("ntl-add-wraps", [("D", 1)], [u("D", [(2, 4, 0, 0)]), u("E", [(2, 1, 0, MAX - 1)])], px=1_000_000),
        sc("empty-group", []),
        sc("empty-group-px", [], px=5),
        sc("empty-group-users", [], two),
        sc("user-without-row", [("D", 1)], [u("O", [(2, 30, 0, 0)])]),
        sc("user-without-token", [("O", 1)], [u("O", [(0, 9, 0, 0)])]),
        sc("zero-total", [("O", 1)], [u("O", [(2, 0, 3, 8), (0, 9, 0, 0)])]),
        sc("token0", [("D", 1)], [u("D", [(0, 70, 0, 6)])], token=0, px=9),
        sc("sum-saturates", [("D", 1), ("O", 1)], [u("D", [(2, MAX, 0, 0)]), u("O", [(2, 5, 0, 0)])]),
        sc("hold-saturates", [("D", 1)], [u("D", [(2, 10, MAX - 3, 0)])]),
        sc("system-total-saturates", [("D", 1)], [u("D", [(2, 30, 0, 0)]), u("E", [(2, MAX - 10, 0, 0)])]),
        sc("bad-scale-px", [("D", 1)], [u("D", [(S.TOKEN_BAD, 10, 0, 0)])], token=S.TOKEN_BAD, px=1),
        sc("bad-scale-px0", [("D", 1)], [u("D", [(S.TOKEN_BAD, 10, 0, 0)])], token=S.TOKEN_BAD),
        sc("btree-row", [("D", 1)], [u("D", many, form="btree")], px=1_000_000),
        sc("tree2-row", [("D", 1)], [u("D", many, form="tree2")], token=3),
        sc("tree2-row-missing", [("D", 1)], [u("D", [(t, 5, 0, 0) for t in (0, 1, 3, 4, 5)], form="tree2")]),
        sc("ring-row", [("D", 1)], [u("D", [(0, 10, 0, 0), (2, 60, 0, 8), (4, 7, 0, 0)], cap=4, head=3)]),
        sc("ring-row-last", [("D", 1)], [u("D", [(0, 10, 0, 0), (4, 60, 0, 8), (2, 7, 0, 0)], cap=4, head=3)]),
        sc("arg-wrapped", [("D", 1), ("O", 2)], two, cap=4, head=3),
        sc("nine-users", [(w, 1) for w in "OPQRSTUVD"], nine),
        sc("records-system", arg2, two, records=[("E", {0})]),
        sc("records-system-has", arg2, two, records=[("E", {2})]),
        sc("records-other", arg2, two, records=[("O", {2}), ("D", {0, 4})]),
        sc("records-empty-set", arg2, two, records=[("E", set())]),
    ]


COLUMNS = ("tag", "token", "px", "arg", "users_before", "records_before", "order", "users_after",
           "records_after", "alerts", "status")


def run_one(runner, s):
    r = runner.run(s)
    arg = ",".join("%s/%d" % e for e in s["arg"]) or "-"
    return [s["tag"], str(s["token"]), str(s["px"]), arg, r["users0"], r["rec0"], r["order"], r["users"],
            r["rec"], r["alerts"], r["status"]]


def rows(runner=None):
    runner = runner or Gather()
    out = []
    for s in vectors():
        try:
            out.append(run_one(runner, s))
        except X.Halt as exc:
            raise SystemExit("%s: %s" % (s["tag"], exc))
    return out


def render(table):
    head = "# tokens (name, sz, wei): %s\n" % " ".join("%s/%d/%d" % (n.decode(), a, b) for n, a, b in S.TOKS)
    return head + "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in table)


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
    ("gather: sum + total -> r15 + r15 (add rbp,r15 -> add r15,r15) at 0x3bfcada", 0x3BFCADA, "49 01 ef", "4d 01 ff", "two"),
    ("gather: sum carry jb -> jae at 0x3bfcadd", 0x3BFCADD, "0f 82", "0f 83", "sum-saturates"),
    ("gather: token found in the ring jne -> je at 0x3bfcc52", 0x3BFCC52, "0f 85", "0f 84", "ring-row"),
    ("gather: credit flag 0 -> 1 (xor ecx -> mov cl, 1) at 0x3bfcf0f", 0x3BFCF0F, "31 c9", "b1 01", "two"),
    ("update: record call 0x3c003c0 -> nop at 0x3bfaa4a", 0x3BFAA4A, "e8 71 59 00 00", "0f 1f 44 00 00", "two"),
)


def self_test(table):
    by = {r[0]: r for r in table}
    cases = {s["tag"]: s for s in vectors()}
    for label, va, old, new, tag in MUTANTS:
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        if IMG.blob[IMG.offset(va):IMG.offset(va) + len(old)] != old:
            raise SystemExit("mutant %s: bytes at %#x differ" % (label, va))
        patch = {va + k: b for k, b in enumerate(new)}
        try:
            got = run_one(Gather(patch), cases[tag])
            changed = got != by[tag]
            what = "%s | %s" % (got[COLUMNS.index("users_after")][:50], got[COLUMNS.index("records_after")][:30])
        except (X.Halt, SystemExit) as exc:
            changed, what = True, "halt: %s" % str(exc)[:60]
        if not changed:
            raise SystemExit("mutant %s did not change %s" % (label, tag))
        print("mutant %-78s changes %s -> %s" % (label, tag, what))
    bad = [list(r) for r in table]
    bad[0][COLUMNS.index("records_after")] += "x"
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
    st = [r[-1] for r in table]
    print("%d runs: %d ok, %d panics; %d alerts; vectors sha256 %s" % (
        len(table), st.count("ok"), len(st) - st.count("ok"),
        sum(r[COLUMNS.index("alerts")] != "-" for r in table), hashlib.sha256(text.encode()).hexdigest()))


if __name__ == "__main__":
    main()
