#!/usr/bin/env python3
"""RE-008 #3919 begin_block: the system-address token sweep 0x3bfc100 (slot 0x64e78e0).

begin_block 0x54a9c70 calls slot 0x64e78e0 (relocated to 0x3bfc100, FDE
0x3bfc100..0x3bfc378) as (spot = exchange + 0x80, token, px) at 0x54ad633
(px from slot 0x64e78d0 = 0x3bf61d0), 0x54ad81a and 0x54ada76 (px in r15) and
0x54addc9 (token 0, px 0); the spot system order 0x54c9200 calls it at
0x54c938a with (exchange + 0x80, 0, 0) (RE-008-node115-begin-block-spot-dust-
place). This runs 0x3bfc100 from its entry and everything it reaches as target
code: the SipHash-1-3 user hash 0x4717440, the table probe 0x3ee69c0, the user
entry or_default 0x4717fb0 (and the IndexMap insert/grow it reaches), the ring
search 0x45584b0 and the B-tree walk, the hold reservation 0x3bf4b00 (GOT
0x64e5af8), the balance update 0x3bfa910 with its token entry 0x3ccabb0 /
0x3f16820 and the notional 0x434f660, and the token_fees_collected entry
0x3cd0da0 with or_insert 0x3f14f20. Python stand-ins: jemalloc, libc
mem*/bcmp, the panic entry points (Location recorded) and the alert 0x4524e40
(GOT 0x64e4ea8; argument recorded, returns).

The fixture and the state reader are those of RE-007-i3920-register-asset-
transfer (exchange block with the spot ledger at +0x80: tokens at +0xa8, user
IndexMap at +0x3f0, token_fees_collected at +0x5b0), loaded from its
verify.py; the system address 0xee x 20 is user "E". After each run the
harness re-reads the whole user table, requires all other exchange bytes and
the token rows unchanged, and every new allocation owned by the maps.

Each line: tag, token, px, users before, fees before, then the observation:
the callees reached (hold, debit, price, fees), users after, fees after,
alerts, status. The binary is read as data and never executed.

  python3 -B research/work-items/RE-008-node115-begin-block-spot-dust-sweep/verify.py [--save|--check] [--self-test]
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
    "register_asset_transfer_115", ROOT / "research/work-items/RE-007-i3920-register-asset-transfer/verify.py")
T = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(T)
X, IMG = T.X, T.IMG

VECTORS = ROOT / "src/exchange/tests/data/begin_block_spot_dust_sweep_115.tsv"
MAX = 2 ** 64 - 1
BOUND = 0x28F5C28F5C28F5C          # 0x3bfaab3: entry_ntl at or above it is kept
EE = bytes([0xEE]) * 20
T.ADDR["E"] = EE
T.NAME_OF[EE] = "E"

FDES = {
    "sweep": (0x3BFC100, 0x3BFC378),
    "hold": (0x3BF4B00, 0x3BF4C25),
    "delta": (0x3BFA910, 0x3BFAC09),
    "hash": (0x4717440, 0x47175AB),
    "find": (0x3EE69C0, 0x3EE6AEC),
    "user_or_default": (0x4717FB0, 0x4718056),
    "ring": (0x45584B0, 0x45585D1),
    "token_entry": (0x3CCABB0, 0x3CCAF89),
    "token_or_default": (0x3F16820, 0x3F1691C),
    "price": (0x434F660, 0x434F789),
    "fees_entry": (0x3CD0DA0, 0x3CD1183),
    "fees_or_insert": (0x3F14F20, 0x3F14FEE),
}
GOT = {0x64E78E0: 0x3BFC100, 0x64E78D0: 0x3BF61D0, 0x64E5AF8: 0x3BF4B00, 0x64E4EA8: 0x4524E40}
SITES = {  # (va, bytes, meaning)
    0x3BFC11A: ("48 8d af 70 03 00 00", "sweep: user IndexMap = spot +0x370"),
    0x3BFC121: ("0f 28 05 e8 4d 85 fc", "sweep: address bytes 0..16 from 0x450f10"),
    0x3BFC12D: ("c7 84 24 80 00 00 00 ee ee ee ee", "sweep: address bytes 16..20 = 0xee"),
    0x3BFC1D1: ("e8 da bd b1 00", "sweep: user entry or_default 0x4717fb0"),
    0x3BFC1E6: ("71 7f", "sweep: ring (cap != 2^63) or B-tree"),
    0x3BFC2A9: ("4d 85 e4", "sweep: total 0 returns"),
    0x3BFC2EE: ("ff 15 04 98 8e 02", "sweep: hold reservation through GOT 0x64e5af8"),
    0x3BFC303: ("b9 01 00 00 00", "sweep: 0x3bfa910 debit flag 1"),
    0x3BFC30B: ("4d 89 f9", "sweep: 0x3bfa910 r9 = px (third argument)"),
    0x3BFC313: ("49 81 c6 30 05 00 00", "sweep: token_fees_collected = spot +0x530"),
    0x3BFC339: ("4c 01 e1", "sweep: fees + total"),
    0x3BFC353: ("48 8d 35 06 b1 88 02", "sweep: alert argument 0x6487460"),
    0x3BFAA82: ("4d 85 e4", "debit: token 0 keeps entry_ntl"),
    0x3BFAAB3: ("48 b9 5c 8f c2 f5 28 5c 8f 02", "debit: entry_ntl bound 0x28f5c28f5c28f5c"),
    0x3BFABBA: ("e8 a1 4a 75 00", "debit: entry_ntl 0 priced by 0x434f660"),
}
PANIC_SLOT = 0x64DF830

TOKS = list(T.TOKS) + [(b"BAD", 8, 2), (b"HUGE", 0, 30)]   # 6: wei < sz, 7: 10^30
TOKEN_BAD, TOKEN_HUGE = 6, 7


class Sweep(T.Transfer):
    def __init__(self, patches=None):
        super().__init__(patches)
        target = self.rel[PANIC_SLOT]

        def located(vm):
            raise T.Panic("panic@%#x" % vm.regs[X.RDI])
        self.vm.slots[target] = located
        self.vm.calls[target] = located
        inner = self.vm.step

        def step(row):
            if row.va == FDES["price"][0]:
                self.order.append("price")
            elif row.va == FDES["fees_entry"][0]:
                self.order.append("fees")
            return inner(row)
        self.vm.step = step

    def run(self, s):
        self.build(dict(s, payer="E", price=0, reserve=1, ctx=False))
        users0, fees0, refs0 = self.state()
        exb0 = self.mem.bytes_at(T.EXB, T.EXB_SIZE)
        tok0 = self.mem.bytes_at(T.TOKENS, 0x158 * len(s["tokens"]))
        live0 = dict(self.live)
        self.alerts, self.order, self.event = [], [], "-"
        self.vm.seen.clear()
        try:
            self.vm.run(FDES["sweep"][0], {X.RDI: T.EXB + 0x80, X.RSI: s["token"], X.RDX: s["px"]})
            status = "ok"
        except T.Panic as exc:
            status = "panic:%s" % exc
        users1, fees1, refs1 = self.state()
        exb1 = self.mem.bytes_at(T.EXB, T.EXB_SIZE)
        for lo, hi in ((0, 0x3F0), (0x3F0 + 0x48, 0x5B0), (0x5B0 + 0x20, T.EXB_SIZE)):
            if exb0[lo:hi] != exb1[lo:hi]:
                raise X.Halt("exchange bytes %#x..%#x changed" % (lo, hi))
        if self.mem.bytes_at(T.TOKENS, len(tok0)) != tok0:
            raise X.Halt("token rows changed")
        if status == "ok":
            new = set(self.live) - set(live0)
            if new - refs1:
                raise X.Halt("leak: %s" % sorted(map(hex, new - refs1)))
            if (set(live0) - set(self.live)) - refs0:
                raise X.Halt("freed a buffer the state did not own")
        if self.event != "-":
            raise X.Halt("an event was emitted")
        return dict(status=status, order=",".join(self.order) or "-", users0=T.fmt_users(users0),
                    fees0=T.fmt_fees(fees0), users=T.fmt_users(users1), fees=T.fmt_fees(fees1),
                    alerts=",".join(self.alerts) or "-")


def sc(tag, token=0, px=0, users=(), fees=("deque", [], {})):
    return dict(tag=tag, token=token, px=px, users=list(users), fees=fees, tokens=TOKS)


def u(who, entries, form="deque", **extra):
    return (who, form, entries, extra)


def vectors():
    three = [u("O", [(0, 5, 0, 0), (2, 9, 0, 3)]), u("D", [(0, 1000, 100, 0)]), u("P", [(2, 9, 9, 0)])]
    e_many = [(0, 700, 0, 0), (1, 400, 0, 9), (2, 70, 0, 5), (4, MAX, 0, 0)]
    nine = [u(w, [(0, 3 + i, 0, 0)]) for i, w in enumerate("OPQRSTUV")] + [u("E", [(0, 44, 0, 0)])]
    return [
        # token 0, the dust path's call (px 0)
        sc("usdc", users=[u("E", [(0, 500, 0, 0)])]),
        sc("usdc-px", px=7, users=[u("E", [(0, 500, 0, 0)])]),
        sc("usdc-ntl-kept", px=7, users=[u("E", [(0, 500, 0, 33)])]),
        sc("usdc-among", users=three + [u("E", [(0, 25, 0, 0), (2, 8, 0, 1)])]),
        sc("usdc-first-row", users=[u("E", [(0, 25, 0, 0)])] + three),
        sc("usdc-max", users=[u("E", [(0, MAX, 0, 0)])]),
        # nothing to sweep
        sc("zero-total", users=[u("E", [(0, 0, 0, 0)])]),
        sc("zero-total-held", users=[u("E", [(0, 0, 4, 0)])]),
        sc("token-missing", users=[u("E", [(2, 5, 0, 0)])]),
        sc("empty-row", users=[u("E", [])]),
        sc("no-system-row", users=three),
        sc("no-users"),
        sc("grow", users=[u(w, [(0, 1, 0, 0)]) for w in "OPQ"]),
        sc("grow-token2", token=2, users=[u(w, [(2, 1, 0, 0)]) for w in "OPQ"]),
        # the hold reservation refuses a held balance or a token past the token list
        sc("held-1", users=[u("E", [(0, 500, 1, 0)])]),
        sc("held-all", users=[u("E", [(0, 500, 500, 0)])]),
        sc("held-over", users=[u("E", [(0, 500, 900, 0)])]),
        sc("token-past-list", token=len(TOKS), users=[u("E", [(len(TOKS), 9, 0, 0)])]),
        sc("token-past-list-px", token=len(TOKS), px=5, users=[u("E", [(len(TOKS), 9, 0, 0)])]),
        # other tokens: entry_ntl follows px
        sc("hype-px0", token=2, users=[u("E", [(2, 1000, 0, 400)])]),
        sc("hype-px", token=2, px=3, users=[u("E", [(2, 1000, 0, 400)])]),
        sc("hype-ntl0-px", token=2, px=3, users=[u("E", [(2, 1000, 0, 0)])]),
        sc("hype-ntl0-px0", token=2, users=[u("E", [(2, 1000, 0, 0)])]),
        sc("hype-ntl-bound", token=2, px=3, users=[u("E", [(2, 1000, 0, BOUND)])]),
        sc("hype-ntl-bound-1", token=2, px=3, users=[u("E", [(2, 1000, 0, BOUND - 1)])]),
        sc("hype-ntl-max", token=2, px=3, users=[u("E", [(2, 1000, 0, MAX)])]),
        sc("hype-px-max", token=2, px=MAX, users=[u("E", [(2, 1000, 0, 0)])]),
        sc("purr-px", token=1, px=1, users=[u("E", [(1, 12345, 0, 0)])]),
        sc("bad-scale-px", token=TOKEN_BAD, px=1, users=[u("E", [(TOKEN_BAD, 10, 0, 0)])]),
        sc("bad-scale-px0", token=TOKEN_BAD, users=[u("E", [(TOKEN_BAD, 10, 0, 0)])]),
        sc("bad-scale-ntl", token=TOKEN_BAD, px=1, users=[u("E", [(TOKEN_BAD, 10, 0, 6)])]),
        sc("huge-scale-px", token=TOKEN_HUGE, px=1, users=[u("E", [(TOKEN_HUGE, 10, 0, 0)])]),
        # balance map forms
        sc("btree-usdc", users=[u("E", e_many, form="btree")]),
        sc("btree-purr", token=1, px=2, users=[u("E", e_many, form="btree")]),
        sc("btree-missing", token=3, users=[u("E", e_many, form="btree")]),
        sc("tree2-3", token=3, px=4, users=[u("E", [(t, 100 * t + 1, 0, t) for t in range(5)], form="tree2")]),
        sc("tree2-0", users=[u("E", [(t, 100 * t + 1, 0, t) for t in range(5)], form="tree2")]),
        sc("tree2-held", token=4, users=[u("E", [(t, 100 * t + 1, t, t) for t in range(5)], form="tree2")]),
        sc("ring", token=2, px=1, users=[u("E", [(0, 10, 0, 0), (2, 60, 0, 8), (4, 7, 0, 0)], cap=4, head=3)]),
        sc("nine-users", users=nine),
        # token_fees_collected
        sc("fees-existing", users=[u("E", [(0, 500, 0, 0)])], fees=("deque", [(0, 1000), (2, 5)], {})),
        sc("fees-other-token", users=[u("E", [(0, 500, 0, 0)])], fees=("deque", [(2, 5)], {})),
        sc("fees-saturate", users=[u("E", [(0, 500, 0, 0)])], fees=("deque", [(0, MAX - 100)], {})),
        sc("fees-at-max", users=[u("E", [(0, 1, 0, 0)])], fees=("deque", [(0, MAX)], {})),
        sc("fees-exact-max", users=[u("E", [(0, 100, 0, 0)])], fees=("deque", [(0, MAX - 100)], {})),
        sc("fees-ring", token=2, users=[u("E", [(2, 20, 0, 0)])],
           fees=("deque", [(0, 1), (2, 2), (3, 3)], {"cap": 4, "head": 2})),
        sc("fees-btree", token=2, users=[u("E", [(2, 20, 0, 0)])], fees=("btree", [(0, 1), (2, 2), (3, 3)], {})),
        sc("fees-btree-new", token=2, users=[u("E", [(2, 20, 0, 0)])], fees=("btree", [(0, 1), (3, 3)], {})),
        sc("fees-untouched-held", users=[u("E", [(0, 500, 2, 0)])], fees=("deque", [(0, 1000)], {})),
    ]


COLUMNS = ("tag", "token", "px", "users_before", "fees_before", "order", "users_after", "fees_after",
           "alerts", "status")


def run_one(runner, s):
    r = runner.run(s)
    return [s["tag"], str(s["token"]), str(s["px"]), r["users0"], r["fees0"], r["order"], r["users"],
            r["fees"], r["alerts"], r["status"]]


def rows(runner=None):
    runner = runner or Sweep()
    out = []
    for s in vectors():
        try:
            out.append(run_one(runner, s))
        except X.Halt as exc:
            raise SystemExit("%s: %s" % (s["tag"], exc))
    return out


def render(table):
    head = "# tokens (name, sz, wei): %s\n" % " ".join("%s/%d/%d" % (n.decode(), a, b) for n, a, b in TOKS)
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


MUTANTS = (  # (label, address, original byte, patched byte, scenario tag)
    ("sweep: total-0 return jne -> je at 0x3bfc2ac", 0x3BFC2AC, 0x75, 0x74, "usdc"),
    ("sweep: hold result je -> jne at 0x3bfc2f6", 0x3BFC2F6, 0x74, 0x75, "held-1"),
    ("sweep: debit flag 1 -> 0 at 0x3bfc303", 0x3BFC304, 0x01, 0x00, "usdc"),
    ("sweep: fees + total -> fees + rcx (add r12 -> add rcx) at 0x3bfc339", 0x3BFC33B, 0xE1, 0xC9,
     "fees-existing"),
    ("sweep: saturating jb -> jae at 0x3bfc33c", 0x3BFC33C, 0x72, 0x73, "fees-saturate"),
    ("debit: entry_ntl bound jae -> jb at 0x3bfaac0", 0x3BFAAC1, 0x83, 0x82, "hype-ntl-bound"),
    ("debit: token-0 skip je -> jne at 0x3bfaa85", 0x3BFAA86, 0x84, 0x85, "usdc-ntl-kept"),
)


def self_test(table):
    by = {r[0]: r for r in table}
    cases = {s["tag"]: s for s in vectors()}
    for label, va, old, new, tag in MUTANTS:
        if IMG.blob[IMG.offset(va)] != old:
            raise SystemExit("mutant %s: byte at %#x is %#x, not %#x" % (label, va, IMG.blob[IMG.offset(va)], old))
        try:
            got = run_one(Sweep({va: new}), cases[tag])
            changed = got != by[tag]
            what = "%s | %s" % (got[COLUMNS.index("users_after")][:40], got[COLUMNS.index("fees_after")][:30])
        except (X.Halt, SystemExit) as exc:
            changed, what = True, "halt: %s" % str(exc)[:60]
        if not changed:
            raise SystemExit("mutant %s did not change %s" % (label, tag))
        print("mutant %-72s changes %s -> %s" % (label, tag, what))
    bad = [list(r) for r in table]
    bad[0][COLUMNS.index("users_after")] += "x"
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
    st = [r[COLUMNS.index("order")] for r in table]
    print("%d runs: %d swept, %d refused by the hold, %d with nothing to sweep, %d panics; vectors sha256 %s" % (
        len(table), sum(o.endswith("fees") for o in st), st.count("hold"), st.count("-"),
        sum(r[-1].startswith("panic") for r in table), hashlib.sha256(text.encode()).hexdigest()))


if __name__ == "__main__":
    main()
