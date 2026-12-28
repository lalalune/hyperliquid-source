#!/usr/bin/env python3
"""Run the node #115 RegisterAsset handler 0x2c46270 offline on the Existing route.

0x2c46270 (FDE to 0x2c472b3) is the helper both RegisterAsset dispatch arms call
(0x2c487aa / 0x2c49135 in 0x2c47660). Arguments: RDI out record, RSI exchange,
RDX caller address (20 bytes), RCX registered owner address, R8 / R9 the
action words +0x90 / +0x98, stack +8 the 0x38-byte asset argument, +0x10 the
DEX name String, +0x18 the schema payload (word 0 is 1 << 63 for the Existing
route). This run calls the handler itself, from its first instruction to its
`ret`, with the exchange vectors at their real offsets (+0x7c0 rows, +0x3ac0
states), on a DEX row that the round-6 PrepareNew chain committed first
(RE-007-i3920-dex-registration-commit) and that round-7 Existing steps
(RE-007-i3920-dex-existing-asset-route) filled to the wanted record count.

Every call into .text runs from the pinned binary's bytes, including the
name lookup 0x446af70, the reserve-deployment check 0x45294a0, the fee helper
0x2c4e2c0, the stake gate 0x2c59480 (selector 4) with its requirement collector
0x235a050 and stake lookup 0x3c3bf50, the asset step 0x38b3f90 and the commit
0x38b4550. Only the jemalloc entry points and libc memcpy/memmove/memset/bcmp
are Python stubs. The binary is never executed.

Boundary: the fee helper's charge path (gas price GOT 0x64e6ac8 -> 0x3be5790,
charge GOT 0x64e64a0 -> 0x3bf4fa0) is not run; reaching either target stops
the run and is recorded as `boundary=price|charge` with the fee helper's
byte +0x2c. Fixtures: the exchange block is zero except the two vector
headers, +0x60 (12-byte stamp), +0x3a40 (context tag; 2 = absent), +0x42ae, +0xb9a, and one staking ring map at
exchange +0xd88 +0x228 ({cap 1, ptr, head 0, len 1}; entry key = address,
value at +0x18) when a stake is given.

    python3 -B research/work-items/RE-007-i3920-register-asset-handler/verify.py --check
    python3 -B research/work-items/RE-007-i3920-register-asset-handler/verify.py --write
    python3 -B research/work-items/RE-007-i3920-register-asset-handler/verify.py --self-test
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


R = _load("existing_route_115", "RE-007-i3920-dex-existing-asset-route")
C, V, IMG = R.C, R.V, R.IMG
H = X.HEAP_BASE
EXB = H + 0x1C0000          # exchange block (0x8000 bytes)
# The handler reads the vectors at exchange +0x7c0 / +0x3ac0; the harness writes its
# vector headers there, so the round-6/7 code and the handler see one copy.
V.ROWS_VEC, V.CH_VEC = EXB + 0x7C0, EXB + 0x3AC0
CALLER, OWNER, NAMEBUF, PAY, OUT, STK = (H + 0x1C8000 + 0x100 * i for i in range(6))
ORACLE = HERE / "oracle.tsv"

FDES = {
    "handler": (0x2C46270, 0x2C472B3),
    "fee": (0x2C4E2C0, 0x2C4E548),
    "reserve": (0x45294A0, 0x45295A4),
    "stake": (0x2C59480, 0x2C5995B),
    "lookup": (0x446AF70, 0x446B06E),
}
GOT = {0x64E6A68: 0x446AF70, 0x64E7C50: 0x45294A0, 0x64E6AC8: 0x3BE5790, 0x64E64A0: 0x3BF4FA0,
       0x64E7B50: 0x3C3BF50, 0x64E7C38: 0x38B3F90, 0x64E7C48: 0x38B4550}
BOUNDARY = {0x3BE5790: "price", 0x3BF4FA0: "charge"}
SITES = {  # (va, bytes, meaning)
    0x2C462C0: ("48 b8 cb cc cc cc cc cc cc 0c", "R9 bound 0x0ccccccccccccccb"),
    0x2C463AE: ("48 83 7e 10 03", "record count compared with 3"),
    0x2C463C6: ("ff 15 84 18 8a 03", "reserve check through GOT 0x64e7c50"),
    0x2C463E2: ("83 be 40 3a 00 00 02", "context tag exchange +0x3a40 == 2 -> absent"),
    0x2C46517: ("b9 04 00 00 00", "stake gate selector 4 on the Existing route"),
    0x2C465E1: ("66 41 c7 04 24 f4 00", "0xf4 owner mismatch after the second lookup"),
    0x2C46E33: ("40 80 fd 02", "fee byte 2 -> plain success"),
    0x4529515: ("48 83 e8 03", "reserve allowance: (records - used) - 3"),
    0x452951D: ("48 ba cd cc cc cc cc cc cc cc", "reserve allowance: / 5"),
    0x452952E: ("48 83 c2 07", "reserve allowance: + 7"),
}
CHECKPOINTS = (("reserve", 0x45294A0), ("fee", 0x2C4E2C0), ("stake", 0x2C59480), ("relookup", 0x2C46531),
               ("step", 0x38B3F90), ("commit", 0x38B4550))
UNSET = 0xCD


class Boundary(Exception):
    pass


class Handler(R.Route):
    def __init__(self, patches=None):
        super().__init__(patches)
        for target, label in BOUNDARY.items():
            def stop(vm, label=label):
                raise Boundary("%s reserve=%d" % (label, vm.regs[X.RBP] & 0xFF))
            self.vm.slots[target] = self.vm.calls[target] = stop
        self.vm.real = V.Text(frozenset(self.vm.calls))
        self.stake_seen = None
        inner = self.vm.step

        def step(row):
            if row.va == 0x2C598D6:  # after the stake lookup: (rax, rdx) vs required r12
                rg = self.vm.regs
                self.stake_seen = "req=%d have=%s" % (rg[X.R12], "%d" % rg[X.RDX] if rg[X.RAX] == 1 else "none")
            return inner(row)
        self.vm.step = step

    def build(self, case, fresh=True):
        super().build(case, fresh)
        m = self.mem
        rows, states = m.bytes_at(V.ROWS_VEC, 24), m.bytes_at(V.CH_VEC, 24)
        m.put_bytes(EXB, bytes(0x8000))
        m.put_bytes(V.ROWS_VEC, rows), m.put_bytes(V.CH_VEC, states)
        m.put_bytes(EXB + 0x60, C.STAMP)
        m.put_bytes(H + 0x1C8000, bytes(0x2000))

    def exchange(self):
        return self.mem.bytes_at(EXB, 0x8000) + self.mem.bytes_at(STK, 0x30)

    def handler(self, case, k, s):
        m = self.mem
        row, _state = self.slot(k)
        m.write(row + 0x448, 8, s["used"])
        m.write(EXB + 0x3A40, 4, s["ctx"])  # context enum tag: 2 = absent; 0x2c4e341 tests its first byte
        m.write(EXB + 0x42AE, 1, s["a"]["flag_42ae"]), m.write(EXB + 0xB9A, 1, s["a"]["kind"])
        m.put_bytes(CALLER, s["caller"]), m.put_bytes(OWNER, s["owner"])
        if s["stake"] is not None:
            m.put_bytes(STK, bytes(0x30)), m.put_bytes(STK, s["staker"]), self.q(STK + 0x18, s["stake"])
            base = EXB + 0xD88 + 0x228
            self.q(base, 1), self.q(base + 8, STK), self.q(base + 16, 0), self.q(base + 24, 1)
        consumed = self.spec(s["a"])
        nb = self.own(s["name"])
        if s["name"]:
            consumed.add(nb)
        self.q(NAMEBUF, len(s["name"])), self.q(NAMEBUF + 8, nb), self.q(NAMEBUF + 16, len(s["name"]))
        self.q(PAY, s["word"]), self.q(PAY + 8, 0)
        m.put_bytes(OUT, bytes([UNSET]) * 0x70)

        before_rest, before_k = self.regions(case, k)
        exch0 = self.exchange()
        view0 = self.view(k)
        live0 = dict(self.live)
        owned0 = self.reach([(row, C.ROW), (_state, C.STATE)])
        self.freed = []
        self.vm.seen.clear()
        self.stake_seen = None
        res = dict(boundary="-")
        try:
            self.vm.run(FDES["handler"][0], {X.RDI: OUT, X.RSI: EXB, X.RDX: CALLER, X.RCX: OWNER,
                                             X.R8: s["r8"], X.R9: s["r9"]}, stack=(C.SPEC, NAMEBUF, PAY))
            status = m.read(OUT, 2)
        except Boundary as exc:
            status, res["boundary"] = None, str(exc)
        res["reached"] = ",".join(n for n, va in CHECKPOINTS if va in self.vm.seen) or "-"
        res["stake"] = self.stake_seen or "-"
        after_rest, after_k = self.regions(case, k)
        if after_rest != before_rest:
            raise X.Halt("handler changed a registry byte outside row %d / state %d" % (k, k))
        if self.exchange() != exch0:
            raise X.Halt("handler changed the exchange block")
        res["row448"] = "%d" % m.read(row + 0x448, 8)
        if status is None:  # stopped at the charge boundary: nothing written yet
            if after_k != before_k:
                raise X.Halt("registry changed before the charge boundary")
            res.update(status="-", detail="-", effect="same", n=str(len(view0["records"])), record="-")
            return res
        res["status"] = "%#x" % status
        static = {p for p, _ in self.static_owned()}
        new = set(self.live) - set(live0)
        gone = set(live0) - set(self.live)
        if status != 0x1A2:
            res["detail"] = self.detail(OUT).replace("w8=%x" % NAMEBUF, "w8=&name")
            if after_k != before_k:
                raise X.Halt("rejected handler changed row/state %d" % k)
            owned = {p for p in (m.read(OUT + o, 8) for o in range(8, 0x70, 8)) if p in self.live}
            if owned:
                res["detail"] += " owns=" + ",".join("%d" % self.live[p] for p in sorted(owned))
            if new - static - owned or (set(self.live) & consumed) - owned or gone - consumed:
                raise X.Halt("handler rejection leaks: new %s kept %s gone %s" % (
                    sorted(map(hex, new - static - owned)), sorted(map(hex, (set(self.live) & consumed) - owned)),
                    sorted(map(hex, gone - consumed))))
            res.update(effect="same", n=str(len(view0["records"])), record="-")
            return res
        res["detail"] = "-"
        owned1 = self.reach([(row, C.ROW), (_state, C.STATE)])
        if new - owned1 - static or gone - owned0 - consumed or (set(self.live) & consumed) - owned1:
            raise X.Halt("handler success ownership: new %s gone %s" % (
                sorted(map(hex, new - owned1 - static)), sorted(map(hex, gone - owned0 - consumed))))
        if nb in self.live:
            raise X.Halt("name buffer not freed")
        view1 = self.view(k)
        for key in ("records", "lanes", "entries"):
            if view1[key][:-1] != view0[key] or len(view1[key]) != len(view0[key]) + 1:
                raise X.Halt("row %d %s: not one appended item" % (k, key))
        res.update(effect="row-%d" % k, n=str(len(view1["records"])), record=view1["records"][-1])
        return res


# -- vectors -----------------------------------------------------------------
D = bytes([0x5D] * 20)       # the committed row's deployer (RE-007-i3920-dex-creation-limits D)
OTHER = bytes([0x77] * 20)
ZERO = bytes(20)
REQ = 100000                 # observed requirement for one kind-0 DEX (req= column)
BOUND = 0x0CCCCCCCCCCCCCCB


def sc(tag, pre=0, coin=b"xyz:NEW", px=b"10.5", main_assets=(b"BTC", b"ETH"), kind=0, **kw):
    s = dict(tag=tag, pre=pre, used=0, name=b"xyz", caller=D, owner=D, r8=0, r9=0, ctx=0, stake=REQ,
             staker=None, word=1 << 63, main_assets=list(main_assets), kind=kind)
    s.update(kw)
    s["staker"] = s["staker"] or s["owner"]
    s["a"] = R._a(coin, px=px, kind=kind, flag_42ae=0)
    return s


def vectors():
    v = [
        sc("ok-1"), sc("ok-2", pre=1), sc("ok-stake-more", stake=10 ** 12),
        sc("stake-short", stake=REQ - 1), sc("stake-none", stake=None), sc("stake-other-key", staker=OTHER),
        sc("delegate", caller=OTHER), sc("zero-caller", caller=ZERO), sc("zero-caller-ctx-absent", caller=ZERO, ctx=2),
        sc("ctx-absent", ctx=2), sc("ctx-absent-3", pre=2, ctx=2),
        sc("owner-other", owner=OTHER), sc("owner-zero", owner=ZERO, stake=None),
        sc("name-miss", name=b"abc"), sc("name-case", name=b"XYZ"), sc("name-101", name=b"x" * 101),
        sc("name-100-miss", name=b"x" * 100),
        sc("main", name=b""), sc("main-3-reserve", name=b"", main_assets=(b"BTC", b"ETH", b"SOL"), r8=1),
        sc("main-3", name=b"", main_assets=(b"BTC", b"ETH", b"SOL")),
        sc("bound-over", r8=1, r9=BOUND + 1), sc("bound-at", r8=1, r9=BOUND), sc("bound-bit0-clear", r8=2, r9=2 ** 64 - 1),
        sc("bound-over-name-101", r8=1, r9=BOUND + 1, name=b"x" * 101),
        sc("charge-3", pre=2), sc("reserve-3-ctx1", pre=2, r8=1, ctx=1), sc("charge-3-value", pre=2, r8=1, r9=5), sc("charge-3-bit0-clear", pre=2, r8=2, r9=0),
        sc("reserve-3", pre=2, r8=1), sc("reserve-3-used-6", pre=2, r8=1, used=6),
        sc("reserve-3-used-7", pre=2, r8=1, used=7), sc("reserve-2-used-7", pre=1, r8=1, used=7),
        sc("reserve-3-used-7-zero-caller", pre=2, r8=1, used=7, caller=ZERO),
        sc("reserve-3-used-7-ctx-absent", pre=2, r8=1, used=7, ctx=2),
        sc("reserve-14-used-7", pre=13, r8=1, used=7), sc("reserve-15-used-7", pre=14, r8=1, used=7),
        sc("zero-caller-3", pre=2, caller=ZERO), sc("zero-caller-3-reserve", pre=2, r8=1, caller=ZERO),
        sc("step-dup-coin", coin=b"xyz:TEST"), sc("step-bad-prefix", coin=b"abc:X"),
        sc("step-limit", pre=14, caller=ZERO),
    ]
    return v


COLUMNS = ("tag", "pre", "used", "main_assets", "name", "caller", "owner", "r8", "r9", "ctx", "stake",
           "staker", "word", "coin", "px", "status", "detail", "boundary", "reached", "stake_check", "effect", "n",
           "record", "row448")
ADDR = {D: "D", OTHER: "O", ZERO: "Z"}


def run_one(runner, s):
    c, pre = R.scenario([R._a(b"xyz:P%d" % i, px=b"%d" % (i + 1)) for i in range(s["pre"])],
                        main_assets=s["main_assets"], b9a_asset=s["kind"])
    first = runner.chain(c)
    if first["commit"] != "0x1a2":
        raise X.Halt("%s: PrepareNew chain did not commit" % s["tag"])
    k = c["perp_count"]
    for a in pre:
        if runner.existing(c, k, a)["asset"] != "0x1a2":
            raise X.Halt("%s: preparatory Existing step rejected" % s["tag"])
    r = runner.handler(c, k, s)
    a = s["a"]
    return [s["tag"], str(s["pre"]), str(s["used"]), ",".join(n.decode() for n in s["main_assets"]),
            s["name"].hex() or "-", ADDR[s["caller"]], ADDR[s["owner"]], "%d" % s["r8"], "%x" % s["r9"],
            str(s["ctx"]), "-" if s["stake"] is None else str(s["stake"]), ADDR[s["staker"]],
            "%x" % s["word"], a["coin"].hex(), a["px"].hex(), r["status"], r["detail"], r["boundary"], r["reached"],
            r["stake"], r["effect"], r["n"], r["record"], r["row448"]]


def oracle_rows(runner, only=None):
    rows = []
    for s in vectors():
        if only and s["tag"] != only:
            continue
        try:
            row = run_one(runner, s)
        except (X.Halt, R.Panic) as exc:
            raise SystemExit("%s: %s" % (s["tag"], exc))
        if row:
            rows.append(row)
    return rows


# -- 0x45294a0 alone ---------------------------------------------------------
def reserve_grid(runner):
    """Run the reserve-deployment check on a bare 0x510-byte row for (records, used, Main)."""
    m = runner.mem
    out = []
    edges = [0, 1, 2, 3, 4, 7, 8, 9, 12, 13, 47, 48, 2 ** 63, 2 ** 64 - 1]
    cases = [(n, u, False) for n in range(0, 64) for u in range(0, 20)]
    cases += [(n, u, False) for n in edges for u in edges]
    cases += [(n, u, True) for n in (0, 3, 50) for u in (0, 100)]
    row = H + 0x1CA000
    for n, used, main in cases:
        m.put_bytes(row, bytes(C.ROW))
        runner.q(row + 0x10, n), runner.q(row + 0x448, used)
        runner.q(row + 0x378, 1 << 63 if main else 0)
        m.put_bytes(OUT, bytes([UNSET]) * 0x70)
        live0 = dict(runner.live)
        runner.vm.run(FDES["reserve"][0], {X.RDI: OUT, X.RSI: row})
        status = m.read(OUT, 2)
        detail = runner.detail(OUT) if status != 0x1A2 else "-"
        new = set(runner.live) - set(live0)
        if status == 0x1A2 and new or status == 0xF0 and new != {m.read(OUT + 0x10, 8)}:
            raise X.Halt("reserve check allocation %r" % sorted(map(hex, new)))
        for p in new:
            del runner.live[p]
        out.append("%d\t%d\t%d\t%#x\t%s" % (n, used, main, status, detail))
    return out


def render(rows, grid):
    return ("\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)
            + "# reserve-check 0x45294a0: records\tused\tmain\tstatus\tdetail\n" + "".join("R\t" + g + "\n" for g in grid))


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
    for a, n, text in ((0x7D3C12, 46, b"reserve deployments not available for main dex"),
                       (0x458640, 32, b"no reserve deployments remaining")):
        if IMG.blob[IMG.offset(a):IMG.offset(a) + n] != text:
            raise SystemExit("message at %#x" % a)


# (label, address, original byte, patched byte, scenario tag)
MUTANTS = (
    ("record-count cutoff cmp $3 -> $2 at 0x2c463ae", 0x2C463B2, 0x03, 0x02, "ok-2"),
    ("context tag 2 -> 3 at 0x2c463e2", 0x2C463E8, 0x02, 0x03, "ctx-absent"),
    ("stake selector 4 -> 0 at 0x2c46517", 0x2C46518, 0x04, 0x00, "ok-1"),
    ("fee success byte 2 -> 1 at 0x2c46e33", 0x2C46E36, 0x02, 0x01, "zero-caller"),
    ("reserve allowance +7 -> +8 at 0x452952e", 0x4529531, 0x07, 0x08, "reserve-3-used-7"),
    ("reserve allowance -3 -> -2 at 0x4529515", 0x4529518, 0x03, 0x02, "reserve-14-used-7"),
)


def self_test(rows):
    by = {r[0]: r for r in rows}
    cases = {s["tag"]: s for s in vectors()}
    for label, va, old, new, tag in MUTANTS:
        if IMG.blob[IMG.offset(va)] != old:
            raise SystemExit("mutant %s: byte at %#x is not %#x" % (label, va, old))
        try:
            got = run_one(Handler({va: new}), cases[tag])
            changed, what = got != by[tag], "status %s boundary %s" % (got[COLUMNS.index("status")],
                                                                       got[COLUMNS.index("boundary")])
        except (X.Halt, R.Panic, SystemExit) as exc:
            changed, what = True, "halt: %s" % str(exc)[:70]
        if not changed:
            raise SystemExit("mutant %s did not change %s" % (label, tag))
        print("mutant %-52s changes %s -> %s" % (label, tag, what))
    bad = [list(r) for r in rows]
    bad[0][COLUMNS.index("status")] = "0x1a3"
    if render(bad, []) == render(rows, []):
        raise SystemExit("corrupted oracle row was not detected")
    print("oracle corruption control: detected")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args()
    check_static()
    runner = Handler()
    rows = oracle_rows(runner, args.only)
    if args.only:
        for col, val in zip(COLUMNS, rows[0] if rows else []):
            print("%-12s %s" % (col, val))
        return
    grid = reserve_grid(runner)
    text = render(rows, grid)
    if args.self_test:
        self_test(rows)
    if args.write:
        ORACLE.write_text(text, encoding="utf-8")
    elif args.check:
        if ORACLE.read_text(encoding="utf-8") != text:
            raise SystemExit("oracle.tsv differs from the #115 run")
    else:
        sys.stdout.write(text)
    ok = sum(r[COLUMNS.index("status")] == "0x1a2" for r in rows)
    stop = sum(r[COLUMNS.index("boundary")] != "-" for r in rows)
    print("%d handler runs: %d accepted (only row k / state k changed), %d stopped at the charge boundary, "
          "%d rejected (registry unchanged, nothing leaked); %d reserve-check runs" % (
              len(rows), ok, stop, len(rows) - ok - stop, len(grid)), file=sys.stderr)


if __name__ == "__main__":
    main()
