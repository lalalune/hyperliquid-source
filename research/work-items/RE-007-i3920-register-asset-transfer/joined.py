#!/usr/bin/env python3
"""Run the node #115 RegisterAsset handler 0x2c46270 with its real fee transfer 0x2a80930.

Round 9 (RE-007-i3920-register-asset-charge) ran the handler on the Existing
route up to a stand-in for the transfer 0x2a80930; round 10
(RE-007-i3920-register-asset-transfer) ran the transfer alone. Here the stand-in
is removed: the handler, its fee helper 0x2c4e2c0, the charge check 0x3bf4fa0,
the stake gate, asset step, commit, the transfer with every callee and the
handler's tail (row lookup 0x446b3f0, +0x448 counter) all run from the pinned
binary's bytes. Python stand-ins: jemalloc, libc mem*, the panic entry points,
the alert 0x4524e40 (recorded, returns), and 0x421dc00 (halts; exchange dword
+0 stays 0). The binary is never executed.

The spot ledger is the round-10 layout: the user IndexMap at exchange +0x3f0
gets a real hashbrown table (SipHash-1-3 with the round-10 keys), so both the
charge check's lookup 0x4716cc0 (its hashed path for two or more rows) and the
transfer's 0x3bf4b00 / 0x3bfa910 find the payer; tokens Vec at +0xa8,
token_fees_collected at +0x5b0. All requests are reserve requests on a context
whose first byte is 1 (fixed price +0x3a48, token +0x3a70), so the gas price
helpers are not reached.

    python3 -B research/work-items/RE-007-i3920-register-asset-transfer/joined.py --check --self-test
"""
from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402


def _load(name, rel, file="verify.py"):
    spec = importlib.util.spec_from_file_location(name, ROOT / "research/work-items" / rel / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CH = _load("register_asset_charge_115", "RE-007-i3920-register-asset-charge")
T = _load("register_asset_transfer_115", "RE-007-i3920-register-asset-transfer")
HV, R, C, V, IMG = CH.HV, CH.R, CH.C, CH.V, CH.IMG
H, EXB, CTX = CH.H, CH.EXB, CH.CTX
USERS, FEES, TOKENS = EXB + 0x3F0, EXB + 0x5B0, CH.SPOT
ORACLE = HERE / "joined.tsv"
TRANSFER = T.FDES["transfer"][0]
CHECKPOINTS = (("charge", 0x3BF4FA0), ("hashed", 0x4717440), ("stake", 0x2C59480), ("commit", 0x38B4550),
               ("transfer", TRANSFER), ("hold", 0x3BF4B00), ("debit", 0x3BFA910), ("fees", 0x2DBAF90),
               ("sink", 0x3FBB2A0), ("tail", 0x446B3F0))
SITE = (0x2C47148, "e8 e3 97 e3 ff")  # the handler's call of 0x2a80930


class Joined(CH.Charge):
    def __init__(self, patches=None):
        super().__init__(patches)
        vm = self.vm
        vm.slots.pop(TRANSFER, None), vm.calls.pop(TRANSFER, None)
        rel = IMG.relative()
        hooks = {T.ALERT: self.alert}
        for slot, label in T.PANICS.items():
            if rel[slot] not in vm.calls:
                hooks[rel[slot]] = self.panic(label)
        vm.slots.update(hooks), vm.calls.update(hooks)
        vm.real = V.Text(frozenset(vm.calls))
        inner = vm.step

        def step(row):
            if row.va == TRANSFER:
                r, m = vm.regs, vm.memory
                self.transfers.append("price=%d token=%d reserve=%d payer=%s" % (
                    m.read(r[X.RCX], 8), m.read(r[X.RCX] + 8, 8), m.read(r[X.RCX] + 0x10, 1),
                    HV.ADDR.get(m.bytes_at(r[X.RDX], 20), "?")))
            return inner(row)
        vm.step = step

    def alert(self, vm):
        self.alerts.append("%#x" % vm.regs[X.RSI])

    def panic(self, label):
        def hook(vm):
            raise T.Panic(label)
        return hook

    def buf(self, size):
        self.cursor = (self.cursor + 15) & ~15
        at = self.cursor
        self.cursor += size
        self.live[at] = size
        self.mem.put_bytes(at, bytes(size))
        return at

    def ledger(self, s):
        """Tokens, the user IndexMap with its table, and token_fees_collected."""
        m = self.mem
        toks = T.TOKS
        m.put_bytes(TOKENS, bytes(CH.SPOT_SIZE))
        for i, (name, sz, wei) in enumerate(toks):
            row = TOKENS + 0x158 * i
            m.put_bytes(TOKENS + 0x2000 + 0x20 * i, name)
            self.q(row + 0x30, len(name)), self.q(row + 0x38, TOKENS + 0x2000 + 0x20 * i), self.q(row + 0x40, len(name))
            m.write(row + 0x48, 1, sz), m.write(row + 0x49, 1, wei)
        self.q(EXB + 0xA8, len(toks)), self.q(EXB + 0xB0, TOKENS), self.q(EXB + 0xB8, len(toks))
        users = s["users"]
        n = len(users)
        ptr = self.buf(0x70 * n) if n else 8
        hashes = []
        for i, (who, entries) in enumerate(users):
            row = ptr + 0x70 * i
            key = HV.ADDR_R[who]
            h = T.sip13(T.K0, T.K1, key)
            hashes.append(h)
            ent = sorted(entries)
            dq = self.buf(32 * len(ent)) if ent else 8
            for j, e in enumerate(ent):
                for w, val in enumerate(e):
                    self.q(dq + 32 * j + 8 * w, val)
            self.q(row, len(ent)), self.q(row + 8, dq), self.q(row + 16, 0), self.q(row + 24, len(ent))
            self.q(row + 0x28, 8), self.q(row + 0x50, h)
            m.put_bytes(row + 0x58, key)
        if n:
            buckets = T.buckets_for(n)
            base = self.buf(((8 * buckets + 15) & ~15) + buckets + 16)
            ctrl = base + ((8 * buckets + 15) & ~15)
            cb, slots = T.table_model(hashes, buckets)
            m.put_bytes(ctrl, bytes(cb))
            for sl, idx in slots.items():
                self.q(ctrl - 8 * (sl + 1), idx)
            mask, growth = buckets - 1, T.capacity_of(buckets - 1) - n
        else:
            ctrl, mask, growth = T.EMPTY_GROUP, 0, 0
        for k, v in enumerate((n, ptr, n, ctrl, mask, growth, n, T.K0, T.K1)):
            self.q(USERS + 8 * k, v)
        fees = sorted(s["fees"])
        fp = self.buf(16 * len(fees)) if fees else 8
        for j, (t, a) in enumerate(fees):
            self.q(fp + 16 * j, t), self.q(fp + 16 * j + 8, a)
        self.q(FEES, len(fees)), self.q(FEES + 8, fp), self.q(FEES + 16, 0), self.q(FEES + 24, len(fees))

    def read_ledger(self):
        m = self.mem
        refs = set()
        cap, ptr, n, ctrl, mask, growth, items, k0, k1 = (m.read(USERS + 8 * k, 8) for k in range(9))
        if items != n or (k0, k1) != (T.K0, T.K1) or (mask and growth + n != T.capacity_of(mask)):
            raise X.Halt("user map header")
        if cap:
            refs.add(ptr)
        if mask:
            refs.add(ctrl - ((8 * (mask + 1) + 15) & ~15))
        users = []
        for i in range(n):
            row = ptr + 0x70 * i
            key = m.bytes_at(row + 0x58, 20)
            if m.read(row + 0x50, 8) != T.sip13(k0, k1, key):
                raise X.Halt("stored user hash")
            dcap, dptr, head, dn = (m.read(row + 8 * w, 8) for w in range(4))
            if dcap == 1 << 63:
                raise X.Halt("token map turned into a tree")
            if dcap:
                refs.add(dptr)
            ent = [tuple(m.read(dptr + 32 * ((head + j) % dcap) + 8 * w, 8) for w in range(4)) for j in range(dn)]
            users.append("%s:%s" % (HV.ADDR.get(key, key.hex()), ",".join("/".join("%d" % w for w in e) for e in ent)))
        fcap, fptr, fhead, fn = (m.read(FEES + 8 * w, 8) for w in range(4))
        if fcap == 1 << 63:
            raise X.Halt("fee map turned into a tree")
        if fcap:
            refs.add(fptr)
        fees = ",".join("%d/%d" % tuple(m.read(fptr + 16 * ((fhead + j) % fcap) + 8 * w, 8) for w in range(2))
                        for j in range(fn))
        return ";".join(users) or "-", fees or "-", refs

    def joined_run(self, case, k, s):
        m = self.mem
        row, state = self.slot(k)
        m.write(row + 0x448, 8, s["used"])
        m.write(CTX, 4, s["ctx"]), self.q(CTX + 8, s["price"]), self.q(CTX + 0x30, s["token"])
        m.write(EXB + 0x42AE, 1, s["a"]["flag_42ae"]), m.write(EXB + 0xB9A, 1, s["a"]["kind"])
        m.put_bytes(HV.CALLER, s["caller"]), m.put_bytes(HV.OWNER, s["owner"])
        if s["stake"] is not None:
            m.put_bytes(HV.STK, bytes(0x30)), m.put_bytes(HV.STK, s["staker"]), self.q(HV.STK + 0x18, s["stake"])
            base = EXB + 0xD88 + 0x228
            self.q(base, 1), self.q(base + 8, HV.STK), self.q(base + 16, 0), self.q(base + 24, 1)
        self.ledger(s)
        consumed = self.spec(s["a"])
        nb = self.own(s["name"])
        if s["name"]:
            consumed.add(nb)
        self.q(HV.NAMEBUF, len(s["name"])), self.q(HV.NAMEBUF + 8, nb), self.q(HV.NAMEBUF + 16, len(s["name"]))
        self.q(HV.PAY, s["word"]), self.q(HV.PAY + 8, 0)
        m.put_bytes(HV.OUT, bytes([HV.UNSET]) * 0x70)

        before_rest, before_k = self.regions(case, k)
        exb0 = m.bytes_at(EXB, 0x8000)
        users0, fees0, refs0 = self.read_ledger()
        view0 = self.view(k)
        live0 = dict(self.live)
        owned0 = self.reach([(row, C.ROW), (state, C.STATE)])
        self.freed, self.transfers, self.charges, self.alerts = [], [], [], []
        self.vm.seen.clear()
        try:
            self.vm.run(CH.FDES["handler"][0], {X.RDI: HV.OUT, X.RSI: EXB, X.RDX: HV.CALLER, X.RCX: HV.OWNER,
                                                X.R8: s["r8"], X.R9: s["r9"]}, stack=(C.SPEC, HV.NAMEBUF, HV.PAY))
            status = "%#x" % m.read(HV.OUT, 2)
        except HV.Boundary as exc:
            raise X.Halt("boundary %s" % exc)
        res = dict(status=status)
        res["reached"] = ",".join(n for n, va in CHECKPOINTS if va in self.vm.seen) or "-"
        res["transfer"] = ";".join(self.transfers) or "-"
        res["alerts"] = ",".join(self.alerts) or "-"
        if len(self.transfers) > 1:
            raise X.Halt("transfer reached twice")
        after_rest, after_k = self.regions(case, k)
        if after_rest != before_rest:
            raise X.Halt("handler changed a registry byte outside row %d / state %d" % (k, k))
        exb1 = m.bytes_at(EXB, 0x8000)
        for lo, hi in ((0, 0x3F0), (0x3F0 + 0x48, 0x5B0), (0x5B0 + 0x20, 0x8000)):
            if exb0[lo:hi] != exb1[lo:hi]:
                raise X.Halt("exchange bytes %#x..%#x changed" % (lo, hi))
        users1, fees1, refs1 = self.read_ledger()
        if not self.transfers and (users1, fees1) != (users0, fees0):
            raise X.Halt("spot ledger changed without the transfer")
        res.update(users0=users0, fees0=fees0, users1=users1, fees1=fees1, row448="%d" % m.read(row + 0x448, 8))
        view1 = self.view(k)
        appended = len(view1["records"]) == len(view0["records"]) + 1
        if appended:
            for key in ("records", "lanes", "entries"):
                if view1[key][:-1] != view0[key] or len(view1[key]) != len(view0[key]) + 1:
                    raise X.Halt("row %d %s: not one appended item" % (k, key))
            res.update(effect="row-%d" % k, n=str(len(view1["records"])), record=view1["records"][-1])
        else:
            if after_k != before_k or view1 != view0:
                raise X.Halt("row %d changed without an appended record" % k)
            res.update(effect="same", n=str(len(view0["records"])), record="-")
        if self.transfers and not appended:
            raise X.Halt("transfer called before any record was appended")
        static = {p for p, _ in self.static_owned()}
        new = set(self.live) - set(live0)
        gone = set(live0) - set(self.live)
        res["detail"] = "-" if status == "0x1a2" else self.detail(HV.OUT).replace("w8=%x" % HV.NAMEBUF, "w8=&name")
        if appended:
            owned1 = self.reach([(row, C.ROW), (state, C.STATE)])
            if new - owned1 - static - refs1 or gone - owned0 - consumed - refs0:
                raise X.Halt("ownership after the commit: new %s gone %s" % (
                    sorted(map(hex, new - owned1 - static - refs1)), sorted(map(hex, gone - owned0 - consumed - refs0))))
            if nb in self.live:
                raise X.Halt("name buffer not freed")
        else:
            if after_k != before_k:
                raise X.Halt("rejected handler changed row/state %d" % k)
            owned = {p for p in (m.read(HV.OUT + o, 8) for o in range(8, 0x70, 8)) if p in self.live}
            if new - static - owned - refs1 or (set(self.live) & consumed) - owned or gone - consumed - refs0:
                raise X.Halt("handler rejection leaks")
        return res


# -- vectors -----------------------------------------------------------------
D, OTHER = HV.D, HV.OTHER
HV.ADDR_R.update(P=T.ADDR["P"], Q=T.ADDR["Q"])
HV.ADDR.update({T.ADDR["P"]: "P", T.ADDR["Q"]: "Q"})
NTOK = len(T.TOKS)


def jc(tag, price, token=0, users=(), fees=(), pre=2, **kw):
    s = HV.sc(tag, pre=pre, r8=1, ctx=1, **kw)
    s.update(price=price, token=token, users=list(users), fees=list(fees))
    return s


def vectors():
    d1 = [("D", [(0, 1000, 100, 0)])]
    four = [("O", [(0, 5, 0, 0)]), ("P", [(2, 7, 0, 0)]), ("D", [(0, 1000, 100, 0), (2, 50, 0, 9)]), ("Q", [])]
    return [
        jc("one-row-300", 300, users=d1), jc("one-row-exact", 900, users=d1, used=6),
        jc("one-row-over", 901, users=d1),
        jc("four-rows-hype", 20, token=2, users=four, fees=[(2, 5)]), jc("four-rows-usdc", 900, users=four),
        jc("four-rows-over", 51, token=2, users=four),
        jc("four-rows-missing-token", 1, token=1, users=four),
        jc("fees-saturate", 300, users=d1, fees=[(0, 2 ** 64 - 101)]),
        jc("no-rows-p0", 0), jc("no-rows-p0-used7", 0, used=7),
        jc("p0-new-row", 0, token=2, users=[("O", [(0, 5, 0, 0)])]),
        jc("token-past-count-p0", 0, token=NTOK, users=d1),
        jc("token-past-count-p0-4rows", 0, token=NTOK + 3, users=four),
        jc("token-past-count-p1", 1, token=NTOK, users=d1),
        jc("owner-pays-not", 300, users=[("O", [(0, 1000, 0, 0)])], owner=OTHER, staker=D),
        jc("free-2", 300, users=d1, pre=1),
    ]


COLUMNS = ("tag", "pre", "used", "price", "token", "users_before", "fees_before", "status", "detail", "reached",
           "transfer", "alerts", "users_after", "fees_after", "effect", "n", "record", "row448")


def run_one(runner, s):
    c, pre = R.scenario([R._a(b"xyz:P%d" % i, px=b"%d" % (i + 1)) for i in range(s["pre"])],
                        main_assets=s["main_assets"], b9a_asset=s["kind"])
    if runner.chain(c)["commit"] != "0x1a2":
        raise X.Halt("%s: PrepareNew chain did not commit" % s["tag"])
    k = c["perp_count"]
    for a in pre:
        if runner.existing(c, k, a)["asset"] != "0x1a2":
            raise X.Halt("%s: preparatory Existing step rejected" % s["tag"])
    r = runner.joined_run(c, k, s)
    return [s["tag"], str(s["pre"]), str(s["used"]), str(s["price"]), str(s["token"]), r["users0"], r["fees0"],
            r["status"], r["detail"], r["reached"], r["transfer"], r["alerts"], r["users1"], r["fees1"],
            r["effect"], r["n"], r["record"], r["row448"]]


def oracle_rows(runner, only=None):
    rows = []
    for s in vectors():
        if only and s["tag"] != only:
            continue
        try:
            rows.append(run_one(runner, s))
        except (X.Halt, R.Panic, T.Panic) as exc:
            raise SystemExit("%s: %s" % (s["tag"], exc))
    return rows


def render(rows):
    return "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)


MUTANTS = (  # (label, address, original byte, patched byte, scenario tag)
    ("transfer: token bound jae -> jb at 0x3bf4b14", 0x3BF4B15, 0x83, 0x82, "token-past-count-p0"),
    ("tail: counter only for reserve byte 1 -> 2 at 0x2c47156", 0x2C47159, 0x01, 0x02, "one-row-300"),
    ("transfer: debit flag 1 -> 0 at 0x2a809cf", 0x2A809D0, 0x01, 0x00, "four-rows-hype"),
)


def self_test(rows):
    by = {r[0]: r for r in rows}
    cases = {s["tag"]: s for s in vectors()}
    for label, va, old, new, tag in MUTANTS:
        if IMG.blob[IMG.offset(va)] != old:
            raise SystemExit("mutant %s: byte at %#x is not %#x" % (label, va, old))
        try:
            got = run_one(Joined({va: new}), cases[tag])
            changed, what = got != by[tag], "status %s row448 %s" % (got[COLUMNS.index("status")], got[-1])
        except (X.Halt, R.Panic, T.Panic, SystemExit) as exc:
            changed, what = True, "halt: %s" % str(exc)[:70]
        if not changed:
            raise SystemExit("mutant %s did not change %s" % (label, tag))
        print("mutant %-60s changes %s -> %s" % (label, tag, what))
    bad = [list(r) for r in rows]
    bad[0][COLUMNS.index("status")] = "0x1a3"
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
    CH.check_static(), T.check_static()
    got = IMG.blob[IMG.offset(SITE[0]):IMG.offset(SITE[0]) + 5]
    if got != bytes.fromhex(SITE[1]):
        raise SystemExit("handler call of 0x2a80930 not at 0x2c47148")
    runner = Joined()
    rows = oracle_rows(runner, args.only)
    if args.only:
        for col, val in zip(COLUMNS, rows[0] if rows else []):
            print("%-13s %s" % (col, val))
        return
    text = render(rows)
    if args.self_test:
        self_test(rows)
    if args.write:
        ORACLE.write_text(text)
    elif args.check:
        if ORACLE.read_text() != text:
            raise SystemExit("joined.tsv differs from the #115 run")
    else:
        sys.stdout.write(text)
    st = [r[COLUMNS.index("status")] for r in rows]
    print("%d handler runs with the real transfer: %d returned 0x1a2, %d 0x18f; %d reached the transfer" % (
        len(rows), st.count("0x1a2"), st.count("0x18f"), sum(r[COLUMNS.index("transfer")] != "-" for r in rows)),
        file=sys.stderr)


if __name__ == "__main__":
    main()
