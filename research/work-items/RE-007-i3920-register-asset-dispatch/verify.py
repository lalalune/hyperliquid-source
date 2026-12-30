#!/usr/bin/env python3
"""Run the node #115 deploy dispatcher 0x2c47660 on RegisterAsset (raw tags 0 and 1).

Round 10 (RE-007-i3920-register-asset-transfer/joined.py) ran the RegisterAsset
handler 0x2c46270 with its real fee transfer: a context token at or past the
token count with price 0 commits the record and then returns the transfer's
0x18f. This packet asks whether the code above the handler undoes that record.

It runs the dispatcher 0x2c47660 (FDE to 0x2c4d2e9) from its first instruction
to its `ret` on a raw action image, with the joined.py fixture (real registry
vectors at exchange +0x7c0 / +0x3ac0, real hashbrown spot ledger, fixed-price
context). The dispatcher's own prefix runs: name bound (+0x88 < 0x65 at
0x2c47764), row lookup 0x446af70 (GOT 0x64e6a68), the Existing test of action
word +8 (0x2c47af3), the disabled / Main / owner / sub-deployer checks at
0x2c4834f..0x2c48732 (selector 8), the marshalling of the image into the
handler's register and stack arguments (raw 0 at 0x2c487aa, raw 1 at
0x2c49135), the handler with every callee, and the result copy and action drop
(tables 0x60adac / 0x60ad20 / 0x60adf4). Python stand-ins are those of
joined.py: jemalloc, libc mem*, panics, the alert 0x4524e40 and 0x421dc00.
The binary is never executed.

At the handler entry the run records the arguments the dispatcher built
(RCX owner, R8/R9, the three stack structures) and requires them to equal the
fields of the image; the raw 0 image's byte +0x74 reaches the handler doubled
(`add cl, cl` at 0x2c4882f), raw 1 copies it unchanged.

Per run: no registry byte outside row 2 / state 2 changes, exchange bytes
outside the two ledger maps are unchanged, no allocation leaks (the image's
buffers are consumed), and, when the handler was reached, row 2 / state 2, the
counter and the spot ledger after the dispatcher's `ret` must equal the
joined.py handler run of the same scenario (joined.tsv): the dispatcher adds
and removes nothing after the handler, including on 0x18f after the commit.

    python3 -B research/work-items/RE-007-i3920-register-asset-dispatch/verify.py --check --self-test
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

_spec = importlib.util.spec_from_file_location(
    "register_asset_joined_115", ROOT / "research/work-items/RE-007-i3920-register-asset-transfer/joined.py")
J = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(J)
CH, HV, R, C, V, T, IMG = J.CH, J.HV, J.R, J.C, J.V, J.T, J.IMG
H, EXB, CTX = J.H, J.EXB, J.CTX

ORACLE = HERE / "dispatch.tsv"
DISPATCH, DISPATCH_END = 0x2C47660, 0x2C4D2E9
HANDLER = 0x2C46270
ACTION = H + 0x1C8000 + 0x800    # 0xa0-byte raw action image
DOUT = H + 0x1C8000 + 0x900      # 0x80-byte dispatcher result
UNSET = 0xCD
EXISTING = 1 << 63

# Instruction anchors (address, bytes, meaning); verify.py-style static checks.
SITES = (
    (0x2C47690, "44 0f b6 21", "movzbl (%rcx),%r12d: raw tag"),
    (0x2C47764, "48 83 f9 65", "cmp $0x65,%rcx: DEX name bound for raw 0/1"),
    (0x2C47ABD, "ff 15 a5 ef 89 03", "call *0x64e6a68: row lookup 0x446af70"),
    (0x2C47AF3, "4c 39 f0", "cmp %r14,%rax: action word +8 against 1<<63 (Existing)"),
    (0x2C47A67, "b1 08", "mov $8,%cl: selector 8 (RegisterAsset)"),
    (0x2C4835F, "80 bb 68 04 00 00 00", "cmpb $0,0x468(%rbx): disabled row -> 0x178"),
    (0x2C4882F, "00 c9", "add %cl,%cl: raw 0 byte +0x74 doubled"),
    (0x2C48899, "e8 d2 d9 ff ff", "call 0x2c46270 (raw 0)"),
    (0x2C488A2, "66 81 bc 24 f0 00 00 00 a2 01", "cmpw $0x1a2: handler success"),
    (0x2C48911, "c6 45 00 0f", "movb $0xf,(%rbp): error result"),
    (0x2C4923D, "e8 2e d0 ff ff", "call 0x2c46270 (raw 1)"),
    (0x2C492B5, "c6 45 00 0f", "movb $0xf,(%rbp): error result (raw 1)"),
    (0x2C4B0A1, "c6 45 00 0e", "movb $0xe,(%rbp): success result"),
    # Frames above the dispatcher (decoded only, not run): each returns or
    # loops on without touching the registry after an Err result.
    (0x294767D, "e8 de ff 2f 00", "0x29467e0 calls the dispatcher"),
    (0x2947682, "4c 89 e8", "0x29467e0: mov %r13,%rax right after the call (returns the out pointer)"),
    (0x2C1C9E1, "e8 fa 9d d2 ff", "0x2c1c680 calls 0x29467e0"),
    (0x2C1C9E6, "e9 98 01 00 00", "0x2c1c680: jmp to its epilogue 0x2c1cb83"),
    (0x2BDB134, "e8 47 15 04 00", "0x2bda7c0 calls 0x2c1c680"),
    (0x2C69574, "e8 47 12 f7 ff", "0x2c69220 calls 0x2bda7c0"),
    (0x2C69579, "e9 3e 01 00 00", "0x2c69220: jmp to its epilogue 0x2c696bc"),
    (0x2C719C3, "e8 f8 8d f6 ff", "0x2c71250 calls 0x2bda7c0 directly (exchange +0x37db == 0)"),
    (0x2C7196A, "e8 71 f6 ff ff", "0x2c71250 calls 0x2c70fe0 (exchange +0x37db != 0)"),
    (0x2C71076, "e8 a5 81 ff ff", "0x2c70fe0 calls 0x2c69220"),
    (0x2C7107B, "80 bc 24 e0 00 00 00 0f", "0x2c70fe0: cmpb $0xf on the result"),
)
FDES = {DISPATCH: DISPATCH_END, HANDLER: 0x2C472B3, 0x29467E0: 0x2947FF0, 0x2C1C680: 0x2C1CBC9,
        0x2BDA7C0: 0x2BDB225, 0x2C69220: 0x2C69793, 0x2C70FE0: 0x2C7124F, 0x2C71250: 0x2C71EA5}


class Dispatched(J.Joined):
    def __init__(self, patches=None):
        super().__init__(patches)
        vm = self.vm
        inner = vm.step

        def step(row):
            if row.va == HANDLER:
                self.handler_args.append(self.capture())
            return inner(row)
        vm.step = step

    def capture(self):
        r, m = self.vm.regs, self.mem
        sp = r[X.RSP]
        spec, name, pay = (m.read(sp + off, 8) for off in (8, 0x10, 0x18))
        return dict(rsi=r[X.RSI], caller=m.bytes_at(r[X.RDX], 20), owner=m.bytes_at(r[X.RCX], 20),
                    r8=r[X.R8], r9=r[X.R9], spec=m.bytes_at(spec, 0x38), name=m.bytes_at(name, 0x18),
                    pay=m.bytes_at(pay, 0x38))

    def image(self, s, raw, b74):
        """The raw action image: +0 tag, +8 schema payload, +0x40 asset spec, +0x78 name, +0x90/+0x98 words."""
        m = self.mem
        consumed = self.spec(s["a"])
        m.put_bytes(ACTION, bytes(0xA0))
        m.write(ACTION, 1, raw)
        self.q(ACTION + 8, s["word"])
        spec = bytearray(m.bytes_at(C.SPEC, 0x38))
        spec[0x34] = b74
        m.put_bytes(ACTION + 0x40, bytes(spec))
        nb = self.own(s["name"])
        if s["name"]:
            consumed.add(nb)
        self.q(ACTION + 0x78, len(s["name"])), self.q(ACTION + 0x80, nb), self.q(ACTION + 0x88, len(s["name"]))
        self.q(ACTION + 0x90, s["r8"]), self.q(ACTION + 0x98, s["r9"])
        expect = dict(spec=bytes(spec[:0x34]) + bytes([b74 * 2 & 0xFF if raw == 0 else b74]) + bytes(spec[0x35:]),
                      name=m.bytes_at(ACTION + 0x78, 0x18), pay=m.bytes_at(ACTION + 8, 0x38), r8=s["r8"], r9=s["r9"])
        return consumed, nb, expect

    def sub_deployers(self, row, subs):
        """Replace the empty sub-deployer ring at schema +0x50 by one 32-byte entry per (selector, users):
        selector byte at +0, BTreeSet<[u8; 20]> {root, height, len} at +8 with one leaf (keys at +8, len u16 +0xe6)."""
        m = self.mem
        schema = m.read(row + 0x4A0, 8)
        at = schema + 0x50
        if m.read(at, 8) != 0 or m.read(at + 0x18, 8) != 0:
            raise X.Halt("sub-deployer ring of the committed row is not empty")
        ptr = self.buf(32 * len(subs))
        for i, (sel, users) in enumerate(subs):
            el = ptr + 32 * i
            m.write(el, 1, sel)
            keys = sorted(users)
            leaf = self.buf(0xE8)
            for j, key in enumerate(keys):
                m.put_bytes(leaf + 8 + 20 * j, key)
            m.write(leaf + 0xE6, 2, len(keys))
            self.q(el + 8, leaf), self.q(el + 0x10, 0), self.q(el + 0x18, len(keys))
        self.q(at, len(subs)), self.q(at + 8, ptr), self.q(at + 0x10, 0), self.q(at + 0x18, len(subs))

    def dispatch_run(self, case, k, s, raw, b74, disabled=0):
        m = self.mem
        row, state = self.slot(k)
        if s.get("subs"):
            self.sub_deployers(row, s["subs"])
        m.write(row + 0x448, 8, s["used"]), m.write(row + 0x468, 1, disabled)
        m.write(CTX, 4, s["ctx"]), self.q(CTX + 8, s["price"]), self.q(CTX + 0x30, s["token"])
        m.write(EXB + 0x42AE, 1, s["a"]["flag_42ae"]), m.write(EXB + 0xB9A, 1, s["a"]["kind"])
        m.put_bytes(HV.CALLER, s["caller"])
        if s["stake"] is not None:
            m.put_bytes(HV.STK, bytes(0x30)), m.put_bytes(HV.STK, s["staker"]), self.q(HV.STK + 0x18, s["stake"])
            base = EXB + 0xD88 + 0x228
            self.q(base, 1), self.q(base + 8, HV.STK), self.q(base + 16, 0), self.q(base + 24, 1)
        self.ledger(s)
        consumed, nb, expect = self.image(s, raw, b74)
        m.put_bytes(DOUT, bytes([UNSET]) * 0x80)
        before_rest, before_k = self.regions(case, k)
        exb0 = m.bytes_at(EXB, 0x8000)
        users0, fees0, refs0 = self.read_ledger()
        view0 = self.view(k)
        live0 = dict(self.live)
        owned0 = self.reach([(row, C.ROW), (state, C.STATE)])
        self.freed, self.transfers, self.charges, self.alerts, self.handler_args = [], [], [], [], []
        self.vm.seen.clear()
        self.vm.run(DISPATCH, {X.RDI: DOUT, X.RSI: EXB, X.RDX: HV.CALLER, X.RCX: ACTION})
        res = {}
        tag = m.read(DOUT, 1)
        if tag == 0xE:
            res["result"] = "0xe"
        elif tag == 0xF:
            res["result"] = "0xf:%#x" % m.read(DOUT + 0x10, 2)
        else:
            raise X.Halt("result byte %#x" % tag)
        if len(self.handler_args) > 1:
            raise X.Halt("handler entered twice")
        res["handler"] = "-"
        if self.handler_args:
            got = self.handler_args[0]
            schema = m.read(row + 0x4A0, 8)
            want = dict(expect, rsi=EXB, caller=s["caller"], owner=m.bytes_at(schema + 0x70, 20))
            bad = [key for key in want if got[key] != want[key]]
            if bad:
                raise X.Halt("handler arguments differ from the image: %s" % ",".join(bad))
            res["handler"] = "iso=%d" % got["spec"][0x34]
        res["reached"] = ",".join(n for n, va in J.CHECKPOINTS if va in self.vm.seen) or "-"
        res["transfer"] = ";".join(self.transfers) or "-"
        if len(self.transfers) > 1:
            raise X.Halt("transfer reached twice")
        after_rest, after_k = self.regions(case, k)
        if after_rest != before_rest:
            raise X.Halt("dispatcher changed a registry byte outside row %d / state %d" % (k, k))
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
        static = {p for p, _ in self.static_owned()}
        new = set(self.live) - set(live0)
        gone = set(live0) - set(self.live)
        owned = {p for p in (m.read(DOUT + o, 8) for o in range(0x18, 0x80, 8)) if p in self.live}
        owned1 = self.reach([(row, C.ROW), (state, C.STATE)]) if appended else set()
        if new - owned1 - static - refs1 - owned or (set(self.live) & consumed) - owned - owned1 \
                or gone - owned0 - consumed - refs0:
            raise X.Halt("dispatcher leaks: new %s kept %s gone %s" % (
                sorted(map(hex, new - owned1 - static - refs1 - owned)),
                sorted(map(hex, (set(self.live) & consumed) - owned - owned1)),
                sorted(map(hex, gone - owned0 - consumed - refs0))))
        if nb in self.live and nb not in owned:
            raise X.Halt("name buffer not freed")
        return res


# -- vectors -----------------------------------------------------------------
D, OTHER = HV.D, HV.OTHER
S = T.ADDR["S"]
HV.ADDR_R.update(S=S)
HV.ADDR.update({S: "S"})
SKIP = {"owner-pays-not"}   # the dispatcher always passes the row's deployer as owner


def vectors():
    """(label, joined scenario, raw tag, image byte +0x74, disabled byte, compare with joined.tsv)."""
    out = []
    for s in J.vectors():
        if s["tag"] in SKIP:
            continue
        out.append(("raw1/" + s["tag"], s, 1, s["a"]["iso"], 0, True))
    for tag in ("one-row-300", "one-row-over", "token-past-count-p0", "free-2"):
        s = next(v for v in J.vectors() if v["tag"] == tag)
        out.append(("raw0-b0/" + tag, s, 0, 0, 0, False))
        out.append(("raw0-b1/" + tag, s, 0, 1, 0, False))
    d1 = [("D", [(0, 1000, 100, 0)])]
    out += [
        ("raw1/stranger", J.jc("stranger", 300, users=d1, caller=OTHER), 1, 1, 0, False),
        ("raw0/stranger", J.jc("stranger", 300, users=d1, caller=OTHER), 0, 0, 0, False),
        ("raw1/disabled-1", J.jc("disabled-1", 300, users=d1), 1, 1, 1, False),
        ("raw1/disabled-2", J.jc("disabled-2", 300, users=d1), 1, 1, 2, False),
        ("raw1/disabled-stranger", J.jc("disabled-stranger", 300, users=d1, caller=OTHER), 1, 1, 1, False),
        ("raw1/unknown-dex", J.jc("unknown-dex", 300, users=d1, name=b"abc"), 1, 1, 0, False),
        ("raw1/name-101", J.jc("name-101", 300, users=d1, name=b"x" * 101), 1, 1, 0, False),
        ("raw1/main", J.jc("main", 300, users=d1, name=b""), 1, 1, 0, False),
        # A sub-deployer allowed selector 8 registers and pays from its own spot row;
        # the owner passed to the handler (and its stake) stays the deployer.
        ("raw1/sub-deployer-pays", J.jc("sub", 300, users=d1 + [("S", [(0, 1000, 0, 0)])], caller=S,
                                        subs=[(8, [S])]), 1, 1, 0, False),
        ("raw1/sub-deployer-broke", J.jc("sub-broke", 300, users=d1 + [("S", [(0, 299, 0, 0)])], caller=S,
                                         subs=[(8, [S])]), 1, 1, 0, False),
        ("raw1/sub-deployer-p0-past-count", J.jc("sub-p0", 0, token=J.NTOK, users=d1, caller=S,
                                                 subs=[(8, [S])]), 1, 1, 0, False),
        ("raw1/sub-deployer-other-selector", J.jc("sub-sel", 300, users=d1 + [("S", [(0, 1000, 0, 0)])], caller=S,
                                                  subs=[(9, [S])]), 1, 1, 0, False),
    ]
    return out


COLUMNS = ("label", "raw", "b74", "disabled", "caller", "name", "subs", "price", "token", "users_before",
           "fees_before", "result", "handler", "reached", "transfer", "users_after",
           "fees_after", "effect", "n", "record", "row448", "joined")


def run_one(runner, v):
    label, s, raw, b74, disabled, compare = v
    c, pre = R.scenario([R._a(b"xyz:P%d" % i, px=b"%d" % (i + 1)) for i in range(s["pre"])],
                        main_assets=s["main_assets"], b9a_asset=s["kind"])
    if runner.chain(c)["commit"] != "0x1a2":
        raise X.Halt("%s: PrepareNew chain did not commit" % label)
    k = c["perp_count"]
    for a in pre:
        if runner.existing(c, k, a)["asset"] != "0x1a2":
            raise X.Halt("%s: preparatory Existing step rejected" % label)
    r = runner.dispatch_run(c, k, s, raw, b74, disabled)
    subs = ";".join("%d:%s" % (sel, ",".join(u.hex() for u in users)) for sel, users in s.get("subs") or ()) or "-"
    return [label, str(raw), str(b74), str(disabled), s["caller"].hex(), s["name"].decode() or "-", subs,
            str(s["price"]), str(s["token"]), r["users0"], r["fees0"], r["result"], r["handler"], r["reached"], r["transfer"],
            r["users1"], r["fees1"], r["effect"], r["n"], r["record"], r["row448"], "-"]


def joined_rows():
    lines = J.ORACLE.read_text(encoding="utf-8").splitlines()
    head = lines[0].split("\t")
    return {f[0]: dict(zip(head, f)) for f in (line.split("\t") for line in lines[1:])}


def compare(rows):
    """Where the dispatcher reached the handler on a joined.py scenario, its end state must be the handler's."""
    joined = joined_rows()
    out = []
    for v, r in zip(vectors(), rows):
        label, s, raw, b74, disabled, cmp = v
        if not cmp:
            out.append(r)
            continue
        j = joined[s["tag"]]
        want_result = "0xe" if j["status"] == "0x1a2" else "0xf:" + j["status"]
        same = (r[COLUMNS.index("result")] == want_result
                and all(r[COLUMNS.index(a)] == j[b] for a, b in (
                    ("reached", "reached"), ("transfer", "transfer"), ("users_after", "users_after"),
                    ("fees_after", "fees_after"), ("effect", "effect"), ("n", "n"), ("record", "record"),
                    ("row448", "row448"))))
        if not same:
            raise SystemExit("%s: dispatcher end state differs from the joined.py handler run" % label)
        out.append(r[:-1] + ["same"])
    return out


def oracle_rows(runner, only=None):
    rows = []
    for v in vectors():
        if only and v[0] != only:
            continue
        try:
            rows.append(run_one(runner, v))
        except (X.Halt, R.Panic, T.Panic) as exc:
            raise SystemExit("%s: %s" % (v[0], exc))
    return rows if only else compare(rows)


def render(rows):
    return "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)


MUTANTS = (  # (label, address, original byte, patched byte, vector label)
    ("raw 0: add cl,cl -> add cl,dl at 0x2c4882f", 0x2C48830, 0xC9, 0xD1, "raw0-b1/one-row-300"),
    ("disabled test: cmpb $0 -> $1 at 0x2c4835f", 0x2C48365, 0x00, 0x01, "raw1/disabled-1"),
    ("name bound 0x65 -> 0x66 at 0x2c47764", 0x2C47767, 0x65, 0x66, "raw1/name-101"),
    ("error result tag 0xf -> 0xe at 0x2c492b5", 0x2C492B8, 0x0F, 0x0E, "raw1/token-past-count-p0"),
)


def check_static():
    blob = IMG.blob
    for va, hexbytes, what in SITES:
        want = bytes.fromhex(hexbytes)
        if blob[IMG.offset(va):IMG.offset(va) + len(want)] != want:
            raise SystemExit("site %#x (%s) does not hold %s" % (va, what, hexbytes))
    for start, end in FDES.items():
        if IMG.fde(start) != (start, end):
            raise SystemExit("FDE %#x..%#x does not match %r" % (start, end, IMG.fde(start)))


def self_test(rows):
    by = {r[0]: r for r in rows}
    cases = {v[0]: v for v in vectors()}
    for label, va, old, new, vec in MUTANTS:
        if IMG.blob[IMG.offset(va)] != old:
            raise SystemExit("mutant %s: byte at %#x is not %#x" % (label, va, old))
        try:
            got = run_one(Dispatched({va: new}), cases[vec])
            ri, hi = COLUMNS.index("result"), COLUMNS.index("handler")
            changed, what = got[:-1] != by[vec][:-1], "result %s %s" % (got[ri], got[hi])
        except (X.Halt, R.Panic, T.Panic, SystemExit) as exc:
            changed, what = True, "halt: %s" % str(exc)[:70]
        if not changed:
            raise SystemExit("mutant %s did not change %s" % (label, vec))
        print("mutant %-62s changes %s -> %s" % (label, vec, what))
    bad = [list(r) for r in rows]
    bad[0][COLUMNS.index("result")] = "0xf:0x18f"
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
    CH.check_static(), T.check_static(), check_static()
    runner = Dispatched()
    rows = oracle_rows(runner, args.only)
    if args.only:
        for col, val in zip(COLUMNS, rows[0] if rows else []):
            print("%-11s %s" % (col, val))
        return
    text = render(rows)
    if args.self_test:
        self_test(rows)
    if args.write:
        ORACLE.write_text(text, encoding="utf-8")
    elif args.check:
        if ORACLE.read_text(encoding="utf-8") != text:
            raise SystemExit("dispatch.tsv differs from the #115 run")
    else:
        sys.stdout.write(text)
    res = [r[COLUMNS.index("result")] for r in rows]
    print("%d dispatcher runs: %d 0xe, %d 0xf; %d reached the handler, %d the transfer; %d equal to joined.py" % (
        len(rows), res.count("0xe"), len(rows) - res.count("0xe"),
        sum(r[COLUMNS.index("handler")] != "-" for r in rows), sum(r[COLUMNS.index("transfer")] != "-" for r in rows),
        sum(r[-1] == "same" for r in rows)), file=sys.stderr)


if __name__ == "__main__":
    main()
