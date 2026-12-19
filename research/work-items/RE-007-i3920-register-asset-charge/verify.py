#!/usr/bin/env python3
"""Run the node #115 RegisterAsset handler 0x2c46270 through its charge check 0x3bf4fa0.

Round 8 (RE-007-i3920-register-asset-handler) ran the handler on the Existing route
and stopped at the gas price 0x3be5790 and the charge check 0x3bf4fa0. This packet
runs both from the pinned binary's bytes as far as a fixed-price context allows:

* 0x3be5790 (FDE to 0x3be59f9) runs; it returns 0x18c at 0x3be57aa when the
  context's first byte is nonzero. Entering 0x3be57bc (the time/price helpers
  behind a zero first byte) still stops the run (`price` boundary).
* 0x3bf4fa0 (FDE to 0x3bf511a) runs with its callees: the spot user lookup
  0x4716cc0 (FDE to 0x4716d8d) on the exchange map at +0x80+0x370, the lazy
  default row 0x64fd958 (built by its constructor 0x3d25c00, FDE to 0x3d25c32,
  from the binary; the std Once state 0x64fd9a8, .data value 3, is modelled as
  completed, 0), and the deque search 0x45584b0 (FDE to 0x45585d1) or the inline
  BTreeMap walk.
* The transfer 0x2a80930 (FDE to 0x2a80bb5) is NOT run. A Python stand-in records
  its arguments and then, per scenario, stops (`transfer` boundary), returns
  0x1a2 (`ok`), or returns 0x18f (`fail`). With `ok`/`fail` the handler's own
  tail (0x2c4714d.., the row lookup 0x446b3f0 through GOT 0x64e6ad8 and the
  saturating +0x448 increment) runs from the binary's bytes. Those rows are
  conditional on the stand-in's result and labelled so.
* 0x421dc00 is behind exchange dword +0 == 1; the fixture keeps it 0 and a call
  would halt.

Fixtures (all other bytes as in round 8): context at exchange +0x3a40 (dword tag),
fixed price +0x3a48, token +0x3a70; spot user map header at exchange +0x3f0
{cap, ptr, len} with 0 or 1 rows of 0x70 bytes (key at +0x58; token map at +0: a
VecDeque {cap, ptr, head, len} of 32-byte (token, total, hold, 0) elements, or a
BTreeMap {1<<63, root, height, len} with keys at node +0x08, values at +0x60
(24 bytes), len u16 at +0x16a, edges at +0x170). Maps with two or more rows use
the hashed index (0x4717440 / 0x3ee69c0) and are not exercised here.

    python3 -B research/work-items/RE-007-i3920-register-asset-charge/verify.py --check --self-test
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


HV = _load("register_asset_handler_115", "RE-007-i3920-register-asset-handler")
R, C, V, IMG = HV.R, HV.C, HV.V, HV.IMG
H, EXB = HV.H, HV.EXB
CTX = EXB + 0x3A40
SPOT_MAP = EXB + 0x80 + 0x370
SPOT = H + 0x1D0000          # spot rows and token maps (0x4000 bytes)
SPOT_SIZE = 0x4000
LAZY, LAZY_SIZE, LAZY_ONCE = 0x64FD958, 0x50, 0x64FD9A8
ORACLE = HERE / "oracle.tsv"
MAX = 2 ** 64 - 1

FDES = {
    "handler": (0x2C46270, 0x2C472B3),
    "fee": (0x2C4E2C0, 0x2C4E548),
    "price": (0x3BE5790, 0x3BE59F9),
    "charge": (0x3BF4FA0, 0x3BF511A),
    "spot_lookup": (0x4716CC0, 0x4716D8D),
    "deque_search": (0x45584B0, 0x45585D1),
    "default_row": (0x3D25C00, 0x3D25C32),
    "row_lookup": (0x446B3F0, 0x446B461),
    "transfer": (0x2A80930, 0x2A80BB5),
    "fill": (0x421DC00, 0x421E171),
}
GOT = {0x64E6AC8: 0x3BE5790, 0x64E64A0: 0x3BF4FA0, 0x64E6AD8: 0x446B3F0, 0x64DF9F0: 0x5C87D50}
SITES = {  # (va, bytes, meaning)
    0x2C4E341: ("80 3b 00", "fee helper: context first byte == 0 -> price call"),
    0x2C4E38B: ("4d 8b 76 08", "fee helper: price = context +0x08 (or price result +0x08)"),
    0x2C4E38F: ("48 8b 5b 30", "fee helper: token = context +0x30"),
    0x2C4E3A9: ("48 83 ee 80", "fee helper: charge ledger = exchange +0x80"),
    0x2C4E3C4: ("66 b9 8f 01", "fee helper: 0x18f when the charge check fails"),
    0x3BE57A1: ("66 ba 8c 01", "price: 0x18c"),
    0x3BE57A5: ("80 3e 00", "price: context first byte compared with 0"),
    0x3BF4FB1: ("48 81 c7 70 03 00 00", "charge: user map = ledger +0x370"),
    0x3BF4FBD: ("8b 0d e5 89 90 02", "charge: Once state 0x64fd9a8"),
    0x3BF4FCE: ("4c 8d 3d 83 89 90 02", "charge: lazy default 0x64fd958"),
    0x3BF50B6: ("48 01 f3", "charge: hold + price"),
    0x3BF50B9: ("48 39 cb", "charge: compared with total"),
    0x3BF50BF: ("48 39 f3", "charge: wrap test"),
    0x4716CD8: ("48 83 fb 01", "spot lookup: single-row shortcut"),
    0x4716D63: ("48 6b c0 70", "spot lookup: row stride 0x70"),
    0x2C47094: ("83 38 01", "tail: exchange dword +0 == 1 -> 0x421dc00"),
    0x2C47148: ("e8 e3 97 e3 ff", "tail: transfer call 0x2a80930"),
    0x2C47156: ("40 80 fd 01", "tail: reserve byte == 1 -> counter"),
    0x2C47166: ("ff 15 6c f9 89 03", "tail: row lookup through GOT 0x64e6ad8"),
    0x2C47176: ("48 39 88 78 03 00 00", "tail: row +0x378 Main niche skips the counter"),
    0x2C47183: ("48 8b 88 48 04 00 00", "tail: row +0x448 n_reserve_deployments_used"),
    0x2C4718A: ("48 ff c1", "tail: +1"),
    0x2C47194: ("48 0f 45 d1", "tail: saturate at u64::MAX"),
}
PRICE_INNER = 0x3BE57BC
TRANSFER, FILL = FDES["transfer"][0], FDES["fill"][0]
CHECKPOINTS = (("price", 0x3BE5790), ("charge", 0x3BF4FA0), ("spot", 0x4716CC0), ("deque", 0x45584B0),
               ("tree", 0x3BF4FF6), ("stake", 0x2C59480), ("commit", 0x38B4550), ("tail", 0x446B3F0))
FAIL_CODE = 0x18F


class Charge(HV.Handler):
    def __init__(self, patches=None):
        super().__init__(patches)
        vm = self.vm
        for target in (FDES["price"][0], FDES["charge"][0]):
            vm.slots.pop(target, None), vm.calls.pop(target, None)
        self.mode, self.transfers, self.charges = "stop", [], []

        def transfer(vm):
            r, m = vm.regs, vm.memory
            arg = r[X.RCX]
            rec = "price=%d token=%d reserve=%d payer=%s ctx=%s r8=%s fn=%#x" % (
                m.read(arg, 8), m.read(arg + 8, 8), m.read(arg + 0x10, 1),
                HV.ADDR.get(m.bytes_at(r[X.RDX], 20), "?"),
                "ctx" if r[X.R9] == CTX else "%#x" % r[X.R9],
                "zero" if m.bytes_at(r[X.R8], 0x20) == bytes(0x20) else m.bytes_at(r[X.R8], 0x20).hex(),
                m.read(r[X.RSP] + 8, 8))
            self.transfers.append(rec)
            if self.mode == "stop":
                raise HV.Boundary("transfer " + rec)
            m.put_bytes(r[X.RDI], bytes(0x70))
            m.write(r[X.RDI], 2, 0x1A2 if self.mode == "ok" else FAIL_CODE)

        def fill(vm):
            raise X.Halt("0x421dc00 reached (exchange dword +0 is 1)")
        vm.slots[TRANSFER] = vm.calls[TRANSFER] = transfer
        vm.slots[FILL] = vm.calls[FILL] = fill
        vm.real = V.Text(frozenset(vm.calls))
        inner = vm.step

        def step(row):
            if row.va == PRICE_INNER:
                raise HV.Boundary("price reserve=%d" % (vm.regs[X.RBP] & 0xFF))
            if row.va == FDES["charge"][0]:
                rg = vm.regs
                self.charges.append("ledger=%s payer=%s token=%d price=%d" % (
                    "+0x80" if rg[X.RDI] == EXB + 0x80 else "%#x" % rg[X.RDI],
                    HV.ADDR.get(vm.memory.bytes_at(rg[X.RSI], 20), "?"), rg[X.RDX], rg[X.RCX]))
            return inner(row)
        vm.step = step
        self.install_default()

    def install_default(self):
        """Build the lazy default row with its #115 constructor; mark the Once completed."""
        at = SPOT + SPOT_SIZE - 0x100
        self.mem.put_bytes(at, bytes([0xCD]) * LAZY_SIZE)
        self.vm.run(FDES["default_row"][0], {X.RDI: at})
        data = self.mem.bytes_at(at, LAZY_SIZE)
        self.default_words = struct.unpack("<10Q", data)
        for i, w in enumerate(self.default_words):
            self.mem.statics[LAZY + 8 * i] = w
        self.mem.statics[LAZY_ONCE] = 0

    # -- spot fixture ------------------------------------------------------------
    def spot(self, sp):
        m = self.mem
        m.put_bytes(SPOT, bytes(SPOT_SIZE))
        if sp is None:
            self.q(SPOT_MAP, 0), self.q(SPOT_MAP + 8, 8), self.q(SPOT_MAP + 16, 0)
            return
        row = SPOT
        self.q(SPOT_MAP, 1), self.q(SPOT_MAP + 8, row), self.q(SPOT_MAP + 16, 1)
        m.put_bytes(row + 0x58, HV.ADDR_R[sp["key"]])
        nodes = SPOT + 0x200
        form, entries = sp["form"], sorted(sp["entries"])
        if form == "deque":
            cap, head = sp.get("cap", len(entries)), sp.get("head", 0)
            self.q(row, cap), self.q(row + 8, nodes), self.q(row + 16, head), self.q(row + 24, len(entries))
            for i, (tok, a, b) in enumerate(entries):
                at = nodes + 32 * ((head + i) % cap)
                self.q(at, tok), self.q(at + 8, a), self.q(at + 16, b), self.q(at + 24, 0)
        elif form == "btree":
            self.leaf(nodes, entries)
            self.q(row, 1 << 63), self.q(row + 8, nodes), self.q(row + 16, 0), self.q(row + 24, len(entries))
        elif form == "tree2":   # one internal key: sp["split"] = (left entries, key entry, right entries)
            left, mid, right = sp["split"]
            root, a, b = nodes, nodes + 0x200, nodes + 0x400
            self.leaf(root, [mid])
            self.q(root + 0x170, a), self.q(root + 0x178, b)
            self.leaf(a, left, parent=(root, 0)), self.leaf(b, right, parent=(root, 1))
            n = len(left) + 1 + len(right)
            self.q(row, 1 << 63), self.q(row + 8, root), self.q(row + 16, 1), self.q(row + 24, n)
        else:
            raise SystemExit("form %s" % form)

    def leaf(self, node, entries, parent=(0, 0)):
        m = self.mem
        self.q(node, parent[0])
        for i, (tok, a, b) in enumerate(entries):
            self.q(node + 8 + 8 * i, tok)
            self.q(node + 0x60 + 24 * i, a), self.q(node + 0x68 + 24 * i, b), self.q(node + 0x70 + 24 * i, 0)
        m.write(node + 0x168, 2, parent[1]), m.write(node + 0x16A, 2, len(entries))

    # -- one handler run ---------------------------------------------------------
    def charge_run(self, case, k, s):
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
        self.spot(s["spot"])
        consumed = self.spec(s["a"])
        nb = self.own(s["name"])
        if s["name"]:
            consumed.add(nb)
        self.q(HV.NAMEBUF, len(s["name"])), self.q(HV.NAMEBUF + 8, nb), self.q(HV.NAMEBUF + 16, len(s["name"]))
        self.q(HV.PAY, s["word"]), self.q(HV.PAY + 8, 0)
        m.put_bytes(HV.OUT, bytes([HV.UNSET]) * 0x70)

        before_rest, before_k = self.regions(case, k)
        exch0, spot0 = self.exchange(), m.bytes_at(SPOT, SPOT_SIZE)
        view0 = self.view(k)
        live0 = dict(self.live)
        owned0 = self.reach([(row, C.ROW), (state, C.STATE)])
        self.freed, self.transfers, self.charges = [], [], []
        self.mode = s["transfer"]
        self.vm.seen.clear()
        self.stake_seen = None
        res = dict(boundary="-")
        try:
            self.vm.run(FDES["handler"][0], {X.RDI: HV.OUT, X.RSI: EXB, X.RDX: HV.CALLER, X.RCX: HV.OWNER,
                                             X.R8: s["r8"], X.R9: s["r9"]}, stack=(C.SPEC, HV.NAMEBUF, HV.PAY))
            status = m.read(HV.OUT, 2)
        except HV.Boundary as exc:
            status, res["boundary"] = None, str(exc)
        res["reached"] = ",".join(n for n, va in CHECKPOINTS if va in self.vm.seen) or "-"
        res["charge"] = ";".join(self.charges) or "-"
        res["transfer"] = ";".join(self.transfers) or "-"
        if len(self.charges) > 1 or len(self.transfers) > 1:
            raise X.Halt("charge or transfer reached twice")
        after_rest, after_k = self.regions(case, k)
        if after_rest != before_rest:
            raise X.Halt("handler changed a registry byte outside row %d / state %d" % (k, k))
        if self.exchange() != exch0:
            raise X.Halt("handler changed the exchange block")
        if m.bytes_at(SPOT, SPOT_SIZE) != spot0:
            raise X.Halt("handler changed the spot fixture")
        res["row448"] = "%d" % m.read(row + 0x448, 8)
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
        if appended and self.charges and not self.transfers:
            raise X.Halt("a charged request appended a record without reaching the transfer")
        if status is None:
            res.update(status="-", detail="-")
            return res
        res["status"] = "%#x" % status
        static = {p for p, _ in self.static_owned()}
        new = set(self.live) - set(live0)
        gone = set(live0) - set(self.live)
        res["detail"] = "-" if status == 0x1A2 else self.detail(HV.OUT).replace("w8=%x" % HV.NAMEBUF, "w8=&name")
        if appended:
            owned1 = self.reach([(row, C.ROW), (state, C.STATE)])
            if new - owned1 - static or gone - owned0 - consumed or (set(self.live) & consumed) - owned1:
                raise X.Halt("handler ownership after the commit: new %s gone %s" % (
                    sorted(map(hex, new - owned1 - static)), sorted(map(hex, gone - owned0 - consumed))))
            if nb in self.live:
                raise X.Halt("name buffer not freed")
        else:
            if after_k != before_k:
                raise X.Halt("rejected handler changed row/state %d" % k)
            owned = {p for p in (m.read(HV.OUT + o, 8) for o in range(8, 0x70, 8)) if p in self.live}
            if new - static - owned or (set(self.live) & consumed) - owned or gone - consumed:
                raise X.Halt("handler rejection leaks")
        return res


# -- vectors -----------------------------------------------------------------
D, OTHER, ZERO, REQ = HV.D, HV.OTHER, HV.ZERO, HV.REQ
HV.ADDR_R = {"D": D, "O": OTHER, "Z": ZERO}


def cc(tag, price=0, token=0, spot=None, transfer="stop", pre=2, r8=1, ctx=1, **kw):
    s = HV.sc(tag, pre=pre, r8=r8, ctx=ctx, **kw)
    s.update(price=price, token=token, spot=spot, transfer=transfer)
    return s


def dq(entries, key="D", **kw):
    return dict(form="deque", key=key, entries=entries, **kw)


def bt(entries, key="D"):
    return dict(form="btree", key=key, entries=entries)


TREE2 = dict(form="tree2", key="D", entries=[],
             split=([(1, 11, 1), (5, 55, 5)], (10, 100, 10), [(20, 200, 20), (30, 300, 30)]))


def vectors():
    one = dq([(0, 100, 0)])
    v = [
        # no row for the caller: the lazy default (empty deque) gives total = hold = 0
        cc("empty-p0", 0), cc("empty-p1", 1),
        cc("other-row-p0", 0, spot=dq([(0, 100, 0)], key="O")), cc("other-row-p1", 1, spot=dq([(0, 100, 0)], key="O")),
        # one deque row
        cc("deque-eq", 100, spot=one), cc("deque-over", 101, spot=one),
        cc("deque-hold-eq", 60, spot=dq([(0, 100, 40)])), cc("deque-hold-over", 61, spot=dq([(0, 100, 40)])),
        cc("deque-top", 9, spot=dq([(0, MAX, MAX - 9)])), cc("deque-wrap", 10, spot=dq([(0, MAX, MAX - 9)])),
        cc("deque-full-p0", 0, spot=dq([(0, MAX, MAX)])), cc("deque-hold-gt-total-p0", 0, spot=dq([(0, 5, 6)])),
        cc("deque-miss", 1, token=3, spot=dq([(1, 9, 0), (5, 9, 0)])),
        cc("deque-miss-p0", 0, token=3, spot=dq([(1, 9, 0), (5, 9, 0)])),
        cc("deque-hit-5", 9, token=5, spot=dq([(1, 9, 0), (5, 9, 0)])),
        cc("deque-ring-4", 20, token=4, spot=dq([(1, 10, 0), (4, 20, 0), (9, 30, 0)], cap=4, head=3)),
        cc("deque-ring-9", 30, token=9, spot=dq([(1, 10, 0), (4, 20, 0), (9, 30, 0)], cap=4, head=3)),
        cc("deque-ring-9-over", 31, token=9, spot=dq([(1, 10, 0), (4, 20, 0), (9, 30, 0)], cap=4, head=3)),
        cc("deque-ring-1", 10, token=1, spot=dq([(1, 10, 0), (4, 20, 0), (9, 30, 0)], cap=4, head=3)),
        # BTreeMap rows
        cc("btree-7", 30, token=7, spot=bt([(0, 5, 0), (2, 6, 0), (7, 70, 40)])),
        cc("btree-7-over", 31, token=7, spot=bt([(0, 5, 0), (2, 6, 0), (7, 70, 40)])),
        cc("btree-miss", 1, token=5, spot=bt([(0, 5, 0), (2, 6, 0), (7, 70, 40)])),
        cc("tree2-10", 90, token=10, spot=TREE2), cc("tree2-10-over", 91, token=10, spot=TREE2),
        cc("tree2-5", 50, token=5, spot=TREE2), cc("tree2-30", 270, token=30, spot=TREE2), cc("tree2-30-over", 271, token=30, spot=TREE2),
        
        cc("tree2-25", 1, token=25, spot=TREE2), cc("tree2-0", 1, token=0, spot=TREE2),
        # the handler after a passing charge check
        cc("ok-used0", 100, spot=one, transfer="ok"), cc("ok-used6", 100, spot=one, transfer="ok", used=6),
        cc("fail-transfer", 100, spot=one, transfer="fail"),
        cc("stake-short", 100, spot=one, stake=REQ - 1), cc("owner-other", 100, spot=one, owner=OTHER),
        cc("insufficient-stake-short", 101, spot=one, stake=REQ - 1),
        # controls on the fee path
        cc("free-2-reserve", 100, spot=one, pre=1, transfer="ok"),
        cc("zero-caller-reserve", 100, spot=one, caller=ZERO, transfer="ok"),
        cc("used7-refused", 100, spot=one, used=7),
        cc("plain-ctx1", 100, spot=one, r8=0), cc("plain-limit-ctx1", 100, spot=one, r8=1, r9=5),
        cc("reserve-ctx0", 100, spot=one, ctx=0), cc("plain-ctx0", 100, spot=one, r8=0, ctx=0),
        cc("reserve-ctx-high-byte", 100, spot=one, ctx=0x100),
        cc("plain-ctx3", 100, spot=one, r8=0, ctx=3), cc("reserve-ctx3", 100, spot=one, ctx=3),
        cc("reserve-ctx-0x301", 100, spot=one, ctx=0x301),
    ]
    return v


COLUMNS = ("tag", "pre", "used", "caller", "owner", "r8", "r9", "ctx", "stake", "price", "token", "spot",
           "mode", "status", "detail", "boundary", "reached", "charge", "transfer", "effect", "n", "record", "row448")


def spot_text(sp):
    if sp is None:
        return "none"
    if sp["form"] == "tree2":
        left, mid, right = sp["split"]
        ent = left + [mid] + right
        shape = "tree2"
    else:
        ent = sorted(sp["entries"])
        shape = sp["form"] + ("[cap=%d,head=%d]" % (sp["cap"], sp["head"]) if "cap" in sp else "")
    return "%s:%s:%s" % (sp["key"], shape, ",".join("%d/%d/%d" % e for e in ent))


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
    r = runner.charge_run(c, k, s)
    return [s["tag"], str(s["pre"]), str(s["used"]), HV.ADDR[s["caller"]], HV.ADDR[s["owner"]], "%d" % s["r8"],
            "%x" % s["r9"], "%#x" % s["ctx"], "-" if s["stake"] is None else str(s["stake"]), str(s["price"]),
            str(s["token"]), spot_text(s["spot"]), s["transfer"], r["status"], r["detail"], r["boundary"],
            r["reached"], r["charge"], r["transfer"], r["effect"], r["n"], r["record"], r["row448"]]


def oracle_rows(runner, only=None):
    rows = []
    for s in vectors():
        if only and s["tag"] != only:
            continue
        try:
            rows.append(run_one(runner, s))
        except (X.Halt, R.Panic) as exc:
            raise SystemExit("%s: %s" % (s["tag"], exc))
    return rows


def render(rows, default):
    return ("# lazy default row 0x64fd958 from 0x3d25c00: %s\n" % " ".join("%x" % w for w in default)
            + "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows))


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
    if IMG.blob[IMG.offset(LAZY_ONCE):IMG.offset(LAZY_ONCE) + 4] != (3).to_bytes(4, "little"):
        raise SystemExit("Once state 0x64fd9a8 is not 3 (incomplete) in .data")


# (label, address, original byte, patched byte, scenario tag)
MUTANTS = (
    ("charge: hold+price <= total -> < (setbe -> setb) at 0x3bf50bc", 0x3BF50BD, 0x96, 0x92, "deque-eq"),
    ("charge: wrap test jb -> jmp-never (72 -> 73) at 0x3bf50c2", 0x3BF50C2, 0x72, 0x73, "deque-wrap"),
    ("charge: value word +0x08 -> +0x10 at 0x3bf50ac", 0x3BF50AF, 0x08, 0x10, "deque-hold-over"),
    ("charge: btree value base +0x48 -> +0x50 at 0x3bf50a5", 0x3BF50A8, 0x48, 0x50, "btree-7-over"),
    ("fee: token +0x30 -> +0x38 at 0x2c4e38f", 0x2C4E392, 0x30, 0x38, "deque-hit-5"),
    ("price: 0x18c first-byte test -> never at 0x3be57a8", 0x3BE57A8, 0x74, 0xEB, "plain-ctx1"),
    ("tail: counter only for reserve byte 1 -> 2 at 0x2c47156", 0x2C47159, 0x01, 0x02, "ok-used0"),
    ("tail: +0x448 -> +0x440 at 0x2c47183", 0x2C47186, 0x48, 0x40, "ok-used6"),
)


def self_test(rows, default):
    by = {r[0]: r for r in rows}
    cases = {s["tag"]: s for s in vectors()}
    for label, va, old, new, tag in MUTANTS:
        if IMG.blob[IMG.offset(va)] != old:
            raise SystemExit("mutant %s: byte at %#x is not %#x" % (label, va, old))
        try:
            got = run_one(Charge({va: new}), cases[tag])
            changed, what = got != by[tag], "status %s boundary %s row448 %s" % (
                got[COLUMNS.index("status")], got[COLUMNS.index("boundary")][:30], got[COLUMNS.index("row448")])
        except (X.Halt, R.Panic, SystemExit) as exc:
            changed, what = True, "halt: %s" % str(exc)[:70]
        if not changed:
            raise SystemExit("mutant %s did not change %s" % (label, tag))
        print("mutant %-64s changes %s -> %s" % (label, tag, what))
    bad = [list(r) for r in rows]
    bad[0][COLUMNS.index("status")] = "0x1a3"
    if render(bad, default) == render(rows, default):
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
    runner = Charge()
    rows = oracle_rows(runner, args.only)
    if args.only:
        for col, val in zip(COLUMNS, rows[0] if rows else []):
            print("%-10s %s" % (col, val))
        return
    text = render(rows, runner.default_words)
    if args.self_test:
        self_test(rows, runner.default_words)
    if args.write:
        ORACLE.write_text(text)
    elif args.check:
        if ORACLE.read_text() != text:
            raise SystemExit("oracle.tsv differs from the #115 run")
    else:
        sys.stdout.write(text)
    st = [r[COLUMNS.index("status")] for r in rows]
    print("%d handler runs: %d returned 0x1a2, %d 0x18f, %d stopped at a boundary; %d reached the charge check" % (
        len(rows), st.count("0x1a2"), st.count("0x18f"), st.count("-"),
        sum(r[COLUMNS.index("charge")] != "-" for r in rows)), file=sys.stderr)


if __name__ == "__main__":
    main()
