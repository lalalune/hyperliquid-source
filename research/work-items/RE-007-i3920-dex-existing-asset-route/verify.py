#!/usr/bin/env python3
"""Run the node #115 Existing route of RegisterAsset offline: asset step 0x38b3f90
and commit 0x38b4550 with selector 1, on a DEX row the harness committed first.

0x2c46270 takes the Existing route when the request's schema word is
0x8000000000000000 (0x2c46c05) and the name lookup at 0x2c4654d finds a HIP-3
row whose deployer matches (0x2c4656b..0x2c465db). It then builds the route
(1, row +0x50, &{exchange +0x3ac0, exchange +0x7c0}) at 0x2c46c14..0x2c46c30,
skips the creation constructor, and calls 0x38b3f90 and 0x38b4550 with the
same arguments as on the PrepareNew route (0x2c46d65..0x2c46e1a).

Each scenario first runs the round-6 PrepareNew chain (creation 0x4469de0,
asset step, commit; RE-007-i3920-dex-registration-commit) so that the row at
index n is a real committed row, then runs the Existing step and commit once
per listed asset on that row. Every call into .text runs from the pinned
binary's bytes; only the jemalloc entry points and libc memcpy/memmove/memset/
bcmp are Python stubs. The binary is never executed.

    python3 -B research/work-items/RE-007-i3920-dex-existing-asset-route/verify.py --check
    python3 -B research/work-items/RE-007-i3920-dex-existing-asset-route/verify.py --write
    python3 -B research/work-items/RE-007-i3920-dex-existing-asset-route/verify.py --self-test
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


C = _load("registration_commit_115", "RE-007-i3920-dex-registration-commit")
S, V, IMG = C.S, C.V, C.IMG
ORACLE = HERE / "oracle.tsv"
STEP, COMMIT, ADMISSION, APPLY = C.FDES["asset_step"][0], C.FDES["commit"][0], C.FDES["admission"][0], C.FDES["apply"][0]
ROW, STATE = C.ROW, C.STATE
# Caller 0x2c46270 (FDE to 0x2c472b3): Existing route construction and the three GOT calls.
CALLER = (0x2C46270, 0x2C472B3)
ROUTE_SITES = {  # 0x2c46270 Existing route: (1, row +0x50, &{exchange +0x3ac0, exchange +0x7c0})
    0x2C46BAA: "48 8b 58 50",                          # mov 0x50(%rax), %rbx   (found row +0x50)
    0x2C46BB9: "48 8d 82 c0 3a 00 00",                 # lea 0x3ac0(%rdx), %rax (states vector)
    0x2C46BC0: "4c 8d b2 c0 07 00 00",                 # lea 0x7c0(%rdx), %r14  (rows vector)
    0x2C46C0F: "49 39 c7",                             # cmp %rax, %r15         (schema word 1<<63)
    0x2C46C1C: "48 89 84 24 f0 01 00 00",              # route +0x10 = &pair
    0x2C46C24: "48 c7 84 24 e0 01 00 00 01 00 00 00",  # route +0x00 = 1
    0x2C46C30: "48 89 9c 24 e8 01 00 00",              # route +0x08 = row +0x50
}
LIMIT_TABLE = 0x4575A0  # u64[4] indexed by exchange +0xb9a, read at 0x447d7a0
UNWRAP_FAILED_SLOT = 0x64DF6A0
# Result::unwrap() failures in 0x38b3f90 (core::result::unwrap_failed(msg, 0x2b, &err, &vtable, &Location)),
# keyed by the Location argument (R8). The error word at &err is 0x156 at all three sites.
BOUNDS_SITES = {0x648B990: "0x38b4417 row index before admission", 0x648B9A8: "0x38b4445 row index after admission",
                0x6483E20: "0x38b4473 state index"}


UNSET = 0xCD


class Panic(Exception):
    pass


class Route(C.Chain):
    def __init__(self, patches=None):
        super().__init__(patches)
        target = IMG.relative()[UNWRAP_FAILED_SLOT]

        def bounds(vm):
            m, r = vm.memory, vm.regs
            msg = m.bytes_at(r[X.RDI], r[X.RSI]).decode()
            loc = r[X.R8]
            text = m.bytes_at(m.read(loc, 8), m.read(loc + 8, 8)).decode()
            raise Panic("%r on Err(%#x) at %s:%d (Location %#x)" % (
                msg, m.read(r[X.RDX], 2), text, m.read(loc + 16, 4), loc))
        self.vm.slots[target] = self.vm.calls[target] = bounds
        self.vm.real = V.Text(frozenset(self.vm.calls))

    def detail(self, out):
        text = super().detail(out)
        return text.replace("w8=%x" % (UNSET * 0x0101010101010101), "w8=unwritten")

    # -- helpers -------------------------------------------------------------
    def own(self, data):
        """A fresh heap String buffer (what the action decoder would hand over)."""
        if not data:
            return 1
        self.cursor = (self.cursor + 15) & ~15
        at = self.cursor
        self.mem.put_bytes(at, data)
        self.live[at] = len(data)
        self.cursor += len(data)
        return at

    def spec(self, a):
        m = self.mem
        m.put_bytes(C.SPEC, bytes(0x38))
        ptrs = []
        for text, field in ((a["coin"], 0), (a["px"], 0x18)):
            at = self.own(text)
            ptrs.append(at)
            self.q(C.SPEC + field, len(text)), self.q(C.SPEC + field + 8, at), self.q(C.SPEC + field + 16, len(text))
        m.write(C.SPEC + 0x30, 4, a["mt"]), m.write(C.SPEC + 0x34, 1, a["iso"]), m.write(C.SPEC + 0x35, 1, a["szd"])
        m.write(C.FLAGS, 1, a["flag_42ae"]), m.write(C.FLAGS + 1, 1, a["kind"])
        return {p for p in ptrs if p in self.live}

    def slot(self, k):
        m = self.mem
        return m.read(V.ROWS_VEC + 8, 8) + ROW * k, m.read(V.CH_VEC + 8, 8) + STATE * k

    def reach(self, regions):
        """Live allocations reachable from the given (address, size) regions through stored pointers."""
        live, seen, todo = self.live, set(), list(regions)
        while todo:
            at, n = todo.pop()
            data = self.mem.bytes_at(at, n)
            for off in range(0, n - 7, 8):
                p = struct.unpack_from("<Q", data, off)[0]
                if p in live and p not in seen:
                    seen.add(p)
                    todo.append((p, live[p]))
        return seen

    def tracked(self, row):
        """row +0x4c8 BTreeSet<u64>: (root, height, len); leaf keys at +0x08, u16 len +0x62, edges +0x68."""
        m = self.mem
        root, height, n = (m.read(row + 0x4C8 + 8 * i, 8) for i in range(3))
        out = []

        def walk(node, h):
            cnt = m.read(node + 0x62, 2)
            for i in range(cnt + 1):
                if h:
                    walk(m.read(node + 0x68 + 8 * i, 8), h - 1)
                if i < cnt:
                    out.append(m.read(node + 0x08 + 8 * i, 8))
        if root:
            walk(root, height)
        if len(out) != n or out != sorted(out):
            raise X.Halt("tracked set walk %r n=%d" % (out, n))
        return out

    def view(self, k):
        row, state = self.slot(k)
        v = self.box_view(row, state)
        return dict(records=v["record"].split(";") if v["record"] != "-" else [],
                    lanes=v["lanes"].split(";") if v["lanes"] != "-" else [],
                    entries=v["entry"].split(";") if v["entry"] != "-" else [],
                    tracked=self.tracked(row), ss=v["ss"], pdi_word=self.mem.read(row + 0x50, 8))

    def regions(self, case, k):
        """Registry bytes outside row k and state k, and those two separately."""
        reg = self.registry(case)
        rows, states = reg["rows"], reg["states"]
        rest = dict(reg)
        rest["rows"] = rows[:k] + rows[k + 1:]
        rest["states"] = states[:k] + states[k + 1:]
        return rest, (rows[k] if k < len(rows) else None, states[k] if k < len(states) else None)

    # -- one Existing step ---------------------------------------------------
    def existing(self, case, k, a, index=None):
        m = self.mem
        row, state = self.slot(k)
        word = m.read(row + 0x50, 8) if index is None else index
        consumed = self.spec(a)
        self.q(C.ROUTE, 1), self.q(C.ROUTE + 8, word), self.q(C.ROUTE + 16, V.ARGS)
        before_rest, before_k = self.regions(case, k)
        view0 = self.view(k)
        live0 = dict(self.live)
        owned0 = self.reach([(row, ROW), (state, STATE)])
        self.freed, self.reallocs = [], []
        self.vm.seen.clear()
        m.put_bytes(C.OUT2, bytes([UNSET]) * 0x70)  # words the step does not write read back as UNSET
        self.vm.run(STEP, {X.RDI: C.OUT2, X.RSI: C.ROUTE, X.RDX: C.TIME, X.RCX: C.SPEC, X.R8: 0, X.R9: C.FLAGS})
        status = m.read(C.OUT2, 2)
        res = dict(asset="%#x" % status, stage="apply" if APPLY in self.vm.seen else "check",
                   admission="yes" if ADMISSION in self.vm.seen else "no")
        after_rest, after_k = self.regions(case, k)
        if after_rest != before_rest:
            raise X.Halt("the Existing step changed a byte outside row %d / state %d" % (k, k))
        static = {p for p, _ in self.static_owned()}
        gone = set(live0) - set(self.live)
        new = set(self.live) - set(live0)
        if status != 0x1A2:
            res["detail"] = self.detail(C.OUT2)
            if after_k != before_k:
                raise X.Halt("rejected Existing step changed row/state %d" % k)
            owned = {p for p in (m.read(C.OUT2 + o, 8) for o in range(8, 0x70, 8)) if p in self.live}
            if owned:
                res["detail"] += " owns=" + ",".join("%d" % self.live[p] for p in sorted(owned))
            if new - static - owned or (set(self.live) & consumed) - owned or gone - consumed:
                raise X.Halt("leak after Existing rejection: new %s kept %s gone %s" % (
                    sorted(map(hex, new - static - owned)), sorted(map(hex, set(self.live) & consumed)),
                    sorted(map(hex, gone - consumed))))
            res.update(commit="-", index="-", effect="same", **dict.fromkeys(("n", "record", "lane", "entry", "tracked", "ss"), "-"))
            return res
        route2 = [m.read(C.OUT2 + 8 * i, 8) for i in (1, 2, 3)]
        if route2 != [1, word, V.ARGS]:
            raise X.Halt("Existing step returned %r" % route2)
        owned1 = self.reach([(row, ROW), (state, STATE)])
        if new - owned1 - static or gone - owned0 - consumed or (set(self.live) & consumed) - owned1:
            raise X.Halt("Existing step ownership: new %s gone %s" % (
                sorted(map(hex, new - owned1 - static)), sorted(map(hex, gone - owned0 - consumed))))
        for i in range(3):
            self.q(C.ROUTE2 + 8 * i, route2[i])
        snap = self.registry(case)
        live1 = dict(self.live)
        self.freed = []
        self.vm.run(COMMIT, {X.RDI: C.OUT3, X.RSI: C.ROUTE2})
        cstat, cidx = m.read(C.OUT3, 2), m.read(C.OUT3 + 8, 8)
        if self.registry(case) != snap or self.live != live1 or self.freed:
            raise X.Halt("selector-1 commit changed the registry or the heap")
        res["commit"], res["index"] = "%#x" % cstat, str(cidx)
        view1 = self.view(k)
        for key in ("records", "lanes", "entries"):
            if view1[key][:-1] != view0[key] or len(view1[key]) != len(view0[key]) + 1:
                raise X.Halt("row %d %s: not one appended item" % (k, key))
        added = sorted(set(view1["tracked"]) - set(view0["tracked"]))
        if not set(view0["tracked"]) <= set(view1["tracked"]):
            raise X.Halt("tracked key removed")
        res["effect"] = "row-%d" % k if after_k != before_k else "none"
        res["n"] = str(len(view1["records"]))
        res["record"], res["lane"], res["entry"] = view1["records"][-1], view1["lanes"][-1], view1["entries"][-1]
        res["tracked"] = "+%s/n=%d" % (",".join("%x" % t for t in added) or "-", len(view1["tracked"]))
        res["ss"] = view1["ss"]
        return res


# -- vectors -----------------------------------------------------------------
def _a(coin, **kw):
    """One RegisterAsset argument; kind and flag_42ae default to the scenario's exchange bytes."""
    a = dict(coin=coin, px=b"10.5", mt=1, iso=1, szd=2)
    a.update(kw)
    return a


def scenario(steps, **kw):
    c = C.case(**kw)
    out = []
    for s in steps:
        s = dict(s)
        s.setdefault("kind", c["b9a_asset"])
        s.setdefault("flag_42ae", c["flag_42ae"])
        out.append(s)
    return c, out


def vectors():
    out = []
    out.append(("second", scenario([_a(b"xyz:SECOND", px=b"2.25", szd=1)])))
    for n in (1, 3, 40):
        out.append(("pdi-%d" % n, scenario([_a(b"xyz:B", px=b"7")], rows=V.fillers(n), perp_count=n)))
    out.append(("run", scenario([_a(b"xyz:A1", px=b"1", szd=0), _a(b"xyz:A2", px=b"0.5", szd=6, mt=50),
                                 _a(b"xyz:A3", px=b"123.456", szd=3, mt=0, iso=0),
                                 _a(b"xyz:A4", px=b"1.00015", szd=2, mt=7, iso=2)])))
    out.append(("dup-created", scenario([_a(b"xyz:TEST"), _a(b"xyz:TEST", px=b"3")])))
    out.append(("dup-existing", scenario([_a(b"xyz:TWO"), _a(b"xyz:TWO", px=b"4")])))
    rejects = [_a(b"abc:X"), _a(b"xyz:abc"), _a(b"xyz:ABCDEFGHIJ"), _a(b"xyz:" + b"A" * 97), _a(b"xyz:P", px=b"abc"),
               _a(b"xyz:P", px=b"-1"), _a(b"xyz:P", szd=7), _a(b"xyz:P", mt=51), _a(b"xyz:P", iso=0, flag_42ae=1),
               _a(b"xyz:P", px=b"1" * 101), _a(b"xyz:OK")]
    out.append(("rejects", scenario(rejects)))
    out.append(("cross-margin-flag", scenario([_a(b"xyz:Q", iso=1), _a(b"xyz:R", iso=0)], flag_42ae=1)))
    out.append(("ss", scenario([_a(b"xyz:BTC"), _a(b"xyz:SOL"), _a(b"xyz:ETH")], flag_4d=1, coin=b"xyz:ETH")))
    for kind, limit in enumerate(limits()):
        steps = [_a(b"xyz:L%d" % i, px=b"%d" % (i + 1)) for i in range(1, limit)]
        steps += [_a(b"xyz:OVER"), _a(b"xyz:OVER2", px=b"abc")]
        out.append(("limit-kind-%d" % kind, scenario(steps, b9a_asset=kind)))
    return out


def limits():
    return [struct.unpack_from("<Q", IMG.blob, IMG.offset(LIMIT_TABLE) + 8 * i)[0] for i in range(4)]


COLUMNS = ("tag", "step", "rows", "perp_count", "flag_4d", "main_assets", "route", "pdi", "coin", "px", "mt", "iso",
           "szd", "flag_42ae", "kind", "asset", "stage", "detail", "commit", "index", "effect", "n", "record", "lane",
           "entry", "tracked", "ss")


def run_scenario(runner, tag, c, steps):
    first = runner.chain(c)
    if first["commit"] != "0x1a2":
        raise X.Halt("%s: PrepareNew chain did not commit" % tag)
    k = c["perp_count"]
    if runner.view(k)["pdi_word"] != k:
        raise X.Halt("%s: committed row +0x50 is not its position %d" % (tag, k))
    rows = [[tag, "0", V.compress_rows(c["rows"]), str(c["perp_count"]), str(c["flag_4d"]),
             ",".join(n.decode() for n in c["main_assets"]) or "-", "new", first["pdi"], c["coin"].hex(), c["px"].hex(),
             str(c["mt"]), str(c["iso"]), str(c["szd"]), str(c["flag_42ae"]), str(c["b9a_asset"]), first["asset"],
             first["stage"], "-", first["commit"], first["pdi"], "append", str(len(first["record"].split(";"))),
             first["record"], first["lanes"], first["entry"], "+%s/n=1" % first["tracked"].split("/")[0], first["ss"]]]
    for i, a in enumerate(steps, 1):
        r = runner.existing(c, k, a)
        rows.append([tag, str(i), "", "", "", "", "existing", str(k), a["coin"].hex(), a["px"].hex(), str(a["mt"]),
                     str(a["iso"]), str(a["szd"]), str(a["flag_42ae"]), str(a["kind"]), r["asset"], r["stage"],
                     r.get("detail", "-"), r["commit"], r["index"], r["effect"], r["n"], r["record"], r["lane"],
                     r["entry"], r["tracked"], r["ss"]])
    return rows


def oracle_rows(runner, only=None):
    rows = []
    for tag, (c, steps) in vectors():
        if only and tag != only:
            continue
        try:
            rows += run_scenario(runner, tag, c, steps)
        except (X.Halt, Panic) as exc:
            raise SystemExit("%s: %s" % (tag, exc))
    return rows


def render(rows):
    return "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)


def check_static():
    for name, (lo, hi) in C.FDES.items():
        if IMG.fde(lo) != (lo, hi):
            raise SystemExit("%s FDE %#x..%#x does not match %r" % (name, lo, hi, IMG.fde(lo)))
    if IMG.fde(CALLER[0]) != CALLER:
        raise SystemExit("caller FDE %r" % (IMG.fde(CALLER[0]),))
    # Route construction bytes in 0x2c46270.
    for va, text in ROUTE_SITES.items():
        got = IMG.blob[IMG.offset(va):IMG.offset(va) + len(bytes.fromhex(text))]
        if got != bytes.fromhex(text):
            raise SystemExit("bytes at %#x are %s, expected %s" % (va, got.hex(" "), text))
    if limits() != [15, 100, 100, 150]:
        raise SystemExit("limit table %r" % limits())
    rel = IMG.relative()
    for slot, target in C.GOT.items():
        if rel.get(slot) != target:
            raise SystemExit("GOT %#x does not hold %#x" % (slot, target))


def bounds_controls(runner):
    """Index words the caller cannot produce (it reads row +0x50 of a live row): out of range panics."""
    out = []
    c, (a,) = scenario([_a(b"xyz:Z")])
    for label, index, cut in (("index = rows len", 3, None), ("index = rows len + 5", 8, None),
                              ("states one shorter", None, 1)):
        runner.chain(c)
        if cut:
            n = runner.mem.read(V.CH_VEC + 16, 8)
            runner.q(V.CH_VEC + 16, n - cut)
        try:
            r = runner.existing(c, 2, a, index=index)
            raise SystemExit("bounds control %s returned %r" % (label, r))
        except Panic as exc:
            site = int(str(exc).split("Location ")[1].rstrip(")"), 16)
            if site not in BOUNDS_SITES:
                raise SystemExit("bounds control %s panicked at %#x" % (label, site))
            out.append("bounds %s: %s, %s" % (label, exc, BOUNDS_SITES[site]))
    return out


# (label, address, original byte, patched byte, scenario, step)
MUTANTS = (
    ("asset limit jae -> ja at 0x447d7a4", 0x447D7A4, 0x73, 0x77, "limit-kind-0", 15),
    ("row stride imm 0x510 -> 0x500 at 0x38b40ac", 0x38B40AF, 0x10, 0x00, "second", 1),
    ("state index shl 9 -> shl 8 at 0x38b40f6", 0x38B40F9, 0x09, 0x08, "pdi-3", 1),
    ("selector test je -> jne at 0x38b4083", 0x38B4083, 0x0F, None, "second", 1),
)


def self_test(rows):
    by = {(r[0], r[1]): r for r in rows}
    cases = dict(vectors())
    for label, va, old, new, tag, step in MUTANTS:
        if IMG.blob[IMG.offset(va)] != old:
            raise SystemExit("mutant %s: byte at %#x is not %#x" % (label, va, old))
        patch = {va: new} if new is not None else {va + 1: 0x85}
        c, steps = cases[tag]
        try:
            got = run_scenario(Route(patch), tag, c, steps)
            got = {(r[0], r[1]): r for r in got}[(tag, str(step))]
            changed, what = got != by[(tag, str(step))], "row %s asset %s" % (step, got[COLUMNS.index("asset")])
        except (X.Halt, Panic, SystemExit) as exc:
            changed, what = True, "halt: %s" % str(exc)[:70]
        if not changed:
            raise SystemExit("mutant %s did not change %s step %d" % (label, tag, step))
        print("mutant %-48s changes %s step %d -> %s" % (label, tag, step, what))
    bad = [list(r) for r in rows]
    bad[1][COLUMNS.index("index")] = "9"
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
    check_static()
    runner = Route()
    rows = oracle_rows(runner, args.only)
    if args.only:
        sys.stdout.write(render(rows))
        return
    text = render(rows)
    for line in bounds_controls(runner):
        print(line)
    if args.self_test:
        self_test(rows)
    if args.write:
        ORACLE.write_text(text, encoding="utf-8")
    elif args.check:
        if ORACLE.read_text(encoding="utf-8") != text:
            raise SystemExit("oracle.tsv differs from the #115 run")
    else:
        sys.stdout.write(text)
    ex = [r for r in rows if r[COLUMNS.index("route")] == "existing"]
    ok = sum(r[COLUMNS.index("asset")] == "0x1a2" for r in ex)
    print("%d scenarios, %d Existing steps: %d accepted (only row k and state k changed, commit returned k), "
          "%d rejected (registry unchanged, no allocation left)" % (
              len(vectors()), len(ex), ok, len(ex) - ok), file=sys.stderr)


if __name__ == "__main__":
    main()
