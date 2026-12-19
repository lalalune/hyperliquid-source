#!/usr/bin/env python3
"""Run the node #115 HIP-3 DEX creation constructor 0x4469de0 to its success return.

The round-4 packet RE-007-i3920-dex-creation-limits stopped at the call to
row construction (GOT 0x64eaaa0 -> 0x447edf0). This run continues through
row construction 0x447edf0 and its callees (margin-table build 0x3c41b70
with its std Once 0x64fd8f0, collateral-name copy 0x3c43300), the
fresh-state constructor 0x44d9510 and the boxing step 0x38b4bf0, up to the
constructor's own `ret`. Every call into .text runs from the pinned
binary's bytes; only the jemalloc entry points and the libc
memcpy/memmove/memset/bcmp imports are Python stubs. The binary is never
executed.

Packet-local machine changes (no tools/x86_115.py edit):
- %fs: each %fs-prefixed instruction in FS_SITES has its 0x64 prefix
  replaced by the ignored 0x2e prefix, the %fs base is 0 (so `%fs:0`
  reads 0) and the 0x20 bytes at -0x450 are a buffer holding the
  RandomState keys k0/k1 and the initialized flag 1. An unlisted %fs
  instruction would stop the run (undecodable 0x64).
- .data is a writable copy of the file bytes with the R_X86_64_RELATIVE
  values applied, fresh for every case. The std Once at 0x64fd8f0 starts
  at its file value 3 (INCOMPLETE) and its initializer runs through
  Once::call 0x5c87d50 from the binary's bytes. The Once at 0x64f01d8
  (0x446b170 message, round 4) is set to 0 (COMPLETE) as in round 4.

For each case the run checks: status 0x1a2; the result words; that every
registry byte is unchanged; that every live allocation is owned by the
returned box, by the moved argument strings or by .data; and it decodes the
new row's metadata (row +0x378..+0x510) with the MainOrHip3 decoder of
RE-007-i3920-dex-metadata-reader, which reads the same layout.

    python3 -B research/work-items/RE-007-i3920-dex-creation-success/verify.py --check
    python3 -B research/work-items/RE-007-i3920-dex-creation-success/verify.py --write
    python3 -B research/work-items/RE-007-i3920-dex-creation-success/verify.py --self-test
"""
from __future__ import annotations

import argparse
import hashlib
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


V = _load("creation_limits_115", "RE-007-i3920-dex-creation-limits")
R3 = _load("metadata_reader_115", "RE-007-i3920-dex-metadata-reader")

ORACLE = HERE / "oracle.tsv"
TEMPLATE = HERE / "row-template.txt"
IMG = V.IMG
FDES = {
    "ctor": V.CTOR,
    "row": (0x447EDF0, 0x447F948),
    "margin": (0x3C41B70, 0x3C41FCF),
    "coll_name": (0x3C43300, 0x3C43434),
    "fresh_state": (0x44D9510, 0x44D98C9),
    "box": (0x38B4BF0, 0x38B4CA8),
}
FS_SITES = (
    0x447EE1C, 0x447EE2F, 0x447EE3A, 0x447EE3E, 0x447EE47, 0x447EEE4, 0x447F378, 0x447F383, 0x447F387,
    0x447F390, 0x447F3F3, 0x447F78B, 0x447F7A1, 0x447F7A5, 0x447F7DB, 0x447F7F1, 0x447F7F5,
    0x44D9541, 0x44D9550, 0x44D955E, 0x44D9562, 0x44D956B, 0x44D95CD, 0x44D9625, 0x44D967A, 0x44D97E8,
    0x44D97FD, 0x44D9801, 0x44D9806, 0x44D9829, 0x44D982D, 0x44D9832, 0x44D9855, 0x44D9859,
)
MARGIN_ONCE = 0x64FD8F0
TLS_LO, TLS_SIZE = (1 << 64) - 0x450, 0x20
K0, K1 = R3.K0, R3.K1
DATA = IMG.named[".data"]
DLO, DHI = DATA["address"], DATA["address"] + DATA["size"]
TOKENS = V.H + 0x40000
TOKEN_NAMES = V.H + 0x50000
BOX_SIZE, STATE_SIZE, ROW = 0x710, 0x200, 0x510
META = 0x378
UNWRITTEN = 0x170


class Decode:
    """The MainOrHip3 decoder of RE-007-i3920-dex-metadata-reader over this machine's memory."""
    u64s = R3.Reader.u64s
    pairs = R3.Reader.pairs
    stamp = R3.Reader.stamp
    index_map = R3.Reader.index_map
    schema = R3.Reader.schema
    hip3 = R3.Reader.hip3
    ring = R3.R2.Reader.ring
    string = R3.R2.Reader.string

    def __init__(self, owner):
        self.owner = owner
        self.mem = owner.mem

    @property
    def live(self):
        return self.owner.live


class Run(V.Ctor):
    def __init__(self, patches=None):
        fs = {}
        for va in FS_SITES:
            if IMG.blob[IMG.offset(va)] != 0x64:
                raise SystemExit("%#x is not an %%fs-prefixed instruction" % va)
            fs[va] = 0x2E
        fs.update(patches or {})
        super().__init__(fs)
        for table in (self.vm.slots, self.vm.calls):
            del table[V.ROW_BUILD]
        self.vm.real = V.Text(frozenset(self.vm.calls))
        self.vm.step_limit = 5_000_000
        self.tls = bytearray(TLS_SIZE)
        base = IMG.offset(DLO)
        self.data_file = bytearray(IMG.blob[base:base + DATA["size"]])
        for slot, value in IMG.relative().items():
            if DLO <= slot < DHI:
                struct.pack_into("<Q", self.data_file, slot - DLO, value)
        struct.pack_into("<I", self.data_file, V.ONCE - DLO, 0)
        self.data = bytearray(self.data_file)
        inner = self.mem.locate

        def locate(addr, count):
            if TLS_LO <= addr and addr + count <= TLS_LO + TLS_SIZE:
                return self.tls, addr - TLS_LO
            if DLO <= addr and addr + count <= DHI:
                return self.data, addr - DLO
            return inner(addr, count)
        self.mem.locate = locate
        self.mem.statics[0] = 0
        self.decode = Decode(self)

    def reached(self, vm):
        raise X.Halt("row construction is not a stop in this run")

    def build(self, case, fresh=True):
        super().build(case)
        if fresh:
            self.data[:] = self.data_file
        self.tls[:] = struct.pack("<QQQQ", K0, K1, 1, 0)
        n = case["asset_count"]
        self.q(V.EXCH + 0x20, TOKENS)
        self.mem.put_bytes(TOKENS, bytes(0x158 * n))
        for i, name in enumerate(case["tokens"]):
            at = TOKEN_NAMES + 0x40 * i
            self.mem.put_bytes(at, name)
            self.q(TOKENS + i * 0x158 + 0x30, len(name))
            self.q(TOKENS + i * 0x158 + 0x38, at)
            self.q(TOKENS + i * 0x158 + 0x40, len(name))
        self.mem.put_bytes(V.CREATE + 0x60, case["deploy_time"])
        self.mem.put_bytes(V.BLK50, b"".join(struct.pack("<Q", v) for v in case["limits"]))
        if case["oracle"] is not None:
            self.mem.write(V.CREATE + 0x38, 1, 1)
            self.mem.put_bytes(V.CREATE + 0x39, case["oracle"])

    def registry_regions(self, case):
        regions = super().registry_regions(case)
        return regions + [(TOKENS, 0x158 * case["asset_count"]), (TOKEN_NAMES, 0x40 * len(case["tokens"]))]

    def call(self, case, fresh=True):
        self.build(case, fresh)
        before = self.digest(case)
        self.vm.run(V.CTOR[0], {X.RDI: V.OUT, X.RSI: V.ARGS, X.RDX: V.CREATE})
        return before

    def run(self, case, fresh=True):
        before = self.call(case, fresh)
        m = self.mem
        status = m.read(V.OUT, 2)
        if status != 0x1A2:
            text = m.bytes_at(m.read(V.OUT + 0x10, 8), m.read(V.OUT + 0x18, 8)) if status == 0xF0 else b""
            raise X.Halt("status %#x %r" % (status, text))
        tag, box, back = (m.read(V.OUT + 8 * i, 8) for i in (1, 2, 3))
        if tag != 0 or back != V.ARGS or self.live.get(box) != BOX_SIZE:
            raise X.Halt("result words %#x %#x %#x" % (tag, box, back))
        row = box + STATE_SIZE
        owned = [(box, BOX_SIZE)]
        meta = self.decode.hip3(row + META, owned)
        ch = self.clearinghouse(row, owned)
        margin = self.margin(row + 0x30, owned)
        owned += self.static_owned()
        moved = [(V.NAME, len(case["name"])), (V.FULL, len(case["full_name"]))]
        for ptr, size in moved:
            if size and ptr not in [p for p, _ in owned]:
                raise X.Halt("argument buffer %#x is not owned by the new schema" % ptr)
        if sorted(set(owned)) != sorted(self.live.items()):
            raise X.Halt("live %s != owned %s" % (sorted(self.live.items()), sorted(set(owned))))
        if {V.NAME, V.FULL} & set(self.freed):
            raise X.Halt("an argument string was freed")
        keys = self.mem.read(TLS_LO, 8) - K0
        same = "same" if self.digest(case) == before else "CHANGED"
        return dict(status="%#x" % status, ch=ch, margin=margin, meta=meta, keys=str(keys), registry=same,
                    row=self.normalized(box, case))

    # -- decoding ------------------------------------------------------------
    def clearinghouse(self, row, owned):
        m = self.mem
        cap, ptr, n = (m.read(row + 8 * i, 8) for i in range(3))
        if (cap, ptr, n) != (0, 8, 0):
            raise X.Halt("row +0x00 vector %d %#x %d" % (cap, ptr, n))
        cap, ptr, n = (m.read(row + 0x18 + 8 * i, 8) for i in range(3))
        name = m.bytes_at(ptr, n) if n else b""
        if cap:
            owned.append((ptr, cap))
        elif ptr != 1:
            raise X.Halt("empty collateral name pointer %#x" % ptr)
        return "pdi=%d coll=%d coll_name=%s" % (m.read(row + 0x50, 8), m.read(row + 0x58, 8), name.hex() or "-")

    def margin(self, at, owned):
        """row +0x30: (cap, ptr, ?, len) of 72-byte entries; each entry's +0x20/+0x28 is (cap, ptr) of 40-byte items."""
        m = self.mem
        cap, ptr, mid, n = (m.read(at + 8 * i, 8) for i in range(4))
        owned.append((ptr, 72 * cap))
        out = []
        for i in range(n):
            e = ptr + 72 * i
            icap, iptr = m.read(e + 0x20, 8), m.read(e + 0x28, 8)
            if icap:
                owned.append((iptr, 40 * icap))
            words = [m.read(e + 8 * j, 8) for j in range(9)]
            words[5] = "P" if icap else words[5]
            out.append("lev=%d:%s" % (m.read(e, 4), "/".join(w if isinstance(w, str) else "%x" % w for w in words[1:])))
        return "cap=%d mid=%d n=%d %s" % (cap, mid, n, ";".join(out))

    def static_owned(self):
        live = self.live
        out = []
        for off in range(0, len(self.data), 8):
            ptr = struct.unpack_from("<Q", self.data, off)[0]
            if ptr in live:
                out.append((ptr, live[ptr]))
        return out

    def normalized(self, box, case):
        """The 0x710 box as qwords: heap pointer -> P, k0+n -> k0+n, k1 -> k1, box +0x170 -> U.

        box +0x170 is fresh-state +0x158, copied at 0x44d96e7 from 0x10(%rsp) of
        0x44d9510, which that function does not write first (README)."""
        words = []
        heap = range(X.HEAP_BASE, X.HEAP_BASE + X.HEAP_SIZE)
        for off in range(0, BOX_SIZE, 8):
            w = self.mem.read(box + off, 8)
            if off == UNWRITTEN:
                words.append("U")
            elif w in heap:
                words.append("P")
            elif w == K1:
                words.append("k1")
            elif 0 <= w - K0 < 64:
                words.append("k0+%d" % (w - K0))
            else:
                words.append("%016x" % w)
        return words


# -- vectors -----------------------------------------------------------------
LIMITS = (7, 1000, 2000, 3000, 4000, 5000)
DT = struct.pack("<iII", (2025 << 13) | (32 << 4) | 0x2, 3600, 500)


def case(**kw):
    full = dict(tokens=[b"USDC", b"TOK1", b"TOK2", b"TOK3"], deploy_time=DT, limits=LIMITS, oracle=None)
    full.update(kw)
    return V.base(**full)


def vectors():
    out = [("base", case())]
    for n in (1, 3, 40):
        out.append(("pdi-%d" % n, case(rows=V.fillers(n), perp_count=n)))
    for name in (b"ab", b"abcd", b"zq"):
        out.append(("name-%s" % name.decode(), case(name=name)))
    for n in (1, 50):
        out.append(("fullname-%d" % n, case(full_name=b"N" * n)))
    out.append(("deployer-zero", case(deployer=V.addr(0))))
    out.append(("deployer-flip", case(rows=[V.MAIN, V.hip3(b"aaa", V.addr(0x5D, 7))])))
    out.append(("deployer-migrated", case(rows=[V.MAIN, V.hip3(b"aaa", V.D, 3)])))
    for coll in (1, 3):
        out.append(("collateral-%d" % coll, case(collateral=coll, collateral_ring=[(0, 0), (coll, 0)])))
    out.append(("collateral-long-name", case(collateral=2, collateral_ring=[(2, 0)],
                                             tokens=[b"USDC", b"T1", b"LONGCOLLATERALNAME_0123456789", b"T3"])))
    out.append(("collateral-empty-name", case(collateral=1, collateral_ring=[(1, 0)],
                                              tokens=[b"USDC", b"", b"T2", b"T3"])))
    out.append(("mode-flag", case(flag_4d=1)))
    out.append(("oracle-updater", case(oracle=V.addr(0x0A))))
    out.append(("oracle-updater-is-deployer", case(oracle=V.D)))
    out.append(("deploy-time", case(deploy_time=struct.pack("<iII", (2030 << 13) | (365 << 4) | 0x3, 86399, 999_999_999))))
    out.append(("limits", case(limits=(1, 2, 3, 4, 5, 6))))
    out.append(("limits-max", case(limits=((1 << 64) - 1,) * 6)))
    return out


COLUMNS = ("tag", "perp_count", "rows", "ring", "tokens", "name", "full_name", "deployer", "collateral", "flag_4d",
           "oracle", "deploy_time", "limits", "status", "clearinghouse", "margin", "metadata", "keys", "registry", "template")


def template_diff(words, base):
    return ",".join("%x" % (8 * i) for i, (a, b) in enumerate(zip(words, base)) if a != b) or "-"


def oracle_rows(runner):
    rows, base = [], None
    for tag, c in vectors():
        try:
            r = runner.run(c)
        except X.Halt as exc:
            raise SystemExit("%s: %s" % (tag, exc))
        if base is None:
            base = r["row"]
        rows.append([tag, str(c["perp_count"]), V.compress_rows(c["rows"]),
                     ",".join("%d/%d" % pair for pair in c["collateral_ring"]),
                     ",".join(t.hex() or "-" for t in c["tokens"]), c["name"].decode(), c["full_name"].hex(),
                     c["deployer"].hex(), str(c["collateral"]), str(c["flag_4d"]), c["oracle"].hex() if c["oracle"] else "-",
                     c["deploy_time"].hex(), ",".join(map(str, c["limits"])), r["status"], r["ch"], r["margin"],
                     r["meta"], r["keys"], r["registry"], template_diff(r["row"], base)])
    return rows, base


def render(rows):
    return "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)


def render_template(words):
    out = ["# offset  qword (P heap pointer, k0+n / k1 RandomState keys, U unwritten); box +0x000 state, +0x200 row"]
    for i in range(0, len(words), 2):
        out.append("+%#05x  %s %s" % (8 * i, words[i], words[i + 1]))
    return "\n".join(out) + "\n"


def check_extents():
    for name, (lo, hi) in FDES.items():
        if IMG.fde(lo) != (lo, hi):
            raise SystemExit("%s FDE %#x..%#x does not match %r" % (name, lo, hi, IMG.fde(lo)))
    for va in FS_SITES:
        if not any(lo <= va < hi for lo, hi in (FDES["row"], FDES["fresh_state"])):
            raise SystemExit("%%fs site %#x outside its FDE" % va)


def once_paths(runner):
    """The same creation with the margin Once fresh and already complete gives the same box."""
    c = case()
    first = runner.run(c)
    state = struct.unpack_from("<I", runner.data, MARGIN_ONCE - DLO)[0]
    second = runner.run(c, fresh=False)
    if state != 0 or first["row"] != second["row"] or first["meta"] != second["meta"]:
        raise SystemExit("Once 0x64fd8f0: state %d after first run, or the two boxes differ" % state)
    print("Once 0x64fd8f0: file state 3 -> 0 after the first creation; a second run on the completed Once gives "
          "the same box")


# (label, address, original byte, patched byte, case, compared output)
MUTANTS = (
    ("row +0x4c0 imm 0x7a120 -> 0x7a121 (insn 0x447f529)", 0x447F530, 0x20, 0x21, "base", "row"),
    ("row +0x509 imm 0x32 -> 0x33 (insn 0x447f58a)", 0x447F591, 0x32, 0x33, "base", "row"),
    ("pdi store +0x50 -> +0x48 (insn 0x3c433ce)", 0x3C433D1, 0x50, 0x48, "pdi-3", "ch"),
    ("token name length +0x40 -> +0x48 (insn 0x3c43334)", 0x3C43338, 0x40, 0x48, "collateral-1", "ch"),
    ("deploy-time store +0x45c -> +0x45b (insn 0x447f6fe)", 0x447F701, 0x5C, 0x5B, "deploy-time", "meta"),
)


def self_test(runner):
    cases = dict(vectors())
    for label, va, old, new, tag, field in MUTANTS:
        if IMG.blob[IMG.offset(va)] != old:
            raise SystemExit("mutant %s: byte at %#x is not %#x" % (label, va, old))
        want = runner.run(cases[tag])[field]
        try:
            got = Run({va: new}).run(cases[tag])[field]
        except X.Halt as exc:
            got = "halt: %s" % exc
        if got == want:
            raise SystemExit("mutant %s did not change %s" % (label, tag))
        print("mutant %-55s changes %s %s" % (label, tag, field))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    check_extents()
    runner = Run()
    rows, base = oracle_rows(runner)
    for r in rows:
        if r[COLUMNS.index("registry")] != "same":
            raise SystemExit("%s changed an existing registry byte" % r[0])
    once_paths(runner)
    text, template = render(rows), render_template(base)
    if args.self_test:
        self_test(runner)
        bad = [list(r) for r in rows]
        bad[0][COLUMNS.index("clearinghouse")] = bad[0][COLUMNS.index("clearinghouse")].replace("pdi=2", "pdi=3")
        if render(bad) == text:
            raise SystemExit("corrupted oracle row was not detected")
        print("oracle corruption control: detected")
    if args.write:
        ORACLE.write_text(text)
        TEMPLATE.write_text(template)
    elif args.check:
        if ORACLE.read_text() != text or TEMPLATE.read_text() != template:
            raise SystemExit("oracle.tsv or row-template.txt differs from the #115 run")
    else:
        sys.stdout.write(text)
    print("%d creations returned 0x1a2; registry unchanged in %d" % (
        len(rows), sum(r[COLUMNS.index("registry")] == "same" for r in rows)), file=sys.stderr)


if __name__ == "__main__":
    main()
