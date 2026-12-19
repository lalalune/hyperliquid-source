#!/usr/bin/env python3
"""Run the node #115 HIP-3 DEX creation constructor 0x4469de0 offline on crafted registries.

Every instruction of 0x4469de0 and of the functions it reaches before row
construction (0x446b170 single-DEX scan, 0x3d71740 collateral collection,
0x446ab10 short-name validator, 0x446a860 name-status text, 0x446a8e0
duplicate-name check with 0x43cd5b0, 0x446af70 and 0x37c1a00, and
alloc::fmt::format) runs from the bytes of the pinned binary in
tools/x86_115.py. Only the jemalloc entry points and the libc
memcpy/memmove/memset/bcmp imports are Python stubs. The run stops when the
constructor calls GOT slot 0x64eaaa0 (0x447edf0, Hip3 row construction): that
call is recorded as `reached`. The binary is never executed.

Each case also snapshots every byte of the existing registry (row vector,
every row, every schema and name, the clearinghouse vector header and the
exchange block with its name and collateral stores) and requires it to be
unchanged after the call, so no existing DEX row changes.

    python3 -B research/work-items/RE-007-i3920-dex-creation-limits/verify.py --check
    python3 -B research/work-items/RE-007-i3920-dex-creation-limits/verify.py --write
    python3 -B research/work-items/RE-007-i3920-dex-creation-limits/verify.py --self-test
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

ORACLE = HERE / "oracle.tsv"
CTOR = (0x4469DE0, 0x446A859)
SINGLE = (0x446B170, 0x446B2E5)
LOOKUP = (0x446AF70, 0x446B06E)
DUP = (0x446A8E0, 0x446AB09)
ROW_BUILD_SLOT, ROW_BUILD = 0x64EAAA0, 0x447EDF0
MALLOC, FREE, REALLOC, CALLOC = 0x6355830, 0x635DE30, 0x635A7A0, 0x6355900
GOT = {0x64DF480: MALLOC, 0x64DF4A0: FREE, 0x64DF588: REALLOC, 0x64DF598: CALLOC,
       0x64E7C58: SINGLE[0], 0x64E6A68: LOOKUP[0], 0x64E7D18: DUP[0], ROW_BUILD_SLOT: ROW_BUILD}
LIBC = ("memcpy", "memmove", "memset", "bcmp", "memcmp")
ONCE = 0x64F01D8
MAIN_NICHE = 1 << 63
ROW, SCHEMA = 0x510, 0x100

H = X.HEAP_BASE
OUT, ARGS, CH_VEC, ROWS_VEC, CREATE, BLK50, EXCH = (H, H + 0x100, H + 0x140, H + 0x180, H + 0x200,
                                                   H + 0x300, H + 0x400)
NAME, FULL, COLL, R68, R38, NAMES = H + 0x800, H + 0x900, H + 0xA00, H + 0xC00, H + 0x1100, H + 0x1400
SCHEMAS, ROWS, ARENA = H + 0x2000, H + 0x80000, H + 0x300000
OWNER_FILL = 0xEE

IMG = X.load_image()


class Reached(Exception):
    pass


def imports():
    out = {}
    dynsym, dynstr = IMG.named[".dynsym"]["offset"], IMG.named[".dynstr"]["offset"]
    for slot, kind, _addend, sym in IMG.relocations():
        if kind == 6:
            off, = struct.unpack_from("<I", IMG.blob, dynsym + sym * 24)
            end = IMG.blob.index(b"\0", dynstr + off)
            out[slot] = IMG.blob[dynstr + off:end].decode()
    return out


class Text:
    def __init__(self, stops):
        sec = IMG.named[".text"]
        self.lo, self.hi, self.stops = sec["address"], sec["address"] + sec["size"], stops

    def __contains__(self, va):
        return self.lo <= va < self.hi and va not in self.stops


def addr(byte, flip=None):
    out = bytearray([byte] * 20)
    if flip is not None:
        out[flip] ^= 0x01
    return bytes(out)


class Ctor:
    def __init__(self, patches=None):
        self.vm = X.Machine(IMG, patches)
        self.vm.step_limit = 3_000_000
        self.mem = self.vm.memory
        rel = IMG.relative()
        for slot, target in GOT.items():
            if rel.get(slot) != target:
                raise SystemExit("GOT slot %#x does not hold %#x" % (slot, target))
        self.mem.statics.update(rel)
        # std futex Once at .data 0x64f01d8 (file value 3 = INCOMPLETE) guards the
        # static 0x64f01c0 before the 0x446b170 message; 0 = COMPLETE, as after first use.
        self.mem.statics[ONCE] = 0
        hooks = {MALLOC: self.alloc, FREE: self.free, REALLOC: self.grow, CALLOC: self.calloc,
                 ROW_BUILD: self.reached}
        for slot, name in imports().items():
            base = name.split("@")[0]
            if base in LIBC:
                self.mem.statics[slot] = slot
                hooks[slot] = {"memcpy": self.move, "memmove": self.move, "memset": self.fill}.get(base, self.compare)
        self.vm.slots.update(hooks)
        self.vm.calls.update(hooks)
        self.vm.real = Text(frozenset(hooks))

    # -- stubs ---------------------------------------------------------------
    def reached(self, vm):
        raise Reached()

    def alloc(self, vm, size=None):
        size = vm.regs[X.RDI] if size is None else size
        self.cursor = (self.cursor + 15) & ~15
        if not 0 < size or self.cursor + size >= H + X.HEAP_SIZE:
            raise X.Halt("allocation of %d" % size)
        vm.regs[X.RAX] = self.cursor
        self.live[self.cursor] = size
        self.cursor += size

    def calloc(self, vm):
        size = vm.regs[X.RDI] * vm.regs[X.RSI]
        self.alloc(vm, size)
        self.mem.put_bytes(vm.regs[X.RAX], bytes(size))

    def free(self, vm):
        ptr, size = vm.regs[X.RDI], vm.regs[X.RSI]
        if self.live.pop(ptr, None) != size:
            raise X.Halt("free of %#x size %d" % (ptr, size))
        self.freed.append(ptr)

    def grow(self, vm):
        old, size = vm.regs[X.RDI], vm.regs[X.RSI]
        previous = self.live.pop(old)
        vm.regs[X.RDI] = size
        self.alloc(vm)
        self.mem.copy(vm.regs[X.RAX], old, min(previous, size))

    def move(self, vm):
        dst, src, n = vm.regs[X.RDI], vm.regs[X.RSI], vm.regs[X.RDX]
        if n:
            self.mem.copy(dst, src, n)
        vm.regs[X.RAX] = dst

    def fill(self, vm):
        dst, byte, n = vm.regs[X.RDI], vm.regs[X.RSI] & 0xFF, vm.regs[X.RDX]
        self.mem.put_bytes(dst, bytes([byte]) * n)
        vm.regs[X.RAX] = dst

    def compare(self, vm):
        a, b, n = vm.regs[X.RDI], vm.regs[X.RSI], vm.regs[X.RDX]
        diff = next((p - q for p, q in zip(self.mem.bytes_at(a, n), self.mem.bytes_at(b, n)) if p != q), 0)
        vm.regs[X.RAX] = diff & X.MASK[8]

    # -- fixture -------------------------------------------------------------
    def q(self, at, value):
        self.mem.write(at, 8, value)

    def build(self, case):
        """Lay out the creation argument, the two registry vectors and the exchange block."""
        m = self.mem
        m.reset()
        self.live, self.freed, self.cursor = {}, [], ARENA
        rows = case["rows"]
        m.put_bytes(ROWS, bytes(ROW * len(rows)))
        for i, (kind, name, owner, state) in enumerate(rows):
            row, schema = ROWS + i * ROW, SCHEMAS + i * SCHEMA
            m.put_bytes(schema, bytes(SCHEMA))
            m.put_bytes(schema + 0xA0, name)
            self.q(schema + 0x08, schema + 0xA0)
            self.q(schema + 0x10, len(name))
            m.put_bytes(schema + 0x70, owner)
            self.q(row + 0x378, MAIN_NICHE if kind == "main" else 0)
            m.write(row + 0x468, 1, state)
            self.q(row + 0x4A0, schema)
        self.q(ROWS_VEC, len(rows)), self.q(ROWS_VEC + 8, ROWS), self.q(ROWS_VEC + 16, len(rows))
        # Only the length of the clearinghouse vector is read before row construction.
        self.q(CH_VEC, case["perp_count"]), self.q(CH_VEC + 8, H + 0x2F0000), self.q(CH_VEC + 16, case["perp_count"])
        self.q(ARGS, CH_VEC), self.q(ARGS + 8, ROWS_VEC)

        m.put_bytes(EXCH, bytes(0x308))
        self.q(EXCH + 0x28, case["asset_count"])
        coll = case["collateral_ring"]
        m.put_bytes(COLL, b"".join(struct.pack("<QQ", v, flag) for v, flag in coll))
        self.q(EXCH + 0x2E8, len(coll)), self.q(EXCH + 0x2F0, COLL), self.q(EXCH + 0x2F8, 0), self.q(EXCH + 0x300, len(coll))
        cursor = NAMES
        r68 = case["rows_68"]
        m.put_bytes(R68, bytes(0x68 * len(r68)))
        for i, name in enumerate(r68):
            m.put_bytes(cursor, name)
            self.q(R68 + i * 0x68 + 0x20, cursor), self.q(R68 + i * 0x68 + 0x28, len(name))
            cursor += 0x20
        self.q(EXCH + 0x188, len(r68)), self.q(EXCH + 0x190, R68), self.q(EXCH + 0x198, 0), self.q(EXCH + 0x1A0, len(r68))
        r38 = case["rows_38"]
        m.put_bytes(R38, bytes(0x38 * len(r38)))
        for i, name in enumerate(r38):
            m.put_bytes(cursor, name)
            self.q(R38 + i * 0x38 + 0x08, cursor), self.q(R38 + i * 0x38 + 0x10, len(name))
            cursor += 0x20
        self.q(EXCH + 0x228, R38), self.q(EXCH + 0x230, len(r38))

        name, full = case["name"], case["full_name"]
        m.put_bytes(NAME, name), m.put_bytes(FULL, full)
        m.put_bytes(CREATE, bytes(0x88))
        self.q(CREATE + 0x00, len(name)), self.q(CREATE + 0x08, NAME), self.q(CREATE + 0x10, len(name))
        self.q(CREATE + 0x18, len(full)), self.q(CREATE + 0x20, FULL), self.q(CREATE + 0x28, len(full))
        for ptr, cap in ((NAME, len(name)), (FULL, len(full))):
            if cap:
                self.live[ptr] = cap
        self.q(CREATE + 0x30, case["collateral"])
        m.write(CREATE + 0x38, 1, 0)  # no oracle updater
        m.write(CREATE + 0x4D, 1, case["flag_4d"])
        m.put_bytes(BLK50, bytes(0x30))
        self.q(CREATE + 0x50, BLK50), self.q(CREATE + 0x58, EXCH)
        m.put_bytes(CREATE + 0x6C, case["deployer"])
        m.write(CREATE + 0x80, 1, case["b9a"])

    def registry_regions(self, case):
        n = len(case["rows"])
        return [(ROWS_VEC, 24), (CH_VEC, 24), (ROWS, ROW * n), (SCHEMAS, SCHEMA * n), (EXCH, 0x308),
                (COLL, 16 * len(case["collateral_ring"])), (R68, 0x68 * len(case["rows_68"])),
                (R38, 0x38 * len(case["rows_38"])), (NAMES, 0x20 * (len(case["rows_68"]) + len(case["rows_38"])))]

    def digest(self, case):
        h = hashlib.sha256()
        for at, n in self.registry_regions(case):
            if n:
                h.update(self.mem.bytes_at(at, n))
        return h.hexdigest()

    # -- one call ------------------------------------------------------------
    def run(self, case):
        self.build(case)
        before = self.digest(case)
        try:
            self.vm.run(CTOR[0], {X.RDI: OUT, X.RSI: ARGS, X.RDX: CREATE})
            status = self.mem.read(OUT, 2)
            if status == 0x1A2:
                raise X.Halt("constructor returned 0x1a2 without building a row")
            if status == 0xF0:
                ptr, n = self.mem.read(OUT + 0x10, 8), self.mem.read(OUT + 0x18, 8)
                detail = self.mem.bytes_at(ptr, n).decode()
            elif status == 0x158:
                detail = "len=%d" % self.mem.read(OUT + 0x18, 8)
            else:
                detail = "-"
            outcome = "%#x" % status
        except Reached:
            outcome, detail = "reached", "pdi=%d" % self.vm.regs[X.RDX]
        unchanged = self.digest(case) == before
        freed = ",".join(n for n, p in (("name", NAME), ("full", FULL)) if p in self.freed) or "-"
        return outcome, detail, "same" if unchanged else "CHANGED", freed


# -- vectors -----------------------------------------------------------------
D = addr(0x5D)
MAIN = ("main", b"", addr(0x00), 0)


def hip3(name, owner=addr(OWNER_FILL), state=0):
    return ("hip3", name, owner, state)


def base(**kw):
    case = dict(perp_count=None, rows=[MAIN, hip3(b"aaa")], name=b"xyz", full_name=b"Example DEX",
                collateral=0, asset_count=4, flag_4d=0, b9a=0, collateral_ring=[(0, 0)],
                rows_68=[], rows_38=[], deployer=D)
    case.update(kw)
    if case["perp_count"] is None:
        case["perp_count"] = len(case["rows"])
    return case


def fillers(n):
    """Main plus n-1 HIP-3 rows with distinct names and a foreign owner."""
    return [MAIN] + [hip3(b"r%d" % i) for i in range(1, n)]


def vectors():
    out = []

    def add(tag, case):
        out.append((tag, case))

    # DEX limit: the clearinghouse count is read before anything else.
    for n in (1, 2, 3, 1998, 1999):
        add("limit-pass-%d" % n, base(rows=fillers(n)))
    for n in (2000, 2001, 4096, 1 << 32, (1 << 63) - 1, 1 << 63, (1 << 64) - 1):
        add("limit-%d" % n, base(perp_count=n))
    add("limit-2000-before-owner", base(perp_count=2000, rows=[MAIN, hip3(b"aaa", D)]))
    add("limit-2000-before-fullname", base(perp_count=2000, full_name=b"x" * 101))
    add("limit-2000-before-dupname", base(perp_count=2000, name=b"aaa"))
    add("limit-2000-before-collateral", base(perp_count=2000, collateral=9))
    add("limit-1999-rows-1998", base(perp_count=1999, rows=fillers(1998)))
    add("limit-1999-rows-2000", base(perp_count=1999, rows=fillers(2000)))
    add("empty-registry", base(rows=[], perp_count=0))
    add("count-mismatch-low", base(perp_count=1))
    add("count-mismatch-high", base(perp_count=3))

    # Create twice by the same deployer: 0x446b170.
    for state in range(4):
        add("owner-state-%d" % state, base(rows=[MAIN, hip3(b"aaa", D, state)]))
    for flip in range(20):
        add("owner-flip-%02d" % flip, base(rows=[MAIN, hip3(b"aaa", addr(0x5D, flip))]))
    add("owner-main-skipped", base(rows=[("main", b"", D, 0), hip3(b"aaa")]))
    add("owner-zero-deployer", base(rows=[MAIN, hip3(b"aaa", addr(0))], deployer=addr(0)))
    add("owner-late-row", base(rows=fillers(40) + [hip3(b"zzz", D)]))
    add("owner-two-migrated", base(rows=[MAIN, hip3(b"aaa", D, 3), hip3(b"bbb", D, 3)]))
    add("owner-migrated-then-live", base(rows=[MAIN, hip3(b"aaa", D, 3), hip3(b"bbb", D, 1)]))
    add("owner-before-fullname", base(rows=[MAIN, hip3(b"aaa", D)], full_name=b"x" * 101))
    add("owner-before-collateral", base(rows=[MAIN, hip3(b"aaa", D)], collateral=9))
    add("owner-before-dupname", base(rows=[MAIN, hip3(b"xyz", D)]))

    # Create twice by name: 0x446a8e0.
    for state in range(4):
        add("name-state-%d" % state, base(rows=[MAIN, hip3(b"xyz", state=state)]))
    add("name-migrated-owner", base(rows=[MAIN, hip3(b"xyz", D, 3)]))
    add("name-main-skipped", base(rows=[("main", b"xyz", addr(0), 0), hip3(b"aaa")]))
    add("name-prefix", base(rows=[MAIN, hip3(b"xy")]))
    add("name-extension", base(rows=[MAIN, hip3(b"xyzw")]))
    add("name-case", base(rows=[MAIN, hip3(b"XYZ")]))
    add("name-late-row", base(rows=fillers(40) + [hip3(b"xyz")]))
    add("name-spot", base(name=b"spot"))
    for name in (b"spo", b"pot", b"spt"):
        add("name-near-spot-%s" % name.decode(), base(name=name))
    add("name-rows68", base(rows_68=[b"abc", b"xyz"]))
    add("name-rows68-miss", base(rows_68=[b"abc", b"xy", b"xyzz"]))
    add("name-rows38", base(rows_38=[b"qq", b"xyz"]))
    add("name-rows38-miss", base(rows_38=[b"qq", b"xyzq"]))
    add("name-before-count", base(rows=[MAIN, hip3(b"xyz")], perp_count=5))

    # Remaining early checks, for precedence.
    for n in (0, 1, 50, 51, 100, 101, 200):
        add("fullname-%d" % n, base(full_name=b"F" * n))
    for coll, count in ((3, 4), (4, 4), (5, 4), (0, 0)):
        add("collateral-%d-of-%d" % (coll, count), base(collateral=coll, asset_count=count, collateral_ring=[(coll, 0)]))
    add("collateral-unsupported", base(collateral=2, collateral_ring=[(0, 0), (1, 0)]))
    add("collateral-flagged", base(collateral=1, collateral_ring=[(1, 1)]))
    add("collateral-listed", base(collateral=1, collateral_ring=[(0, 0), (1, 0)]))
    add("mode-b9a-3", base(flag_4d=1, b9a=3))
    add("mode-nonzero", base(flag_4d=1, b9a=0, collateral=1, collateral_ring=[(1, 0)]))
    add("mode-ok", base(flag_4d=1, b9a=0))
    for name in (b"x", b"abcde", b"ab", b"abcd", b"Abc", b"a1", b"hlx", b"aeth"):
        add("shortname-%s" % name.decode(), base(name=name))
    return out


def fmt_rows(rows):
    return ";".join("%s:%s:%s:%d" % (k, n.decode() or "-", o.hex(), s) for k, n, o, s in rows)


def compress_rows(rows):
    """Long filler registries are written as their generator call."""
    if len(rows) > 8 and rows[: len(rows)] == fillers(len(rows)):
        return "fillers:%d" % len(rows)
    if len(rows) > 8 and rows[:-1] == fillers(len(rows) - 1):
        return "fillers:%d+%s" % (len(rows) - 1, fmt_rows(rows[-1:]))
    return fmt_rows(rows) or "-"


COLUMNS = ("tag", "perp_count", "rows", "name", "full_len", "collateral", "asset_count", "flag_4d", "b9a",
           "ring", "rows_68", "rows_38", "deployer", "outcome", "detail", "registry", "freed")


def row_of(tag, case, result):
    return [tag, str(case["perp_count"]), compress_rows(case["rows"]), case["name"].decode(),
            str(len(case["full_name"])), str(case["collateral"]), str(case["asset_count"]),
            str(case["flag_4d"]), str(case["b9a"]),
            ",".join("%d/%d" % c for c in case["collateral_ring"]) or "-",
            ",".join(n.decode() for n in case["rows_68"]) or "-",
            ",".join(n.decode() for n in case["rows_38"]) or "-",
            case["deployer"].hex(), *result]


def oracle_rows(ctor):
    return [row_of(tag, case, ctor.run(case)) for tag, case in vectors()]


def render(rows):
    return "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)


def check_extent():
    for lo, hi in (CTOR, SINGLE, LOOKUP, DUP):
        if IMG.fde(lo) != (lo, hi):
            raise SystemExit("FDE %#x..%#x does not match %r" % (lo, hi, IMG.fde(lo)))


# Single-byte or branch patches of the #115 code; each must change the named rows.
MUTANTS = (
    ("limit 0x7cf -> 0x7d0 at 0x4469e49", {0x4469E49: 0xD0}, "limit-2000"),
    ("migrated tag 3 -> 2 at 0x446b1c2", {0x446B1C2: 0x02}, "owner-state-2"),
    ("owner mask 0xffff -> 0xfffe at 0x446b21a", {0x446B21A: 0xFE}, "owner-state-0"),
    ("drop 'spot' contains jne at 0x446a91f", {0x446A91F + i: 0x90 for i in range(6)}, "name-spot"),
    ("full-name bias -51 -> -52 at 0x446a246", {0x446A246: 0xCC}, "fullname-51"),
)


def self_test(expected):
    by_tag = {r[0]: r for r in expected}
    for label, patch, tag in MUTANTS:
        rows = oracle_rows(Ctor(patch))
        changed = [r[0] for r in rows if r != by_tag[r[0]]]
        if tag not in changed:
            raise SystemExit("mutant %s did not change %s" % (label, tag))
        print("mutant %-42s changes %d rows, including %s" % (label, len(changed), tag))
    bad = list(expected)
    bad[0] = bad[0][:13] + ["0xf0"] + bad[0][14:]
    if render(bad) == render(expected):
        raise SystemExit("corrupted oracle row was not detected")
    print("oracle corruption control: detected")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args()
    check_extent()
    ctor = Ctor()
    if args.only:
        for tag, case in vectors():
            if tag == args.only:
                print(ctor.run(case))
        return
    rows = oracle_rows(ctor)
    for r in rows:
        if r[13] == "reached" and r[14] != "pdi=" + r[1]:
            raise SystemExit("%s reached row construction with %s" % (r[0], r[14]))
        if r[15] != "same":
            raise SystemExit("%s changed an existing registry byte" % r[0])
        owned = "-" if r[13] == "reached" else ("name,full" if r[4] != "0" else "name")
        if r[16] != owned:
            raise SystemExit("%s freed %s, expected %s" % (r[0], r[16], owned))
    text = render(rows)
    if args.self_test:
        self_test(rows)
    if args.write:
        ORACLE.write_text(text)
    elif args.check:
        if ORACLE.read_text() != text:
            raise SystemExit("oracle.tsv differs from the #115 run")
    else:
        sys.stdout.write(text)
    print("%d cases; %d reached row construction; registry unchanged in %d" % (
        len(rows), sum(r[13] == "reached" for r in rows), sum(r[15] == "same" for r in rows)), file=sys.stderr)


if __name__ == "__main__":
    main()
