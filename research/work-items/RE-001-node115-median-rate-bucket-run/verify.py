#!/usr/bin/env python3
"""Compare node #115 0x3673a10 and 0x422c960 with the probe that build.sh compiles.

  verify.py OUT            compare the post-LTO objects build.sh wrote to OUT/obj
  verify.py OUT --write    the same, then rewrite bodies.bin and records.json
  verify.py --static       recheck the committed bytes and records only (no rustc)

PLAN rows: offset, relocation kind, symbol fragment ("" = a section symbol), #115 destination.
The destination is decoded from the #115 operand and must equal the planned address.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_1", ROOT / "research/work-items/RE-008-node115-staking-identity-batch-1/verify.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

PC32, PLT32, GOTPCREL = 2, 4, 9
OPCODES = dict([(PLT32, b"\xe8"), (GOTPCREL, b"\xff\x15")])
CALLER = [
    (0x109, PC32, ".LCPI", 0x453530),          # (0.01, 0.05) threshold pair
    (0x154, PLT32, "BucketDecision3run", 0x422C960),
]
RUN = [
    (0x2D, PLT32, "Timespec3now", 0x5C842E0),
    (0x5E, PLT32, "5split", 0x36740C0),
    (0x130, PLT32, "6remove", 0x3CE7940),
    (0x17B, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0),
    (0x1BB, PLT32, "from_iter_in_place", 0x3D5D140),
    (0x1D3, GOTPCREL, "weighted_median", 0x64EA688),
    (0x203, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0),
    (0x229, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0),
    (0x233, PLT32, "Timespec3now", 0x5C842E0),
    (0x265, PLT32, "sub_timespec", 0x5C84210),
    (0x27C, PC32, ".LCPI", 0x459010),
    (0x285, GOTPCREL, "3MAP", 0x64E0168),
    (0x2B5, GOTPCREL, "handle_error", 0x64DF498),
    (0x2CD, PC32, ".LCPI", 0x451210),
    (0x2D5, PC32, ".LCPI", 0x450170),
    (0x2E9, PC32, ".LCPI", 0x458D50),
    (0x2F5, PC32, ".LCPI", 0x459010),
    (0x302, GOTPCREL, "3MAP", 0x64E0168),
    (0x31F, PC32, "", 0x6484010),               # Once closure vtable
    (0x326, PC32, "", 0x6484038),               # once.rs Location
    (0x33C, GOTPCREL, "Once4call", 0x64DF9F0),
    (0x359, GOTPCREL, "3MAP", 0x64E0168),
    (0x36A, GOTPCREL, "9lock_slow", 0x64E01F8),
    (0x395, GOTPCREL, "_rjem_malloc", 0x64DF480),
    (0x3B0, GOTPCREL, "memcpy", 0x64DF508),
    (0x420, GOTPCREL, "memcmp", 0x64DFB50),
    (0x47D, GOTPCREL, "3MAP", 0x64E0168),
    (0x4CC, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0),
    (0x528, PLT32, "or_insert_with", 0x3704070),
    (0x52F, PC32, "", 0x64840B8),               # record Location
    (0x543, GOTPCREL, "6record", 0x64E1010),
    (0x58F, GOTPCREL, "3MAP", 0x64E0168),
    (0x5AC, GOTPCREL, "3MAP", 0x64E0168),
    (0x5B4, GOTPCREL, "11unlock_slow", 0x64E0F38),
    (0x5E4, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0),
    (0x62F, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0),
    (0x654, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0),
    (0x65C, PLT32, "_Unwind_Resume", 0x63F0A50),
    (0x673, PLT32, "_Unwind_Resume", 0x63F0A50),
    (0x67A, GOTPCREL, "3MAP", 0x64E0168),
    (0x682, GOTPCREL, "11unlock_slow", 0x64E0F38),
    (0x68A, GOTPCREL, "panic_in_cleanup", 0x64DF4C0),
]
FUNCTIONS = [
    ("median_risk_free_rate bucket step", "exchange", 0x3673A10, 0x3673B80, CALLER),
    ("BucketDecision::run instance", "foundation", 0x422C960, 0x422CFEE, RUN),
]
# GOT slot, its R_X86_64_RELATIVE value, what it holds.
SLOTS = [
    (0x64E0168, 0x64EFC58, "observer map LazyLock (the cell of the registered siblings)"),
    (0x64EA688, 0x41F9720, "weighted median"),
    (0x64E1010, 0x1547530, "observer record"),
    (0x64E01F8, 0x5BB59D0, "parking_lot RawMutex::lock_slow"),
    (0x64E0F38, 0x5BB5650, "parking_lot RawMutex::unlock_slow"),
    (0x64DF480, 0x6355830, "_rjem_malloc"),
    (0x64DF4A0, 0x635DE30, "_rjem_sdallocx"),
    (0x64DF498, 0x141E264, "alloc::raw_vec::handle_error"),
    (0x64DF4C0, 0x1680CAB, "core::panicking::panic_in_cleanup"),
    (0x64DF9F0, 0x5C87D50, "std Once::call"),
]
IMPORTS = [(0x64DF508, "memcpy"), (0x64DFB50, "memcmp")]
LOCATIONS = [(0x64840B8, b"base/src/bucket_guard.rs", 118, 21),
             (0x6484038, b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs", 219, 20)]


def section(node, name):
    return next(s for s in node.sections if s["name"] == name)


def imported(node, slot):
    """Name of the dynamic symbol a GLOB_DAT slot is bound to."""
    rela, symbols, strings = (section(node, n) for n in (".rela.dyn", ".dynsym", ".dynstr"))
    body = node.data[rela["offset"]:rela["offset"] + rela["size"]]
    for at, info, _ in struct.iter_unpack("<QQq", body):
        if at == slot and info & 0xFFFFFFFF == 6:
            name = struct.unpack_from("<I", node.data, symbols["offset"] + 24 * (info >> 32))[0]
            text = node.data[strings["offset"] + name:]
            return text[:text.index(b"\0")].decode()
    return None


def check_static_data(node):
    for slot, value, role in SLOTS:
        require(node.relative(slot) == value, "slot %#x (%s)" % (slot, role))
    for slot, name in IMPORTS:
        require(imported(node, slot) == name, "import slot %#x" % slot)
    for at, text, line, column in LOCATIONS:
        length, = struct.unpack("<Q", node.read(at + 8, 8))
        require(node.read(node.relative(at), length) == text, "location %#x file" % at)
        require(struct.unpack("<II", node.read(at + 16, 8)) == (line, column), "location %#x line" % at)


def check_destinations(target, start, plan, relocations):
    require([(r["offset"], r["kind"]) for r in relocations] == [(p[0], p[1]) for p in plan], "%#x plan" % start)
    for row, (offset, kind, fragment, address) in zip(relocations, plan):
        where = "%#x+%#x" % (start, offset)
        require(row["addend"] == -4 and fragment in row["symbol"], where + " symbol")
        opcode = OPCODES.get(kind)
        if opcode and fragment != "3MAP":
            require(target[offset - len(opcode):offset] == opcode, where + " opcode")
        require(start + offset + 4 + struct.unpack_from("<i", target, offset)[0] == address, where + " destination")


def built(out):
    objects = [base.Object(p.read_bytes()) for p in sorted((Path(out) / "obj").glob("driver.driver.*.rcgu.o"))]

    def one(predicate):
        hits = [(o, s[0]) for o in objects for s in o.symbols if s[1] == 2 and s[2] and predicate(s[0])]
        require(len(hits) == 1, "one definition")
        return hits[0][0].function(hits[0][1]), hits[0][1]
    (code, rels), caller = one(lambda n: "5probe11median_rate17h" in n)
    callee = [r[3] for r in rels if "BucketDecision3run" in r[3]]
    require(len(callee) == 1, "one run callee")
    (run_code, run_rels), _ = one(lambda n: n == callee[0])
    return [(caller, code, rels), (callee[0], run_code, run_rels)]


def evaluate(node, bodies):
    rows = []
    for (name, component, start, end, plan), (symbol, code, rels) in zip(FUNCTIONS, bodies):
        target = node.read(start, end - start)
        require(node.fdes(set([start]))[start] == end - start, "%#x FDE extent" % start)
        relocations = [dict(offset=at, width=4, kind=kind, addend=addend, symbol=sym)
                       for at, kind, addend, sym in rels]
        check_destinations(target, start, plan, relocations)
        result = compare(code, target, relocations)
        require(result["relocation_qualified"], "%#x differs outside relocations" % start)
        rows.append(dict(name=name, component=component, start=start, end=end, symbol=symbol,
                         source_body_sha256=digest(code), target_body_sha256=digest(target),
                         relocations=[dict(r, destination=p[3]) for r, p in zip(relocations, plan)]))
        print("%#x %s: %d/%d outside %d relocations, %d/%d raw equal" % (
            start, name, result["equal_non_relocation_bytes"], result["non_relocation_bytes"],
            len(relocations), result["raw_equal_bytes"], result["bytes"]))
    return rows


def byte_controls(node, rows, codes):
    """Every single non-relocation byte change must be rejected."""
    rejected = total = 0
    for row, code in zip(rows, codes):
        target = node.read(row["start"], row["end"] - row["start"])
        masked = set(r["offset"] + i for r in row["relocations"] for i in range(4))
        for at in range(len(code)):
            if at in masked:
                continue
            total += 1
            changed = bytearray(code)
            changed[at] ^= 0x01
            if not compare(bytes(changed), target, row["relocations"])["relocation_qualified"]:
                rejected += 1
    print("byte controls rejected: %d/%d" % (rejected, total))
    require(rejected == total, "byte controls")


EXPECTED_OFFLINE_EXACT = ['$ rustc +1.95.0 --version', 'rustc 1.95.0 (59807616e 2026-04-14)', '', '$ bash research/work-items/RE-001-node115-median-rate-bucket-run/build.sh $TMPDIR/pk2   (empty directory; last lines)', '   Compiling node115-base v0.1.0 (/home/user/w/staking-p01/src/node115-base)', '    Finished `release` profile [optimized] target(s) in 8.19s', '', '$ python3 -B research/work-items/RE-001-node115-median-rate-bucket-run/verify.py $TMPDIR/pk2', '0x3673a10 median_risk_free_rate bucket step: 360/360 outside 2 relocations, 361/368 raw equal', '0x422c960 BucketDecision::run instance: 1510/1510 outside 42 relocations, 1510/1678 raw equal', 'byte controls rejected: 1870/1870', 'ok', '', '$ python3 -B research/work-items/RE-001-node115-median-rate-bucket-run/verify.py $TMPDIR/pk   (first build; it wrote bodies.bin and records.json with --write)', '0x3673a10 median_risk_free_rate bucket step: 360/360 outside 2 relocations, 361/368 raw equal', '0x422c960 BucketDecision::run instance: 1510/1510 outside 42 relocations, 1510/1678 raw equal', 'byte controls rejected: 1870/1870', 'ok', '', '$ python3 -B research/work-items/RE-001-node115-median-rate-bucket-run/verify.py --static', '0x3673a10 median_risk_free_rate bucket step: 360/360 outside 2 relocations, 361/368 raw equal', '0x422c960 BucketDecision::run instance: 1510/1510 outside 42 relocations, 1510/1678 raw equal', 'byte controls rejected: 1870/1870', 'ok', '', '$ bash research/work-items/RE-001-node115-median-rate-bucket-run/controls.sh $TMPDIR/ctl   (ctl/base = the first build)', 'unguarded-loop: rejected: ValueError: 0x422c960 plan', 'due-inclusive: rejected: ValueError: 0x3673a10 differs outside relocations', 'zero-checked-period: rejected: ValueError: 0x3673a10 plan', 'no-extra-captures: rejected: ValueError: 0x3673a10 plan', '', '$ python3 ~/bin/overlaps.py   (box overlap checker, after registration)', '199522 windows 0 overlaps']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("out", nargs="?")
    parser.add_argument("--static", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = base.Node()
    check_static_data(node)
    records_path, bodies_path = HERE / "records.json", HERE / "bodies.bin"
    if not args.static:
        require(args.out, "build directory")
        found = built(args.out)
        rows = evaluate(node, found)
        if args.write:
            offset = 0
            for row, item in zip(rows, found):
                row["source_offset"], offset = offset, offset + len(item[1])
            bodies_path.write_bytes(b"".join(item[1] for item in found))
            records_path.write_text(json.dumps(dict(
                schema_version=1, target_sha256=base.TARGET, rustc="1.95.0",
                build="build.sh: driver.rs binary crate with probe.rs as a module, guardenv.rs rlib",
                records=rows), indent=1) + "\n")
        saved = json.loads(records_path.read_text())["records"]
        require([r["source_body_sha256"] for r in saved] == [r["source_body_sha256"] for r in rows],
                "fresh build equals the committed bodies")
    saved = json.loads(records_path.read_text())["records"]
    data = bodies_path.read_bytes()
    codes, bodies = [], []
    for row in saved:
        code = data[row["source_offset"]:row["source_offset"] + row["end"] - row["start"]]
        require(digest(code) == row["source_body_sha256"], "committed body digest")
        codes.append(code)
        bodies.append((row["symbol"], code, [(r["offset"], r["kind"], r["addend"], r["symbol"])
                                             for r in row["relocations"]]))
    if args.static:
        evaluate(node, bodies)
    byte_controls(node, saved, codes)
    print("ok")


if __name__ == "__main__":
    main()
