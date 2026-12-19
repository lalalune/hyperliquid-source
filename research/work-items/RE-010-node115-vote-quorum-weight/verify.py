#!/usr/bin/env python3
"""RE-010 #3924: node #115 stake test 0x430a340 (slot 0x64e8ce8) of the l1 vote tracker, interpreted on vectors.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* the exact FDE extents of 0x430a340 and its callees, the GOT binding 0x64e8ce8 -> 0x430a340 and the witness
  instructions;
* cases.tsv: every row runs 0x430a340(weights struct, voter set) from entry to return. Interpreted, not stubbed:
  the checked voter fold 0x4351890 with the set iterator 0x37c5980 and the compact lookup 0x4553fd0, and the
  B-tree weight iterator 0x37c4430. Only memcmp (import slot 0x64dfb50) is a stand-in (a byte compare);
* corruption controls: each patched byte must change the table.

The weights struct is the 0x28-byte value the l1 vote tracker stores at entry +0x48
(RE-010-node115-vote-tracker-record): an L1Map<Address, u64> header (compact rows of 0x20 bytes, u64 at +0x18, or a
B-tree) and the quorum fraction f64 at +0x20. The voter set is a BTreeSet<[u8; 20]> header (root, height, len).
Map and tree builders are loaded from the record packet's verify.py (pinned by its MANIFEST).

Without --write the derived table must equal cases.tsv byte for byte; --write regenerates it. Standard library only.

    python3 research/work-items/RE-010-node115-vote-quorum-weight/verify.py [--write]
"""

import argparse
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import HEAP_BASE, RAX, RDI, RDX, RSI, SHA256, Halt, Machine, load_image  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "vote_tracker_record", HERE.parent / "RE-010-node115-vote-tracker-record" / "verify.py")
record = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(record)

TABLE = HERE / "cases.tsv"
START, SLOT = 0x430A340, 0x64E8CE8
REAL = (0x430A340, 0x4351890, 0x37C5980, 0x4553FD0, 0x37C4430)
MEMCMP_SLOT = 0x64DFB50
MEMCMP_STUB = 0x7700000000 + MEMCMP_SLOT
PANIC_SLOTS = (0x64DF4C0, 0x64DF520, 0x64DF848)
STRUCT, SET_AT = HEAP_BASE + 0x100, HEAP_BASE + 0x200
# Voter set node (BTreeSet<[u8; 20]>): keys +8 (0x14), parent +0, parent idx +0xe4, len +0xe6, edges +0xe8.
SET = dict(keys=0x8, kstride=0x14, vals=0x8, vstride=0, len=0xE6, edges=0xE8, parent=0x0, pidx=0xE4, leaf=0xE8,
           internal=0x148)
WITNESS = {
    0x430A477: "e814740400",             # call 0x4351890   checked fold over the voters
    0x430A4F2: "48032a",                 # add (%rdx),%rbp  B-tree weight
    0x430A4F5: "0f82c8000000",           # jb               overflow: false
    0x430A512: "48837c245001",           # cmpq $0x1,0x50(%rsp)  voter fold must return status 1
    0x430A560: "f20f594b20",             # mulsd 0x20(%rbx),%xmm1  total * fraction
    0x430A565: "660f2ed9",               # ucomisd %xmm1,%xmm3
    0x430A569: "0f97c0",                 # seta %al          voted > total * fraction
    0x430A570: "49036d18",               # add 0x18(%r13),%rbp  compact row weight
    0x43518D4: "4c033b",                 # add (%rbx),%r15  voter weight
    0x43519DD: "0f85fffeffff",           # jne              voter absent from a compact map: skipped
}
CONTROLS = (
    ("seta_to_setae", 0x430A56A, 0x97, 0x93),
    ("fraction_offset_0x28", 0x430A564, 0x20, 0x28),
    ("status_word_0", 0x430A517, 0x01, 0x00),
    ("total_overflow_ignored_rows", 0x430A577, 0x72, 0x73),
    ("total_overflow_ignored_tree", 0x430A4F6, 0x82, 0x83),
    ("voter_overflow_ignored", 0x43518DD, 0x82, 0x83),
    ("absent_compact_voter_counted", 0x43519DE, 0x85, 0x84),
)

A = [bytes([0x10 * (i + 1)]) + bytes(range(1, 20)) for i in range(12)]
NAMES = {a: "a%d" % i for i, a in enumerate(A)}
OUTSIDER = bytes([0x05]) + bytes(range(1, 20))
NAMES[OUTSIDER] = "x"
TWO_THIRDS = 2.0 / 3.0
FRACTIONS = {"2/3": TWO_THIRDS, "0.05": 0.05, "0.2": 0.2, "0.5": 0.5, "1": 1.0, "0": 0.0, "-1": -1.0,
             "nan": float("nan")}
# name, weights {member index: weight}, fraction, voters (member indices or "x")
BASE = [
    ("third_of_three_2_3", {0: 1, 1: 1, 2: 1}, "2/3", [0]),
    ("two_of_three_2_3", {0: 1, 1: 1, 2: 1}, "2/3", [0, 1]),
    ("three_of_three_2_3", {0: 1, 1: 1, 2: 1}, "2/3", [0, 1, 2]),
    ("stake_70_of_100_2_3", {0: 10, 1: 20, 2: 30, 3: 40}, "2/3", [2, 3]),
    ("stake_60_of_100_2_3", {0: 10, 1: 20, 2: 30, 3: 40}, "2/3", [1, 3]),
    ("stake_67_of_100_2_3", {0: 33, 1: 67}, "2/3", [1]),
    ("stake_66_of_99_2_3", {0: 33, 1: 66}, "2/3", [1]),
    ("stake_5_of_100_0_05", {0: 5, 1: 95}, "0.05", [0]),
    ("stake_6_of_100_0_05", {0: 6, 1: 94}, "0.05", [0]),
    ("stake_10_of_50_0_2", {0: 10, 1: 40}, "0.2", [0]),
    ("stake_11_of_50_0_2", {0: 11, 1: 39}, "0.2", [0]),
    ("outsider_ignored", {0: 1, 1: 1, 2: 1}, "2/3", [0, 1, "x"]),
    ("outsider_only", {0: 1, 1: 1, 2: 1}, "2/3", ["x"]),
    ("no_voters", {0: 1, 1: 1, 2: 1}, "2/3", []),
    ("no_weights", {}, "2/3", [0]),
    ("zero_weights_all_voted", {0: 0, 1: 0}, "2/3", [0, 1]),
    ("zero_fraction_one_vote", {0: 1, 1: 1}, "0", [0]),
    ("zero_fraction_zero_stake", {0: 0, 1: 1}, "0", [0]),
    ("negative_fraction_no_voters", {0: 1, 1: 1}, "-1", []),
    ("nan_fraction_all_voted", {0: 1, 1: 1}, "nan", [0, 1]),
    ("fraction_one_all_voted", {0: 1, 1: 1}, "1", [0, 1]),
    ("total_overflow_one_voter", {0: (1 << 64) - 1, 1: 1}, "2/3", [0]),
    ("total_overflow_all_voted", {0: 1 << 63, 1: 1 << 63}, "2/3", [0, 1]),
    ("total_max_no_overflow", {0: (1 << 64) - 2, 1: 1}, "2/3", [0]),
    ("rounding_2_53", {0: 1 << 53, 1: 1}, "1", [0]),
    ("rounding_2_53_half", {0: (1 << 53) + 2, 1: 1}, "0.5", [0]),
    ("many_members_two_thirds", {i: 1 for i in range(12)}, "2/3", list(range(8))),
    ("many_members_over", {i: 1 for i in range(12)}, "2/3", list(range(9))),
    ("many_members_last_voters", {i: i + 1 for i in range(12)}, "2/3", [9, 10, 11, "x"]),
]
FORMS = ("rows", "rows_wrapped", "tree", "tree1")
SET_FORMS = ("set", "set1")


def run(image, form, set_form, weights, fraction, voters, patches=None):
    m = Machine(image, patches)
    m.memory.reset()
    m.step_limit = 2000000
    w = m.memory.write
    rel = image.relative()
    heap = record.Heap(m)
    m.memory.statics[MEMCMP_SLOT] = MEMCMP_STUB
    for slot in PANIC_SLOTS:
        m.memory.statics[slot] = rel[slot]

    def memcmp(mm):
        n = mm.regs[RDX]
        a, b = m.memory.bytes_at(mm.regs[RDI], n), m.memory.bytes_at(mm.regs[RSI], n)
        mm.regs[RAX] = 0 if a == b else (1 if a > b else (1 << 64) - 1)

    def panic(mm):
        raise Halt("panic")

    m.slots = {MEMCMP_STUB: memcmp}
    for slot in PANIC_SLOTS:
        m.slots[rel[slot]] = panic
    m.real = frozenset(REAL)
    members = {A[i]: v for i, v in weights.items()}
    items = [(a, (b"" if form.startswith("tree") else bytes(4)) + members[a].to_bytes(8, "little"))
             for a in sorted(members)]
    record.put_map(heap, STRUCT, form, items, record.AMAP, 0x20)
    m.memory.put_bytes(STRUCT + 0x20, struct.pack("<d", FRACTIONS[fraction]))
    keys = sorted(OUTSIDER if v == "x" else A[v] for v in voters)
    if keys:
        root, height = record.build_tree(heap, [(k, b"") for k in keys], SET,
                                         max_leaf=11 if set_form == "set" else 2)
    else:
        root, height = 0, 0
    w(SET_AT, 8, root)
    w(SET_AT + 8, 8, height)
    w(SET_AT + 0x10, 8, len(keys))
    ret = m.run(START, {RDI: STRUCT, RSI: SET_AT})
    return "true" if ret & 0xFF == 1 else "false" if ret & 0xFF == 0 else "byte:%#x" % (ret & 0xFF)


HEADER = "scenario\tmap\tset\tweights\tfraction\tvoters\tresult"


def table(image, patches=None):
    lines = [HEADER]
    for name, weights, fraction, voters in BASE:
        for form in FORMS:
            for set_form in SET_FORMS:
                if set_form == "set1" and len(voters) < 3:
                    continue
                try:
                    result = run(image, form, set_form, weights, fraction, voters, patches)
                except Halt as e:
                    result = "halt:%s" % e
                lines.append("\t".join([
                    name, form, set_form,
                    ",".join("a%d=%d" % (i, v) for i, v in sorted(weights.items())) or "none",
                    fraction, ",".join("x" if v == "x" else "a%d" % v for v in voters) or "none", result]))
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    blob = image.blob
    print("target", SHA256)
    if image.relative().get(SLOT) != START:
        raise SystemExit("slot 0x64e8ce8")
    print("RELATIVE slot 0x64e8ce8 -> 0x430a340")
    sizes = []
    for va in REAL:
        s, e = image.exact_fde(va)
        sizes.append("%#x:%d" % (va, e - s))
    print("interpreted (exact FDE starts):", " ".join(sizes))
    for va, hexes in WITNESS.items():
        want = bytes.fromhex(hexes)
        off = image.offset(va)
        if blob[off:off + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x" % va)
    print("witness instructions:", len(WITNESS))
    text = table(image)
    if "halt:" in text or "byte:" in text:
        raise SystemExit("a scenario halted:\n" + text)
    for name, va, old, new in CONTROLS:
        off = image.offset(va)
        if blob[off] != old:
            raise SystemExit("control %s: byte at %#x is %#x" % (name, va, blob[off]))
        mutated = table(image, {va: new})
        changed = sum(1 for x, y in zip(text.splitlines(), mutated.splitlines()) if x != y)
        if not changed:
            raise SystemExit("control %s undetected" % name)
        print("control %-30s %#x: %#04x -> %#04x changes %d rows" % (name, va, old, new, changed))
    body = [r.split("\t") for r in text.splitlines()[1:]]
    print("rows: %d; true %d, false %d" % (len(body), sum(r[6] == "true" for r in body),
                                          sum(r[6] == "false" for r in body)))
    if args.write:
        TABLE.write_text(text)
        print("wrote", TABLE.relative_to(ROOT))
    elif TABLE.read_text() != text:
        raise SystemExit("cases.tsv differs from the derived table")
    else:
        print("cases.tsv matches")


if __name__ == "__main__":
    main()
