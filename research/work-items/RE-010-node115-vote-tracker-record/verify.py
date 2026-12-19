#!/usr/bin/env python3
"""RE-010 #3924: node #115 vote tracker 0x3691520 (slot 0x64e79a0), the recording path 0x369189f..0x36920b4.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* exact FDE extents of the tracker and of the interpreted callees, the witness instructions of the recording path,
  the quorum-fraction table at 0x79dcf8, the default fraction 0x4591c0, the expiry seconds 0x4592f0, the 15-byte
  name at 0x79d37c and the saturation constant 0x4679d0;
* cases.tsv: every scenario runs 0x3691520 from its entry to its return (the admission prefix is passed with the
  bypass byte set and no entry holding the voter). Interpreted, not stubbed: the entry search 0x3cc87b0 with the
  vote-key order 0x452b0a0 and the L1Map compact-to-B-tree conversion it performs, the vacant insert
  0x3f1a030 / 0x3f1a7c0, the raw-signature-tracker constructor 0x3f0e380, the profile lookup 0x3c3f5a0 (slot
  0x64e4f48), the address-map searches 0x4553fd0 and 0x35be880, the chrono calls behind slots 0x64e0f70,
  0x64e0f78 and 0x64e0aa0, and the drops 0x36cf7f0 / 0x3d111d0. Stubbed by contract and checked for their
  arguments: the active-signer map builder 0x4224b30 (slot 0x64e8d08), the weight-struct builder 0x4224130
  (slot 0x64e8d10), the vote add 0x3f0e460 (answers a chosen bool), the per-entry query 0x3f0ed80 of the prefix
  (always false), the vote drop 0x36dfda0, memcmp, memcpy and the allocator;
* corruption controls: each patched byte must change the table.

Without --write the derived table must equal cases.tsv byte for byte; --write regenerates it.
Standard library only.

    python3 research/work-items/RE-010-node115-vote-tracker-record/verify.py [--write]
"""

import argparse
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, SHA256, Halt, Machine, load_image,
)

TABLE = HERE / "cases.tsv"
START, SIZE = 0x3691520, 2964
RECORD = 0x369189F
TRACKER_SLOT = 0x64E79A0
MIN = 0x8000000000000000
# Interpreted callees (each must be an exact FDE start; main() prints the sizes).
REAL = {
    0x3CC87B0: "tracker-map entry search",
    0x4555D80: "compact-row binary search",
    0x452B0A0: "vote-key order",
    0x388C780: "compact rows -> B-tree",
    0x35BFC20: "B-tree search on vote keys",
    0x3F1A030: "vacant insert",
    0x3F1A7C0: "inserted value pointer",
    0x3F0E380: "raw signature tracker constructor",
    0x3C3F5A0: "profile signer lookup (slot 0x64e4f48)",
    0x4554CB0: "profile row search",
    0x3D08DF0: "lookup error drop",
    0x4553FD0: "compact address-map search",
    0x35BE880: "B-tree address search",
    0x36CF7F0: "active map drop",
    0x392CC20: "B-tree drop",
    0x15ED960: "chrono (slot 0x64e0f70)",
    0x162A9A0: "chrono (slot 0x64e0f78)",
    0x16290D0: "chrono (slot 0x64e0aa0)",
}
# Reached from the above (conversion, sort, node insert, drops).
for _va in (0x458D960, 0x393E830, 0x38FCE20, 0x3D111D0, 0x3DB9570, 0x4373B10, 0x43C97D0, 0x3599050, 0x3652300,
            0x37BB250, 0x37CB3C0, 0x370FAF0, 0x34E13E0, 0x3DA4490, 0x3D60680):
    REAL[_va] = "helper"
CHRONO_SLOTS = {0x64E0F70: 0x15ED960, 0x64E0F78: 0x162A9A0, 0x64E0AA0: 0x16290D0}
PROFILE_SLOT, PROFILE = 0x64E4F48, 0x3C3F5A0
ACTIVE_SLOT, ACTIVE = 0x64E8D08, 0x4224B30
WEIGHTS_SLOT, WEIGHTS = 0x64E8D10, 0x4224130
ADD, QUERY, DROP = 0x3F0E460, 0x3F0ED80, 0x36DFDA0
IMPORTS = {"memcmp": 0x64DFB50, "memcpy": 0x64DF508, "memmove": 0x64DF568, "bcmp": 0x64DF9F8}
FRACTIONS, DEFAULT_FRACTION, EXPIRY_SECS, NAME_AT, MAX_AT = 0x79DCF8, 0x4591C0, 0x4592F0, 0x79D37C, 0x4679D0

OUT, VOTER_AT, STAKING, TRACKER = HEAP_BASE + 0x100, HEAP_BASE + 0x200, HEAP_BASE + 0x1000, HEAP_BASE + 0x2000
CLONE, TIME, AREA = HEAP_BASE + 0x3000, HEAP_BASE + 0x3100, HEAP_BASE + 0x10000
MODE = 0x03
VOTER = bytes(range(0x50, 0x64))
SIGNER = bytes(range(0x90, 0xA4))
ROW, KEY, VALUE = 0x130, 0xB0, 0x80
# Tracker-map B-tree node: values +0 (0x80), keys +0x580 (0xb0), parent +0xd10, idx +0xd18, len +0xd1a, edges +0xd20.
MAP = dict(keys=0x580, kstride=0xB0, vals=0x0, vstride=0x80, len=0xD1A, edges=0xD20, parent=0xD10, pidx=0xD18,
           leaf=0xD20, internal=0xD80)
# Address -> u64 B-tree node: values +8, keys +0x60 (0x14), parent +0, idx +0x13c, len +0x13e, edges +0x140.
AMAP = dict(keys=0x60, kstride=0x14, vals=0x8, vstride=0x8, len=0x13E, edges=0x140, parent=0x0, pidx=0x13C,
            leaf=0x140, internal=0x1A0)
# Validator profile compact rows (0x70): key +0, value +0x18, signer at value +0x3c.
PROFILE_ROW = 0x70


def addr(i):
    return bytes([i]) + VOTER[1:]


def days_from_ce(year, ordinal):
    y = year - 1
    return 365 * y + y // 4 - y // 100 + y // 400 + ordinal


def is_leap(year):
    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)


def ymdf(year, ordinal):
    """chrono 0.4.38 NaiveDate: year << 13 | ordinal << 4 | flags (weekday of the preceding Dec 31, common bit)."""
    wd = (days_from_ce(year, 1) - 2) % 7          # Monday 0 for the preceding Dec 31 (ordinal 1 is a Monday)
    flags = (wd if wd else 7) | (0 if is_leap(year) else 8)
    return (year << 13 | ordinal << 4 | flags) & 0xFFFFFFFF


def decode_date(word):
    v = word - (1 << 32) if word & 0x80000000 else word
    year, ordinal, flags = v >> 13, (v >> 4) & 0x1FF, v & 0xF
    if ymdf(year, ordinal) != word:
        raise Halt("date word %#x is not canonical" % word)
    return days_from_ce(year, ordinal)


def date(y, m, d):
    months = [31, 29 if is_leap(y) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    return y, sum(months[:m - 1]) + d


D_WORD = 0x800000000000000D
# Vote words: the outer variants D..E keep the niche word 0x800000000000000d + index; O keeps its own first word.
WORDS = {"D": D_WORD, "Q": D_WORD + 1, "C": D_WORD + 2, "P": D_WORD + 3, "G": D_WORD + 4, "E": D_WORD + 6,
         "O_data": 0x10}
for _i in range(13):
    WORDS["O_%d" % _i] = MIN + _i


def text_key(heap, word, text):
    """A vote of a text variant: niche word, String {cap, ptr, len} at +8."""
    ptr = heap.take(max(1, len(text)), 0)
    heap.m.memory.put_bytes(ptr, text)
    body = bytearray([0xC3]) * KEY
    struct.pack_into("<QQQQ", body, 0, word, len(text), ptr, len(text))
    return bytes(body)


class Heap:
    def __init__(self, m):
        self.m = m
        self.at = AREA

    def take(self, size, fill=0x5A):
        at = self.at
        self.at += (size + 0xF) & ~0xF
        self.m.memory.put_bytes(at, bytes([fill]) * size)
        return at


def build_tree(heap, items, layout, max_leaf=11, max_children=12):
    """Bottom-up B-tree over items [(key, value)] in key order. Returns (root, height)."""
    m = heap.m
    w = m.memory.write

    def node(entries, children):
        n = heap.take(layout["internal"] if children else layout["leaf"])
        w(n + layout["parent"], 8, 0)
        w(n + layout["len"], 2, len(entries))
        for i, (k, v) in enumerate(entries):
            m.memory.put_bytes(n + layout["keys"] + layout["kstride"] * i, k)
            m.memory.put_bytes(n + layout["vals"] + layout["vstride"] * i, v)
        for i, c in enumerate(children or ()):
            w(n + layout["edges"] + 8 * i, 8, c)
            w(c + layout["parent"], 8, n)
            w(c + layout["pidx"], 2, i)
        return n

    def split(count, groups):
        base, extra = divmod(count, groups)
        return [base + (1 if j < extra else 0) for j in range(groups)]

    count = len(items)
    leaves = -(-(count + 1) // (max_leaf + 1))
    nodes, seps, pos = [], [], 0
    for j, s in enumerate(split(count - (leaves - 1), leaves)):
        nodes.append(node(items[pos:pos + s], None))
        pos += s
        if j < leaves - 1:
            seps.append(items[pos])
            pos += 1
    height = 0
    while len(nodes) > 1:
        groups = -(-len(nodes) // max_children)
        new_nodes, new_seps, pos = [], [], 0
        for j, s in enumerate(split(len(nodes), groups)):
            new_nodes.append(node(seps[pos:pos + s - 1], nodes[pos:pos + s]))
            if j < groups - 1:
                new_seps.append(seps[pos + s - 1])
            pos += s
        nodes, seps = new_nodes, new_seps
        height += 1
    return nodes[0], height


def put_map(heap, at, form, items, layout, row):
    """Write an L1Map header at `at`: compact rows (cap, ptr, head, len) or B-tree (i64::MIN, root, height, len)."""
    m = heap.m
    w = m.memory.write
    if form == "tree" or form == "tree1":
        if items:
            root, height = build_tree(heap, items, layout, max_leaf=11 if form == "tree" else 2)
        else:
            root, height = 0, 0
        w(at, 8, MIN)
        w(at + 8, 8, root)
        w(at + 0x10, 8, height)
        w(at + 0x18, 8, len(items))
        return
    cap = len(items) + 2
    head = 0 if form == "rows" else cap - max(1, len(items) // 2)
    buf = heap.take(cap * row, 0x6B)
    for i, (k, v) in enumerate(items):
        m.memory.put_bytes(buf + ((head + i) % cap) * row, k + v)
    w(at, 8, cap)
    w(at + 8, 8, buf)
    w(at + 0x10, 8, head)
    w(at + 0x18, 8, len(items))


def read_map(m, at, layout, row, keysize):
    """[(key address, value address)] of an L1Map in storage order."""
    r = m.memory.read
    out = []
    if r(at, 8) == MIN:
        def walk(n, h):
            count = r(n + layout["len"], 2)
            for i in range(count + 1):
                if h:
                    walk(r(n + layout["edges"] + 8 * i, 8), h - 1)
                if i < count:
                    out.append((n + layout["keys"] + layout["kstride"] * i, n + layout["vals"] + layout["vstride"] * i))
        if r(at + 8, 8):
            walk(r(at + 8, 8), r(at + 0x10, 8))
        if len(out) != r(at + 0x18, 8):
            raise Halt("B-tree length")
        return out
    cap, buf, head, length = (r(at + o, 8) for o in (0, 8, 0x10, 0x18))
    for i in range(length):
        base = buf + ((head + i) % cap) * row
        out.append((base, base + keysize))
    return out


def weights_items(members, form):
    """Address -> u64 rows: compact rows hold 4 pad bytes then the u64 (row 0x20), B-tree values are the u64."""
    pad = b"" if form.startswith("tree") else bytes(4)
    return [(a, pad + (0x1000 + a[0]).to_bytes(8, "little")) for a in sorted(members)]


def value_bytes(heap, members, form, finished):
    """An existing entry's 0x80-byte value: opaque tracker part, weights map at +0x48, fraction, expiry, flag."""
    v = bytearray([0x3E]) * VALUE
    scratch = heap.take(0x20)
    put_map(heap, scratch, form, weights_items(members, form), AMAP, 0x20)
    v[0x48:0x68] = heap.m.memory.bytes_at(scratch, 0x20)
    struct.pack_into("<d", v, 0x68, 0.5)
    v[0x70:0x7C] = bytes(range(0x70, 0x7C))
    v[0x7C] = finished
    return bytes(v)


# Scenario fields: name, word, tracker form, existing keys, vote text, entry weights form, entry members,
# finished byte, profile ("ok" / "missing"), active form, active members, add answer, date (y, m, d) and time.
NORMAL_TIME = (date(2026, 12, 19), 45296, 789000000)
SCENARIOS = []


def scenario(name, word="D", tracker="rows", keys=(b"k1", b"k3", b"k5"), text=b"k2", eform="rows",
             emembers=(VOTER,), finished=0, profile="ok", aform="rows", amembers=(SIGNER,), add=1, when=NORMAL_TIME):
    SCENARIOS.append(dict(name=name, word=word, tracker=tracker, keys=keys, text=text, eform=eform,
                          emembers=emembers, finished=finished, profile=profile, aform=aform, amembers=amembers,
                          add=add, when=when))


# New key: the vote is not tracked yet.
for form in ("rows", "rows_wrapped", "tree", "tree1"):
    for add in (0, 1):
        scenario("new_%s_add%d" % (form, add), tracker=form, add=add)
scenario("new_empty_rows", keys=(), add=1)
scenario("new_empty_tree", tracker="tree", keys=(), add=1)
scenario("new_below_all", text=b"k0")
scenario("new_above_all", text=b"k9")
scenario("new_prefix_of_key", text=b"k")
scenario("new_extends_key", text=b"k10")
scenario("new_profile_missing", profile="missing")
scenario("new_profile_missing_tree", tracker="tree", profile="missing")
for aform in ("rows", "rows_wrapped", "tree", "tree1"):
    scenario("new_signer_absent_%s" % aform, aform=aform, amembers=(addr(0x10), addr(0x20), addr(0x70), addr(0x80)))
    scenario("new_signer_present_%s" % aform, aform=aform,
             amembers=(addr(0x10), addr(0x20), SIGNER, addr(0x70), addr(0x80)))
scenario("new_signer_absent_empty", amembers=())
scenario("new_signer_absent_voter_only", amembers=(VOTER,))
# Existing key: the vote is tracked already.
for tracker in ("rows", "rows_wrapped", "tree", "tree1"):
    for eform in ("rows", "tree"):
        for add in (0, 1):
            scenario("existing_%s_entry_%s_add%d" % (tracker, eform, add), tracker=tracker, text=b"k3",
                     eform=eform, add=add)
for eform in ("rows", "rows_wrapped", "tree", "tree1"):
    scenario("existing_voter_absent_%s" % eform, text=b"k3", eform=eform,
             emembers=(addr(0x10), addr(0x20), addr(0x70), addr(0x80)))
scenario("existing_voter_absent_empty", text=b"k3", emembers=())
scenario("existing_signer_only", text=b"k3", emembers=(SIGNER,))
scenario("existing_finished_add0", text=b"k3", finished=1, add=0)
scenario("existing_finished_add1", text=b"k3", finished=1, add=1)
scenario("existing_profile_missing", text=b"k3", profile="missing", amembers=())
scenario("existing_first_key", text=b"k1")
scenario("existing_last_key", text=b"k5", tracker="tree1")
# Fraction by vote kind (new entry, empty tracker so no key compare of non-text variants).
for kind in ["Q", "E", "O_data"] + ["O_%d" % i for i in range(13)]:
    scenario("fraction_%s" % kind, word=kind, keys=(), text=None)
for kind in ("C", "P", "G"):
    scenario("fraction_%s" % kind, word=kind, keys=(), text=b"ABC")
# Expiry: time + 604800 s, saturating at NaiveDateTime::MAX.
for label, when in (
    ("year_end", (date(2026, 12, 28), 0, 0)),
    ("leap_feb", (date(2024, 2, 25), 86399, 999999999)),
    ("common_feb", (date(2025, 2, 25), 1, 1)),
    ("century", (date(2099, 12, 30), 3600, 0)),
    ("min_year", (date(-262143, 1, 1), 0, 0)),
    ("before_max", (date(262142, 12, 24), 86399, 999999999)),
    ("past_max", (date(262142, 12, 25), 0, 0)),
    ("at_max", (date(262142, 12, 31), 86399, 999999999)),
):
    scenario("expiry_%s" % label, keys=(), when=when)

def tokens(members):
    names = {VOTER: "V", SIGNER: "S"}
    return ",".join(names.get(a, "%02x" % a[0]) for a in sorted(members)) or "none"


HEADER = ("scenario\tword\ttracker\tkeys\tvote\tentry\tfinished\tprofile\tactive\tadd\tdate\tresult\tadd_call\t"
          "entries\tform_after\tnew_entry\tfinished_after\tdrops")


def run(image, sc, patches=None):
    m = Machine(image, patches)
    m.memory.reset()
    m.step_limit = 3000000
    w = m.memory.write
    rel = image.relative()
    heap = Heap(m)
    log = {"add": [], "drops": [], "alloc": [], "free": [], "active": 0, "weights": 0}
    stubs = {}
    for name, slot in IMPORTS.items():
        stubs[name] = 0x7700000000 + slot
        m.memory.statics[slot] = stubs[name]
    for slot, target in list(CHRONO_SLOTS.items()) + [(PROFILE_SLOT, PROFILE), (ACTIVE_SLOT, ACTIVE),
                                                      (WEIGHTS_SLOT, WEIGHTS)]:
        if rel.get(slot) != target:
            raise SystemExit("slot %#x" % slot)
        m.memory.statics[slot] = target
    for slot in (0x64DF480, 0x64DF498, 0x64DF4A0, 0x64DF4C0, 0x64DF520, 0x64DF848, 0x64DF770):
        if slot in rel:
            m.memory.statics[slot] = rel[slot]

    def memcmp(mm):
        n = mm.regs[RDX]
        a, b = m.memory.bytes_at(mm.regs[RDI], n), m.memory.bytes_at(mm.regs[RSI], n)
        mm.regs[RAX] = 0 if a == b else (1 if a > b else (1 << 64) - 1)

    def memcpy(mm):
        m.memory.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def alloc(mm):
        size = mm.regs[RDI]
        at = heap.take(size, 0x4D)
        log["alloc"].append(size)
        mm.regs[RAX] = at

    def free(mm):
        log["free"].append(mm.regs[RSI])

    def panic(mm):
        raise Halt("panic")

    def active(mm):
        if (mm.regs[RSI], mm.regs[RDX] & 0xFF, mm.regs[RCX]) != (STAKING, MODE, STAKING):
            raise Halt("0x4224b30 arguments")
        log["active"] += 1
        scratch = heap.take(0x20)
        put_map(heap, scratch, sc["aform"], weights_items(sc["amembers"], sc["aform"]), AMAP, 0x20)
        m.memory.copy(mm.regs[RDI], scratch, 0x20)

    def weights(mm):
        if (mm.regs[RSI] & 0xFF, mm.regs[RDX]) != (MODE, STAKING):
            raise Halt("0x4224130 arguments")
        log["weights"] += 1
        scratch = heap.take(0x20)
        put_map(heap, scratch, "rows", weights_items((VOTER, addr(0x30)), "rows"), AMAP, 0x20)
        m.memory.copy(mm.regs[RDI], scratch, 0x20)
        m.memory.put_bytes(mm.regs[RDI] + 0x20, struct.pack("<d", -1.0))

    def add(mm):
        v = mm.regs[RDI]
        pair = m.memory.bytes_at(mm.regs[RSI], 0x2A)
        ok = pair == b"\x01" + VOTER + b"\x01" + VOTER and mm.regs[RDX] == v + 0x48 and m.memory.read(mm.regs[RCX], 8) == STAKING + 0x30
        log["add"].append((v, ok))
        mm.regs[RAX] = sc["add"]

    def query(mm):
        mm.regs[RAX] = 0

    def drop(mm):
        word = m.memory.read(mm.regs[RDI], 8)
        log["drops"].append("vote" if mm.regs[RDI] in (CLONE,) else "%#x" % word)

    m.calls = {ACTIVE: active, ADD: add, QUERY: query, DROP: drop}
    m.slots = {stubs["memcmp"]: memcmp, stubs["memcpy"]: memcpy, stubs["memmove"]: memcpy, stubs["bcmp"]: memcmp}
    for slot, hook in ((0x64DF480, alloc), (0x64DF4A0, free), (0x64DF498, panic), (0x64DF4C0, panic),
                       (0x64DF520, panic), (0x64DF848, panic), (0x64DF770, panic)):
        if slot in rel:
            m.slots[rel[slot]] = hook
    m.slots[WEIGHTS] = weights
    m.slots[ACTIVE] = active
    m.real = frozenset(set(REAL) | set(CHRONO_SLOTS.values()))

    m.memory.put_bytes(STAKING, bytes([0x77]) * 0x400)
    m.memory.put_bytes(TRACKER, bytes([0x66]) * 0x80)
    m.memory.put_bytes(VOTER_AT, VOTER)
    m.memory.put_bytes(OUT, bytes([0xEE]) * 0x70)
    w(STAKING + 0x35C, 1, 1)                     # admission bypass: the validator set is not consulted
    w(TRACKER + 0x40, 1, 1)                      # tracker enabled
    m.memory.put_bytes(TRACKER + 0x30, struct.pack("<dd", 0.25, 1.75))
    # Profiles at staking +0xd0, compact rows: key, value +0x18, signer at value +0x3c.
    prof = []
    for a in sorted([addr(0x20), addr(0x70)] + ([VOTER] if sc["profile"] == "ok" else [])):
        rowb = bytearray([0x2C]) * PROFILE_ROW
        rowb[0:20] = a
        rowb[0x18 + 0x3C:0x18 + 0x50] = SIGNER if a == VOTER else bytes([0xEE]) * 20
        prof.append((bytes(rowb[:0x18]), bytes(rowb[0x18:])))
    put_map(heap, STAKING + 0xD0, "rows", prof, None, PROFILE_ROW)
    # Vote clone.
    word = WORDS[sc["word"]]
    if sc["text"] is not None:
        clone = text_key(heap, word, sc["text"])
    else:
        clone = bytearray([0xC4]) * KEY
        struct.pack_into("<Q", clone, 0, word)
        clone = bytes(clone)
    m.memory.put_bytes(CLONE, clone)
    # Tracked entries (text votes in key order).
    items = []
    for k in sorted(sc["keys"]):
        items.append((text_key(heap, D_WORD, k), value_bytes(heap, sc["emembers"], sc["eform"], sc["finished"])))
    put_map(heap, TRACKER, sc["tracker"], items, MAP, ROW)
    (y, o), secs, frac = sc["when"]
    m.memory.put_bytes(TIME, struct.pack("<III", ymdf(y, o), secs, frac))

    ret = m.run(START, {RDI: OUT, RSI: TRACKER, RDX: MODE, RCX: TIME, R8: VOTER_AT, R9: CLONE}, stack=(STAKING,))
    if ret != OUT:
        raise Halt("return value is not the reply pointer")
    reply = m.memory.read(OUT, 2)
    if reply == 0x1A2:
        result = "ok:%d%s" % (m.memory.read(OUT + 2, 1),
                              "" if set(m.memory.bytes_at(OUT + 3, 0x6D)) == {0xEE} else ",written")
    else:
        result = "err:%#x" % reply
    rows = read_map(m, TRACKER, MAP, ROW, KEY)
    found = [(k, v) for k, v in rows if m.memory.bytes_at(k, 8) == clone[:8]
             and (sc["text"] is None or m.memory.bytes_at(m.memory.read(k + 0x10, 8), m.memory.read(k + 0x18, 8))
                  == sc["text"])]
    new_entry, fin = "-", "-"
    if found:
        k, v = found[0]
        fin = "%d" % m.memory.read(v + 0x7C, 1)
        if sc["text"] is None or sc["text"] not in sc["keys"]:
            r = m.memory.read
            name_ok = (r(v, 8), r(v + 0x10, 8)) == (15, 15) and m.memory.bytes_at(r(v + 8, 8), 15) == \
                m.memory.bytes_at(NAME_AT, 15)
            tracker_ok = m.memory.bytes_at(v + 0x18, 0x20) == struct.pack("<QQQQ", 0, 8, 0, 0) and \
                m.memory.bytes_at(v + 0x38, 0x10) == struct.pack("<dd", 0.25, 1.75)
            wmap = [m.memory.bytes_at(a, 20) for a, _ in read_map(m, v + 0x48, AMAP, 0x20, 20)]
            frac_v = struct.unpack("<d", m.memory.bytes_at(v + 0x68, 8))[0]
            dword, esecs, efrac = struct.unpack("<III", m.memory.bytes_at(v + 0x70, 12))
            new_entry = "name=%s,tracker=%s,weights=%s,fraction=%r,expiry=%d+%d.%09d" % (
                "ok" if name_ok else "bad", "ok" if tracker_ok else "bad",
                "ok" if wmap == sorted((VOTER, addr(0x30))) else "bad", frac_v, decode_date(dword), esecs, efrac)
    add_call = "-"
    if log["add"]:
        if len(log["add"]) != 1:
            raise Halt("vote add called twice")
        v, ok = log["add"][0]
        add_call = ("entry" if found and v == found[0][1] else "other") + ("" if ok else ",bad_args")
    return [sc["name"], "%#x" % word, sc["tracker"], ",".join(k.decode() for k in sorted(sc["keys"])) or "none",
            (sc["text"] or b"-").decode(), "%s:%s" % (sc["eform"], tokens(sc["emembers"])), str(sc["finished"]),
            sc["profile"], "%s:%s" % (sc["aform"], tokens(sc["amembers"])),
            str(sc["add"]), "%d+%d.%09d" % (days_from_ce(*sc["when"][0]), sc["when"][1], sc["when"][2]),
            result, add_call, "%d" % len(rows), "tree" if m.memory.read(TRACKER, 8) == MIN else "rows", new_entry, fin,
            "%s;active=%d;weights=%d;free=%d" % ("|".join(log["drops"]) or "-", log["active"], log["weights"],
                                                 len(log["free"]))]


def table(image, patches=None, only=None):
    lines = [HEADER]
    for sc in SCENARIOS:
        if only and sc["name"] not in only:
            continue
        try:
            lines.append("\t".join(run(image, sc, patches)))
        except Halt as e:
            lines.append("%s\thalt:%s" % (sc["name"], e))
    return "\n".join(lines) + "\n"


WITNESS = {
    0x36918A2: "498d4d0d",               # lea 0xd(%r13),%rcx          i64::MIN + 0xd: first niche word (D)
    0x36918A9: "7320",                   # jae                          D..E: default fraction
    0x36918B4: "b808000000",             # mov $0x8,%eax                O's dataful kind uses entry 8
    0x36918BD: "488d0d34c410fd",         # lea 0x79dcf8,%rcx            fraction table
    0x36918CB: "f20f1005ed78dcfc",       # movsd 0x4591c0,%xmm0         default fraction
    0x3691900: "e8ab6e6300",             # call 0x3cc87b0               entry(vote)
    0x3691905: "498d4515",               # lea 0x15(%r13),%rax          occupied tag i64::MIN + 0x15
    0x369196D: "ff159573e502",           # call *0x64e8d08              active-signer map
    0x369199D: "ff15a535e502",           # call *0x64e4f48              profile signer lookup
    0x36919C9: "3da2010000",             # cmp $0x1a2,%eax              lookup ok
    0x3691BE6: "0f84fb020000",           # je                           voter in the entry's weights: add
    0x3691BEC: "6641c7079800",           # movw $0x98,(%r15)
    0x3691C68: "f20f10058076dcfc",       # movsd 0x4592f0,%xmm0         604800 s
    0x3691D9E: "ff156c6fe502",           # call *0x64e8d10              weights struct
    0x3691DA4: "f20f10442408",           # movsd 0x8(%rsp),%xmm0        the fraction ...
    0x3691DAA: "f20f118424c8010000",     # movsd %xmm0,0x1c8(%rsp)      ... replaces word +0x20 of that struct
    0x3691DFC: "488d3579b510fd",         # lea 0x79d37c,%rsi            "l1_vote_tracker"
    0x3691E0B: "ba0f000000",             # mov $0xf,%edx
    0x3691E85: "c684241c02000000",       # movb $0x0,0x21c(%rsp)        finished flag of a new entry
    0x3691EC8: "e863818800",             # call 0x3f1a030               vacant insert
    0x3691F51: "e80ac58700",             # call 0x3f0e460               add the vote
    0x3691F5A: "41c644247c01",           # movb $0x1,0x7c(%r12)         finished when the add returns true
    0x3691F6A: "6641c707a201",           # movw $0x1a2,(%r15)           ok reply, byte +2 = add result
}
CONTROLS = (
    ("default_branch_jb", 0x36918A9, 0x73, 0x72),
    ("o_data_kind_4", 0x36918B5, 0x08, 0x04),
    ("fraction_table_plus8", 0x36918C0, 0x34, 0x3C),
    ("default_fraction_plus8", 0x36918CF, 0xED, 0xF5),
    ("occupied_tag_0x16", 0x3691908, 0x15, 0x16),
    ("lookup_ok_0x1a3", 0x36919CA, 0xA2, 0xA3),
    ("entry_voter_rows_inverted", 0x3691BE7, 0x84, 0x85),
    ("entry_voter_tree_inverted", 0x3691BCA, 0x75, 0x74),
    ("active_rows_inverted", 0x3691C0D, 0x85, 0x84),
    ("active_tree_inverted", 0x3691A84, 0x75, 0x74),
    ("expiry_seconds_plus8", 0x3691C6C, 0x80, 0x88),
    ("expiry_range_ja", 0x3691CFB, 0x76, 0x77),
    ("name_length_14", 0x3691E0C, 0x0F, 0x0E),
    ("finished_offset_0x7d", 0x3691F5E, 0x7C, 0x7D),
    ("reply_word_0x1a3", 0x3691F6E, 0xA2, 0xA3),
    ("weights_arg_0x50", 0x3691F3D, 0x48, 0x50),
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    blob = image.blob
    print("target", SHA256)
    s, e = image.exact_fde(START)
    if e - s != SIZE:
        raise SystemExit("tracker FDE")
    rel = image.relative()
    if rel.get(TRACKER_SLOT) != START:
        raise SystemExit("tracker slot")
    print("tracker 0x3691520: exact FDE %d bytes; slot 0x64e79a0 -> 0x3691520" % SIZE)
    sizes = []
    for va in sorted(REAL):
        s, e = image.exact_fde(va)
        sizes.append("%#x:%d" % (va, e - s))
    print("interpreted callees (exact FDE starts, %d):" % len(sizes), " ".join(sizes))
    for slot, target in sorted(list(CHRONO_SLOTS.items()) + [(PROFILE_SLOT, PROFILE), (ACTIVE_SLOT, ACTIVE),
                                                             (WEIGHTS_SLOT, WEIGHTS)]):
        print("RELATIVE slot %#x -> %#x" % (slot, target))
    for va, hexes in WITNESS.items():
        want = bytes.fromhex(hexes)
        off = image.offset(va)
        if blob[off:off + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x" % va)
    print("witness instructions:", len(WITNESS))

    def f64(va):
        return struct.unpack("<d", blob[image.offset(va):image.offset(va) + 8])[0]
    table13 = [f64(FRACTIONS + 8 * i) for i in range(13)]
    print("fraction table 0x79dcf8:", table13)
    print("default fraction 0x4591c0: %r; expiry 0x4592f0: %r s" % (f64(DEFAULT_FRACTION), f64(EXPIRY_SECS)))
    print("name 0x79d37c:", blob[image.offset(NAME_AT):image.offset(NAME_AT) + 15].decode())
    d, sec, frac = struct.unpack("<III", blob[image.offset(MAX_AT):image.offset(MAX_AT) + 12])
    print("saturation 0x4679d0: date %#x (days %d) secs %d nanos %d" % (d, decode_date(d), sec, frac))
    text = table(image)
    if "halt:" in text:
        raise SystemExit("a scenario halted:\n" + text)
    for name, va, old, new in CONTROLS:
        off = image.offset(va)
        if blob[off] != old:
            raise SystemExit("control %s: byte at %#x is %#x" % (name, va, blob[off]))
        mutated = table(image, {va: new})
        changed = sum(1 for x, y in zip(text.splitlines(), mutated.splitlines()) if x != y)
        if not changed:
            raise SystemExit("control %s undetected" % name)
        print("control %-26s %#x: %#04x -> %#04x changes %d rows" % (name, va, old, new, changed))
    body = [r.split("\t") for r in text.splitlines()[1:]]
    counts = {}
    for r in body:
        counts[r[11]] = counts.get(r[11], 0) + 1
    print("scenarios: %d;" % len(body), ", ".join("%s %d" % kv for kv in sorted(counts.items())))
    if args.write:
        TABLE.write_text(text)
        print("wrote", TABLE.relative_to(ROOT))
    elif TABLE.read_text() != text:
        raise SystemExit("cases.tsv differs from the derived table")
    else:
        print("cases.tsv matches")


if __name__ == "__main__":
    main()
