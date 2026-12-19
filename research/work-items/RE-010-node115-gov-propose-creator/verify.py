#!/usr/bin/env python3
"""RE-010 #3924: node #115 governance proposal creator 0x3c348b0 (slot 0x64e5bd0), interpreted on boundary vectors.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* the exact FDE extent 0x3c348b0..0x3c34fca (1,818 bytes), its direct calls and its indirect slots with their
  R_X86_64_RELATIVE targets, and the witness instructions (limits, tags, tables);
* the rodata the body reads: the quorum table at 0x457660, the four voting periods at 0x455bc0, 0x459418 and
  0x459ac0, the float bounds at 0x459010, 0x459090, 0x459360 and 0x458d58 and the fallback time at 0x4679d0;
* cases.tsv: each scenario is run through the body. The three time callees behind slots 0x64e0f70 (0x15ed960),
  0x64e0f78 (0x162a9a0) and 0x64e0aa0 (0x16290d0) run as real #115 code. Stubs (with their observed contracts):
  The second representation's search 0x455ba20 (a VecDeque binary search, Ok = 0) also runs as real code. Stubs:
  the stake sum behind slot 0x64e7980 (0x4221a90), memcmp (import slot 0x64dfb50), the per-user counter 0x37bfea0, the map insert 0x3cd9ee0, the old-value drop 0x3d0ea20, the panic
  behind slot 0x64df848 and the deallocator. The identifier lookup in the B-tree representation runs on real node
  layouts (keys at +0x580, length at +0x6ea, edges at +0x6f0) built per scenario;
* corruption controls: each patched byte must change the table.

Without --write the derived table must equal cases.tsv byte for byte; --write regenerates it.
Standard library only.

    python3 research/work-items/RE-010-node115-gov-propose-creator/verify.py [--write]
"""

import argparse
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, RAX, RBX, RCX, RDI, RDX, RSI, SHA256, Halt, Machine, decode_range, load_image,
)

TABLE = HERE / "cases.tsv"
START, END = 0x3C348B0, 0x3C34FCA
STAKE_SLOT, MEMCMP_SLOT, PANIC_SLOT, DEALLOC_SLOT = 0x64E7980, 0x64DFB50, 0x64DF848, 0x64DF4A0
TIME_SLOTS = {0x64E0F70: 0x15ED960, 0x64E0F78: 0x162A9A0, 0x64E0AA0: 0x16290D0}
RELATIVE = {**TIME_SLOTS, STAKE_SLOT: 0x4221A90, PANIC_SLOT: 0x1681E40, DEALLOC_SLOT: 0x635DE30}
SEARCH, COUNT, INSERT, DROP_OLD, RESUME = 0x455BA20, 0x37BFEA0, 0x3CD9EE0, 0x3D0EA20, 0x63F0A50
MEMCMP_STUB = 0x7700000100   # synthetic import address: slot 0x64dfb50 is an import, not a RELATIVE slot
WITNESS = {
    0x3C348C4: "0fb64278",                 # movzbl 0x78(%rdx),%eax        mode byte
    0x3C3491E: "488d41cd",                 # lea -0x33(%rcx),%rax          title length - 51 ...
    0x3C34922: "66b90f01",                 # mov $0x10f,%cx
    0x3C34926: "4883f8ce",                 # cmp $-0x32,%rax               ... below -50: 1..50 pass
    0x3C3493F: "4805 17fcffff",            # add $-0x3e9,%rax              description length - 1001 ...
    0x3C34945: "66b91001",                 # mov $0x110,%cx
    0x3C34949: "483d 18fcffff",            # cmp $-0x3e8,%rax              ... 1..1000 pass
    0x3C3495C: "0fb64d79",                 # movzbl 0x79(%rbp),%ecx        category byte
    0x3C3498B: "ff15ef2f8b02",             # call *0x64e7980               stake of the proposer
    0x3C34991: "66b91101",                 # mov $0x111,%cx
    0x3C34995: "483d00ca9a3b",             # cmp $0x3b9aca00,%rax          stake below 1e9 ...
    0x3C349AE: "493b8730010000",           # cmp 0x130(%r15),%rax          representation tag
    0x3C34A09: "440fb7a0ea060000",         # movzwl 0x6ea(%rax),%r12d      node key count
    0x3C34B09: "66b91201",                 # mov $0x112,%cx                identifier exists
    0x3C34C14: "e887b2b8ff",               # call 0x37bfea0                proposals of this user
    0x3C34C19: "4839c3",                   # cmp %rax,%rbx                 count above the map length panics
    0x3C34C22: "66b91301",                 # mov $0x113,%cx
    0x3C34C26: "4883f802",                 # cmp $0x2,%rax                 at most 2 existing pass
    0x3C34C7B: "fec8",                     # dec %al                       mode - 1 ...
    0x3C34C7D: "3c02",                     # cmp $0x2,%al                  ... below 2: modes 1 and 2
    0x3C34C83: "807c240700",               # cmpb $0x0,0x7(%rsp)           category 0 selects ...
    0x3C34C92: "f20f1004c1",               # movsd (%rcx,%rax,8),%xmm0     ... 0x455bc0[category == 0]
    0x3C34E19: "f20f5914c1",               # mulsd (%rcx,%rax,8),%xmm2     quorum share 0x457660[category]
    0x3C34F1F: "48898c24b0000000",         # mov %rcx,0xb0(%rsp)           quorum -> record +0x50
    0x3C34F2C: "88842 4d8000000",          # mov %al,0xd8(%rsp)            category -> record +0x78
    0x3C34F69: "6641c706a201",              # movw $0x1a2,(%r14)            Ok
}
RODATA = (
    (0x457660, "<4d", (0.05, 0.1, 0.05, 0.1)),
    (0x455BC0, "<2d", (300.0, 120.0)),
    (0x459418, "<d", (518400.0,)),
    (0x459AC0, "<d", (86400.0,)),
    (0x459010, "<d", (float("inf"),)),
    (0x459090, "<d", (18446744073709551616.0,)),
    (0x459360, "<d", (9223372036854775808.0,)),
    (0x458D58, "<d", (18446744073709549568.0,)),
)
CONTROLS = (
    ("title_window_2_51", 0x3C34921, 0xCD, 0xCC),       # lea -0x33 -> -0x34: titles 2..51 pass
    ("description_window_2_1001", 0x3C34941, 0x17, 0x16),  # add -0x3e9 -> -0x3ea: 2..1001 pass
    ("stake_min_plus1", 0x3C34997, 0x00, 0x01),         # cmp $0x3b9aca00 -> $0x3b9aca01
    ("exists_tag_0x111", 0x3C34B0B, 0x12, 0x11),        # mov $0x112 -> $0x111 (B-tree hit)
    ("active_limit_3", 0x3C34C29, 0x02, 0x03),          # cmp $0x2 -> $0x3
    ("short_modes_1_to_3", 0x3C34C7E, 0x02, 0x03),      # cmp $0x2,%al -> $0x3: mode 3 gets the test periods
    ("category_reads_mode", 0x3C3495F, 0x79, 0x78),     # movzbl 0x79(%rbp) -> 0x78(%rbp)
    ("quorum_table_plus8", 0x3C34DF1, 0x6B, 0x73),      # lea 0x457660 -> 0x457668: share of category + 1
)

OUT, STAKING, PROPOSAL = HEAP_BASE + 0x100, HEAP_BASE + 0x1000, HEAP_BASE + 0x3000
TITLE_SRC, DESC_SRC, NODES = HEAP_BASE + 0x4000, HEAP_BASE + 0x5000, HEAP_BASE + 0x10000
DEQUE = HEAP_BASE + 0x30000
USER = bytes(range(0x31, 0x45))
ID = bytes(range(0x80, 0xA0))
LOW_ID, HIGH_ID = bytes([0x7F]) + bytes(31), bytes([0xA0]) + bytes(31)
NODE_SIZE, KEYS_AT, LEN_AT, EDGES_AT = 0x750, 0x580, 0x6EA, 0x6F0
DEQUE_SLOT = 0xA0


def ce_to_packed(ce_day):
    """chrono's packed year/ordinal/flags date for a day counted from 0001-01-01 = 1 (src/bincode-fork calendar)."""
    day = ce_day - 1
    cycle, within = divmod(day, 146097)
    century = min(within // 36524, 3)
    in_century = within - century * 36524
    quad, in_quad = divmod(in_century, 1461)
    single = min(in_quad // 365, 3)
    year = 400 * cycle + 100 * century + 4 * quad + single + 1
    offset = in_quad - 365 * single
    leap = single == 3 and (quad != 24 or century == 3)
    flags = (within - offset + 5) % 7 + 1 + (0 if leap else 8)
    return (year << 13) | ((offset + 1) << 4) | flags


def packed_to_ce(packed):
    if packed & 0x80000000:
        packed -= 1 << 32
    year, ordinal = packed >> 13, (packed >> 4) & 0x1FF
    y = year - 1
    return 365 * y + y // 4 - y // 100 + y // 400 + ordinal


# name, mode, category, title, desc, stake, base, lookup, count, (day, secs, nanos)
# lookup: miss | hit | deep_hit | deep_miss (two-level B-tree) | deque_miss | deque_hit
DAY = 739_000
NOW = (DAY, 86_399, 123)
D = dict(mode=2, cat=1, title=5, desc=5, stake=10 ** 9, base=10_000, lookup="miss", count=0, now=NOW)
SCENARIOS = [("ok", {})] + [
    ("title0", dict(title=0)), ("title1", dict(title=1)), ("title50", dict(title=50)), ("title51", dict(title=51)),
    ("title100", dict(title=100)),
    ("desc0", dict(desc=0)), ("desc1", dict(desc=1)), ("desc1000", dict(desc=1000)), ("desc1001", dict(desc=1001)),
    ("title51_desc0", dict(title=51, desc=0)), ("desc0_stake0", dict(desc=0, stake=0)),
    ("stake_999999999", dict(stake=999_999_999)), ("stake_max", dict(stake=2 ** 64 - 1)),
    ("stake_low_exists", dict(stake=999_999_999, lookup="hit")),
    ("exists", dict(lookup="hit")), ("exists_deep", dict(lookup="deep_hit")), ("miss_deep", dict(lookup="deep_miss")),
    ("exists_count3", dict(lookup="hit", count=3)),
    ("count2", dict(count=2)), ("count3", dict(count=3)), ("count2_deep", dict(lookup="deep_miss", count=2)),
    ("deque_miss", dict(lookup="deque_miss")), ("deque_hit", dict(lookup="deque_hit")),
    ("deque_count3", dict(lookup="deque_miss", count=3)),
    ("count_above_len", dict(lookup="deep_miss", count=6)),
    ("empty_map", dict(lookup="empty")),
] + [("mode%d_cat%d" % (m, c), dict(mode=m, cat=c)) for m in range(4) for c in range(4)] + [
    ("base0", dict(base=0)), ("base19_cat0", dict(base=19, cat=0)), ("base20_cat0", dict(base=20, cat=0)),
    ("base_2p53_plus1_cat0", dict(base=2 ** 53 + 1, cat=0)), ("base_max_cat1", dict(base=2 ** 64 - 1)),
    ("base_max_cat2", dict(base=2 ** 64 - 1, cat=2)),
    ("now_midnight", dict(now=(DAY, 0, 0))), ("now_nanos_max", dict(now=(DAY, 86_399, 999_999_999))),
    ("now_last_day_short", dict(mode=1, cat=0, now=(95_745_399, 86_200, 5))),
    ("now_last_day_long", dict(mode=0, cat=3, now=(95_745_399, 0, 0))),
    ("now_before_last_mainnet", dict(mode=3, cat=1, now=(95_745_393, 0, 7))),
    ("now_before_last_overflow", dict(mode=3, cat=1, now=(95_745_394, 1, 7))),
]
HEADER = ("scenario\tmode\tcategory\ttitle_len\tdesc_len\tstake\tbase\tlookup\tcount\tnow"
          "\treply\tstake_args\tmemcmp\tcount_args\trecord\tdeallocs")


def build_lookup(m, kind):
    """Lay out the identifier map at staking +0x130 in one of its two representations."""
    put, w = m.memory.put_bytes, m.memory.write
    tag_at = STAKING + 0x130
    if kind.startswith("deque"):
        keys = [bytes([0x10]) * 32, LOW_ID, ID if kind == "deque_hit" else HIGH_ID, bytes([0xF0]) * 32]
        cap, head = 6, 4
        w(tag_at, 8, cap)                  # capacity (not i64::MIN): second representation
        w(tag_at + 8, 8, DEQUE)
        w(tag_at + 0x10, 8, head)          # head: wraps after two rows
        w(tag_at + 0x18, 8, len(keys))
        for i, key in enumerate(keys):
            put(DEQUE + ((head + i) % cap) * DEQUE_SLOT, key)
        return keys
    w(tag_at, 8, 1 << 63)                  # i64::MIN tag: B-tree representation
    if kind == "empty":
        w(tag_at + 8, 8, 0)
        w(tag_at + 0x10, 8, 0)
        w(tag_at + 0x18, 8, 0)
        return []

    def node(at, keys, edges=()):
        put(at, bytes(NODE_SIZE))
        for i, key in enumerate(keys):
            put(at + KEYS_AT + 32 * i, key)
        w(at + LEN_AT, 2, len(keys))
        for i, edge in enumerate(edges):
            w(at + EDGES_AT + 8 * i, 8, edge)

    if kind in ("miss", "hit"):
        keys = [LOW_ID, ID if kind == "hit" else HIGH_ID, bytes([0xF0]) * 32]
        node(NODES, keys)
        root, height, length = NODES, 0, len(keys)
    else:
        left = [bytes([0x10]) * 32, LOW_ID]
        right = [ID if kind == "deep_hit" else bytes([0x81]) + bytes(31), bytes([0xC0]) * 32]
        node(NODES + NODE_SIZE, left)
        node(NODES + 2 * NODE_SIZE, right)
        node(NODES, [bytes([0x7F]) + bytes([0xFF]) * 31], (NODES + NODE_SIZE, NODES + 2 * NODE_SIZE))
        root, height, length = NODES, 1, 5
    w(tag_at + 8, 8, root)
    w(tag_at + 0x10, 8, height)
    w(tag_at + 0x18, 8, length)
    return [None] * length


def run(image, scenario, patches=None):
    name, over = scenario
    s = dict(D, **over)
    m = Machine(image, patches)
    m.memory.reset()
    put, w, rd = m.memory.put_bytes, m.memory.write, m.memory.read
    for slot, target in RELATIVE.items():
        m.memory.statics[slot] = target
    m.memory.statics[MEMCMP_SLOT] = MEMCMP_STUB
    m.real = frozenset(TIME_SLOTS.values()) | {SEARCH}
    log = {"stake": "-", "memcmp": 0, "count": "-", "record": "-", "deallocs": [], "drops": 0}

    def stake(mm):
        user = m.memory.bytes_at(mm.regs[RSI], 20)
        log["stake"] = "+%#x,%s" % (mm.regs[RDI] - STAKING, "caller" if user == USER else "other")
        mm.regs[RAX] = s["stake"]

    def memcmp(mm):
        a = m.memory.bytes_at(mm.regs[RDI], mm.regs[RDX])
        b = m.memory.bytes_at(mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = 0 if a == b else (1 if a > b else 0xFFFFFFFF)
        log["memcmp"] += 1

    def count(mm):
        it = mm.regs[RDI]
        tag = rd(it, 8)
        user = m.memory.bytes_at(mm.regs[RDX], 20)
        if tag == 2:
            first = (rd(it + 0x10, 8) - rd(it + 8, 8)) // DEQUE_SLOT
            second = (rd(it + 0x20, 8) - rd(it + 0x18, 8)) // DEQUE_SLOT
            shape = "deque:%d+%d" % (first, second)
        else:
            shape = "tree:%s,h%d" % ("root" if tag == 1 else "none", rd(it + 0x18, 8))
        log["count"] = "%s,len=%d,arg=%d,%s" % (shape, mm.regs[RBX], mm.regs[RSI],
                                                "caller" if user == USER else "other")
        mm.regs[RAX] = s["count"]

    def insert(mm):
        r = mm.regs[RCX]
        title = m.memory.bytes_at(rd(r + 8, 8), rd(r + 0x10, 8)) if rd(r + 0x10, 8) else b""
        desc = m.memory.bytes_at(rd(r + 0x20, 8), rd(r + 0x28, 8)) if rd(r + 0x28, 8) else b""
        date, secs, nanos = struct.unpack("<iII", m.memory.bytes_at(r + 0x58, 12))
        fields = [
            "map=+%#x" % (mm.regs[RSI] - STAKING),
            "key=" + ("id" if m.memory.bytes_at(mm.regs[RDX], 32) == ID else "other"),
            "title=%d/%d/%s" % (rd(r, 8), rd(r + 0x10, 8), "moved" if rd(r + 8, 8) == TITLE_SRC and
                                title == b"t" * s["title"] else "BAD"),
            "desc=%d/%d/%s" % (rd(r + 0x18, 8), rd(r + 0x28, 8), "moved" if rd(r + 0x20, 8) == DESC_SRC and
                               desc == b"d" * s["desc"] else "BAD"),
            "votes=%s" % "/".join(str(rd(r + 0x30 + 8 * i, 8)) for i in range(4)),
            "quorum=%d" % rd(r + 0x50, 8),
            "end=%d/%d/%d" % (packed_to_ce(date), secs, nanos),
            "user=" + ("caller" if m.memory.bytes_at(r + 0x64, 20) == USER else "other"),
            "category=%d" % rd(r + 0x78, 1),
        ]
        log["record"] = ",".join(fields)
        w(mm.regs[RDI], 8, 1 << 63)        # no previous value
        mm.regs[RAX] = mm.regs[RDI]

    def drop_old(mm):
        log["drops"] += 1

    def panic(mm):
        path, line, column = image.location(mm.regs[RDI], image.relative())
        raise Halt("panic %s:%d:%d" % (path, line, column))

    def dealloc(mm):
        ptr = mm.regs[RDI]
        tag = {TITLE_SRC: "title", DESC_SRC: "desc"}.get(ptr, "%#x" % ptr)
        log["deallocs"].append("%s:%d:%d" % (tag, mm.regs[RSI], mm.regs[RDX]))

    m.calls = {COUNT: count, INSERT: insert, DROP_OLD: drop_old}
    m.slots = {RELATIVE[STAKE_SLOT]: stake, MEMCMP_STUB: memcmp, RELATIVE[PANIC_SLOT]: panic,
               RELATIVE[DEALLOC_SLOT]: dealloc}
    put(TITLE_SRC, b"t" * s["title"])
    put(DESC_SRC, b"d" * s["desc"])
    put(PROPOSAL, bytes(0x80))
    for at, (src, length) in ((0, (TITLE_SRC, s["title"])), (0x18, (DESC_SRC, s["desc"]))):
        w(PROPOSAL + at, 8, length + 3)                     # capacity differs from the length on purpose
        w(PROPOSAL + at + 8, 8, src)
        w(PROPOSAL + at + 0x10, 8, length)
    put(PROPOSAL + 0x30, ID)
    w(PROPOSAL + 0x50, 8, s["base"])
    day, secs, nanos = s["now"]
    put(PROPOSAL + 0x58, struct.pack("<iII", ce_to_packed(day), secs, nanos))
    put(PROPOSAL + 0x64, USER)
    w(PROPOSAL + 0x78, 1, s["mode"])
    w(PROPOSAL + 0x79, 1, s["cat"])
    put(STAKING, bytes(0x200))
    build_lookup(m, s["lookup"])
    put(OUT, bytes([0xEE]) * 0x10)
    try:
        ret = m.run(START, {RDI: OUT, RSI: STAKING, RDX: PROPOSAL})
        if ret != OUT:
            raise Halt("return value is not the reply pointer")
        reply = "%#x" % rd(OUT, 2)
    except Halt as e:
        if not str(e).startswith("panic "):
            raise
        reply = str(e).replace(" ", "@", 1)
    if log["drops"]:
        raise Halt("old value dropped")
    return [name, str(s["mode"]), str(s["cat"]), str(s["title"]), str(s["desc"]), str(s["stake"]), str(s["base"]),
            s["lookup"], str(s["count"]), "%d/%d/%d" % s["now"], reply, log["stake"], str(log["memcmp"]), log["count"],
            log["record"], ",".join(log["deallocs"]) or "-"]


def table(image, patches=None):
    lines = [HEADER]
    for scenario in SCENARIOS:
        try:
            lines.append("\t".join(run(image, scenario, patches)))
        except Halt as e:
            lines.append("%s\thalt:%s" % (scenario[0], e))
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    print("target", SHA256)
    if image.exact_fde(START) != (START, END):
        raise SystemExit("FDE extent differs")
    print("FDE extent: %#x..%#x (%d bytes)" % (START, END, END - START))
    rel = image.relative()
    for slot, target in RELATIVE.items():
        if rel.get(slot) != target:
            raise SystemExit("slot %#x -> %#x, expected %#x" % (slot, rel.get(slot, 0), target))
    if MEMCMP_SLOT in rel:
        raise SystemExit("memcmp slot unexpectedly RELATIVE")
    print("RELATIVE slots:", ", ".join("%#x->%#x" % kv for kv in sorted(RELATIVE.items())))
    rows = decode_range(image, START, END)
    calls = sorted({r.target for r in rows if r.op == "call"})
    if calls != sorted({SEARCH, COUNT, INSERT, DROP_OLD, RESUME}):
        raise SystemExit("direct calls %s" % [hex(c) for c in calls])
    print("instructions: %d; direct calls: %s" % (len(rows), ", ".join(hex(c) for c in calls)))
    blob = image.blob
    for va, hexes in WITNESS.items():
        want = bytes.fromhex(hexes.replace(" ", ""))
        off = image.offset(va)
        if blob[off:off + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x" % va)
    print("witness instructions:", len(WITNESS))
    for va, fmt, want in RODATA:
        off = image.offset(va)
        got = struct.unpack(fmt, blob[off:off + struct.calcsize(fmt)])
        if got != want:
            raise SystemExit("rodata %#x: %r" % (va, got))
    off = image.offset(0x4679D0)
    date, secs, nanos = struct.unpack("<iII", blob[off:off + 12])
    if (packed_to_ce(date), secs, nanos) != (95_745_399, 86_399, 999_999_999) or ce_to_packed(95_745_399) != date:
        raise SystemExit("fallback time differs")
    if ce_to_packed(719_163) != 0xF6401A:
        raise SystemExit("calendar helper disagrees with 1970-01-01")
    print("rodata: quorum shares 0.05/0.1/0.05/0.1, periods 300/120/518400/86400 s, fallback 0x4679d0 = day"
          " 95745399 86399 s 999999999 ns (packed %#x)" % date)
    text = table(image)
    if "halt:" in text or "BAD" in text:
        raise SystemExit("a scenario halted or moved wrong bytes:\n" + text)
    for name, va, old, new in CONTROLS:
        off = image.offset(va)
        if blob[off] != old:
            raise SystemExit("control %s: byte at %#x is %#x" % (name, va, blob[off]))
        mutated = table(image, {va: new})
        if mutated == text:
            raise SystemExit("control %s did not change the table" % name)
        changed = sum(1 for x, y in zip(text.splitlines(), mutated.splitlines()) if x != y)
        print("control %s: %d rows change" % (name, changed))
    count = len(text.splitlines()) - 1
    if args.write:
        TABLE.write_text(text)
        print("wrote", TABLE.relative_to(ROOT), count, "rows")
    elif TABLE.read_text() != text:
        raise SystemExit("cases.tsv differs from the derived table")
    print("cases.tsv: %d scenarios; %d controls change it" % (count, len(CONTROLS)))
    print("OK")


if __name__ == "__main__":
    main()
