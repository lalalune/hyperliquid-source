#!/usr/bin/env python3
"""RE-010 #3919: node #115 delegate_or_undelegate 0x3c34fd0, mode 2 from 0x3c355e1 to the 0x10b test of 0x4221f40.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed.
Re-derives every claim of README.md:

* exact FDE extents of 0x3c34fd0, the hybrid entry 0x3cd7640, the phase callee 0x4221f40, the searches 0x4557ad0 /
  0x4554cb0 / 0x4555050 / 0x4556850 / 0x3900830, the history lookup 0x3be6f50 and the three conversion host calls,
  and the raw bytes of every instruction the README cites or a control patches;
* the call census of 0x3c34fd0 from 0x3c355e1 to 0x3c35955, the two edges (0x3c353bc, 0x3c353d9, both after the
  0x4221510 call at 0x3c35330) into the runtime-flag block 0x3c357e6..0x3c3587a, the only store outside the frame in that window (0x3c3586f, inside the block), the store
  census of the 0x4221f40 prefix (frame only up to 0x4221f9a; the 0x10b exit stores only through rdi) and of the two
  balance searches;
* the decision table in balance.tsv: 0x3c34fd0 is interpreted from its entry in mode 2 with every front check passing;
  the five searches, the entry 0x3cd7640 and the prefix of 0x4221f40 run as real code; the history lookup 0x3be6f50
  and the conversion host calls 0x3dd3f30 / 0x3904b80 / 0x387cdd0 are stubbed by their contracts
  (RE-009-quantities-map-entry-115); a run that reaches 0x4221f9a (the first instruction after the 0x10b test) stops
  there as "balance-passed"; every write outside the stack, the output record and the stub-owned buffers is logged;
* corruption controls: each patched byte must change the table.

Without --write the derived table must equal balance.tsv byte for byte; --write regenerates it.
Standard library only.

    python3 research/work-items/RE-010-node115-delegate-balance-frontier/verify.py [--write]
"""

import argparse
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, RAX, RDI, RDX, RSI, RSP, SHA256, STACK_TOP, Halt, Machine, decode_range, load_image,
)

TABLE = HERE / "balance.tsv"
OWNER, OWNER_END = 0x3C34FD0, 0x3C35A0E
FRONT_EXIT = 0x3C355E1                   # first instruction after the last front check
WINDOW_END = 0x3C35955                   # return address of the 0x4221f40 call
PHASE, PHASE_END = 0x4221F40, 0x4222753
BALANCE_EXIT = 0x4221F9A                 # first instruction after the 0x10b test
REFUSAL_EXIT, REFUSAL_EXIT_END = 0x42226D2, 0x42226EA
ENTRY, ENTRY_END = 0x3CD7640, 0x3CD7A9F
RING28, RING70, RING30_RUNTIME, RING30, TREE30 = 0x4557AD0, 0x4554CB0, 0x4555050, 0x4556850, 0x3900830
HISTORY = 0x3BE6F50
DEMOTE, DYING_NEXT, PROMOTE = 0x3DD3F30, 0x3904B80, 0x387CDD0
EXTENTS = {OWNER: OWNER_END, PHASE: PHASE_END, ENTRY: ENTRY_END, RING28: 0x4557CBC, RING70: 0x4554E77,
           RING30_RUNTIME: 0x455524D, RING30: 0x4556A4D, TREE30: 0x390090A, HISTORY: 0x3BE71FC,
           DEMOTE: 0x3DD41F1, DYING_NEXT: 0x3904F2A, PROMOTE: 0x387CF75}
REAL = frozenset({RING28, RING70, RING30_RUNTIME, RING30, TREE30, ENTRY, PHASE})
WATCH = {RING30: "ring30", TREE30: "tree30", RING28: "ring28", ENTRY: "entry", PHASE: "phase"}
FLAG_BLOCK, FLAG_BLOCK_END, FLAG_STORE = 0x3C357E6, 0x3C3587A, 0x3C3586F
FLAG_BLOCK_EDGES = [0x3C353BC, 0x3C353D9]   # +0x288 ring / tree paths after 0x4221510 (0x3c35330) and 0x42258d0
UNDELEGATE_PHASE_CALL = 0x3C35330        # call 0x4221510, the other phase callee
MEMCMP_SLOT, MEMCMP_STUB = 0x64DFB50, 0x7700000100       # GLOB_DAT memcmp; stub address is synthetic
WITNESS = {
    0x3C355E1: "4c8b742430",            # mov 0x30(%rsp),%r14     key: block +0x24 (0x3c35158, 0x3c35172)
    0x3C35614: "4d8dbd28020000",        # lea 0x228(%r13),%r15    balance map
    0x3C3562F: "751e",                  # jne 0x3c3564f           ring unless the niche
    0x3C35640: "e8ebb1ccff",            # call 0x3900830          tree search of +0x230
    0x3C35648: "7549",                  # jne 0x3c35693           found: value pointer
    0x3C35655: "e8f6119200",            # call 0x4556850          ring search of +0x228 (0x30-byte rows)
    0x3C3565F: "7535",                  # jne 0x3c35696           missing: balance 0
    0x3C35668: "732c",                  # jae 0x3c35696           index past the length: balance 0
    0x3C35693: "4c8b20",                # mov (%rax),%r12         first value word
    0x3C356AA: "0f85e7000000",          # jne 0x3c35797           pending +0x268 is a ring unless the niche
    0x3C356BA: "0f84d2010000",          # je 0x3c35892            null tree root: no pending
    0x3C357A1: "e82a239200",            # call 0x4557ad0          ring search of +0x268 (0x28-byte rows)
    0x3C357A8: "0f85e4000000",          # jne 0x3c35892           missing: no pending
    0x3C357B5: "0f83d7000000",          # jae 0x3c35892           index past the length: no pending
    0x3C357E1: "e9a3000000",            # jmp 0x3c35889           no fall-through into the flag block
    0x3C3586F: "41c6442418" "01",       # movb $0x1,0x18(%r12)    runtime flag (flag block only)
    0x3C3588B: "4d2b26",                # sub (%r14),%r12         balance - pending
    0x3C3588E: "4c0f42e0",              # cmovb %rax,%r12         borrow: 0
    0x3C358AD: "e88e1d0a00",            # call 0x3cd7640          entry(+0x228, user)
    0x3C35950: "e8ebc55e00",            # call 0x4221f40
    0x3C3595F: "7546",                  # jne 0x3c359a7           any tag but 0x1a2: copy the record out
    0x4221F88: "488b6a40",              # mov 0x40(%rdx),%rbp     amount
    0x4221F8C: "66b80b01",              # mov $0x10b,%ax
    0x4221F90: "48396a50",              # cmp %rbp,0x50(%rdx)     available
    0x4221F94: "0f8238070000",          # jb 0x42226d2            available < amount: 0x10b
    0x42226D2: "668907",                # mov %ax,(%rdi)          the tag into the caller's record
    0x3CD766D: "4883f820",              # cmp $0x20,%rax          tree length bound
    0x3CD7679: "0f8527010000",          # jne 0x3cd77a6           no demotion
    0x3CD7687: "49c7470800000000",      # movq $0x0,0x8(%r15)     take the root
    0x3CD768F: "49c7471800000000",      # movq $0x0,0x18(%r15)    and the length
    0x3CD7704: "e827c80f00",            # call 0x3dd3f30          collect the tree into rows
    0x3CD7793: "49891f",                # mov %rbx,(%r15)         ring header
    0x3CD77C1: "e88af08700",            # call 0x4556850          ring search
    0x3CD77CF: "49837f183f",            # cmpq $0x3f,0x18(%r15)   ring length bound
    0x3CD77D4: "0f8686000000",          # jbe 0x3cd7860           no promotion
    0x3CD77ED: "49c70700000000",        # movq $0x0,(%r15)        empty ring
    0x3CD7812: "e8b955baff",            # call 0x387cdd0          bulk-build a tree from the rows
    0x3CD7916: "49892f",                # mov %rbp,(%r15)         the niche
}
WINDOW_CALLS = {0x3C35640: TREE30, 0x3C35655: RING30, 0x3C357A1: RING28, 0x3C357F0: RING30_RUNTIME,
                0x3C35845: 0x3CC6990, 0x3C35855: 0x3CC6020, 0x3C358AD: ENTRY, 0x3C35950: PHASE}
WINDOW_INDIRECT = (0x3C35731,)
CONTROLS = (
    ("balance_test_inverted", 0x4221F95, 0x82, 0x83),           # jb -> jae
    ("demotion_bound_0x1f", 0x3CD7670, 0x20, 0x1F),             # cmp $0x20 -> $0x1f
    ("promotion_bound_0x40", 0x3CD77D3, 0x3F, 0x40),            # cmpq $0x3f -> $0x40
    ("pending_floor_inverted", 0x3C35890, 0x42, 0x43),          # cmovb -> cmovae
    ("balance_ring_missing_inverted", 0x3C3565F, 0x75, 0x74),   # jne -> je
    ("pending_ring_missing_inverted", 0x3C357A9, 0x85, 0x84),   # jne -> je
)
WRITE_FREE_FIRST = ("cmp", "test", "calli", "jmpi", "pushm", "bt", "ucomisd")

STATE, STATE_SIZE = HEAP_BASE + 0x1000, 0x320
BLOCK = HEAP_BASE + 0x4000
OUT = HEAP_BASE + 0x6000
HIST = HEAP_BASE + 0x7000
ACTIVE = HEAP_BASE + 0x8000             # +0x10 ring, one 0x28-byte validator row
PROFILES = HEAP_BASE + 0x8400           # +0xd0 ring, one 0x70-byte validator row, flag clear
RUNTIME = HEAP_BASE + 0x8800            # +0x288 ring, one 0x30-byte validator row, flag clear
BALANCE_RING, BALANCE_NODES = HEAP_BASE + 0x10000, HEAP_BASE + 0x20000
PENDING_RING, PENDING_NODES = HEAP_BASE + 0x30000, HEAP_BASE + 0x38000
STAGED, STAGED_NODES, STAGED_END = HEAP_BASE + 0x80000, HEAP_BASE + 0x90000, HEAP_BASE + 0xC0000
STACK_LOW = STACK_TOP - 0x200000
RECORD = 0x70
NICHE = 0x8000000000000000
CLOCK = 0x1234
USER = bytes(range(0x31, 0x45))
VALIDATOR = bytes(range(0x61, 0x75))
# Map layouts. Balance +0x228: ring rows 0x30 (key, 4 pad, 24-byte value), tree values at node +8 (stride 0x18), keys
# at +0x110, u16 length at +0x1ee, edges at +0x1f0 (0x3900830, 0x3cd794b..0x3cd79cf). Pending +0x268: ring rows 0x28
# (key, 4 pad, 16-byte value), tree values at node +0 (stride 0x10), keys at +0xb8, length at +0x196, edges at +0x198
# (0x3c356ea..0x3c3578a).
BALANCE = dict(header=0x228, stride=0x30, value=24, vals=0x8, keys=0x110, length=0x1EE, edges=0x1F0, size=0x250)
PENDING = dict(header=0x268, stride=0x28, value=16, vals=0x0, keys=0xB8, length=0x196, edges=0x198, size=0x1F8)

BASE = dict(balance_shape="ring", balance_rows=3, balance_head=0, user_balance=1000, pending_shape="ring",
            pending_rows=3, user_pending=None, amount=500)
TREE31, TREE32 = dict(balance_shape="tree", balance_rows=31), dict(balance_shape="tree", balance_rows=32)
SCENARIOS = (
    ("ring_hit_enough", {}),
    ("ring_hit_equal", dict(user_balance=500)),
    ("ring_hit_short", dict(user_balance=499)),
    ("ring_missing", dict(user_balance=None)),
    ("ring_missing_amount_0", dict(user_balance=None, amount=0)),
    ("ring_wrapped_hit", dict(balance_head=3)),
    ("ring_63_missing", dict(balance_rows=63, user_balance=None)),
    ("ring_64_missing", dict(balance_rows=64, user_balance=None)),
    ("ring_64_hit_short", dict(balance_rows=64, user_balance=100)),
    ("ring_64_hit_enough", dict(balance_rows=64)),
    ("tree_31_hit_enough", TREE31),
    ("tree_31_hit_short", dict(TREE31, user_balance=100)),
    ("tree_31_missing", dict(TREE31, user_balance=None)),
    ("tree_32_hit_enough", TREE32),
    ("tree_32_hit_short", dict(TREE32, user_balance=100)),
    ("tree_32_missing", dict(TREE32, user_balance=None)),
    ("tree_null_root", dict(balance_shape="tree", balance_rows=0, user_balance=None)),
    ("pending_ring_short", dict(user_pending=501)),
    ("pending_ring_equal", dict(user_pending=500)),
    ("pending_over_balance", dict(user_pending=2000)),
    ("pending_tree_short", dict(pending_shape="tree", pending_rows=13, user_pending=501)),
    ("pending_tree_missing", dict(pending_shape="tree", pending_rows=13)),
    ("pending_tree_null_root", dict(pending_shape="tree", pending_rows=0)),
    ("tree_31_pending_short", dict(TREE31, user_pending=501)),
)
COLUMNS = ("scenario",) + tuple(BASE) + ("result", "available", "entry", "balance_after", "rows_kept",
                                         "state_writes", "events")


class Failure(Exception):
    pass


class BalancePassed(Exception):
    pass


class Tracing(Machine):
    """Records executed 0x3c34fd0 addresses, watched entries after the front checks, and the 0x4221f40 arguments."""

    def step(self, row):
        va = row.va
        if va == FRONT_EXIT:
            self.past = True
        if OWNER <= va < OWNER_END:
            self.seen.add(va)
        if self.past and va in WATCH:
            self.events.append(WATCH[va])
        if va == PHASE:
            self.phase = [self.memory.read(self.regs[RDX] + 8 * i, 8) for i in range(11)]
        if va == BALANCE_EXIT:
            raise BalancePassed()
        return super().step(row)


def u64s(*words):
    return b"".join(word.to_bytes(8, "little") for word in words)


def others(count):
    """Keys sorting below (0x30, i) and above (0x32, i) the user key (first byte 0x31)."""
    below = count // 2
    return ([bytes([0x30, i]) + bytes(18) for i in range(below)]
            + [bytes([0x32, i]) + bytes(18) for i in range(count - below)])


def make_rows(count, user, other_value, user_value):
    keys = others(count - (user is not None))
    rows = [(k, other_value(i)) for i, k in enumerate(keys)]
    if user is not None:
        rows.append((USER, user_value(user)))
    return sorted(rows)


def build_tree(mem, base, layout, rows):
    """Height 0 for up to 11 rows, otherwise height 1 with leaves of ten keys separated by single root keys."""
    def node(address, items, edges=()):
        mem.put_bytes(address, bytes(layout["size"]))
        for index, (k, v) in enumerate(items):
            mem.put_bytes(address + layout["keys"] + 20 * index, k)
            mem.put_bytes(address + layout["vals"] + layout["value"] * index, v)
        mem.write(address + layout["length"], 2, len(items))
        for index, edge in enumerate(edges):
            mem.write(address + layout["edges"] + 8 * index, 8, edge)
    if len(rows) <= 11:
        node(base, rows)
        return base, 0
    leaves, separators, at = [], [], 0
    while at < len(rows):
        leaves.append(rows[at:at + 10])
        at += 10
        if at < len(rows) and len(rows) - at > 1:
            separators.append(rows[at])
            at += 1
    addresses = [base + 0x300 * (1 + index) for index in range(len(leaves))]
    for address, leaf in zip(addresses, leaves):
        node(address, leaf)
    node(base, separators, addresses)
    if len(separators) + 1 != len(leaves) or sum(map(len, leaves)) + len(separators) != len(rows):
        raise Failure("tree builder")
    return base, 1


def put_map(mem, layout, shape, rows, head, ring_at, nodes_at):
    header = STATE + layout["header"]
    if shape == "ring":
        cap = max(4, len(rows) + 1)
        words = (cap, ring_at, head, len(rows))
        for index, (k, v) in enumerate(rows):
            mem.put_bytes(ring_at + layout["stride"] * ((head + index) % cap), k + bytes(4) + v)
    else:
        root, height = build_tree(mem, nodes_at, layout, rows) if rows else (0, 0)
        words = (NICHE, root, height, len(rows))
    for index, word in enumerate(words):
        mem.write(header + 8 * index, 8, word)


def walk(mem, node, height, layout):
    count = mem.read(node + layout["length"], 2)
    rows = []
    for index in range(count + 1):
        if height:
            rows += walk(mem, mem.read(node + layout["edges"] + 8 * index, 8), height - 1, layout)
        if index < count:
            rows.append((mem.bytes_at(node + layout["keys"] + 20 * index, 20),
                         mem.bytes_at(node + layout["vals"] + layout["value"] * index, layout["value"])))
    return rows


def read_map(mem, layout):
    header = STATE + layout["header"]
    words = [mem.read(header + 8 * index, 8) for index in range(4)]
    if words[0] == NICHE:
        rows = walk(mem, words[1], words[2], layout) if words[1] else []
        return "tree:h=%d:len=%d" % (words[2], words[3]), rows
    cap, ptr, head, length = words
    rows = []
    for index in range(length):
        at = ptr + layout["stride"] * ((head + index) % cap)
        rows.append((mem.bytes_at(at, 20), mem.bytes_at(at + 0x18, layout["value"])))
    return "ring:cap=%d:len=%d" % (cap, length), rows


def entry_text(words):
    """RE-009 layout: ring {tag, 0, map, index}; occupied tree {1, node, height, index}; vacant tree
    {0, &root slot, leaf, 0, index}."""
    kind = {0: "vacant", 1: "occupied"}.get(words[0], "?%x" % words[0])
    if words[1] == 0:
        return "%s-ring%s:%d" % (kind, "" if words[2] == STATE + 0x228 else "!map", words[3])
    if words[0] == 1:
        return "occupied-tree:h=%d:%d" % (words[2], words[3])
    return "vacant-tree%s:%d" % ("" if words[1] == STATE + 0x230 else "!slot", words[4])


def run(image, case, patches):
    m = Tracing(image, patches)
    m.memory.reset()
    mem = m.memory
    m.past, m.seen, m.events, m.phase = False, set(), [], None
    events, writes = m.events, []
    mem.statics[MEMCMP_SLOT] = MEMCMP_STUB
    m.real = REAL

    mem.put_bytes(STATE, bytes(STATE_SIZE))
    for header, ring, stride in ((0x10, ACTIVE, 0x28), (0xD0, PROFILES, 0x70), (0x288, RUNTIME, 0x30)):
        for index, word in enumerate((4, ring, 0, 1)):
            mem.write(STATE + header + 8 * index, 8, word)
        mem.put_bytes(ring, VALIDATOR + bytes(stride - 20))
    mem.write(STATE + 0x80, 8, CLOCK)
    mem.write(HIST, 8, 7)
    balance = make_rows(case["balance_rows"], case["user_balance"],
                        lambda i: u64s(0x1000 + i, 0xA1A1, 0xB2B2), lambda b: u64s(b, 0xC3C3, 0xD4D4))
    pending = make_rows(case["pending_rows"], case["user_pending"],
                        lambda i: u64s(0x70 + i, 0xE5E5), lambda p: u64s(p, 0xF6F6))
    put_map(mem, BALANCE, case["balance_shape"], balance, case["balance_head"], BALANCE_RING, BALANCE_NODES)
    put_map(mem, PENDING, case["pending_shape"], pending, 0, PENDING_RING, PENDING_NODES)
    root_before, height_before = mem.read(STATE + 0x230, 8), mem.read(STATE + 0x238, 8)
    pending_before = (mem.bytes_at(STATE + 0x268, 0x20), read_map(mem, PENDING))
    mem.write(BLOCK, 8, 2)                           # mode 2: delegate
    mem.write(BLOCK + 8, 8, 0)                       # flag word: lockup
    mem.write(BLOCK + 0x10, 8, case["amount"])
    mem.put_bytes(BLOCK + 0x18, bytes(range(1, 13)))
    mem.put_bytes(BLOCK + 0x24, USER)
    mem.put_bytes(BLOCK + 0x38, VALIDATOR)
    mem.put_bytes(BLOCK + 0x4C, b"\x03")
    mem.put_bytes(OUT, bytes(RECORD))

    def history(mm):
        mm.regs[RAX] = HIST

    def memcmp(mm):
        count = mm.regs[RDX]
        left, right = mem.bytes_at(mm.regs[RDI], count), mem.bytes_at(mm.regs[RSI], count)
        mm.regs[RAX] = 0 if left == right else 1 if left > right else 0xFFFFFFFF

    def demote(mm):
        words = [mem.read(mm.regs[RSI] + 8 * index, 8) for index in range(9)]
        taken = mem.read(STATE + 0x230, 8) == 0 and mem.read(STATE + 0x240, 8) == 0
        if words[0]:
            same = (words[2:4] + words[6:9]) == [root_before, height_before, root_before, height_before, len(balance)]
            source = "root" if same else "root!"
        else:
            source = "empty" if words[4] == 0 and words[8] == 0 else "empty!"
        events.append("demote:%s:len=%d:%s" % (source, words[8], "taken" if taken else "kept"))
        for index, (k, v) in enumerate(balance):     # the rows in key order, in a buffer the stub owns
            mem.put_bytes(STAGED + 0x30 * index, k + bytes(4) + v)
        vec = (len(balance), STAGED, len(balance)) if balance else (0, 8, 0)
        for index, word in enumerate(vec):
            mem.write(mm.regs[RDI] + 8 * index, 8, word)
        mm.regs[RAX] = mm.regs[RDI]

    def dying_next(mm):
        events.append("dying_next:%s" % ("empty" if mem.read(mm.regs[RSI], 8) == 0 else "root"))
        mem.write(mm.regs[RDI], 8, 0)                # None: nothing left to drop

    def promote(mm):
        cap, ptr, head, length = (mem.read(mm.regs[RSI] + 8 * index, 8) for index in range(4))
        rows = [(mem.bytes_at(ptr + 0x30 * ((head + i) % cap), 20),
                 mem.bytes_at(ptr + 0x30 * ((head + i) % cap) + 0x18, 24)) for i in range(length)]
        emptied = [mem.read(STATE + 0x228 + 8 * index, 8) for index in range(4)] == [0, 8, 0, 0]
        events.append("promote:len=%d:%s:%s" % (length, "rows" if rows == balance else "rows!",
                                                "emptied" if emptied else "kept"))
        root, height = build_tree(mem, STAGED_NODES, BALANCE, rows)
        for index, word in enumerate((root, height, length)):
            mem.write(mm.regs[RDI] + 8 * index, 8, word)
        mm.regs[RAX] = mm.regs[RDI]

    m.calls = {HISTORY: history, DEMOTE: demote, DYING_NEXT: dying_next, PROMOTE: promote}
    m.slots = {MEMCMP_STUB: memcmp}

    plain_write, plain_put = mem.write, mem.put_bytes

    def logged(addr, count):
        if not (STACK_LOW <= addr < STACK_TOP or OUT <= addr < OUT + RECORD or STAGED <= addr < STAGED_END):
            writes.append((addr, count))

    def logged_write(addr, count, value):
        logged(addr, count)
        return plain_write(addr, count, value)

    def logged_put(addr, data):
        logged(addr, len(data))
        return plain_put(addr, data)

    mem.write, mem.put_bytes = logged_write, logged_put
    try:
        m.run(OWNER, {RDI: OUT, RSI: STATE, RDX: BLOCK})
        result = "%#x" % int.from_bytes(mem.bytes_at(OUT, 2), "little")
    except BalancePassed:
        result = "balance-passed"
    finally:
        mem.write, mem.put_bytes = plain_write, plain_put

    problems = []
    if not m.past:
        problems.append("front checks refused")
    if any(FLAG_BLOCK <= va < FLAG_BLOCK_END for va in m.seen) or UNDELEGATE_PHASE_CALL in m.seen:
        problems.append("flag block or 0x4221510 executed")
    if m.phase is None or m.phase[8] != case["amount"]:
        problems.append("0x4221f40 not reached with the amount at +0x40")
    if (mem.bytes_at(STATE + 0x268, 0x20), read_map(mem, PENDING)) != pending_before:
        problems.append("pending map changed")
    if any(not STATE + 0x228 <= addr < STATE + 0x248 for addr, _ in writes):
        problems.append("write outside the +0x228 header")
    if any("!" in event for event in events):
        problems.append("stub arguments")
    after, rows_after = read_map(mem, BALANCE)
    shown = ["+%#x:%d" % (addr - STATE, count) if STATE <= addr < STATE + STATE_SIZE
             else "heap+%#x:%d" % (addr - HEAP_BASE, count) for addr, count in writes]
    return dict(result=result, available=m.phase[10] if m.phase else "-",
                entry=entry_text(m.phase) if m.phase else "-", balance_after=after,
                rows_kept="yes" if rows_after == balance else "no", state_writes=";".join(shown) or "0",
                events=";".join(events) or "-"), problems


def show(value):
    return "-" if value is None else str(value)


def derive(image, patches=None):
    lines, problems = ["\t".join(COLUMNS)], []
    for name, overrides in SCENARIOS:
        case = dict(BASE, **overrides)
        try:
            derived, issues = run(image, case, patches or {})
            case.update(derived)
            problems += ["%s: %s" % (name, issue) for issue in issues]
        except Halt as error:
            case.update(result="halt", available="-", entry="-", balance_after="-", rows_kept="-",
                        state_writes="-", events=str(error).replace("\t", " "))
            problems.append("%s: halt" % name)
        lines.append("\t".join([name] + [show(case[column]) for column in COLUMNS[1:]]))
    return "\n".join(lines) + "\n", problems


def is_store(row):
    return row.a is not None and row.a[0] == "m" and row.op not in WRITE_FREE_FIRST and row.a[1] != RSP


def check_static(image):
    for start, end in EXTENTS.items():
        if image.exact_fde(start) != (start, end):
            raise Failure("FDE %#x does not end at %#x" % (start, end))
    rows = {}
    for start in (OWNER, PHASE, ENTRY):
        rows.update({row.va: row for row in decode_range(image, start, EXTENTS[start])})
    for va, raw in WITNESS.items():
        if va not in rows or rows[va].data.hex() != raw:
            raise Failure("instruction bytes at %#x differ from %s" % (va, raw))
    for name, va, old, _ in CONTROLS:
        at = max(start for start in rows if start <= va)
        if rows[at].data[va - at] != old:
            raise Failure("control %s: byte at %#x is not %#x" % (name, va, old))
    owner = [row for row in rows.values() if OWNER <= row.va < OWNER_END]
    window = [row for row in owner if FRONT_EXIT <= row.va < WINDOW_END]
    direct = {row.va: row.target for row in window if row.op == "call"}
    indirect = tuple(row.va for row in window if row.op in ("calli", "jmpi"))
    if direct != WINDOW_CALLS or indirect != WINDOW_INDIRECT:
        raise Failure("call census of 0x3c355e1..0x3c35955 changed")
    edges = [row.va for row in owner if row.op in ("jcc", "jmp") and FLAG_BLOCK <= row.target < FLAG_BLOCK_END
             and not FLAG_BLOCK <= row.va < FLAG_BLOCK_END]
    before = max(va for va in rows if va < FLAG_BLOCK)
    if edges != FLAG_BLOCK_EDGES or rows[before].op != "jmp":
        raise Failure("the flag block is entered from %s" % [hex(va) for va in edges])
    stores = [row.va for row in window if is_store(row)]
    if stores != [FLAG_STORE]:
        raise Failure("stores outside the frame in the window: %s" % [hex(va) for va in stores])
    prefix = [row.va for row in rows.values() if PHASE <= row.va < BALANCE_EXIT and is_store(row)]
    exit_stores = [row for row in decode_range(image, REFUSAL_EXIT, REFUSAL_EXIT_END) if is_store(row)]
    if prefix or [row.va for row in exit_stores] != [REFUSAL_EXIT] or exit_stores[0].a[1] != RDI:
        raise Failure("0x4221f40 stores outside its frame before the 0x10b exit")
    census = {}
    for start in (RING30, TREE30):
        found = [row.va for row in decode_range(image, start, EXTENTS[start]) if is_store(row)]
        if found:
            raise Failure("%#x stores outside its frame at %s" % (start, [hex(va) for va in found]))
        census[start] = sum(1 for _ in decode_range(image, start, EXTENTS[start]))
    return len(owner), len(window), census


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    count, window, census = check_static(image)
    text, problems = derive(image)
    if problems:
        raise Failure("; ".join(problems))
    if args.write:
        TABLE.write_text(text)
    elif TABLE.read_text() != text:
        raise Failure("balance.tsv differs from the derived table")
    for name, va, old, new in CONTROLS:
        mutated, _ = derive(image, {va: new})
        changed = sum(1 for a, b in zip(text.splitlines(), mutated.splitlines()) if a != b)
        if not changed:
            raise Failure("control %s left the table unchanged" % name)
        print("control %-30s %#x %#04x -> %#04x: %d rows changed" % (name, va, old, new, changed))
    body = [line.split("\t") for line in text.splitlines()[1:]]
    at = {column: COLUMNS.index(column) for column in ("result", "state_writes", "events")}
    refused = [r[0] for r in body if r[at["result"]] == "0x10b"]
    passed = [r[0] for r in body if r[at["result"]] == "balance-passed"]
    converted = [r[0] for r in body if r[at["state_writes"]] != "0"]
    print("target %s" % SHA256)
    print("FDE extents %d, instruction witnesses %d, control bytes %d" % (len(EXTENTS), len(WITNESS), len(CONTROLS)))
    print("owner %#x..%#x %d instructions, window %#x..%#x %d" % (OWNER, OWNER_END, count, FRONT_EXIT, WINDOW_END,
                                                                 window))
    for start, size in census.items():
        print("store census %#x..%#x: %d instructions, no store outside the frame" % (start, EXTENTS[start], size))
    print("scenarios %d: 0x10b %d, balance-passed %d" % (len(body), len(refused), len(passed)))
    print("+0x228 header writes before the 0x10b test: %s" % ", ".join(converted))
    print("0x10b after a +0x228 header write: %s" % ", ".join(name for name in refused if name in converted))
    print("controls detected %d/%d" % (len(CONTROLS), len(CONTROLS)))
    print("balance.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
