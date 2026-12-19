#!/usr/bin/env python3
"""Interpret the #115 fee-quote helpers on B-tree and empty user volume windows.

0x3c17390 (referral discount), 0x3c15810 (referrer reward) and 0x3c154d0 (builder stake
reward) each sum the user's volume window at user record +0xa0. The earlier corpora give
that window only as a one- or two-row deque. Here the same rows are laid out as a deque
(wrapped around the end of its buffer), as a B-tree of height 0 or 1, and as empty windows,
and each layout runs through the full quote 0x3c15ba0 in the instruction interpreter of
tools/risk_position_update115.py. The binary is never executed.
"""
import argparse
from dataclasses import astuple, dataclass, replace
import hashlib
import importlib.util
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import risk_position_update115 as cpu  # noqa: E402

PRIOR = ROOT / "research/work-items/RE-010-node115-netting-fees"
_spec = importlib.util.spec_from_file_location("prior_builder_quotes", PRIOR / "builder_quotes.py")
prior_b = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(prior_b)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODY = 0x3c15ba0
BUILDER_REWARD, DISCOUNT, REFERRAL_REWARD = 0x3c154d0, 0x3c17390, 0x3c15810
DEQUE_ITER, TREE_NEXT = 0x4561f70, 0x37c6220
REAL = {BUILDER_REWARD, DISCOUNT, REFERRAL_REWARD, DEQUE_ITER, TREE_NEXT}
REPORTER = 0x4524e40
SLOTS = {0x64e6da8: DISCOUNT, 0x64e9638: BUILDER_REWARD, 0x64e9640: REFERRAL_REWARD, 0x64e4ea8: REPORTER}
TRACKER, INPUT, OUTPUT, USER, REF, TIERS, BUILDER_USER, BUILDER = (
    cpu.HEAP_BASE + i * 0x200 for i in range(8))
WINDOW, WINDOW_END = cpu.HEAP_BASE + 0x1000, cpu.HEAP_BASE + 0x8000
TIER_SETS = ([(0.5, 0.125), (1., 0.25), (2., 0.375)], [(0.5, 0.), (1., 0.25), (2., 0.375)])
LIMIT, MAX = 1 << 63, (1 << 64) - 1
# B-tree node of 8-byte keys and 48-byte values (from 0x37c6220): values at +0x000,
# parent +0x210, keys +0x218, parent index u16 +0x270, length u16 +0x272, edges +0x278.
VALS, PARENT, KEYS, PARENT_IDX, LEN, EDGES, CAPACITY = 0, 0x210, 0x218, 0x270, 0x272, 0x278, 11
LEAF, INTERNAL = 0x278, 0x278 + 12 * 8
ROW = 0x38
# Discount and reward cutoffs: sum >> 8 <= 0x9502f8 and sum >> 11 <= 0x2e90edc.
D_TOP, R_TOP = (0x9502f8 + 1 << 8) - 1, (0x2e90edc + 1 << 11) - 1
FILLER = 0x5a5a5a5a5a5a5a5a   # the rest of each 48-byte value; it must not be read as volume


class Panicked(Exception):
    pass


# Slot 0x64df830 (RELATIVE 0x1680c10) is called by the tree step with a location in rdi
# when an Option it unwraps is None (0x37c6431, 0x37c6440).
PANIC_SLOT, PANIC_TARGET, PANIC_FAKE = 0x64df830, 0x1680c10, 0xFA000050


def check(ok, message):
    if not ok:
        raise ValueError(message)


@dataclass(frozen=True)
class Fixture:
    user: int = 6
    ref: int = 7
    notional: int = 10_000_000
    cross: int = 1
    mode: int = 0
    custom: int = 2
    x: float = 0.00025
    y: float = 0.0001
    tx: float = 0.00025
    ty: float = 0.0001
    level: float = 0.
    other: float = 1.
    factor: float = 1.
    discount: float = 0.05
    keep: float = 0.2
    scale: float = 0.
    reduced: int = 0
    present: int = 0
    fee: int = 0
    builder_level: float = 1.
    # deque, tree, empty-deque, empty-tree; "+1" appends a length one larger than the
    # rows (a corrupt window, used as a control on the tree step's own checks).
    kind: str = "deque"
    rows: tuple = (40_000,)
    builder_known: int = 1
    zero_tier: int = 0


def cases():
    F = Fixture
    spread = lambda total, n: tuple(total // n + (i < total % n) for i in range(n))  # noqa: E731
    volumes = [
        ("one", (40_000,)),
        ("eleven", spread(9_000_000, 11)),
        ("height1", spread(1_000_000_000, 17)),
        ("height1-wide", spread(2_000_000_000, 40)),
        ("discount-edge", spread(D_TOP, 13)),
        ("discount-over", spread(D_TOP + 1, 13)),
        ("reward-edge", spread(R_TOP, 23)),
        ("reward-over", spread(R_TOP + 1, 23)),
        ("saturating", (MAX - 5, 3, 4) + (1,) * 14),
        ("saturating-leaf", (MAX, 1, 2)),
    ]
    out = []
    for _, rows in volumes:
        for kind in ("deque", "tree"):
            out.append(F(kind=kind, rows=rows))
            out.append(F(kind=kind, rows=rows, present=1, fee=10, builder_level=2.))
            out.append(F(kind=kind, rows=rows, mode=1, ref=7))
    for kind in ("empty-deque", "empty-tree"):
        out += [F(kind=kind, rows=()), F(kind=kind, rows=(), present=1, fee=10, builder_level=2.)]
    # Corrupt trees: the stored length exceeds the rows, so the step runs past the
    # last leaf (Option::unwrap on the parent) or finds no root at all.
    out += [F(kind="tree+1", rows=(1, 2, 3)), F(kind="tree+1", rows=tuple(range(1, 18))),
            F(kind="empty-tree+1", rows=())]
    # Builder helper branches the earlier corpora left: an unknown builder, and a
    # builder tier whose discount is exactly 0.
    for kind in ("deque", "tree"):
        out += [F(kind=kind, present=1, fee=10, builder_known=0),
                F(kind=kind, present=1, fee=10, builder_level=0.75, zero_tier=1),
                F(kind=kind, present=1, fee=10, builder_level=2., zero_tier=1)]
    return out


class Heap:
    def __init__(self, memory):
        self.memory, self.next = memory, WINDOW

    def block(self, size, fill=0xA5):
        at = (self.next + 15) & -16
        self.next = at + size
        check(self.next <= WINDOW_END, "window area")
        self.memory.put_bytes(at, bytes([fill]) * size)
        return at


def value(amount):
    return struct.pack("<Q", amount) + struct.pack("<Q", FILLER) * 5


def put_deque(memory, heap, rows):
    """VecDeque of 56-byte rows (i64 date, then the 48-byte value) that wraps."""
    cap = len(rows) + 3
    head = cap - 2 if len(rows) >= 2 else 0
    buffer = heap.block(cap * ROW, 0xEE)
    for index, amount in enumerate(rows):
        slot = (head + index) % cap
        memory.put_bytes(buffer + slot * ROW, struct.pack("<q", 20_000 + index) + value(amount))
    return struct.pack("<QQQQ", cap, buffer, head, len(rows))


def put_tree(memory, heap, rows):
    """BTreeMap<i64-sized key, 48-byte value>, height 0 or 1, keys 20000 + i."""
    items = [(20_000 + i, amount) for i, amount in enumerate(rows)]

    def node(entries, size):
        at = heap.block(size, 0xC3)
        for index, (key, amount) in enumerate(entries):
            memory.put_bytes(at + VALS + 48 * index, value(amount))
            memory.put_bytes(at + KEYS + 8 * index, struct.pack("<q", key))
        memory.put_bytes(at + PARENT, struct.pack("<Q", 0))
        memory.put_bytes(at + LEN, struct.pack("<H", len(entries)))
        return at

    if not items:
        return struct.pack("<QQQQ", LIMIT, 0, 0, 0)
    if len(items) <= CAPACITY:
        return struct.pack("<QQQQ", LIMIT, node(items, LEAF), 0, len(items))
    # Leaves of five, separated by one key in the root; the last leaf takes the rest.
    leaves, separators, rest = [], [], items
    while len(rest) > CAPACITY:
        leaves.append(rest[:5])
        separators.append(rest[5])
        rest = rest[6:]
    leaves.append(rest)
    check(len(separators) <= CAPACITY and all(5 <= len(leaf) <= CAPACITY for leaf in leaves), "tree shape")
    root = node(separators, INTERNAL)
    for index, entries in enumerate(leaves):
        leaf = node(entries, LEAF)
        memory.put_bytes(leaf + PARENT, struct.pack("<Q", root))
        memory.put_bytes(leaf + PARENT_IDX, struct.pack("<H", index))
        memory.put_bytes(root + EDGES + 8 * index, struct.pack("<Q", leaf))
    return struct.pack("<QQQQ", LIMIT, root, 1, len(items))


def reference(machine, case, events):
    user_key, ref_key, builder_key = (bytes([v]) * 20 for v in (case.user, case.ref, 8))
    memory = machine.memory
    memory.reset(WINDOW_END - cpu.HEAP_BASE)
    for address, size in [(TRACKER, 0x200), (USER, 0x100), (REF, 0x100), (BUILDER_USER, 0x100),
                          (INPUT, 0x40), (BUILDER, 0x40)]:
        memory.put_bytes(address, bytes(size))
    events.clear()
    heap = Heap(memory)

    def pack(address, fmt, *values):
        memory.put_bytes(address, struct.pack("<" + fmt, *values))

    def lookup(current):
        check(current.regs[cpu.RDI] == TRACKER + 0xb0, "wrong table")
        key = memory.bytes_at(current.regs[cpu.RSI], 20)
        rows = {user_key: USER}
        if case.builder_known:
            rows[builder_key] = BUILDER_USER
        if case.ref:
            rows[ref_key] = REF
        events.append(("lookup", key[0]))
        current.regs[cpu.RAX] = rows.get(key, 0)
        check(key in rows or key == builder_key, "wrong key")

    def report(current):
        events.append(("report", current.regs[cpu.RDI], current.regs[cpu.RSI]))

    machine.calls[0x4716f00] = lookup
    machine.slots[REPORTER] = report
    tiers = TIER_SETS[case.zero_tier]
    pack(TRACKER + 0x38, "QQ", TIERS, len(tiers))
    for index, pair in enumerate(tiers):
        pack(TIERS + 16 * index, "dd", *pair)
    pack(TRACKER + 0x68, "dd", case.x, case.y)
    pack(TRACKER + 0x88, "dd", case.discount, case.keep)
    pack(USER, "Qdd", int(case.custom != 0), case.x, case.y)
    pack(USER + 0x28, "d", case.level)
    pack(USER + 0x50, "dd", case.tx, case.ty)
    pack(USER + 0x70, "Qd", int(case.custom == 2), case.factor)
    if case.kind in ("deque", "empty-deque"):
        window = put_deque(memory, heap, case.rows)
    else:
        window = put_tree(memory, heap, case.rows)
        if case.kind.endswith("+1"):
            window = window[:24] + struct.pack("<Q", len(case.rows) + 1)
    memory.put_bytes(USER + 0xa0, window)
    pack(USER + 0xc4, "B20s", int(bool(case.ref)), ref_key)
    pack(REF, "I", 1)
    pack(REF + 0x28, "d", case.other)
    pack(BUILDER_USER, "I", 1)
    pack(BUILDER_USER + 0x28, "d", case.builder_level)
    pack(INPUT, "QdQqQ20sBB", 1, case.scale, case.reduced, case.notional,
         BUILDER if case.present else 0, user_key, case.cross, case.mode)
    if case.present:
        pack(BUILDER, "QQQQ20s", 0, 8, 0, case.fee, builder_key)
    snapshot = memory.bytes_at(WINDOW, heap.next - WINDOW)

    def panic(current):
        raise Panicked(current.regs[cpu.RDI])

    machine.slots[PANIC_FAKE] = panic
    try:
        machine.run(BODY, {cpu.RDI: OUTPUT, cpu.RSI: TRACKER, cpu.RDX: INPUT})
    except Panicked as stop:
        return ("panic", f"{stop.args[0]:x}")
    check(machine.regs[cpu.RAX] == OUTPUT, "wrong return")
    check(memory.bytes_at(WINDOW, heap.next - WINDOW) == snapshot, "the window is read only")
    check(memory.bytes_at(USER + 0xa0, 32) == window, "window header unchanged")
    present = memory.read(OUTPUT + 0x28, 8) != LIMIT
    check(present == bool(case.present), "builder presence")
    has = memory.read(OUTPUT, 8)
    check(has in (0, 1), "referral tag")
    referral = memory.read(OUTPUT + 8, 8) if has else 0
    fields = struct.unpack("<QQQqq", memory.bytes_at(OUTPUT + 0x60, 40))
    amount = memory.read(OUTPUT + 0x40, 8) if present else "-"
    reports = [f"{rest[1]:x}" for kind, *rest in events if kind == "report"]
    return (*fields, has, referral, int(present), amount, ",".join(reports) or "-")


def new_machine(image, patches=None):
    machine = cpu.Machine(image, patches)
    machine.real = REAL
    machine.memory.statics.update(SLOTS)
    machine.memory.statics[PANIC_SLOT] = PANIC_FAKE
    return machine


def authenticate(image):
    prior_b.authenticate(image)
    start, end = image.exact_fde(TREE_NEXT)
    check((start, end) == (TREE_NEXT, 0x37c6448), "FDE 0x37c6220")
    raw = image.blob[image.offset(start):image.offset(end)]
    print(hex(start), hex(end), len(raw), hashlib.sha256(raw).hexdigest())
    # Direct calls to the tree step from the three helpers, and node offsets in its body.
    for pc in (0x3c15723, 0x3c15993, 0x3c17513):
        code = image.blob[image.offset(pc):image.offset(pc) + 5]
        check(code[0] == 0xe8 and pc + 5 + struct.unpack("<i", code[1:])[0] == TREE_NEXT, f"call {pc:#x}")
    facts = {
        0x37c624b: "0fb7b072020000",        # movzx esi, word [rax+0x272]   length
        0x37c6290: "488b8078020000",        # mov rax, [rax+0x278]          first edge
        0x37c6320: "488bb010020000",        # mov rsi, [rax+0x210]          parent
        0x37c6333: "0fb78870020000",        # movzx ecx, word [rax+0x270]   parent index
        0x37c63f5: "480518020000",          # add rax, 0x218                keys
        0x37c63fb: "488d1449",              # lea rdx, [rcx+rcx*2]          value index * 48
        0x37c63ff: "48c1e204",              # shl rdx, 4
        0x3c173d6: "48f7da",                # neg rdx: i64::MIN marks a tree (overflow)
        0x3c173d9: "712e",                  # jno 0x3c17409
        0x3c1744d: "4c6bc238",              # imul r8, rdx, 0x38           deque row size
        0x3c17564: "4981fdf8029500",        # cmp r13, 0x9502f8
        0x3c15a15: "4981ffdc0ee902",        # cmp r15, 0x2e90edc
    }
    for address, hexbytes in facts.items():
        data = bytes.fromhex(hexbytes)
        check(image.blob[image.offset(address):image.offset(address) + len(data)] == data, f"fact {address:#x}")
    print(len(facts), "byte facts")
    relative = image.relative()
    check(relative.get(PANIC_SLOT) == PANIC_TARGET, "panic slot")
    for pc, location, line, column in [(0x37c642a, 0x646ebd8, 534, 47), (0x37c6439, 0x646aa60, 161, 36)]:
        code = image.blob[image.offset(pc):image.offset(pc) + 13]
        check(code[:3] == b"\x48\x8d\x3d" and pc + 7 + struct.unpack("<i", code[3:7])[0] == location, f"lea {pc:#x}")
        check(code[7:9] == b"\xff\x15" and pc + 13 + struct.unpack("<i", code[9:13])[0] == PANIC_SLOT, f"call {pc:#x}")
        at = image.offset(location)
        length, found_line, found_column = struct.unpack("<QII", image.blob[at + 8:at + 24])
        name = image.blob[image.offset(relative[location]):][:length]
        check(name.endswith(b"library/alloc/src/collections/btree/navigate.rs") and
              (found_line, found_column) == (line, column), f"location {location:#x}")
        print(f"panic {pc:#x}: {name.decode()}:{line}:{column}")
    # The three window sums report an overflow with one location, qtys/impl_ntl.rs:682:1.
    for pc in (0x3c17547, 0x3c15756, 0x3c159c7):
        code = image.blob[image.offset(pc):image.offset(pc) + 13]
        check(code[:3] == b"\x48\x8d\x35" and pc + 7 + struct.unpack("<i", code[3:7])[0] == 0x646e990,
              f"report location {pc:#x}")
        check(code[7:9] == b"\xff\x15" and pc + 13 + struct.unpack("<i", code[9:13])[0] == 0x64e4ea8,
              f"report call {pc:#x}")
    at = image.offset(0x646e990)
    length, line, column = struct.unpack("<QII", image.blob[at + 8:at + 24])
    name = image.blob[image.offset(relative[0x646e990]):][:length]
    check((name, line, column) == (b"l1/src/qtys/impl_ntl.rs", 682, 1), "report location")
    print("window sum report: l1/src/qtys/impl_ntl.rs:682:1")


CONTROLS = [
    (0x3c173d9, 0x71, 0x70),    # discount: tree test inverted
    (0x3c15852, 0x71, 0x70),    # referrer reward: tree test inverted
    (0x3c1560f, 0x71, 0x70),    # builder reward: tree test inverted
    (0x37c624b + 3, 0x72, 0x70),   # tree step reads the length at +0x270
    (0x37c6320 + 3, 0x10, 0x18),   # tree step reads the parent at +0x218
    (0x37c6333 + 3, 0x70, 0x72),   # tree step reads the parent index at +0x272
    (0x37c63ff + 3, 0x04, 0x03),   # value stride 48 -> 24
    (0x3c17564 + 3, 0xf8, 0xf7),   # discount cutoff one bucket lower
    (0x3c15a15 + 3, 0xdc, 0xdb),   # reward cutoff one bucket lower
]


def controls(image, tasks, outputs):
    for address, original, replacement in CONTROLS:
        check(image.blob[image.offset(address)] == original, f"source {address:#x}")
        machine = new_machine(image, {address: replacement})
        machine.step_limit = 20_000
        events = []
        for index, case in enumerate(tasks):
            try:
                observed = reference(machine, case, events)
            except (cpu.Halt, ValueError) as error:
                observed = ("error", str(error))
            if observed != outputs[index]:
                print("detected", hex(address), "on case", index)
                break
        else:
            raise ValueError(f"undetected mutation {address:#x}")


def prior_coverage(image):
    """Instructions the RE-010 quote corpora visit (quotes.py and builder_quotes.py)."""
    seen = set()
    spec = importlib.util.spec_from_file_location("prior_quotes", PRIOR / "quotes.py")
    prior_q = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prior_q)
    machine = cpu.Machine(image)
    machine.real = {prior_q.DISCOUNT, prior_q.REWARD}
    machine.memory.statics.update(prior_q.SLOTS)
    machine.slots[REPORTER] = lambda current: None
    for case in prior_q.cases():
        prior_q.reference(machine, case)
    seen |= machine.seen
    machine = cpu.Machine(image)
    machine.real = {BUILDER_REWARD, DISCOUNT, REFERRAL_REWARD, DEQUE_ITER}
    machine.memory.statics.update(prior_b.SLOTS)
    machine.slots[REPORTER] = lambda current: None
    for case in prior_b.cases():
        prior_b.reference(machine, case)
    return seen | machine.seen


def _span(*addresses):
    return [hex(a) for a in addresses]


# What no case reaches, with the reason (README, "Coverage"):
# - 0x3c1571e, 0x3c17504, 0x3c15981, 0x37c6313: alignment padding after an unconditional jump;
# - 0x3c17502, 0x3c1597f: the exit taken when a deque row pointer is null (never);
# - 0x3c15885..0x3c15891: the referrer helper's own lookup of the user fails. Its caller
#   0x3c15ba0 has just found the same key at 0x3c162df, so not from this caller;
# - 0x37c62ab..0x37c62ec, 0x37c639c..0x37c63ef, 0x37c6418..0x37c6425: the descent loops
#   unrolled eight levels at a time, which need a tree of height 8 or more;
# - 0x37c6437, 0x37c6446: ud2 after the panics; 0x37c6439..0x37c6440: a step with no root
#   and rows remaining, which the helpers rule out by passing 0 rows without a root.
EXPECTED_UNVISITED = {
    BUILDER_REWARD: _span(0x3c1571e),
    DISCOUNT: _span(0x3c17502, 0x3c17504),
    REFERRAL_REWARD: _span(0x3c15885, 0x3c1588d, 0x3c15891, 0x3c1597f, 0x3c15981),
    TREE_NEXT: _span(0x37c62ab, 0x37c62b0, 0x37c62b7, 0x37c62be, 0x37c62c5, 0x37c62cc, 0x37c62d3,
                     0x37c62da, 0x37c62e1, 0x37c62e8, 0x37c62ec, 0x37c6313, 0x37c639c, 0x37c639f,
                     0x37c63a2, 0x37c63a6, 0x37c63a8, 0x37c63b0, 0x37c63b3, 0x37c63ba, 0x37c63c1,
                     0x37c63c8, 0x37c63cf, 0x37c63d6, 0x37c63dd, 0x37c63e4, 0x37c63eb, 0x37c63ef,
                     0x37c6418, 0x37c641b, 0x37c641f, 0x37c6425, 0x37c6437, 0x37c6439, 0x37c6440,
                     0x37c6446),
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = cpu.load_image(expected=SHA)
    authenticate(image)
    machine = new_machine(image)
    events = []
    tasks = cases()
    outputs = [reference(machine, case, events) for case in tasks]
    # Representation: a tree, a wrapped deque and an empty window of either kind give
    # the same quote for the same rows.
    pairs = 0
    for case, observed in zip(tasks, outputs):
        if case.kind not in ("deque", "empty-deque") and not case.kind.endswith("+1"):
            twin = replace(case, kind="deque" if case.kind == "tree" else
                           "empty-deque" if case.kind == "empty-tree" else case.kind)
            check(outputs[tasks.index(twin)] == observed, f"layout changed the quote {case}")
            pairs += 1
    print(pairs, "tree or empty-tree cases equal their deque twins")
    # With no root the helpers pass a remaining length of 0, so a stored length is ignored.
    empty = outputs[tasks.index(Fixture(kind="empty-tree", rows=()))]
    check(outputs[tasks.index(Fixture(kind="empty-tree+1", rows=()))] == empty, "rootless length")
    overlong = [o for c, o in zip(tasks, outputs) if c.kind == "tree+1"]
    check(overlong == [("panic", "646ebd8")] * 2, f"overlong trees {overlong}")
    # Coverage of the helpers and the tree step, alone and with the earlier corpora.
    prior = prior_coverage(image)
    remaining = {}
    for address in (BUILDER_REWARD, DISCOUNT, REFERRAL_REWARD, TREE_NEXT):
        start, end = image.exact_fde(address)
        body = [r.va for r in cpu.decode_range(image, start, end)]
        before = [va for va in body if va not in prior]
        after = [va for va in before if va not in machine.seen]
        remaining[address] = after
        print(f"{start:#x}: {len(body) - len(before)}/{len(body)} by the earlier corpora, "
              f"{len(body) - len(after)}/{len(body)} with this corpus; unvisited",
              " ".join(hex(v) for v in after) or "none")
    check({k: [hex(v) for v in vs] for k, vs in remaining.items()} == EXPECTED_UNVISITED, "unvisited set changed")
    rows = []
    for case, observed in zip(tasks, outputs):
        fields = list(astuple(case))
        fields[-3] = ",".join(map(str, case.rows)) or "-"
        rows.append("\t".join(map(str, (*fields, *observed))) + "\n")
    print(SHA, len(rows), "cases", machine.steps, "steps",
          sum(o[0] != "panic" and o[-1] != "-" for o in outputs), "cases with reports")
    data = "".join(rows).encode()
    path = HERE / "trees.tsv"
    if args.write:
        path.write_bytes(data)
    check(path.read_bytes() == data, "tree fixture drift")
    print(hashlib.sha256(data).hexdigest(), path.name)
    controls(image, tasks, outputs)
    print(len(CONTROLS), "of", len(CONTROLS), "instruction mutations detected")


if __name__ == "__main__":
    main()
