#!/usr/bin/env python3
"""Run node #115's slot 2 visitor on synthetic order books and pin its trees.

The original bytes of 0x5967d30 (create) and 0x5967d80 (visit) run in
tools/x86_115.py. Slot 1 (0x41f7be0, 0x4307630) has its own instance of every
book visitor. It runs on one DEX with the same books and must agree. Only allocation, memcpy, vector growth and leaf creation
are hooks. native.tsv holds the inputs and the resulting leaf streams; the
Rust test checkpoint_book_records reads the same file.

    python3 -B verify.py            check native.tsv and print offline.log
    python3 -B verify.py --write    regenerate native.tsv
"""
import hashlib
import random
import struct
import sys
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

SPOT_BOOKS, PERP_DEXS = (0x5967D30, 0x5967D80), (0x41F7BE0, 0x4307630)
HEAP = X.HEAP_BASE
UNCREATED, NICHE = (1 << 63) + 1, 1 << 63
MEMCPY = 0x7200000000
PLACEHOLDER_DROP = 0x41C70D0
# Constructors of a leaf stream. Each returns an empty byte vector.
LEAF_CREATES = (
    0x14193F0, 0x14196D0, 0x141A020, 0x141B3B0, 0x43025F0, 0x4303710, 0x4305820,
    0x457D470, 0x3D5E820,
)
# The functions this packet binds, all of which must run.
BOUND = (
    0x5ABA080, 0x59689E0, 0x5206E20, 0x52071C0, 0x4DA1060, 0x59D7FE0,
    0x5AAD4C0, 0x59DCD70, 0x5AB10B0, 0x44E9D30, 0x3D6A730, 0x44EA980,
    0x37B9710, 0x3D69080, 0x37166A0, 0x44E6DF0, 0x4D3EF30, 0x4D3F170,
    0x4D3F290, 0x4D3F4B0, 0x4D3F6E0, 0x4D3EE20, 0x150D5B0, 0x43D1450,
    0x5138500, 0x513E5D0, 0x5135280, 0x513DD30, 0x5330270,
)
# The slot 1 book visitor, its map iterators in the order above and its set.
BOUND_DEX = (0x39176D0, 0x37C5DD0, 0x37C4EB0, 0x37C8560, 0x37C8E10, 0x45103A0)
# Tree nodes: parent, keys, values, length and edges. The index within the
# parent precedes the length. LEVELS is read by 0x5138500, PAIRS by 0x513e5d0,
# ACCOUNTS by 0x5135280, ORDERS by 0x513dd30 and IDS by the set 0x5330270.
LEVELS = ("levels", 0x580, 0x588, 0, 0x5E2, 0x5E8)
PAIRS = ("pairs", 0xB0, 0, 0xB8, 0x112, 0x118)
ACCOUNTS = ("accounts", 0, 0x3D0, 8, 0x4AE, 0x4B0)
ORDERS = ("orders", 0, 8, 0x60, 0x9AA, 0x9B0)
IDS = ("ids", 0, 8, 8, 0x62, 0x68)


def q(n):
    return struct.pack("<Q", n)


def d(n):
    return struct.pack("<I", n)


class Case:
    """Books filled with random bytes, so an unread byte cannot pass as zero."""

    def __init__(self, seed, books):
        self.random = random.Random(seed)
        self.memory, self.next, self.at = {}, HEAP + 0x10000, {}
        self.field = self.vector(
            [(self.tree_book if len(b) == 4 else self.book)(*b) for b in books]
        )

    def junk(self, n):
        return bytearray(self.random.randbytes(n))

    def put(self, data):
        address = self.next
        self.memory[address] = bytes(data)
        self.next += (len(data) + 31) & ~15
        return address

    def vector(self, rows, name=None):
        address = self.put(b"".join(rows)) if rows else 8
        if name:
            self.at[name] = address
        return q(len(rows)) + q(address) + q(len(rows))

    def ring(self, rows, names=()):
        if not rows:
            return q(0) + q(8) + q(0) + q(0)
        width, capacity = len(rows[0]), len(rows) + 1
        head = self.random.randrange(capacity)
        data = self.junk(capacity * width)
        places = [(head + i) % capacity * width for i in range(len(rows))]
        for place, row in zip(places, rows):
            data[place : place + width] = row
        address = self.put(data)
        self.at.update({n: (address, p) for n, p in zip(names, places)})
        return q(capacity) + q(address) + q(head) + q(len(rows))

    def tree(self, entries, height, layout):
        """Root, height and length of a B-tree holding (key, value) entries."""
        if not entries:
            return q(0) + q(0) + q(0)
        name, parent_at, keys, values, length, edges = layout

        def node(entries, height, parent, index):
            # A subtree of height h needs 2 ** h - 1 entries at least.
            least, most = 2**height - 1, 12**height - 1
            fanout = 1
            if height:
                fanout = max(2, -(-(len(entries) + 1) // (most + 1)))
                assert (least + 1) * fanout <= len(entries) + 1 and fanout <= 12
            own, groups, rest = [], [], entries
            if height:
                for i in range(fanout):
                    left = fanout - i
                    size = (len(rest) - (left - 1) + left - 1) // left
                    groups.append(rest[:size])
                    own += rest[size : size + 1]
                    rest = rest[size + 1 :]
                assert not rest
            else:
                own = entries
            assert 1 <= len(own) <= 11
            b = self.junk(edges + (8 * fanout if height else 0))
            address = self.put(b)
            for i, (key, value) in enumerate(own):
                b[keys + i * len(key) : keys + (i + 1) * len(key)] = key
                b[values + i * len(value) : values + (i + 1) * len(value)] = value
            b[parent_at : parent_at + 8] = q(parent)
            b[length : length + 2] = struct.pack("<H", len(own))
            if parent:
                b[length - 2 : length] = struct.pack("<H", index)
                self.at.setdefault(name, address)
            for i, group in enumerate(groups):
                child = node(group, height - 1, address, i)
                b[edges + 8 * i : edges + 8 * (i + 1)] = q(child)
            assert len(b) == len(self.memory[address])
            self.memory[address] = bytes(b)
            return address

        return q(node(entries, height, 0, 0)) + q(height) + q(len(entries))

    def tree_map(self, entries, height, layout):
        if not entries:
            return self.ring([])
        return q(NICHE) + self.tree(entries, height, layout)

    def level(self, pairs, height):
        b = self.junk(128)
        for at in (0, 16, 32):
            b[at : at + 4] = d(self.random.randrange(2))
        row = self.junk(32)
        row[16:28] = d(2026 << 13 | 200 << 4 | 3) + d(3600) + d(5)
        b[48:80] = self.ring([row] * (pairs % 3))
        b[80:112] = self.tree_map([(self.junk(16), self.junk(8)) for _ in range(pairs)], height, PAIRS)
        return self.junk(8), b

    def tree_account(self, orders, order_height, ids, id_height):
        b = self.junk(88)
        b[0:32] = self.ring([self.junk(8) for _ in range(ids % 4)])
        rows = [self.account_order(k) for k in orders]
        b[32:64] = self.tree_map([(r[:8], r[8:]) for r in rows], order_height, ORDERS)
        b[64:88] = self.tree([(self.junk(8), b"") for _ in range(ids)], id_height, IDS)
        return self.junk(20), b

    def tree_book(self, sides, side_height, accounts, account_height):
        b = self.junk(288)
        b[:] = self.book([], [])
        for at, levels in zip((168, 200), sides):
            b[at : at + 32] = self.tree_map([self.level(*x) for x in levels], side_height, LEVELS)
        b[232:264] = self.tree_map([self.tree_account(*a) for a in accounts], account_height, ACCOUNTS)
        return b

    def order(self, k):
        b = self.junk(184)
        b[0:4], b[0x10:0x14], b[0x20:0x24] = d(k & 1), d(k >> 1 & 1), d(k >> 2 & 1)
        b[0x30:0x48] = self.vector([self.junk(8) for _ in range(k % 3)])
        b[0x48:0x50] = q(k % 11)
        if k % 4 == 1:
            b[0x58:0x60] = q(NICHE)
        else:
            b[0x58:0x70] = self.vector([self.junk(32) for _ in range(k % 4)])
        b[0xA1], b[0xB2] = k >> 1 & 1, k >> 2 & 1
        return b

    def record(self, k):
        b = self.junk(272)
        if k % 3 == 0:
            b[:4] = d(2)
            return b
        b[0x20:0xD8] = self.order(k)
        b[0:4], b[0x10:0x14], b[0xD8:0xDC] = d(k & 1), d(k >> 1 & 1), d(k >> 2 & 1)
        b[0x10D] = k % 6
        return b

    def account_order(self, k):
        b = self.junk(216)
        if k % 2 == 0:
            b[:4], b[8:0xC0], b[0xC9] = d(2), self.order(k), k >> 1 & 1
        else:
            b[:0xB8] = self.order(k)
            b[0:4], b[0xB8:0xBC] = d(k >> 1 & 1), d(k >> 2 & 1)
            if k % 3 == 0:
                b[0xC8:0xD0] = q(0)
            if k % 4 == 1:
                b[0xD0:0xD8] = q(0)
        return q(1000 + k) + b

    def book(self, history, accounts):
        b = self.junk(288)
        for at in (0, 56):
            b[at : at + 24], b[at + 48 : at + 56] = q(0) + q(8) + q(0), q(0)
        name = "history" if "history" not in self.at and history else None
        b[128:152] = self.vector([self.record(k) for k in history], name)
        b[168:200] = b[200:232] = self.ring([])
        rows = []
        for i, orders in enumerate(accounts):
            row = self.junk(112)
            ring = self.ring([self.account_order(k) for k in orders], orders)
            row[24:] = self.ring([]) + ring + q(0) * 3
            rows.append(row)
        b[232:264] = self.ring(rows)
        return b


CASES = {
    "every_variant": (7, [(range(14), [[1, 2, 3, 4], []]), ([], []), ([5, 3], [[7, 8, 9, 10, 11, 6]])]),
    "first_variants": (8, [([0, 3], [[2, 4]])]),
    "second_variants": (9, [([1, 2], [[1, 3]])]),
    "trees": (10, [
        ([[(7, 2), (0, 0), (1, 0)], [(3, 1), (0, 0), (12, 1)]], 1,
         [([1, 2, 3], 1, 14, 1), ([], 0, 0, 0), ([4], 0, 7, 2)], 1),
        ([[(2, 0)], []], 0, [([5, 6], 0, 11, 0)], 0),
    ]),
}


class Native:
    def __init__(self):
        blob = X.BINARY.read_bytes()
        assert hashlib.sha256(blob).hexdigest() == X.SHA256
        self.image = X.Image(blob)
        self.relative = self.image.relative()
        self.entered, self.dex = set(), set()

    def run(self, field, memory, slot=SPOT_BOOKS):
        create, visit = slot
        m = X.Machine(self.image)
        m.step_limit = 4_000_000
        ram = m.memory
        ram.reset(0x400000)
        ram.statics.update(self.relative)
        free = [HEAP + 0x200000]

        def bump(size):
            address = free[0]
            free[0] = (address + max(size, 16) + 15) & ~15
            return address

        def arg(c, *names):
            return [c.regs[n] for n in names]

        def extend(vector, data, step):
            capacity, address, n = (ram.read(vector + i, 8) for i in (0, 8, 16))
            if (n + len(data) // step) > capacity:
                capacity = max(capacity * 2, n + len(data) // step + 64)
                new = bump(capacity * step)
                if n:
                    ram.put_bytes(new, ram.bytes_at(address, n * step))
                address = new
                ram.write(vector, 8, capacity)
                ram.write(vector + 8, 8, address)
            return address, n

        def malloc(c):
            c.regs[X.RAX] = bump(c.regs[X.RDI])

        def memcpy(c):
            to, source, n = arg(c, X.RDI, X.RSI, X.RDX)
            if n:
                ram.put_bytes(to, ram.bytes_at(source, n))
            c.regs[X.RAX] = to

        def grow(c):
            extend(c.regs[X.RDI], bytes(16), 16)

        def append(c):
            vector, source, n = arg(c, X.RDI, X.RSI, X.RDX)
            data = ram.bytes_at(source, n) if n else b""
            address, length = extend(vector, data, 1)
            if n:
                ram.put_bytes(address + length, data)
            ram.write(vector + 16, 8, length + n)
            c.regs[X.RAX] = 0

        def leaf(c):
            out, vector = c.regs[X.RDI], bump(24)
            for i, value in enumerate((0, 1, 0)):
                ram.write(vector + 8 * i, 8, value)
            for i, value in enumerate((NICHE, vector, 0)):
                ram.write(out + 8 * i, 8, value)
            c.regs[X.RAX] = out

        def drop(c):
            assert ram.read(c.regs[X.RDI], 8) == UNCREATED

        ram.statics[0x64DF508] = MEMCPY
        hooks = {MEMCPY: memcpy, PLACEHOLDER_DROP: drop}
        hooks.update(dict.fromkeys(LEAF_CREATES, leaf))
        for slot, hook in (
            (0x64DF480, malloc), (0x64DF4A0, lambda c: None),
            (0x64E4D40, grow), (0x64DF4A8, append),
        ):
            hooks[self.relative[slot]] = hook
        m.calls = m.slots = hooks
        entered = self.entered

        class Real:
            def __contains__(self, target):
                if target not in hooks:
                    entered.add(target)
                return target not in hooks

        m.real = Real()
        for address, data in memory.items():
            ram.put_bytes(address, data)
        at, root = HEAP + 0x1000, HEAP + 0x4000
        ram.put_bytes(at, field)
        m.run(create, {X.RDI: root})
        assert m.run(visit, {X.RDI: at, X.RSI: root}) & 0xFF == 4

        def leaves(node, path):
            kind, address, n = (ram.read(node + i, 8) for i in (0, 8, 16))
            if kind == NICHE:
                size = ram.read(address + 16, 8)
                yield path, ram.bytes_at(ram.read(address + 8, 8), size) if size else b""
            elif kind != UNCREATED:
                found = [x for i in range(n) for x in leaves(address + 24 * i, (*path, i))]
                assert found, "empty group"
                yield from found

        return list(leaves(root, ())), m.steps

    def dex_books(self, case):
        """Child 0.0 of slot 1, for one DEX that is empty apart from its books."""
        dex = bytearray(512)
        dex[:24] = case.field
        memory = {**case.memory, case.next: bytes(dex)}
        found, _ = self.run(q(1) + q(case.next) + q(1), memory, PERP_DEXS)
        return [(path[2:], data) for path, data in found if path[:2] == (0, 0)]


# (record, offset, size, path below the record's group). None marks bytes
# that must not change the tree. History record 5 and account orders 1 and 2.
ORDER = [
    (0x08, 8, "1.0.0"), (0x24, 4, None), (0x48, 1, "4.1"), (0x78, 20, None),
    (0x8C, 4, None), (0x90, 8, "8.0"), (0x98, 8, "0"), (0xA0, 1, "2"), (0xB3, 5, None),
]
HISTORY = "0.3.0.0.1."
ACCOUNT = "0.5.1.2.1."
PROBES = (
    [("history", 5, 0x20 + o, n, p and HISTORY + "8." + p) for o, n, p in ORDER]
    + [("history", 5, o, n, p and HISTORY + p) for o, n, p in [
        (0x08, 8, "0.0"), (0x04, 4, None), (0x14, 4, None), (0xDC, 4, "5.0"),
        (0xE0, 8, "3.0"), (0xE8, 8, "4.0"), (0xF0, 8, "9"), (0xF8, 20, "6"),
        (0x10C, 1, "2"), (0x10E, 2, None),
    ]]
    + [("history", 3, 0x08, 8, "0.3.0.0.0"), ("history", 3, 0x10, 256, None)]
    + [(2, 0, 16 + o, n, p and ACCOUNT + "0.0." + p) for o, n, p in ORDER
       if o not in (0x08, 0x24, 0x78)]
    + [(2, 0, 8 + o, n, p and ACCOUNT + p) for o, n, p in [
        (0x04, 4, None), (0xC0, 8, "0.1.1.0"), (0xC8, 1, "0.1.0"), (0xCA, 14, None),
    ]]
    + [(1, 0, 8 + o, n, p and ACCOUNT + p) for o, n, p in [
        (0xBC, 4, None), (0xC0, 8, "1.3.0"), (0xC8, 8, "1.0.0.0"),
    ]]
    + [(1, 0, 0, 8, "0.5.1.2.0")]
)
# Tag bytes outside the native type. The Rust reader must refuse each one.
INVALID = [
    ("history", 5, 0x10, 2), ("history", 5, 0xD8, 2), ("history", 5, 0x10D, 6),
    ("history", 5, 0x30, 2), ("history", 5, 0x68, 11), ("history", 5, 0x78, 1),
    ("history", 5, 0xC1, 2), ("history", 5, 0xD2, 2), (2, 0, 8 + 0xC9, 2),
    (1, 0, 8 + 0xB8, 2),
]


def place(case, record, row, offset):
    if record == "history":
        return case.at[record], row * 272 + offset
    address, start = case.at[record]
    return address, start + offset


def dotted(path):
    return ".".join(map(str, path))


def main():
    native, rows, every = Native(), [], None
    for name, (seed, books) in CASES.items():
        case = Case(seed, books)
        leaves, steps = native.run(case.field, case.memory)
        every = every or (case, dict((dotted(p), b) for p, b in leaves))
        rows.append((name, "field", "0", case.field.hex()))
        rows += [(name, "allocation", str(a), b.hex()) for a, b in case.memory.items()]
        rows += [(name, "leaf", dotted(p), b.hex() or "-") for p, b in leaves]
        if name == "trees":
            # A child node with a wrong parent, index or length.
            for tree, parent, _, _, length, _ in (LEVELS, PAIRS, ACCOUNTS, ORDERS, IDS):
                node = case.at[tree]
                rows += [
                    (name, "invalid", str(node), f"{at} {byte}")
                    for at, byte in (
                        (parent, case.memory[node][parent] ^ 1), (length - 2, 9), (length, 12),
                    )
                ]
        print(f"{name}: {len(case.memory)} allocations, {len(leaves)} leaves, {steps} steps")
        spot, native.entered = native.entered, native.dex
        assert native.dex_books(case) == leaves, f"{name}: slot 1 differs"
        native.entered = spot
    case, base = every
    for record, row, offset, byte in INVALID:
        address, at = place(case, record, row, offset)
        rows.append(("every_variant", "invalid", str(address), f"{at} {byte}"))
    text = "".join("\t".join(r) + "\n" for r in rows)

    for record, row, offset, size, path in PROBES:
        address, at = place(case, record, row, offset)
        data = bytearray(case.memory[address])
        for i in range(at, at + size):
            data[i] ^= 1
        changed = dict((dotted(p), b) for p, b in native.run(case.field, {**case.memory, address: bytes(data)})[0])
        differ = sorted(k for k in base.keys() | changed.keys() if base.get(k) != changed.get(k))
        assert differ == ([path] if path else []), (record, row, hex(offset), path, differ)
    read = sum(p[4] is not None for p in PROBES)
    print(f"{read} fields each change exactly their own leaf, {len(PROBES) - read} gaps change none")

    print(f"slot 1 builds the same book tree in all {len(CASES)} cases")
    missing = [hex(a) for a in BOUND if a not in native.entered]
    missing += [hex(a) for a in BOUND_DEX if a not in native.dex]
    assert not missing, missing
    for address in BOUND + BOUND_DEX:
        start, end = native.image.exact_fde(address)[:2]
        body = native.image.blob[native.image.offset(start) :][: end - start]
        print(f"ran {start:#x}..{end:#x} sha256 {hashlib.sha256(body).hexdigest()}")
    print(f"{len(native.entered)} original functions entered in slot 2, {len(native.dex)} in slot 1")

    target = HERE / "native.tsv"
    if sys.argv[1:] == ["--write"]:
        target.write_text(text)
    assert target.read_text() == text, "native.tsv differs from the native run"
    print(f"native.tsv sha256 {hashlib.sha256(text.encode()).hexdigest()}")
    print("PASS")


if __name__ == "__main__":
    main()
