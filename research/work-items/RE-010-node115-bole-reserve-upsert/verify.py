#!/usr/bin/env python3
"""RE-010: interpret node #115's borrow-lend reserve insert-or-patch, its checks and its three callers.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets the authenticated FDEs listed in BODIES, including
the map lookup and insertion below the operation. Allocation, memcpy, memmove, string formatting and vector growth
are hooks; the formatting hook records the arguments it is given.

    python3 research/work-items/RE-010-node115-bole-reserve-upsert/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-bole-reserve-upsert/verify.py --write   # regenerate the rows
"""
import argparse
import hashlib
import itertools
import json
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

TESTS = ROOT / "src/node115-priority-three/element-builder/tests"
CHECK_ROWS, UPSERT_ROWS, CAP_ROWS = TESTS / "violations.tsv", TESTS / "upserts.tsv", TESTS / "caps.tsv"
RESULT = PACKET / "verification.json"
HEADERS = {CHECK_ROWS: "token\tquote_tokens\treserve\tviolations",
           UPSERT_ROWS: "token\tquote_tokens\tpatch\tbefore\tresult\tafter",
           CAP_ROWS: "borrow\tsupply\tuser_borrow\tuser_supply\tresult"}

UPSERT, CHECK = 0x36A1330, 0x369F950
BODIES = {UPSERT: 0x36A1C1B, CHECK: 0x369FF0E}
BELOW = (0x3CC6AC0, 0x4556410, 0x4556D70, 0x3F1A150, 0x4549A40, 0x4574560, 0x3F1A680, 0x3DA4AB0, 0x370E210, 0x34E4910,
         0x3DB3A60, 0x390E540)
ALLOC, DEALLOC, FORMAT, GROW, GROW_RING = 0x6355830, 0x635DE30, 0x141E3A0, 0x5C8B150, 0x4561220
SLOTS = {0x64DF480: ALLOC, 0x64DF4A0: DEALLOC, 0x64DF6E8: FORMAT, 0x64E0C10: GROW, 0x64E5D28: GROW_RING}
IMPORTS = {0x64DF508: "memcpy", 0x64DF568: "memmove"}

USED = 0x10000
RESERVES, QUOTE_TOKENS, PATCH, ELEMENT, OUT, ARENA = (x.HEAP_BASE + n for n in (0x100, 0x200, 0x800, 0x900, 0xA00, 0x2000))
CONTEXT = QUOTE_TOKENS - 0x2E8
NICHE = 1 << 63
# B-tree node offsets: parent, keys, values, value size, parent index (length follows), edges
QUOTE_NODE, RESERVE_NODE = (0, 8, 0x64, 1, 0x60, 0x70), (0x790, 0x798, 0, 0xB0, 0x7F0, 0x7F8)
REJECTED, ACCEPTED = 0x04, 0x11
BOUND, PRICE = 0x46C7F50, 0x3C48800  # price-bound conversion and price lookup, hooks for the callers
CALLER_SLOTS = {0x64E6BF8: BOUND, 0x64E6C00: PRICE, 0x64E6C08: UPSERT}
OUT_OF_RANGE, REFUSED = 0x154, 0xF1  # result tags written by the callers; 0x1a2 is success
FRAME, STATE = x.STACK_TOP - 0x4000, x.HEAP_BASE + 0x400
# The stretch of each vote_global.rs handler from the cap guard to the operation's result. Values are stack slots,
# or registers where given as ("r", n): curve tag, curve, caps in patch order, LTV, token.
SECOND = {"curve": (0x3C0, 0x880), "caps": ((("r", x.RBP), ("r", x.R12)), (0x18, ("r", x.R13)), (0x2E8, 0x3D0),
                                            (0x210, 0x238)), "ltv": (0x3C8, 0x400), "token": 0x398}
CALLERS = (  # function, start, then the stops: out of range, accepted, refused
    (0x28CD7A0, 0x28D789C, 0x28D7994, 0x28D5E01, 0x28D7E47, {
        "curve": (0x3D8, 0x8A0), "caps": ((("r", x.R14), ("r", x.R12)), (0x18, ("r", x.R13)), (0x398, 0x3A8),
                                          (0x228, 0x238)), "ltv": (("r", x.RBP), 0x3F8), "token": 0x3A0}),
    (0x538CD30, 0x539693E, 0x5396A36, 0x5394E95, 0x5396EE2, SECOND),
    (0x5397B50, 0x53A175E, 0x53A1856, 0x539FCB5, 0x53A1D02, SECOND),
)
TEMPLATES = {  # address: (name, title, compiled format string)
    0x44E81D: ("config", b"invalid config", (
        b"token", b"is_quote_token", b"has_ltv", b"borrows_allowed", b"user_borrows_allowed", b"has_min_oracle_px",
        b"has_max_oracle_px")),
    0x43E214: ("cap", b"borrow_cap > supply_cap", (b"token", b"borrow_state.mint_cap", b"supply_state.mint_cap")),
    0x43D079: ("user_cap", b"user_borrow_cap > user_supply_cap", (
        b"token", b"borrow_state.user_mint_cap", b"supply_state.user_mint_cap")),
}


def compiled(names):
    """The target's format string: 0xc0 marks an argument, other bytes prefix a literal."""
    text = b"\xc0"
    for at, name in enumerate(names):
        literal = (b" @@ [" if at == 0 else b"] @ [") + name + b": "
        text += bytes((len(literal),)) + literal + b"\xc0"
    return text + b"\x01]\x00"


def import_name(image, slot):
    index, = [sym for at, kind, _, sym in image.relocations() if at == slot and kind == 6]
    name, = struct.unpack_from("<I", image.blob, image.named[".dynsym"]["offset"] + 24 * index)
    start = image.named[".dynstr"]["offset"] + name
    return image.blob[start:image.blob.index(b"\0", start)].decode()


class Rig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset((*BODIES, *BELOW))
        self.memory.statics.update(image.relative())
        self.slots = {ALLOC: self.alloc, DEALLOC: self.dealloc, FORMAT: self.format, GROW: self.grow,
                      GROW_RING: self.grow_ring}
        for at, slot in enumerate(IMPORTS):
            self.memory.statics[slot] = x.MARK_BASE + 0x10 * at
            self.slots[x.MARK_BASE + 0x10 * at] = self.copy
        self.step_limit = 20000

    def begin(self):
        self.memory.reset(USED)
        self.arena, self.live, self.messages = ARENA, {}, []

    def take(self, size):
        at, self.arena = self.arena, self.arena + (size + 31 & ~15)
        if self.arena > x.HEAP_BASE + USED:
            raise x.Halt("hook arena exhausted")
        self.live[at] = size
        return at

    def alloc(self, m):
        m.regs[x.RAX] = self.take(m.regs[x.RDI])

    def dealloc(self, m):
        if self.live.pop(m.regs[x.RDI], None) != m.regs[x.RSI]:
            raise x.Halt("deallocation does not match an allocation")

    def copy(self, m):
        m.memory.copy(m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX])
        m.regs[x.RAX] = m.regs[x.RDI]

    def grow(self, m):
        """Vec<String>::grow_one: {capacity, pointer, length} of 24-byte values."""
        vector = m.regs[x.RDI]
        capacity, data = m.memory.read(vector, 8), m.memory.read(vector + 8, 8)
        wider = max(4, 2 * capacity)
        at = self.take(24 * wider)
        if capacity:
            m.memory.copy(at, data, 24 * capacity)
            del self.live[data]
        m.memory.write(vector, 8, wider)
        m.memory.write(vector + 8, 8, at)

    def grow_ring(self, m):
        """VecDeque::grow on {capacity, pointer, head, length}; the copy starts at slot zero."""
        at = m.regs[x.RDI]
        data, count = m.memory.read(at + 8, 8), m.memory.read(at + 24, 8)
        self.ring(at, self.entries(at, 0xB8), 0xB8, max(4, 2 * count), 0)
        del self.live[data]

    def format(self, m):
        memory, out, template, values = m.memory, m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        name, title, fields = TEMPLATES[template]
        title_at = memory.read(values, 8)
        start, size = memory.read(title_at, 8), memory.read(title_at + 8, 8)
        if size & 1 != 1 or memory.bytes_at(start, size >> 1) != title:
            raise x.Halt("unexpected message title")
        width = 1 if name == "config" else 8
        found = []
        for at in range(1, len(fields) + 1):
            value = memory.read(memory.read(values + 16 * at, 8), 8)
            found.append(memory.read(value, 8 if at == 1 else width))
        self.messages.append("%s:%d:%s" % (name, found[0], ("" if width == 1 else ":").join(map(str, found[1:]))))
        size = 16
        for at, word in enumerate((size, self.take(size), size)):
            memory.write(out + 8 * at, 8, word)

    # Both collections hold their sorted entries either in a ring buffer or, with the niche value in the first
    # word, in a B-tree.
    def ring(self, at, entries, size, capacity, head):
        data = self.take(size * capacity)
        for index, entry in enumerate(entries):
            self.memory.put_bytes(data + (head + index) % capacity * size, entry)
        for word, value in enumerate((capacity, data, head, len(entries))):
            self.memory.write(at + 8 * word, 8, value)

    def tree(self, at, entries, layout):
        """One leaf, or a root whose separators divide leaves of at most eight entries."""
        memory = self.memory
        parent, keys, values, value_size, tail, edges = layout

        def node(items, inner):
            base = self.take(edges + (96 if inner else 0))
            memory.write(base + parent, 8, 0)
            memory.write(base + tail + 2, 2, len(items))
            for index, entry in enumerate(items):
                memory.put_bytes(base + keys + 8 * index, entry[:8])
                memory.put_bytes(base + values + value_size * index, entry[8:8 + value_size])
            return base

        height, root = 0, 0
        if len(entries) > 8:
            root, height = node(entries[8::9], True), 1
            for edge in range(len(entries) // 9 + 1):
                child = node(entries[9 * edge:9 * edge + 8], False)
                memory.write(child + parent, 8, root)
                memory.write(child + tail, 2, edge)
                memory.write(root + edges + 8 * edge, 8, child)
        elif entries:
            root = node(entries, False)
        for word, value in enumerate((NICHE, root, height, len(entries))):
            memory.write(at + 8 * word, 8, value)

    def entries(self, at, size):
        """Every {key, value} entry of a reserve map in order."""
        memory = self.memory
        first, pointer, third, count = (memory.read(at + 8 * word, 8) for word in range(4))
        if first != NICHE:
            return [memory.bytes_at(pointer + (third + index) % first * size, size) for index in range(count)]

        def walk(node, height):
            length = memory.read(node + 0x7F2, 2)
            for index in range(length + 1):
                if height:
                    yield from walk(memory.read(node + 0x7F8 + 8 * index, 8), height - 1)
                if index < length:
                    yield (memory.bytes_at(node + 0x798 + 8 * index, 8)
                           + memory.bytes_at(node + 0xB0 * index, 0xB0))

        found = list(walk(pointer, third)) if pointer else []
        if len(found) != count:
            raise x.Halt("map length does not match its entries")
        return found

    def place_quotes(self, keys, layout):
        entries = [words(key, 0x5A) for key in keys]  # only the key is ever read
        if layout:
            self.ring(QUOTE_TOKENS, entries, 16, 16, 13)
        else:
            self.tree(QUOTE_TOKENS, entries, QUOTE_NODE)

    def check(self, token, quotes, reserve, layout):
        self.begin()
        self.place_quotes(quotes, layout)
        self.memory.put_bytes(ELEMENT, reserve)
        self.run(CHECK, {x.RDI: OUT, x.RSI: token, x.RDX: ELEMENT, x.RCX: CONTEXT})
        if self.memory.read(OUT + 16, 8) != len(self.messages):
            raise x.Halt("message count differs")
        if self.memory.bytes_at(ELEMENT, 0xB0) != reserve:
            raise x.Halt("reserve modified")
        return self.messages

    def upsert(self, token, quotes, patch, before, layout):
        self.begin()
        self.place_quotes(quotes, layout & 1)
        stored = {key: neighbour(key) for key in ((1, 9) if layout < 4 else (*range(1, 5), *range(6, 38)))}
        if before is not None:
            stored[token] = before
        entries = [key.to_bytes(8, "little") + stored[key] for key in sorted(stored)]
        if layout & 2:
            self.ring(RESERVES, entries, 0xB8, 8, 7)
        else:
            self.tree(RESERVES, entries, RESERVE_NODE)
        self.memory.put_bytes(PATCH, patch)
        result = self.run(UPSERT, {x.RDI: RESERVES, x.RSI: token, x.RDX: CONTEXT, x.RCX: PATCH}) & 0xFF
        after = {int.from_bytes(entry[:8], "little"): entry[8:] for entry in self.entries(RESERVES, 0xB8)}
        if list(after) != sorted(after):
            raise x.Halt("map order")
        if result == REJECTED and after != stored:
            raise x.Halt("rejected call changed the map")
        if {k: v for k, v in after.items() if k != token} != {k: v for k, v in stored.items() if k != token}:
            raise x.Halt("another reserve changed")
        return result, after.get(token) if result == ACCEPTED else None


class Caller(Rig):
    """Runs one stretch of a handler. The frame holds the values its earlier code decoded."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset()
        self.slots = {BOUND: self.bound, PRICE: self.price, UPSERT: self.receive}

    def bound(self, m):
        tag, value = self.bounds.pop(0)
        m.memory.write(m.regs[x.RDI], 2, 0x1A2)
        m.memory.put_bytes(m.regs[x.RDI] + 8, words(tag, value))

    def price(self, m):
        if (m.regs[x.RDI], m.regs[x.RSI]) != (STATE + 0x90, self.token):
            raise x.Halt("unexpected price lookup")
        m.regs[x.RAX] = self.oracle

    def receive(self, m):
        if [m.regs[r] for r in (x.RDI, x.RSI, x.RDX)] != [STATE + 0x6C8, self.token, STATE + 0x90]:
            raise x.Halt("unexpected operation arguments")
        self.received = m.memory.bytes_at(m.regs[x.RCX], 0xB0)
        m.regs[x.RAX] = self.answer

    def call(self, caller, token, patch, answer):
        _, start, outside, accepted, refused, places = caller
        curve, caps, changes, self.oracle, clock = patch
        self.begin()
        memory, self.regs, self.received = self.memory, [x.POISON] * 16, None
        self.regs[x.RSP], self.token, self.answer = FRAME, token, answer
        packed = patch_bytes(*patch)
        field = lambda at: int.from_bytes(packed[at:at + 8], "little")  # noqa: E731
        self.bounds = [(field(0x78), field(0x80)), (field(0x88), field(0x90))]

        def place(where, value):
            if isinstance(where, tuple):
                self.regs[where[1]] = value
            else:
                memory.write(FRAME + where, 8, value)

        place(places["curve"][0], field(0))
        memory.put_bytes(FRAME + places["curve"][1], packed[8:0x28])
        for at, (tag, value) in enumerate(places["caps"]):
            place(tag, field(0x28 + 16 * at))
            place(value, field(0x30 + 16 * at))
        place(places["ltv"][0], field(0x68))
        place(places["ltv"][1], field(0x70))
        place(places["token"], token)
        place(0x8, OUT)
        place(0x10, STATE)
        memory.put_bytes(STATE + 0x60, struct.pack("<3I", *clock))
        pc = start
        for _ in range(400):
            if pc in (outside, accepted, refused):
                break
            self.seen.add(pc)
            pc = self.step(x.decode(self.read_code, pc))
        else:
            raise x.Halt("caller did not reach a stop")
        if pc == accepted:
            tag = None
        else:
            tag = memory.read(OUT, 2)
            if pc == refused and memory.read(OUT + 2, 1) != 0x0C:
                raise x.Halt("unexpected refusal subtype")
        if (pc == outside) != (self.received is None) or self.received and self.received[:0xAC] != packed[:0xAC]:
            raise x.Halt("the operation did not receive the decoded patch")
        return tag


def words(*values):
    return b"".join((value & x.MASK[8]).to_bytes(8, "little") for value in values)


def reserve_bytes(ltv, oracle, balances, low, high, borrow, supply, curve, clock, unused=0x5555):
    """`unused` fills the LTV word when there is no LTV and the four padding bytes."""
    return (words(ltv is not None, unused if ltv is None else ltv, oracle, *balances, low, high, *borrow, *supply, *curve)
            + struct.pack("<4I", *clock, unused))


def neighbour(key):
    return reserve_bytes(None, key, (1, 2, 3), 4, 5, (6, 7, 8, 9), (10, 11, 12, 13), (14, 15, 16, 17), (18, 19, 20))


def reserve_text(data):
    f = struct.unpack("<20Q3I", data[:0xAC])
    if f[0] > 1:
        raise x.Halt("unexpected LTV tag")
    return ",".join(("-" if f[0] == 0 else str(f[1]), *map(str, f[2:])))


KEEP, CLEAR = "-", "clear"


def patch_bytes(curve, caps, changes, oracle, clock):
    """Absent fields carry a recognizable payload that must not reach the map."""
    junk = 0x7777
    data = words(curve is not None, *(curve or (junk,) * 4))
    for cap in caps:
        data += words(cap is not None, junk if cap is None else cap)
    for change in changes:
        tag = {KEEP: 0, CLEAR: 1}.get(change, 2)
        data += words(tag, change if tag == 2 else junk)
    return data + words(oracle) + struct.pack("<4I", *clock, junk)


def patch_text(curve, caps, changes, oracle, clock):
    return ",".join(("-" if curve is None else "/".join(map(str, curve)),
                     *("-" if cap is None else str(cap) for cap in caps), *map(str, (*changes, oracle, *clock))))


QUOTES = ((), (5,), (2, 5, 8), (1, 2, 3, 5, 8, 11), (1, 2, 3, 8, 11), (1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14))
CURVE, CLOCK = (101, 102, 103, 104), (0x0FD5A123, 40271, 987654321)
MAX = (1 << 64) - 1


def check_cases():
    def make(ltv, low, high, caps, unused=0x5555):
        borrow, supply, user_borrow, user_supply = caps
        return reserve_bytes(ltv, 77, (1, 2, 3), low, high, (4, borrow, user_borrow, 5), (6, supply, user_supply, 7),
                             CURVE, CLOCK, unused)

    for token, quotes in ((0, ()), (0, (0,)), (5, ()), (5, (5,)), (5, QUOTES[3]), (5, QUOTES[4])):
        for ltv, borrow, user, low, high in itertools.product((None, 0), (0, 30), (0, 20), (0, 3), (0, 9)):
            yield token, quotes, make(ltv, low, high, (borrow, 30, user, 20))
    for caps in itertools.product((0, 1, 1 << 63, MAX), repeat=4):
        yield 5, (5,), make(None, 3, 0, caps)
    for token in (0, 1, 2, 4, 5, 6, 11, 12, MAX):
        for quotes in QUOTES[3], QUOTES[5]:
            yield token, quotes, make(None, 1, 0, (1, 1, 1, 1))
    for ltv in (0, 1, MAX):
        yield 5, (), make(ltv, 0, MAX, (0, 0, 0, 0))


def upsert_cases():
    """(token, quote tokens, patch fields, stored reserve or None)"""
    caps = (30, 40, 20, 25)  # borrow, supply, user borrow, user supply: patch order
    ltvs, lows, highs = (KEEP, CLEAR, 0, 5000), (KEEP, CLEAR, 0, 3), (KEEP, CLEAR, 0, 9)
    shapes = ((0, ()), (5, (5,)), (5, ()))
    for token, quotes in shapes:
        for changes in itertools.product(ltvs, lows, highs):
            for limits in (caps, (0, 40, 0, 25)):
                yield token, quotes, (CURVE, limits, changes, 77, CLOCK), None
    # One absent field at a time in patches that otherwise create a reserve.
    for (token, quotes), limits, changes in zip(shapes, (caps, caps, (0, 40, 0, 25)), (
            (CLEAR, CLEAR, CLEAR), (CLEAR, 3, CLEAR), (5000, CLEAR, 9))):
        yield token, quotes, (None, limits, changes, 77, CLOCK), None
        for absent in range(4):
            yield token, quotes, (CURVE, tuple(None if i == absent else cap for i, cap in enumerate(limits)),
                                  changes, 77, CLOCK), None
    for limits in ((41, 40, 20, 25), (40, 40, 25, 25), (30, 40, 26, 25), (MAX, MAX, MAX, MAX), (0, 0, 0, 0)):
        yield 0, (), (CURVE, limits, (CLEAR, CLEAR, CLEAR), MAX, (MAX & 0xFFFFFFFF,) * 3), None

    def stored(ltv, low, high, limits):
        borrow, supply, user_borrow, user_supply = limits
        return reserve_bytes(ltv, 61, (62, 63, 64), low, high, (65, borrow, user_borrow, 66),
                             (67, supply, user_supply, 68), (71, 72, 73, 74), (81, 82, 83))

    olds = (stored(None, 0, 0, (10, 50, 11, 51)), stored(None, 2, 0, (10, 50, 11, 51)), stored(4000, 0, 8, (0, 50, 0, 51)))
    for (token, quotes), old in zip(shapes, olds):
        for changes in itertools.product(ltvs, lows, highs):
            yield token, quotes, (None, (None,) * 4, changes, 77, CLOCK), old
        for present in itertools.product((False, True), repeat=5):
            limits = tuple(cap if use else None for cap, use in zip((12, 48, 13, 49), present[1:]))
            yield token, quotes, (CURVE if present[0] else None, limits, (KEEP,) * 3, 77, CLOCK), old
    for limits in ((51, None, None, None), (50, None, None, None), (None, 9, None, None), (None, None, 52, None),
                   (None, None, None, 10), (60, 60, 61, 61), (0, 0, 0, 0)):
        yield 0, (), (None, limits, (KEEP,) * 3, 77, CLOCK), olds[0]
    # Stored reserves that already break a rule: a patch must repair them or is refused.
    broken = stored(4000, 2, 8, (0, 50, 0, 51))
    for low in (KEEP, CLEAR, 0):
        yield 5, (), (None, (None,) * 4, (KEEP, low, KEEP), 77, CLOCK), broken


def check_rows(rig):
    for token, quotes, reserve in check_cases():
        found = [list(rig.check(token, quotes, reserve, layout)) for layout in (0, 1)]
        if found[0] != found[1]:
            raise x.EvidenceError("quote-token layouts disagree")
        yield "\t".join((str(token), ",".join(map(str, quotes)) or "-", reserve_text(reserve), " ".join(found[0]) or "-"))


def upsert_rows(rig):
    for token, quotes, patch, before in upsert_cases():
        packed, found = patch_bytes(*patch), set()
        for layout in (0, 3, 4):  # reserves in a small tree, a ring, and a tree too large to become a ring
            result, after = rig.upsert(token, quotes, packed, before, layout)
            if result not in (REJECTED, ACCEPTED):
                raise x.Halt("unexpected result byte")
            found.add((result, reserve_text(after) if after else "-"))
        (result, after), = found
        yield "\t".join((str(token), ",".join(map(str, quotes)) or "-", patch_text(*patch),
                         reserve_text(before) if before else "-", str(result), after))


def cap_rows(rig):
    for limit in itertools.product((None, 0, MAX // 20 - 1, MAX // 20, MAX), repeat=4):
        patch = (CURVE, limit, (CLEAR, 3, 9), 77, CLOCK)
        tags = {rig.call(caller, 5, patch, ACCEPTED) for caller in CALLERS}
        refusals = {rig.call(caller, 5, patch, REJECTED) for caller in CALLERS}
        if tags == {None} and refusals == {REFUSED}:
            result = "ok"
        elif tags == refusals == {OUT_OF_RANGE}:
            result = "340"
        else:
            raise x.EvidenceError("callers disagree: %s %s" % (tags, refusals))
        yield "\t".join((*("-" if cap is None else str(cap) for cap in limit), result))


FAMILIES = {CHECK_ROWS: check_rows, UPSERT_ROWS: upsert_rows, CAP_ROWS: cap_rows}
RIGS = {CHECK_ROWS: Rig, UPSERT_ROWS: Rig, CAP_ROWS: Caller}
CONTROLS = (  # (address of the changed byte, original, replacement, rows it must affect)
    (0x369F992 + 3, 0x48, 0x68, CHECK_ROWS),  # borrow cap field
    (0x369F9BB + 3, 0x30, 0x38, CHECK_ROWS),  # lower price bound field
    (0x369FAE3 + 1, 0x85, 0x84, CHECK_ROWS),  # quote-token shape
    (0x369FC74 + 1, 0x86, 0x83, CHECK_ROWS),  # borrow_cap > supply_cap
    (0x369FD6F + 1, 0x86, 0x83, CHECK_ROWS),  # user_borrow_cap > user_supply_cap
    (0x36A1469 + 2, 0x01, 0x02, UPSERT_ROWS),  # bound tag required beside an LTV
    (0x36A1649 + 2, 0x01, 0x02, UPSERT_ROWS),  # cleared lower bound on creation
    (0x36A1A35 + 4, 0x10, 0x18, UPSERT_ROWS),  # borrow cap destination on creation
    (0x36A1A73 + 4, 0x40, 0x20, UPSERT_ROWS),  # supply index destination on creation
    (0x36A1943 + 1, 0x85, 0x8D, UPSERT_ROWS),  # lower bound tag when patching
    (0x36A1931 + 3, 0x50, 0x70, UPSERT_ROWS),  # user borrow cap destination when patching
    (0x36A1763 + 2, 0xFF, 0xF6, UPSERT_ROWS),  # rejection test when patching
    (0x28D789C + 2, 0xCC, 0xCD, CAP_ROWS),  # cap limit in the first caller
    (0x5396979 + 1, 0x97, 0x93, CAP_ROWS),  # strict comparison in the second caller
    (0x53A1BD2 + 1, 0x11, 0x04, CAP_ROWS),  # accepted result byte in the third caller
)


def control(image, address, original, replacement, path, baseline):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x holds %#x" % (address, image.blob[image.offset(address)]))
    changed, stopped = 0, False
    try:
        for want, got in zip(baseline, FAMILIES[path](RIGS[path](image, {address: replacement}))):
            changed += want != got
    except (x.Halt, x.EvidenceError, ValueError, KeyError):
        stopped = True
    if not changed and not stopped:
        raise x.EvidenceError("control %#x has no effect" % address)
    return {"va": hex(address), "from": original, "to": replacement, "rows_changed": changed, "stopped": stopped}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    relative = image.relative()
    if any(image.exact_fde(start) != (start, end) for start, end in BODIES.items()):
        raise x.EvidenceError("FDE moved")
    if any(relative.get(slot) != target for slot, target in (SLOTS | CALLER_SLOTS).items()):
        raise x.EvidenceError("slot binding moved")
    if any(import_name(image, slot) != name for slot, name in IMPORTS.items()):
        raise x.EvidenceError("import moved")
    for at, (_, _, names) in TEMPLATES.items():
        want = compiled(names)
        if image.blob[image.offset(at):image.offset(at) + len(want)] != want:
            raise x.EvidenceError("format string moved: %#x" % at)
    rig = Rig(image)
    caller = Caller(image)
    rows = {path: list(family(caller if RIGS[path] is Caller else rig)) for path, family in FAMILIES.items()}
    tables = {path: HEADERS[path] + "\n" + "\n".join(lines) + "\n" for path, lines in rows.items()}
    controls = [control(image, *row, rows[row[3]]) for row in CONTROLS]
    bodies = {}
    for start in (*BODIES, *BELOW):
        start, end = image.exact_fde(start)
        body = [row.va for row in x.decode_range(image, start, end)]
        missed = [hex(va) for va in body if va not in rig.seen]
        offset = image.offset(start)
        bodies[hex(start)] = {"end": hex(end), "instructions": len(body), "executed": len(body) - len(missed),
                              "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest()}
        if start in BODIES:
            bodies[hex(start)]["not_executed"] = missed
    callers = [{"function": hex(function), "fde_end": hex(image.exact_fde(function)[1]), "start": hex(start),
                "instructions": sum(1 for va in caller.seen if function <= va < image.exact_fde(function)[1])}
               for function, start, *_ in CALLERS]
    result = {"target_sha256": x.SHA256, "bodies": bodies, "callers": callers, "controls": controls,
              "rows": {str(path.relative_to(ROOT)): {"count": len(rows[path]),
                                                     "sha256": hashlib.sha256(table.encode()).hexdigest()}
                       for path, table in tables.items()}}
    text = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if write:
        for path, table in tables.items():
            path.write_text(table)
        RESULT.write_text(text)
    elif RESULT.read_text() != text or any(path.read_text() != table for path, table in tables.items()):
        raise x.EvidenceError("stored rows or result differ")
    for path, lines in rows.items():
        print("%s: %d rows" % (path.relative_to(ROOT), len(lines)))
    for start, body in bodies.items():
        print("%s: %d/%d instructions interpreted" % (start, body["executed"], body["instructions"]))
    for row in callers:
        print("caller %s from %s: %d instructions interpreted" % (row["function"], row["start"], row["instructions"]))
    print("controls: %d, all effective" % len(controls))


if __name__ == "__main__":
    main()
