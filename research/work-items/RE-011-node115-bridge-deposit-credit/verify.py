#!/usr/bin/env python3
"""RE-011 #3929: interpreted replay of the node #115 bridge deposit credit (0x2c00e90).

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. Each case builds an
exchange with two DEXes and a spot table of at most one user each, and runs 0x2c00e90 with the user-presence search from
target bytes. Stubs: 0x44d6680 (the finished deposit, replayed in RE-011-node115-bridge-deposit-votes) returns whether
the deposit is credited; the user-row entry, 0x2c01570, the balance credit 0x4472ea0, the event writer 0x64e6ad0 and the
user totals 0x2a8a8e0 record their arguments.

The same script checks the bytes that put the validator publication first in the begin-block work.

    python3 research/work-items/RE-011-node115-bridge-deposit-credit/verify.py
"""

import importlib.util
import itertools
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location(
    "deposit_votes", HERE.parent / "RE-011-node115-bridge-deposit-votes/verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)

from x86_115 import HEAP_BASE, RAX, RCX, RDI, RDX, RSI, Machine, load_image  # noqa: E402

CREDIT = 0x2C00E90
EXCHANGE, DEXES, TABLES = HEAP_BASE + 0x1000, HEAP_BASE + 0x6000, HEAP_BASE + 0x7000
EVENT, REPORT, TIME, ROW = HEAP_BASE + 0x8000, HEAP_BASE + 0x8100, HEAP_BASE + 0x8200, HEAP_BASE + 0x8300
USER, OTHER = V.address(0x42), V.address(0x41)
TOTAL = 1000


def signed(value):
    return value - (1 << 64) if value >> 63 else value


class Exchange(V.Bridge):
    def __init__(self, image, relative, credited, places, usd, total=TOTAL, patches=None):
        self.m = Machine(image, patches)
        self.m.step_limit = 1_000_000
        self.mem = mem = self.m.memory
        mem.reset()
        self.next, self.sizes, self.log = V.ARENA, {}, []

        def note(name, result, *args):
            def hook(m):
                self.log.append((name,) + tuple(arg(m) for arg in args))
                if result is not None:
                    m.regs[RAX] = result
            return hook

        def who(register):
            return lambda m: mem.bytes_at(m.regs[register], 20)

        self.m.calls = {
            relative[0x64E7A50]: note("finish", credited, lambda m: m.regs[RDI] - EXCHANGE, lambda m: m.regs[RSI]),
            0x2B6E540: lambda m: None,
            0x26FE6D0: lambda m: m.regs.__setitem__(RAX, 1),
            0x26F6BD0: note("row", ROW),
            0x2C01570: note("activate", None, lambda m: m.regs[RDI] - EXCHANGE, who(RSI)),
            0x4472EA0: note("credit", None, lambda m: m.regs[RDI] - DEXES, who(RSI), lambda m: m.regs[RDX]),
            0x2A8A8E0: note("accrue", None, who(RSI), lambda m: signed(m.regs[RDX]), lambda m: m.regs[RCX]),
            relative[0x64E6AD0]: note("event", None),
            0x44E0810: lambda m: None,
            relative[V.SLOT_ALLOC]: self.alloc,
            relative[V.SLOT_REPORT]: note("report", None),
        }
        self.m.real = V.AllBut(self.m.calls)
        for slot in relative:
            mem.statics[slot] = relative[slot]
        mem.statics[V.SLOT_MEMCPY] = V.MEMCPY
        self.m.slots = {V.MEMCPY: self.memcpy, **self.m.calls}
        put = mem.put_bytes
        put(EXCHANGE, bytes(0x4300))
        put(DEXES, bytes(0xA20))
        put(TABLES, bytes(0x400))
        put(ROW, bytes(0x60))
        put(EXCHANGE + 0x7C0, struct.pack("<QQQ", 2, DEXES, 2))
        mem.write(DEXES + 0x4A8, 8, total)
        # Tables with one user: the search compares the key of the only row and does not hash.
        for index, place in enumerate(places):
            if place is None:
                continue
            table = TABLES + 0x100 * index
            header, key = ((DEXES + 0x510 * index + 0x68, 0x80), (EXCHANGE + 0x3F8, 0x58))[index == 2]
            put(header, struct.pack("<QQ", table, 1))
            put(table + key, place)
        put(EVENT, bytes(0x48))
        put(REPORT, struct.pack("<Q", usd) + USER + bytes(4))
        put(TIME, bytes(16))

    def run(self):
        self.m.run(CREDIT, {RDI: EXCHANGE, RSI: EVENT, RDX: REPORT, RCX: TIME})
        return self.log, self.mem.read(ROW + 0x3E, 1), signed(self.mem.read(DEXES + 0x4A8, 8))


def expected(credited, places, usd, total=TOTAL):
    """The rule in src/hl-node/src/l1_validators.rs, with the effects that hl-node does not store."""
    log = [("finish", 0xBA0, EVENT)]
    if not credited:
        return log, 0, total
    new = USER not in places
    if new:
        log += [("row",), ("activate", 0, USER)]
    log.append(("credit", 0, USER, usd))
    if total + usd >= 1 << 63:
        log.append(("report",))
    return log + [("event",), ("accrue", USER, usd, 0)], int(new), min(total + usd, (1 << 63) - 1)


def cases():
    for credited in (0, 1):
        for places in itertools.product((None, USER, OTHER), repeat=3):      # DEX 0, DEX 1, spot
            yield credited, places, 7_000_000
    for usd in (0, 5_000_000, 0x0CCCCCCCCCCCCCCB):
        yield 1, (None, None, None), usd
    yield 1, (USER, None, None), 5_000_000, (1 << 63) - 5_000_001
    yield 1, (USER, None, None), 5_000_000, (1 << 63) - 5_000_000


CONTROLS = (                                                          # (name, address, old, new, case)
    ("credit not asked", 0x2C00EBC, "0f84de030000", "909090909090", (0, (None,) * 3, 1)),
    ("DEX hit ignored", 0x2C00FC3, "e986010000", "9090909090", (1, (None, USER, None), 1)),
    ("spot hit ignored", 0x2C0107C, "0f84cc000000", "909090909090", (1, (None, None, USER), 1)),
    ("mark", 0x2C0112F, "01", "00", (1, (None,) * 3, 1)),
)
# The begin-block guard, then the publication as the first call, which leaves a round of 0 alone.
ANCHORS = (
    (0x2BDF3EC, "488b8b98410000"), (0x2BDF408, "488b8ba0410000"), (0x2BDF40F, "4839c8"), (0x2BDF47C, "0f8697030000"),
    (0x2BDF499, "e852040000"), (0x2BDF928, "49837e2800"), (0x2BDF932, "0f84ee000000"),
    (0x2BDF938, "498d9e083f0000"), (0x2BDF950, "498b8e683f0000"), (0x2BDF967, "e824b2ae00"),
)


def main():
    image = load_image()
    relative = image.relative()

    def raw(at, size):
        return image.blob[image.offset(at):image.offset(at) + size].hex()

    count = 0
    for case in cases():
        if Exchange(image, relative, *case).run() != expected(*case):
            raise SystemExit("differs: %s\n%s\n%s" % (case, Exchange(image, relative, *case).run(), expected(*case)))
        count += 1
    for name, at, old, new, case in CONTROLS:
        if raw(at, len(old) // 2) != old:
            raise SystemExit("%s: bytes at %#x are %s" % (name, at, raw(at, len(old) // 2)))
        patches = {at + i: byte for i, byte in enumerate(bytes.fromhex(new))}
        if Exchange(image, relative, *case, patches=patches).run() == expected(*case):
            raise SystemExit("patch had no effect: " + name)
    for at, want in ANCHORS:
        if raw(at, len(want) // 2) != want:
            raise SystemExit("bytes at %#x are %s" % (at, raw(at, len(want) // 2)))
    print("%d cases; %d/%d byte patches change the result; %d anchors" % (
        count, len(CONTROLS), len(CONTROLS), len(ANCHORS)))


if __name__ == "__main__":
    main()
