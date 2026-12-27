"""Follow state-copy book vectors to the level clone in the #115 instruction model."""
from itertools import product
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

START, CLONE = 0x55ED66C, 0x51F8A10
PERPS, SPOT = 0x5B41380, 0x5B44140
ALLOC, COPY = 0x64DF480, 0x64DF508
TREE = 1 << 63
DEX, BOOK, LEVELS, TIMES, MAP, STATE, ARENA = (
    x.HEAP_BASE + off for off in (0x1000, 0x2000, 0x3000, 0x5000, 0x6000, 0x8000, 0x10000)
)


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


class Copied(Exception):
    pass


class Books(x.Machine):
    def step(self, row):
        if row.va == START:
            # Leave space for the caller's live frame, including its four scratch copies.
            self.regs[x.RSP] = x.STACK_TOP - 0x8000
        if row.va == 0x55ED7C9:
            raise ValueError("missing clone")
        if row.va == CLONE:
            self.source = self.regs[x.RSI]
            self.output = self.regs[x.RDI]
            self.site = self.memory.read(self.regs[x.RSP], 8) - 5
            # Tree leaf keeps its key in rbp. The ring fold saves it ahead of the value.
            self.price = (self.regs[x.RBP] if self.site in (0x521797F, 0x523183F)
                          else self.memory.read(self.output - 8, 8))
        pc = super().step(row)
        if hasattr(self, "site") and pc == self.site + 5:
            raise Copied
        return pc


def allocate(m):
    size = m.regs[x.RDI]
    address = m.cursor
    m.cursor += (size + 15) & ~15
    check(0 < size and m.cursor <= ARENA + 0x10000, "allocation")
    m.regs[x.RAX] = address


def copy(m):
    dest, source, count = (m.regs[i] for i in (x.RDI, x.RSI, x.RDX))
    m.memory.copy(dest, source, count)
    m.regs[x.RAX] = dest


def replay(image, perp, side, tree, priorities, patches=None):
    m = Books(image, patches)
    mem = m.memory
    mem.reset(0x20000)
    mem.put_bytes(x.HEAP_BASE, bytes(0x10000))
    m.cursor = ARENA
    m.real = {PERPS, SPOT, CLONE, 0x5217650, 0x5231510, 0x583C4D0, 0x5853F80,
              0x4FD19F0, 0x4FD2AE0, 0x4FD93E0, 0x4FDAA50,
              0x522A880, 0x58563D0, 0x584E7A0, 0x4FD0C30}
    for slot, hook in ((ALLOC, allocate), (COPY, copy)):
        mem.statics[slot] = slot
        m.slots[slot] = hook

    def put(at, *words):
        mem.put_bytes(at, struct.pack("<" + "Q" * len(words), *words))

    # Exchange starts with the empty vectors. Populate exactly one side of one book.
    put(STATE + 0x3AC0, 0, 8, 0, 0, 8, 0)
    if perp:
        put(STATE + 0x3AC0, 1, DEX, 1)
    put(DEX if perp else STATE + 0x3AD8, 1, BOOK, 1)
    put(BOOK + 0xA8, TREE, 0, 0, 0, TREE, 0, 0, 0)
    half = BOOK + 0xA8 + 32 * side
    price = 52000 if side else (1 << 64) - 52000
    if tree:
        put(half, TREE, LEVELS, 0, 1)
        mem.write(LEVELS + 0x5E2, 2, 1)
        put(LEVELS + 0x588, price)
        level = LEVELS
    else:
        put(half, 2, LEVELS, 1, 1)
        put(LEVELS + 136, price)
        level = LEVELS + 136 + 8

    put(level, 1, 20, 1, 40, 1, 30)
    put(level + 0x30, 2, TIMES, 1, 2)
    # Wrapped queue: the item at index 1 comes first.
    put(TIMES, 111, 8, 0xF6401A, 200, 222, 9, 0xF6401A, 100)
    if priorities:
        put(level + 0x50, TREE, MAP, 0, 2)
        put(MAP, 222, 9, 111, 8)
        mem.write(MAP + 0x112, 2, 2)
        put(MAP + 0xB8, 20, 21)
    else:
        put(level + 0x50, 2, MAP, 1, 2)
        put(MAP, 111, 8, 21, 222, 9, 20)
    put(level + 0x70, 500, 4)
    before = mem.bytes_at(BOOK, STATE - BOOK)
    try:
        m.run(START, {x.RBX: STATE, x.RBP: COPY})
    except Copied:
        pass
    else:
        raise ValueError("missing clone")

    caller = ((0x4FD1A81, 0x523183F) if perp else (0x4FD2B71, 0x521797F))[tree]
    check(m.site == caller and m.source == level and m.price == price, "wrong level")
    check(mem.bytes_at(BOOK, STATE - BOOK) == before, "source changed")
    out = m.output
    check(mem.bytes_at(out, 32) == mem.bytes_at(level, 32), "first or last")
    check(mem.bytes_at(out + 32, 16) == mem.bytes_at(level + 32, 16), "cursor")
    check(mem.bytes_at(out + 112, 16) == mem.bytes_at(level + 112, 16), "summary")
    queue = mem.read(out + 56, 8)
    index = mem.read(out + 88, 8)
    check(ARENA <= queue < m.cursor and ARENA <= index < m.cursor and index != queue, "alias")
    check(mem.read(out + 64, 8) == 0 and mem.read(out + 72, 8) == 2, "queue bounds")
    check(mem.read(out + 104, 8) == 2 and (mem.read(out + 80, 8) == TREE) == priorities, "map")
    check(mem.read(out + 96, 8) == 0, "ring head or tree height")
    for i, (oid, rate, slot) in enumerate(((222, 9, 20), (111, 8, 21))):
        item = queue + 32 * i
        for offset in (0, 16):  # key and clock, omitting padding
            check(mem.bytes_at(item + offset, 12) == mem.bytes_at(TIMES + 32 * (1 - i) + offset, 12),
                  "queue order")
        key = index + (16 if priorities else 24) * i
        value = index + 0xB8 + i * 8 if priorities else key + 16
        check(mem.read(key, 8) == oid and mem.read(key + 8, 4) == rate, "priority key")
        check(mem.read(value, 8) == slot, "priority slot")
    return caller


def main():
    image = x.load_image()
    rows = {r.va: r for r in x.decode_range(image, *image.exact_fde(0x55EA030))}
    check(START in rows and rows[0x55ED7B0].target == PERPS and rows[0x55ED7C4].target == SPOT,
          "book vector calls")
    for perp, side, tree in product((False, True), repeat=3):
        for inner in (False, True):
            site = replay(image, perp, side, tree, inner)
        print("perp" if perp else "spot", int(side), "tree" if tree else "ring", hex(site), "both priority forms")
    for at, old, new, perp, reason in ((0x55ED66F, 0xC0, 0xD8, True, "missing clone"),
                                       (0x55ED7B8, 0xD8, 0xC0, False, "missing clone"),
                                       (0x51F8B15, 0x20, 0x10, True, "cursor"),
                                       (0x522AB05, 0xB8, 0xC0, True, "priority slot")):
        check(image.blob[image.offset(at)] == old, "control input")
        try:
            replay(image, perp, 1, True, True, {at: new})
        except ValueError as error:
            check(str(error) == reason, error)
        else:
            raise ValueError("accepted mutation")
        print(f"{at:#x} rejected: {reason}")


if __name__ == "__main__":
    main()
