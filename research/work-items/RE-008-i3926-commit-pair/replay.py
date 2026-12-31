"""Offline constructor evidence. No native execution, signing or transport."""
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x

START = 0x4faffd0
BLOCK, CHILD, QC, TXS, SMALL, LARGE = [x.HEAP_BASE + offset for offset in
                                      (0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000)]
MAX = (1 << 64) - 1
TREE = 1 << 63
QUORUM = TREE + 1
PAIRS = [(0, 0), (0, 1), (4, 5), (4, 6), (5, 4), (MAX - 3, MAX - 2),
         (MAX - 3, MAX - 1), (MAX - 2, MAX - 1), (MAX - 2, MAX),
         (MAX - 1, MAX), (MAX, MAX - 1), (MAX, MAX), (MAX, 0)]


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def words(*values):
    return struct.pack("<" + "Q" * len(values), *values)


def case(image, first, second, tc_first, tc_second, ring, patches=None):
    clones, sizes, copies = [], [], []

    class Trace(x.Machine):
        def step(self, row):
            if row.va == 0x4fb4830:
                src = self.regs[x.RSI]
                need(src in (CHILD, BLOCK), "clone input")
                clones.append("second" if src == CHILD else "first")
            return super().step(row)

    machine = Trace(image, patches)
    machine.real = frozenset((0x4fb4830,))
    mem = machine.memory
    put = mem.put_bytes

    def block(base, timeout, number, marker):
        put(base, words(0, 1, 0))
        if timeout:
            put(base + 24, words(TREE, 0, 0, 0))
            put(base + 128, words(TREE, 0, 0, 0, number, QUORUM))
        else:
            put(base + 24, words(QUORUM, TREE, 0, 0, 0))
            put(base + 80, words(number))
        put(base + 272, struct.pack("<III", 1, 0, 0))
        put(base + 284, bytes([marker]) * 20)
        put(base + 304, bytes([marker + 1]) * 72)

    block(BLOCK, tc_first, first, 17)
    block(CHILD, tc_second, second, 34)
    put(QC, words(0, 8, 0, 0) if ring else words(TREE, 0, 0, 0))
    put(QC + 32, bytes(range(72)))
    put(TXS, words(2, x.HEAP_BASE + 0x7000, 2))
    inputs = [(p, mem.bytes_at(p, n)) for p, n in ((BLOCK, 376), (CHILD, 376), (QC, 104), (TXS, 24))]

    def allocate(m):
        size = m.regs[x.RDI]
        sizes.append(size)
        need(sizes in ([40], [40, 872]), "allocation order")
        m.regs[x.RAX] = SMALL if size == 40 else LARGE

    def copy(m):
        dst, src, count = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        copies.append(count)
        need(count in (304, 376, 480, 856, 872), "copy size")
        mem.copy(dst, src, count)
        m.regs[x.RAX] = dst

    def clone_ring(m):
        need(ring and m.regs[x.RSI] == QC, "ring branch")
        m.regs[x.RAX] = m.regs[x.RDI]
        mem.copy(m.regs[x.RDI], QC, 32)
        clones.append("ring")

    machine.calls = {0x584f6c0: clone_ring}
    for slot, hook in ((0x64df480, allocate), (0x64df508, copy)):
        mem.statics[slot] = slot
        machine.slots[slot] = hook
    machine.run(START, {x.RDI: BLOCK, x.RSI: CHILD, x.RDX: QC, x.RCX: TXS})
    need(all(START <= va < START + 1013 or 0x4fb4830 <= va < 0x4fb4f79 for va in machine.seen), "constructor bounds")
    need((machine.regs[x.RAX], machine.regs[x.RDX]) == (LARGE, SMALL), "pair order")
    need(sizes == [40, 872], "allocations")
    for base in (LARGE, SMALL):
        need(mem.bytes_at(base, 16) == words(1, 1), "counts")
    need(mem.bytes_at(SMALL + 16, 24) == inputs[3][1], "transaction vector")

    def copied(base, original, tc):
        # Exclude unused enum storage and height fields of empty trees.
        spans = [(0, 24), (272, 104)]
        spans += [(24, 16), (48, 96), (152, 24)] if tc else [(24, 24), (56, 80)]
        for at, count in spans:
            need(mem.bytes_at(base+at, count) == original[at:at+count], f"block copy {at}")

    copied(LARGE + 16, inputs[0][1], tc_first)
    tag = LARGE + 392
    # Equivalent bounded condition, without reusing the two machine additions.
    keep = second == first + 1 if first < MAX - 2 else second >= MAX - 1
    need((mem.read(tag, 8) != TREE) == keep, "round predicate")
    need(clones == ((["second"] + (["ring"] if ring else [])) if keep else []) + ["first"], "clones")
    if keep:
        copied(tag, inputs[1][1], tc_second)
        for offset, n in ((0, 16), (24, 80)):
            need(mem.bytes_at(tag+376+offset, n) == inputs[2][1][offset:offset+n], "QC copy")
    need(copies == ([376] if keep else []) + [304, 480, 376, 856, 872], "copy sequence")
    need(all(mem.bytes_at(p, len(data)) == data for p, data in inputs), "source write")
    return keep, machine.seen


def cases(data):
    from itertools import product
    import hashlib

    need(hashlib.sha256(data).hexdigest() == x.SHA256, "artifact digest")
    image = x.Image(data)
    results = []
    visited = set()
    for first, second in PAIRS:
        outcomes = []
        for flags in product((False, True), repeat=3):
            take, path = case(image, first, second, *flags)
            outcomes.append(take)
            visited.update(path)
        need(len(set(outcomes)) == 1, "tag-dependent result")
        results.append([first, second, outcomes[0]])
    return dict(rounds=results, cases=len(results)*8, included=sum(r[2] for r in results)*8,
                constructor_sites=sorted(i for i in visited if START <= i < START+1013),
                clone_sites=sorted(i for i in visited if 0x4fb4830 <= i < 0x4fb4f79))
