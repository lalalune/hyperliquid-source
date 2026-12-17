#!/usr/bin/env python3
"""Byte emulation of the #115 slot 32 `vtg` subtree with tools/x86_115.py.

The collector tree is built by the target's own visitor, runner, branch and
leaf constructors and byte writers, interpreted on controlled images. The map
hand-over of the records map visitor 0x4da1ba0 is taken from
`emulate.Emulator` (RE-009-node115-tracker-map-traversal), which stops at the
runner call and returns the key, value and count lists; the real runner
0x4e1bea0 is then run on those lists. The whole slot is also run from the
slot visitor 0x57c0c70 with every visitor real. The binary is never executed:
its bytes are interpreted as data.

Collector node (0x18 bytes): word 0 is 0x8000000000000001 for an absent child,
0x8000000000000000 for a leaf (word 1 points to the 0x798-byte leaf writer:
capacity, buffer, length, poison flag at +0x18, hasher state at +0x20), and a
child-vector capacity otherwise (word 1 children, word 2 child count).
"""

import x86_115 as X
import emulate as E

SLOT_VISITOR = 0x57C0C70
RUNNER = 0x4E1BEA0
RECORDS_MAP, RECORDS_ITER = 0x4DA1BA0, 0x5137E70
INNER_ITER = 0x513AB90
SET32_ITER, SET20_ITER = 0x513BA50, 0x5138730
RECORD, OPTION, VALUE = 0x534B990, 0x532E630, 0x534B640
BRANCH3 = 0x4D9DB00          # create of 0x64a6278 / 0x649c880's maps: three absent children
BRANCH2 = 0x534B800          # create of the record descriptor 0x649cad8: two absent children
ZST_VISIT, ZST_CREATE = 0x4D3F7F0, 0x1419DF0
U64_VISIT, U64_CREATE = 0x14199B0, 0x14196D0
HSC_VISIT, HSC_CREATE = 0x14CEAC0, 0x14CEAA0
NAME_VISIT, NAME_CREATE = 0x141B610, 0x141B600
# Functions reached by a direct call or through a descriptor (indirect call):
# these run on their own bytes. Thunks reached by `jmp [slot]` follow the
# slot's R_X86_64_RELATIVE target without being listed.
REAL = (SLOT_VISITOR, RUNNER, RECORDS_MAP, RECORDS_ITER, RECORD, OPTION, BRANCH2, BRANCH3,
        ZST_VISIT, ZST_CREATE, U64_VISIT, U64_CREATE, HSC_VISIT, HSC_CREATE, NAME_VISIT,
        NAME_CREATE, 0x141A8C0, 0x4D9EAD0, INNER_ITER, VALUE, 0x4DA3220, SET32_ITER,
        0x4DA1F60, SET20_ITER, 0x44EADE0, 0x44E7EC0, 0x14CE9F0, 0x14CE9E0)
MEMCPY_SLOT = 0x64DF508      # R_X86_64_GLOB_DAT memcpy
MEMCPY = E.COLLECTOR + 0x1000
PLATFORM = 0x160BEE0         # BLAKE3 platform probe called by the leaf constructors
STOPS = {0x141ADB0: "slow append (leaf buffer full)", 0x160B3A0: "hasher update",
         0x47194F0: "P create (0x47194f0)", 0x4719570: "P visit (0x4719570)"}
ABSENT, LEAF = 0x8000000000000001, 0x8000000000000000
OK = 4
WRITER_SIZE, LEAF_BUFFER = 0x798, 0x8000
RECORD_SIZE = 0x110
# Fixed heap layout below E.BUFFER (E.MAP is at +0x40).
SCRATCH = X.HEAP_BASE + 0x400   # collector node, count word (+0x18), argument block (+0x20)
CHILDREN = X.HEAP_BASE + 0x480  # child array of a node written by Collector.node
VALUE_IMAGE = X.HEAP_BASE + 0x500
TRACKER = X.HEAP_BASE + 0x600
NAME = X.HEAP_BASE + 0x680
LISTS = X.HEAP_BASE + 0x700     # replayed key, value and count lists (up to 0x900 bytes)
RING = E.BUFFER                 # ring backing of the records map
SET_RINGS = (X.HEAP_BASE + 0x80000, X.HEAP_BASE + 0x90000)  # ring backings of the two sets


class Collector:
    """One interpreter: emulate.Emulator for the hand-over of 0x4da1ba0 with
    its tree iterator executed, extended with every relocated slot, memcpy, the
    platform probe and stop hooks so the collector code can run on it too."""

    def __init__(self, image, patches=None):
        self.image = image
        self.emu = E.Emulator(image, RECORDS_MAP, RUNNER, RECORDS_ITER, True, patches)
        m = self.m = self.emu.m
        self.base_real = m.real
        rel = image.relative()
        m.memory.statics.update(rel)
        m.memory.statics[MEMCPY_SLOT] = MEMCPY
        m.slots[MEMCPY] = self.on_memcpy
        m.slots[PLATFORM] = self.on_platform
        m.slots[self.emu.targets["alloc"]] = self.on_alloc
        for target, why in STOPS.items():
            m.slots[target] = self.emu.on_stop(why)
        for iterator in (RECORDS_ITER, INNER_ITER, SET32_ITER, SET20_ITER):
            start, end = image.exact_fde(iterator)
            for target in self.emu.iterator_slots(start, end).values():
                m.slots[target] = self.emu.on_stop("iterator panic %#x" % target)
        self.allocated = []

    def on_memcpy(self, cpu):
        cpu.memory.copy(cpu.regs[X.RDI], cpu.regs[X.RSI], cpu.regs[X.RDX])
        cpu.regs[X.RAX] = cpu.regs[X.RDI]

    def on_platform(self, cpu):
        cpu.regs[X.RAX] = 1

    def on_alloc(self, cpu):
        size = cpu.regs[X.RDI]
        self.emu.on_alloc(cpu)
        self.allocated.append((cpu.regs[X.RAX], size))

    # -- runs -------------------------------------------------------------

    def handover(self, words, fill):
        """emulate.Emulator run of 0x4da1ba0: (keys, values, count) lists."""
        self.allocated = []
        return self.emu.run(words, fill)

    def _real(self, entry, args):
        m = self.m
        m.real = frozenset(REAL)
        try:
            return m.run(entry, args) & 0xFF
        finally:
            m.real = self.base_real
            self.emu.used = max(self.emu.used, self.emu.arena - X.HEAP_BASE, 0x2000)

    def _fresh(self, fill=()):
        mem = self.m.memory
        mem.reset(max(self.emu.used, 0x2000))
        self.emu.arena, self.emu.allocs, self.emu.frees, self.allocated = E.ARENA, [], [], []
        top = 0x2000
        for at, data in fill:
            mem.put_bytes(at, data)
            top = max(top, at + len(data) - X.HEAP_BASE)
        self.emu.used = max(self.emu.used, top)

    def node(self, at, shape):
        """Write a collector node: 'absent', 'leaf' (fresh writer) or a child count."""
        mem = self.m.memory
        if shape == "absent":
            mem.write(at, 8, ABSENT)
        elif shape == "leaf":
            assert self._real(U64_CREATE, {X.RDI: at}) == at & 0xFF
        else:
            children = CHILDREN
            mem.write(at, 8, shape)
            mem.write(at + 8, 8, children if shape else 8)
            mem.write(at + 16, 8, shape)
            for i in range(shape):
                mem.write(children + 0x18 * i, 8, ABSENT)
        return at

    def replay(self, captured):
        """Run the real runner on a fresh [32,2] node with the handed-over
        lists. The count entry pointed into the visitor's dead frame; its
        captured value is re-homed in scratch memory."""
        mem = self.m.memory
        count_at = SCRATCH + 0x18
        mem.write(count_at, 8, captured["extra"][0][2])
        lists = [captured["keys"], captured["values"], [(count_at, captured["extra"][0][1])]]
        args, at, words = SCRATCH + 0x20, LISTS, []
        for pairs in lists:
            words += [at, len(pairs)]
            for ptr, descriptor in pairs:
                assert at + 16 <= RING
                mem.write(at, 8, ptr)
                mem.write(at + 8, 8, descriptor)
                at += 16
        for i, word in enumerate(words):
            mem.write(args + 8 * i, 8, word)
        self.allocated = []
        assert self._real(BRANCH3, {X.RDI: SCRATCH}) == SCRATCH & 0xFF
        result = self._real(RUNNER, {X.RDI: SCRATCH, X.RSI: args})
        return (result,) + self.read_tree(SCRATCH)

    def slot32(self, name, words, fill):
        """Run the slot 32 visitor on a tracker image: name String (+0x00),
        records map (+0x18), zero-width field (+0x38)."""
        self._fresh(fill)
        mem = self.m.memory
        mem.put_bytes(NAME, name)
        for i, word in enumerate((len(name) + 3, NAME, len(name))):
            mem.write(TRACKER + 8 * i, 8, word)
        for i, word in enumerate(words):
            mem.write(TRACKER + 0x18 + 8 * i, 8, word)
        self.node(SCRATCH, 3)
        result = self._real(SLOT_VISITOR, {X.RDI: TRACKER, X.RSI: SCRATCH})
        return (result,) + self.read_tree(SCRATCH)

    def value(self, set32, set20, fill):
        """Run the map value visitor 0x534b640 on a 0x40-byte value image
        (set at +0x00, set at +0x20) with a two-child branch."""
        self._fresh(fill)
        mem = self.m.memory
        for i, word in enumerate(tuple(set32) + tuple(set20)):
            mem.write(VALUE_IMAGE + 8 * i, 8, word)
        self.node(SCRATCH, 2)
        result = self._real(VALUE, {X.RDI: VALUE_IMAGE, X.RSI: SCRATCH})
        return (result,) + self.read_tree(SCRATCH)

    def call(self, entry, rdi, shape, fill=()):
        """Result code of one visitor on a collector node of the given shape."""
        self._fresh(fill)
        self.node(SCRATCH, shape)
        return self._real(entry, {X.RDI: rdi, X.RSI: SCRATCH})

    # -- read-back ----------------------------------------------------------

    def read(self, at):
        """None (absent), bytearray (leaf bytes) or list (branch)."""
        mem = self.m.memory
        word = mem.read(at, 8)
        if word == ABSENT:
            return None
        if word == LEAF:
            writer = mem.read(at + 8, 8)
            capacity, buffer, length = (mem.read(writer + 8 * i, 8) for i in range(3))
            if (capacity, mem.read(writer + 0x18, 1)) != (LEAF_BUFFER, 0) or length >= capacity:
                raise E.Stop("leaf writer state")
            self.kept.update((writer, buffer))
            return bytearray(mem.bytes_at(buffer, length)) if length else bytearray()
        if word >> 63:
            raise E.Stop("unknown node word %#x" % word)
        children, count = mem.read(at + 8, 8), mem.read(at + 16, 8)
        if count:
            self.kept.add(children)
        return [self.read(children + 0x18 * i) for i in range(count)]

    def read_tree(self, at):
        self.kept = set()
        tree = self.read(at)
        return tree, set(self.kept)

    def leaks(self, kept):
        """Allocations neither freed nor reachable from the collector tree."""
        freed = {ptr for ptr, _, _ in self.emu.frees}
        return [(hex(a), hex(s)) for a, s in self.allocated if a not in freed and a not in kept]


def record_image(tag=0x86, inner=(0, 8, 0, 0), seed=0):
    """0x110-byte record: Option at +0x00 (dword tag), map words at +0xf0.
    The bytes after the tag are a per-record pattern the None path never reads."""
    data = bytearray((seed * 37 + i * 11 + 5) & 0xFF for i in range(RECORD_SIZE))
    data[0:4] = tag.to_bytes(4, "little")
    for i, word in enumerate(inner):
        data[0xF0 + 8 * i:0xF8 + 8 * i] = word.to_bytes(8, "little")
    return bytes(data)


EMPTY_RING = (0, 8, 0, 0)
EMPTY_TREE = (E.TREE_TAG, 0, 0, 0)


def ring_records(count, head, inners):
    """Ring map words and fill: capacity count + 1, records at slots
    (head + i) % capacity in visit order i."""
    capacity = count + 1
    fill = []
    for i in range(count):
        slot = (head + i) % capacity
        fill.append((RING + RECORD_SIZE * slot, record_image(inner=inners[i % len(inners)], seed=i)))
    return (capacity, RING, head, count), fill


def tree_records(shape, layout, inners):
    tree = E.Tree(shape, layout)
    fill = tree.images()
    for i, (at, index) in enumerate(tree.order):
        fill.append((at + RECORD_SIZE * index, record_image(inner=inners[i % len(inners)], seed=i)))
    return (E.TREE_TAG, tree.root, tree.height, tree.size), fill, tree
