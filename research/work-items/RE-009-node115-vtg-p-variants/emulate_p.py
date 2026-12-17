#!/usr/bin/env python3
"""Byte emulation of the #115 value P (0xf0 bytes, visitor 0x4719570) with
tools/x86_115.py.

`PCollector` extends `emulate_vtg.Collector` (RE-009-node115-vtg-record-root):
the same interpreter, allocator, memcpy, platform probe and stop hooks, with
the P visitor, P create, the item-list helpers, the node drop and the visit
and create entries of the fixed-width field descriptors added to the set of
functions that run on their own bytes. Three run kinds:

* `dispatch`: only 0x4719570 runs; the six helpers are hooks that read the
  (child index, pointer, descriptor) list the arm built;
* `helper`: one helper runs on a node of absent children with recording
  descriptors (create and visit are hooks), which shows its item loop, its
  create-when-absent rule and its early returns;
* `lists`: the same for the two-list runner 0x41ae280 and the three-list
  runner 0x41adc70, whose argument blocks hold a (pointer, count) pair per
  list of (data pointer, descriptor) pairs;
* `option_lists`: one option visitor runs alone on a field image with
  0x41ae280 hooked, which shows the two lists it builds for Some and None;
* `p_values`, `slot32`: P create, P visit, helpers and field writers all run;
  the tree is read back from interpreter memory.

The binary is never executed: its bytes are interpreted as data.
"""

import x86_115 as X
import emulate as E
import emulate_vtg as V

P_VISIT, P_CREATE = 0x4719570, 0x47194F0
P_SIZE, P_CHILDREN, DISC_CHILD, DISC_DESCRIPTOR = 0xF0, 0x9C, 0x9B, 0x648F680
HELPERS = (0x41AF890, 0x41AED60, 0x41AF100, 0x41AEEA0, 0x41B0670, 0x41AF2D0)
NODE_DROP = 0x41C70D0
VALUE_CREATE = 0x534B5F0      # create of the map value descriptor 0x649c880
# Visit and create entries of the fixed-width field descriptors (thunks are
# entered by an indirect call, then follow their R_X86_64_RELATIVE slot), and
# the indirect-call targets inside 0x15b3fd0.
FIELD_CODE = (0x1419D40, 0x14193F0, 0x459CA90, 0x459C7F0, 0x459C960, 0x459C7D0, 0x459C970,
              0x459C800, 0x459CAA0, 0x41F8050, 0x43025F0, 0x41F8040, 0x150D9E0, 0x150D9D0,
              0x46F53E0, 0x46F53D0, 0x15B3FD0, 0x15B3F80, 0x141BCF0, 0x141BD00, 0x459C980)
# The two-list runner: list 0 into child 0, list 1 into child 1 of a branch of
# two. Option visitors hand it [payload] or [] and [discriminant].
LIST_RUNNER = 0x41AE280
# Option visitors whose payload descriptor is mapped and the branch-of-two
# creates of their descriptors. STRING_CODE: the second copy 0x4507070 of the
# string visit and the create thunks 0x4507050 and 0x4507060 (both jump to
# 0x141a020 through the slot 0x64df4f8) that its descriptors name.
OPTION_VISITS = (0x4512FF0, 0x4514170, 0x4514570, 0x4513670, 0x4514670, 0x4514C70, 0x4512D70, 0x45142F0)
OPTION_CREATES = (0x45127D0, 0x4512C30, 0x45070A0, 0x450ED50, 0x4512910, 0x4512870)
STRING_CODE = (0x4507070, 0x4507050, 0x4507060)
# Map fields: creates (three absent children), the visit thunks that jump to
# the map visitors (RE-009-node115-tracker-map-traversal), the visitors, the
# three-list runner they call, the tree iterator of their tree arm and the
# option visit of the values of 0x64772f0. 0x6493d08: 0x451d0a0 -> 0x3c67a00
# (create 0x451d040); 0x6494168: 0x451d140 -> 0x3c56810 and 0x6494190:
# 0x451d1a0 -> 0x3c5f2f0 (create 0x451cfe0).
THREE_LIST_RUNNER, MAP_ITERATOR = 0x41ADC70, 0x37C3FE0
MAP_CODE = (0x451D040, 0x451D0A0, 0x3C67A00, 0x451CFE0, 0x451D140, 0x3C56810, 0x451D1A0, 0x3C5F2F0,
            THREE_LIST_RUNNER, MAP_ITERATOR, 0x4513FF0)
REAL = (tuple(V.REAL) + (P_VISIT, P_CREATE, NODE_DROP, VALUE_CREATE, LIST_RUNNER) + HELPERS + FIELD_CODE
        + OPTION_VISITS + OPTION_CREATES + STRING_CODE + MAP_CODE)
TAG_BASE, DATAFUL = 0x14, 0x4D
NONE_TAG = 0x86
P_IMAGE = X.HEAP_BASE + 0xA0000
DESCRIPTORS = X.HEAP_BASE + 0xA8000   # recording descriptors of the helper runs
ITEMS = X.HEAP_BASE + 0xA9000         # item list of the helper runs
NODE = X.HEAP_BASE + 0xAA000          # node and children of the helper runs
PAYLOADS = X.HEAP_BASE + 0xAB000
FIELD = X.HEAP_BASE + 0xAF000         # field image of the option visitor runs
STRINGS = X.HEAP_BASE + 0xB0000       # string field bytes, bump-allocated per run
INNER_RINGS = X.HEAP_BASE + 0xC0000   # +0xf0 map ring backings, 0x2000 per record
SET_BACKINGS = X.HEAP_BASE + 0xE0000  # set ring backings of map values, 0x400 each
MAP_RINGS = X.HEAP_BASE + 0xF0000     # ring backings of map fields, 0x400 each (below E.ARENA)
CREATE_HOOK, VISIT_HOOK = 0x7700010000, 0x7700011000  # clear of E.COLLECTOR and V.MEMCPY
RECORD_SIZE, ENTRY_STRIDE = 0x110, 0x130


class PCollector(V.Collector):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        assert not {CREATE_HOOK, VISIT_HOOK} & set(self.m.slots)
        self.trace = []
        self.m.slots[CREATE_HOOK] = self.on_create
        self.m.slots[VISIT_HOOK] = self.on_visit
        start, end = image.exact_fde(MAP_ITERATOR)
        for target in self.emu.iterator_slots(start, end).values():
            self.m.slots[target] = self.emu.on_stop("iterator panic %#x" % target)

    def _real(self, entry, args, real=REAL):
        m = self.m
        m.real = frozenset(real)
        try:
            return m.run(entry, args) & 0xFF
        finally:
            m.real = self.base_real
            self.emu.used = max(self.emu.used, self.emu.arena - X.HEAP_BASE, 0x2000)

    # -- dispatch: the arm's item list ------------------------------------

    def dispatch(self, image):
        """Run 0x4719570 alone on a P image; return (helper, items) where an
        item is (child, pointer - P_IMAGE, descriptor, value at pointer)."""
        self._fresh([(P_IMAGE, image)])
        captured = []

        def hook_for(helper):
            def hook(cpu):
                mem = cpu.memory
                at = cpu.regs[X.RSI]
                items = []
                while True:
                    child, ptr, desc = (mem.read(at + 8 * k, 8) for k in range(3))
                    if desc == DISC_DESCRIPTOR and child == DISC_CHILD:
                        items.append((child, None, desc, mem.read(ptr, 8)))
                        break
                    items.append((child, ptr - P_IMAGE, desc, None))
                    at += 0x18
                    if len(items) > 16:
                        raise E.Stop("no discriminant item")
                captured.append((helper, cpu.regs[X.RDI], items))
                cpu.regs[X.RAX] = 0x5A
            return hook

        saved = dict(self.m.calls)
        for helper in HELPERS:
            self.m.calls[helper] = hook_for(helper)
        try:
            result = self._real(P_VISIT, {X.RDI: P_IMAGE, X.RSI: V.SCRATCH}, real=(P_VISIT,))
        finally:
            self.m.calls = saved
        assert result == 0x5A and len(captured) == 1 and captured[0][1] == V.SCRATCH
        return captured[0][0], captured[0][2]

    # -- helper runs with recording descriptors ----------------------------

    def on_create(self, cpu):
        out, ptr = cpu.regs[X.RDI], cpu.regs[X.RSI]
        self.trace.append(("create", ptr))
        for k, word in enumerate((0x4000 + ptr % 0x1000, 0x5000, 0x6000)):
            cpu.memory.write(out + 8 * k, 8, word)
        cpu.regs[X.RAX] = out

    def on_visit(self, cpu):
        ptr, node = cpu.regs[X.RDI], cpu.regs[X.RSI]
        self.trace.append(("visit", ptr, (node - (NODE + 0x100)) // 0x18))
        cpu.regs[X.RAX] = self.visit_results.get(ptr, 4)

    def _hook_node(self, children, node_word, present):
        """Fresh memory with the recording descriptor and a node of `children`
        absent children (those in `present` are empty branches)."""
        self._fresh([(NODE, bytes(0x100 + 0x18 * children))])
        mem = self.m.memory
        # descriptor: drop, size, align, visit (+0x18), create (+0x20)
        for k, word in enumerate((0, 8, 8, VISIT_HOOK, CREATE_HOOK)):
            mem.write(DESCRIPTORS + 8 * k, 8, word)
        kids = NODE + 0x100
        mem.write(NODE, 8, children if node_word is None else node_word)
        mem.write(NODE + 8, 8, kids)
        mem.write(NODE + 16, 8, children)
        for i in range(children):
            mem.write(kids + 0x18 * i, 8, V.ABSENT)
            mem.write(kids + 0x18 * i + 8, 8, 0)
            mem.write(kids + 0x18 * i + 16, 8, 0)
        for i in present:
            for k, word in enumerate((0, 8, 0)):
                mem.write(kids + 0x18 * i + 8 * k, 8, word)
        return kids

    def _hook_run(self, entry, children, kids, results):
        self.trace = []
        self.visit_results = results or {}
        result = self._real(entry, {X.RDI: NODE, X.RSI: ITEMS}, real=(entry, NODE_DROP))
        mem = self.m.memory
        words = [tuple(mem.read(kids + 0x18 * i + 8 * k, 8) for k in range(3)) for i in range(children)]
        return result, list(self.trace), words

    def helper(self, entry, children, items, node_word=None, present=(), results=None):
        """Run one helper on a node with `children` absent children. `items`
        is a list of (child, pointer); every item uses a recording descriptor.
        Returns (result, trace, child words)."""
        kids = self._hook_node(children, node_word, present)
        mem = self.m.memory
        for i, (child, ptr) in enumerate(items):
            for k, word in enumerate((child, ptr, DESCRIPTORS)):
                mem.write(ITEMS + 0x18 * i + 8 * k, 8, word)
        return self._hook_run(entry, children, kids, results)

    def lists(self, children, lists, node_word=None, present=(), results=None, entry=LIST_RUNNER):
        """Run a list runner (0x41ae280 or 0x41adc70) on a node with
        `children` absent children. `lists` holds the data pointers of each
        list; every pair uses the recording descriptor. The argument block at
        rsi is (pairs, count) per list, an empty list being (8, 0). Returns
        (result, trace, child words)."""
        kids = self._hook_node(children, node_word, present)
        mem = self.m.memory
        words, at = [], ITEMS + 0x10 * len(lists)
        for ptrs in lists:
            words += [at if ptrs else 8, len(ptrs)]
            for ptr in ptrs:
                mem.write(at, 8, ptr)
                mem.write(at + 8, 8, DESCRIPTORS)
                at += 0x10
        for i, word in enumerate(words):
            mem.write(ITEMS + 8 * i, 8, word)
        return self._hook_run(entry, children, kids, results)

    def option_lists(self, visit, image):
        """Run one option visitor alone on a field image at FIELD with
        0x41ae280 hooked. Returns the two lists it hands over: list 0 as
        [(pointer - FIELD, descriptor)] with its pointer word, list 1 as
        [(pointer, descriptor, qword at pointer)]."""
        self._fresh([(FIELD, image)])
        captured = []

        def hook(cpu):
            mem, at = cpu.memory, cpu.regs[X.RSI]
            out = []
            for k in range(2):
                ptr, count = mem.read(at + 0x10 * k, 8), mem.read(at + 0x10 * k + 8, 8)
                if count > 4:
                    raise E.Stop("list count %#x" % count)
                out.append((ptr, [(mem.read(ptr + 0x10 * i, 8), mem.read(ptr + 0x10 * i + 8, 8)) for i in range(count)]))
            captured.append((cpu.regs[X.RDI], out))
            cpu.regs[X.RAX] = 0x5A

        saved = dict(self.m.calls)
        self.m.calls[LIST_RUNNER] = hook
        try:
            result = self._real(visit, {X.RDI: FIELD, X.RSI: V.SCRATCH}, real=(visit,))
        finally:
            self.m.calls = saved
        assert result == 0x5A and len(captured) == 1 and captured[0][0] == V.SCRATCH, (hex(visit), result)
        (first_ptr, first), (_, second) = captured[0][1]
        mem = self.m.memory
        return (first_ptr, [(ptr - FIELD, desc) for ptr, desc in first],
                [(ptr, desc, mem.read(ptr, 8)) for ptr, desc in second])

    # -- P runs -------------------------------------------------------------

    def p_values(self, images, shape="create"):
        """Visit P images [(image, fill)] in order into one node. shape
        "create" makes the node with P create 0x47194f0; otherwise
        Collector.node(shape)."""
        self._fresh([(P_IMAGE, bytes(P_SIZE))] + [f for _, fill in images for f in fill])
        if shape == "create":
            assert self._real(P_CREATE, {X.RDI: V.SCRATCH}) == V.SCRATCH & 0xFF
        else:
            self.node(V.SCRATCH, shape)
        results = []
        for image, _ in images:
            self.m.memory.put_bytes(P_IMAGE, image)
            results.append(self._real(P_VISIT, {X.RDI: P_IMAGE, X.RSI: V.SCRATCH}))
            if results[-1] != V.OK:
                break
        return (results,) + self.read_tree(V.SCRATCH)


def set_ring(keys, at):
    """Words and fill of a set with zero-sized values as a ring: capacity
    len + 1, head 1 (wrapped when non-empty), keys at slots (1 + i) % cap."""
    if not keys:
        return (0, 8, 0, 0), []
    width = len(keys[0])
    capacity = len(keys) + 1
    fill = [(at + width * ((1 + i) % capacity), k) for i, k in enumerate(keys)]
    return (capacity, at, 1, len(keys)), fill


def record_image(option, entries, index):
    """0x110-byte record: Option<P> image at +0x00 and the +0xf0 map as a
    ring of capacity len + 1, head len (wrapped), entries (key P image, value
    of two sets) at slot (head + i) % capacity in visit order i. `option` and
    each key are (image, fill)."""
    data = bytearray(option[0])
    data += bytes(RECORD_SIZE - len(data))
    fill = list(option[1])
    if entries:
        ring = INNER_RINGS + 0x2000 * index
        capacity, head = len(entries) + 1, len(entries)
        words = (capacity, ring, head, len(entries))
        for i, ((key, key_fill), keys32, keys20) in enumerate(entries):
            fill += key_fill
            slot = ring + ENTRY_STRIDE * ((head + i) % capacity)
            value = bytearray()
            for j, keys in enumerate((keys32, keys20)):
                assert i < 4 and index < 8
                base = SET_BACKINGS + 0x800 * (4 * index + i) + 0x400 * j
                set_words, set_fill = set_ring(keys, base)
                value += b"".join(w.to_bytes(8, "little") for w in set_words)
                fill += set_fill
            fill.append((slot, bytes(key) + bytes(value)))
        assert len(fill[-1][1]) == ENTRY_STRIDE
    else:
        words = (0, 8, 0, 0)
    data[0xF0:0x110] = b"".join(w.to_bytes(8, "little") for w in words)
    return bytes(data), fill


def ring_records(records):
    """Records map words and fill: ring of capacity n + 1, head n // 2."""
    count = len(records)
    capacity, head = count + 1, count // 2
    fill = []
    for i, (option, entries) in enumerate(records):
        image, extra = record_image(option, entries, i)
        fill.append((V.RING + RECORD_SIZE * ((head + i) % capacity), image))
        fill += extra
    return (capacity, V.RING, head, count), fill


def tree_records(records, shape, layout):
    tree = E.Tree(shape, layout)
    fill = tree.images()
    assert len(tree.order) == len(records)
    for i, ((at, index), (option, entries)) in enumerate(zip(tree.order, records)):
        image, extra = record_image(option, entries, i)
        fill.append((at + RECORD_SIZE * index, image))
        fill += extra
    return (E.TREE_TAG, tree.root, tree.height, tree.size), fill
