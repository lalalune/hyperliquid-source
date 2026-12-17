#!/usr/bin/env python3
"""Byte emulation of the #115 tracker map visitors with tools/x86_115.py.

Each visitor is run from its entry on a controlled map image until it calls
its collector runner. The runner is replaced by a hook that reads the key and
value lists the visitor built, so the visit order is taken from the target
instructions rather than from a register-level template. The ring arm runs on
the visitor's own bytes only; the tree arm also executes the visitor's tree
iterator. The binary is never executed: this interprets its bytes as data.
"""

import x86_115 as X

ALLOC_SLOT, FREE_SLOT, ERROR_SLOT, GROW_SLOT = 0x64DF480, 0x64DF4A0, 0x64DF498, 0x64E4D40
MAP = X.HEAP_BASE + 0x40
BUFFER = X.HEAP_BASE + 0x1000
ARENA = X.HEAP_BASE + 0x100000
NODES = X.HEAP_BASE + 0x200000
NODE_SPACING = 0x1000
COLLECTOR = 0x7700001000
RESULT = 0x5A
TREE_TAG = 1 << 63
MASK = (1 << 64) - 1


class Stop(Exception):
    pass


class Emulator:
    """One interpreter per visitor; the decoded-instruction cache is reused."""

    def __init__(self, image, visitor, runner, iterator, execute_iterator, patches=None):
        self.image, self.visitor, self.runner, self.iterator = image, visitor, runner, iterator
        rel = image.relative()
        self.targets = {name: rel[slot] for name, slot in
                        (("alloc", ALLOC_SLOT), ("free", FREE_SLOT), ("error", ERROR_SLOT), ("grow", GROW_SLOT))}
        m = X.Machine(image, patches)
        m.step_limit = 400000
        for slot in (ALLOC_SLOT, FREE_SLOT, ERROR_SLOT, GROW_SLOT):
            m.memory.statics[slot] = rel[slot]
        m.slots[self.targets["alloc"]] = self.on_alloc
        m.slots[self.targets["free"]] = self.on_free
        m.slots[self.targets["error"]] = self.on_stop("capacity overflow handler")
        m.slots[self.targets["grow"]] = self.on_stop("vector growth: more entries than the count word")
        m.calls[runner] = self.on_runner
        if execute_iterator:
            m.real = frozenset([iterator])
            start, end = image.exact_fde(iterator)
            for slot, target in self.iterator_slots(start, end).items():
                m.memory.statics[slot] = target
                m.slots[target] = self.on_stop("iterator panic %#x" % target)
        else:
            m.calls[iterator] = self.on_stop("tree iterator called on a ring map")
        self.m = m
        self.used = 0

    def iterator_slots(self, start, end):
        """Indirect call slots of the iterator body (its panic paths)."""
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        off = self.image.offset(start)
        out = {}
        rel = self.image.relative()
        for ins in md.disasm(bytes(self.image.blob[off:off + end - start]), start):
            if ins.mnemonic == "call" and "rip" in ins.op_str:
                disp = int(ins.op_str.split("rip ")[1].split("]")[0].replace("+ ", "").replace("- ", "-"), 0)
                slot = ins.address + ins.size + disp
                out[slot] = rel[slot]
        return out

    def on_stop(self, why):
        def hook(cpu):
            raise Stop(why)
        return hook

    def on_alloc(self, cpu):
        size = cpu.regs[X.RDI]
        at = self.arena
        self.arena = (self.arena + size + 15) & ~15
        if self.arena > NODES:
            raise Stop("arena exhausted")
        self.allocs.append(size)
        cpu.regs[X.RAX] = at

    def on_free(self, cpu):
        self.frees.append((cpu.regs[X.RDI], cpu.regs[X.RSI], cpu.regs[X.RDX]))

    def on_runner(self, cpu):
        mem = cpu.memory
        args = cpu.regs[X.RSI]
        words = [mem.read(args + 8 * i, 8) for i in range(6)]

        def pairs(ptr, n):
            return [(mem.read(ptr + 16 * i, 8), mem.read(ptr + 16 * i + 8, 8)) for i in range(n)]

        extra = pairs(words[4], words[5])
        self.captured = {
            "collector": cpu.regs[X.RDI], "keys": pairs(words[0], words[1]), "values": pairs(words[2], words[3]),
            "extra": [(ptr, vtable, mem.read(ptr, 8)) for ptr, vtable in extra],
        }
        cpu.regs[X.RAX] = RESULT

    def run(self, words, fill=()):
        """Run the visitor on a map whose four words are `words`; `fill` is a
        list of (address, bytes) written after the reset."""
        mem = self.m.memory
        mem.reset(max(self.used, 0x1000))
        self.arena, self.allocs, self.frees, self.captured = ARENA, [], [], None
        top = MAP + 32
        for i, word in enumerate(words):
            mem.write(MAP + 8 * i, 8, word)
        for at, data in fill:
            mem.put_bytes(at, data)
            top = max(top, at + len(data))
        result = self.m.run(self.visitor, {X.RDI: MAP, X.RSI: COLLECTOR})
        self.used = max(self.used, top - X.HEAP_BASE, self.arena - X.HEAP_BASE)
        cap = self.captured
        if cap is None:
            raise Stop("runner not reached")
        if result & 0xFFFFFFFF != RESULT or cap["collector"] != COLLECTOR:
            raise Stop("runner result or collector not forwarded")
        if len(cap["keys"]) != len(cap["values"]) or len(cap["extra"]) != 1:
            raise Stop("key/value list shapes")
        if len({v for _, v in cap["keys"]}) > 1 or len({v for _, v in cap["values"]}) > 1:
            raise Stop("mixed descriptors")
        if cap["extra"][0][2] != words[3]:
            raise Stop("count leaf is not the count word")
        if sorted(size for _, size, _ in self.frees) != sorted(self.allocs):
            raise Stop("vector buffers not released")
        return cap


def signed(value):
    value &= MASK
    return value - (1 << 64) if value >> 63 else value


def ring_order(emu, stride, value_offset, cap, head, count):
    """Slot indices (mod 2**64) the visitor hands to the runner, in order."""
    cap_words = (cap, BUFFER, head, count)
    got = emu.run(cap_words)
    out = []
    for (key, _), (value, _) in zip(got["keys"], got["values"]):
        delta = signed(key - BUFFER)
        if delta % stride or (value - key) & MASK != value_offset:
            raise Stop("pointer is not a slot start or value offset differs")
        out.append((delta // stride) & MASK)
    return out, got


class Tree:
    """B-tree node images in the layout read by iterator 0x51362c0 (u64 keys,
    0x48-byte values): parent +0x0, keys +0x8, values +0x60, parent index
    +0x378 (u16), length +0x37a (u16), edges +0x380 (internal nodes only)."""

    PARENT, KEYS, VALUES, PARENT_IDX, LEN, EDGES = 0x0, 0x8, 0x60, 0x378, 0x37A, 0x380
    KEY, VALUE, CAPACITY = 8, 0x48, 11

    def __init__(self, shape):
        """`shape` is a nested tuple: a leaf is an int (its length); an internal
        node is a list of children (length = children - 1)."""
        self.nodes, self.order = [], []
        self.root, self.height = self.build(shape, None, 0)

    def build(self, shape, parent, parent_idx):
        at = NODES + NODE_SPACING * len(self.nodes)
        node = {"at": at, "parent": parent, "parent_idx": parent_idx, "edges": []}
        self.nodes.append(node)
        if isinstance(shape, int):
            node["len"] = shape
            assert 0 <= shape <= self.CAPACITY
            self.order += [(at, i) for i in range(shape)]
            return at, 0
        assert 2 <= len(shape) <= self.CAPACITY + 1
        node["len"] = len(shape) - 1
        heights = set()
        for i, child in enumerate(shape):
            edge, height = self.build(child, at, i)
            node["edges"].append(edge)
            heights.add(height)
            if i < len(shape) - 1:
                self.order.append((at, i))
        assert len(heights) == 1, "children of one node have equal height"
        return at, heights.pop() + 1

    def images(self):
        out = []
        for node in self.nodes:
            size = self.EDGES + 8 * (self.CAPACITY + 1)
            data = bytearray(b"\xa5" * size)
            data[self.PARENT:self.PARENT + 8] = (node["parent"] or 0).to_bytes(8, "little")
            data[self.PARENT_IDX:self.PARENT_IDX + 2] = node["parent_idx"].to_bytes(2, "little")
            data[self.LEN:self.LEN + 2] = node["len"].to_bytes(2, "little")
            for i, edge in enumerate(node["edges"]):
                data[self.EDGES + 8 * i:self.EDGES + 8 * i + 8] = edge.to_bytes(8, "little")
            out.append((node["at"], bytes(data)))
        return out

    def expected(self, count):
        return [(at + self.KEYS + self.KEY * i, at + self.VALUES + self.VALUE * i) for at, i in self.order[:count]]


def tree_order(emu, tree, count, root=None):
    words = (TREE_TAG, tree.root if root is None else root, tree.height, count)
    got = emu.run(words, tree.images())
    return [(key, value) for (key, _), (value, _) in zip(got["keys"], got["values"])], got
