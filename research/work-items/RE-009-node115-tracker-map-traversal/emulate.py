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


def iterator_layout(image, iterator):
    """Node offsets read by a tree iterator, from its instructions: the ascend
    loop loads the parent, reads the parent index and compares it with the
    parent's length (`cmp cx, word ptr [parent + LEN]`); the descent follows
    the edge array (the most frequent qword displacement)."""
    import collections
    import re
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    lo, hi = image.exact_fde(iterator)
    off = image.offset(lo)
    t = [f"{i.mnemonic} {i.op_str}" for i in md.disasm(bytes(image.blob[off:off + hi - lo]), lo)]
    k = next(k for k, s in enumerate(t) if re.fullmatch(r"cmp \w+, word ptr \[\w+ \+ 0x[0-9a-f]+\]", s))
    m = re.fullmatch(r"cmp (\w+), word ptr \[(\w+) \+ (0x[0-9a-f]+)\]", t[k])
    pidx = [int(x[1], 16) for s in t[k - 4:k] if (x := re.fullmatch(r"movzx e\w+, word ptr \[\w+ \+ (0x[0-9a-f]+)\]", s))]
    parent = [int(x[1] or "0", 16) for s in t[k - 8:k]
              if (x := re.fullmatch(rf"mov {m[2]}, qword ptr \[\w+(?: \+ (0x[0-9a-f]+))?\]", s))]
    disp = collections.Counter(int(x[1], 16) for s in t if (x := re.fullmatch(r"mov \w+, qword ptr \[\w+ \+ (0x[0-9a-f]+)\]", s)))
    (edges, uses), = disp.most_common(1)
    if len(pidx) != 1 or len(parent) != 1 or uses < 8:
        raise Stop("iterator layout not recognised at %#x" % iterator)
    return {"parent": parent[0], "parent_idx": pidx[0], "len": int(m[3], 16), "edges": edges, "instructions": len(t)}


class Tree:
    """B-tree node images for one iterator layout. `shape` is nested: a leaf is
    an int (its length); an internal node is a list of its children (its length
    is the number of children minus one). Keys and values are left unwritten:
    the iterators read only parent links, parent indexes, lengths and edges."""

    CAPACITY = 11

    def __init__(self, shape, layout):
        self.layout, self.nodes, self.order = layout, [], []
        self.root, self.height = self.build(shape, None, 0)
        self.size = len(self.order)

    def build(self, shape, parent, parent_idx):
        at = NODES + NODE_SPACING * len(self.nodes)
        node = {"at": at, "parent": parent, "parent_idx": parent_idx, "edges": []}
        self.nodes.append(node)
        if isinstance(shape, int):
            assert 1 <= shape <= self.CAPACITY
            node["len"] = shape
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
        lay, out = self.layout, []
        size = max(lay["edges"] + 8 * (self.CAPACITY + 1), lay["len"] + 2, lay["parent"] + 8)
        assert size <= NODE_SPACING
        for node in self.nodes:
            data = bytearray(b"\xa5" * size)
            data[lay["parent"]:lay["parent"] + 8] = (node["parent"] or 0).to_bytes(8, "little")
            data[lay["parent_idx"]:lay["parent_idx"] + 2] = node["parent_idx"].to_bytes(2, "little")
            data[lay["len"]:lay["len"] + 2] = node["len"].to_bytes(2, "little")
            for i, edge in enumerate(node["edges"]):
                data[lay["edges"] + 8 * i:lay["edges"] + 8 * i + 8] = edge.to_bytes(8, "little")
            out.append((node["at"], bytes(data)))
        return out


def tree_pairs(emu, tree, count, root=None):
    """Key and value pointers the visitor hands over for a tree-tagged map."""
    words = (TREE_TAG, tree.root if root is None else root, tree.height, count)
    got = emu.run(words, tree.images())
    return [(key, value) for (key, _), (value, _) in zip(got["keys"], got["values"])]


def slot_map(emu, layout):
    """Fit key and value pointers as node + offset + index * size from a leaf
    of two entries; at least one of the two sizes must be non-zero."""
    tree = Tree(2, layout)
    (k0, v0), (k1, v1) = tree_pairs(emu, tree, 2)
    fit = {"key_offset": k0 - tree.root, "key_size": k1 - k0, "value_offset": v0 - tree.root, "value_size": v1 - v0}
    if not (fit["key_size"] or fit["value_size"]) or not all(0 <= fit[k] < NODE_SPACING for k in fit):
        raise Stop("pointers are not affine in the slot index")
    return fit


def expected_pairs(fit, order):
    return [(at + fit["key_offset"] + i * fit["key_size"], at + fit["value_offset"] + i * fit["value_size"])
            for at, i in order]
