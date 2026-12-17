#!/usr/bin/env python3
"""RE-011 #3922: interpret the node #115 fee-history base-fee parameter lookup offline.

Windows of the pinned ELF are interpreted with the shared interpreter tools/x86_115.py
(unmodified); the node is never executed and nothing touches a network.

* lookup 0x2a212d6..0x2a21414 of the fee-history future 0x2a1fd20: the chain-spec accessor
         (slot 0x64e2200 -> 0x46f3eb0, run as target code over four lazy cells), then the
         base-fee parameter kind at ArcInner +0x6f0. Constant: parameters at +0x700..0x718.
         Variable: list (ptr +0x700, len +0x708, element 0x30) searched in reverse through the
         hardfork vtable clone (+0x20) and the BTreeMap lookup 0x2692260; a Timestamp(t)
         condition with t <= timestamp selects the entry; otherwise the first entry, or (8, 2)
         for an empty list.
* probe  0x2a213d3..0x2a21414: the after-loop block entered directly, to run its (8, 2) exit
         0x2a21403..0x2a2140e, which a list the loop leaves unchanged never reaches.
* build  0x5bcd583..0x5bcd81d of ChainSpecBuilder::build 0x5bccf90: the default parameter kind
         stored into the output chain spec at +0x6e0..0x70f. The lookup is then run on that
         output for all four chain cells (the HyperEVM resolution).

Hooks replace only the allocator (malloc 0x6355830 as a bump allocator, sized free 0x635de30),
the memcmp and memcpy imports, the Once slow path 0x5c87d50 and the allocation-failure entry.
Everything else, including the vtable clone and name functions, runs as target code.

    python3 -B research/work-items/RE-011-node115-fee-history-base-fee-params/verify.py [--write]
"""
import argparse
import hashlib
import random
import re
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOOKUP = (0x2A212D6, 0x2A21414)
PROBE = (0x2A213D3, 0x2A21414)
BUILD = (0x5BCD583, 0x5BCD81D)
FDES = {
    "fee-history future": (0x2A1FD20, 0x2A21C6D),
    "chain-spec accessor": (0x46F3EB0, 0x46F3FBE),
    "lazy cell closure": (0x46E7E80, 0x46E7EB3),
    "chain-spec constructor": (0x4345010, 0x4345473),
    "ChainSpecBuilder::build": (0x5BCCF90, 0x5BCD9E5),
    "hardfork map lookup": (0x2692260, 0x2692438),
    "hardfork clone": (0x5BD44C0, 0x5BD44E8),
    "hardfork name": (0x144DCD0, 0x144DCED),
}
SLOTS = {0x64E2200: 0x46F3EB0, 0x64EA700: 0x5BCCF90, 0x64DF480: 0x6355830, 0x64DF4A0: 0x635DE30,
         0x64DF9F0: 0x5C87D50, 0x64DF490: 0x141E251}
IMPORTS = {0x64DFB50: "memcmp", 0x64DF508: "memcpy"}
MALLOC, FREE, ONCE_SLOW, ALLOC_ERROR = 0x6355830, 0x635DE30, 0x5C87D50, 0x141E251
CELLS = (0x64FDA40, 0x64FDA50, 0x64FDA60, 0x64FDA70)   # selector 0..3
THUNKS = {0x64FDA40: (0x4354530, 7), 0x64FDA50: (0x4354550, 8), 0x64FDA60: (0x4354560, 9),
          0x64FDA70: (0x4354540, 10)}
WITH_FORK = 0x5BD51A0
# (call site, (variant load, variant), [(store, rsp offset, value)]) in 0x5bcc8d0 and 0x4345010
FORK_INSERTS = {
    (0x5BCC8D0, 0x5BCC9EF): [(0x5BCC94B, (0x5BCC946, 14), [(0x5BCC925, 0x0, 0), (0x5BCC93A, 0x30, 0)]),
                             (0x5BCC994, (0x5BCC98F, 15), [(0x5BCC984, 0x0, 4), (0x5BCC97B, 0x8, 0)])],
    (0x4345010, 0x4345473): [(0x43453A2, (0x434539D, 16), [(0x4345386, 0x430, 4), (0x434537A, 0x438, 0)])],
}
JUMP_TABLE = 0x7D92C4
CASE_TARGETS = (0x46F3EC9, 0x46F3F12, 0x46F3EE4, 0x46F3EFB)
VTABLE = 0x64BE970                     # Box<EthereumHardfork> as dyn Hardfork
NAME_PTRS, NAME_LENS, NAME_COUNT = 0x63F5E08, 0x45A5D0, 25
FALLBACK_IMMEDIATES = [(0x2A21300, 2), (0x2A21306, 8), (0x2A21409, 8), (0x2A2140E, 2)]
BUILD_STORES = [(0x5BCD5BB, 0xAE0, 0), (0x5BCD5D4, 0xAF8, 0), (0x5BCD5E0, 0xAF0, 8), (0x5BCD5F5, 0xB00, 2)]
U64, U128 = (1 << 64) - 1, (1 << 128) - 1
FILLS = (0x5A, 0xC3)
HEAP = x.HEAP_BASE
FRAME = x.STACK_TOP - 0x4000
ST, CTX, HDR = HEAP + 0x1000, HEAP + 0x2000, HEAP + 0x3000
ROW = 0x3E0
ARCS = tuple(HEAP + 0x10000 + 0x1000 * k for k in range(4))
LIST, BOXES, NODES, OUT = HEAP + 0x20000, HEAP + 0x21000, HEAP + 0x30000, HEAP + 0x40000
ALLOC = HEAP + 0x100000
ARC_SIZE, SPEC_SIZE, NODE_SIZE = 0x880, 0x870, 0x388
TAGS = {"ttd-none": 0, "ttd-some": 1, "block": 2, "timestamp": 4, "never": 5}
SENTINELS = [(0xD0D0_0000 + k, 0xE0E0_0000 + k) for k in range(4)]
EXITS = {0x2A213B5: "constant", 0x2A2139A: "selected", 0x2A213E2: "first-entry", 0x2A213FB: "empty-list",
         0x2A21403: "after-loop-empty"}


def le(value, size):
    return (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little")


class Emulator:
    """One interpreter configuration: optional code patches and data overrides."""

    def __init__(self, image, names, patches=None, statics=None):
        self.image, self.names = image, names
        m = self.machine = x.Machine(image, patches or {})
        relative = image.relative()
        got = image.named[".got"]
        m.memory.statics.update({slot: value for slot, value in relative.items()
                                 if got["address"] <= slot < got["address"] + got["size"]})
        for offset in (0x18, 0x20, 0x28, 0x30, 0x38):      # relocated vtable words
            m.memory.statics[VTABLE + offset] = relative[VTABLE + offset]
        for index in range(NAME_COUNT):                    # relocated name pointer table
            m.memory.statics[NAME_PTRS + 8 * index] = relative[NAME_PTRS + 8 * index]
        hooks = {MALLOC: self.malloc, FREE: self.free, ONCE_SLOW: self.halt("lazy initializer"),
                 ALLOC_ERROR: self.halt("allocation failure")}
        for index, (slot, label) in enumerate(IMPORTS.items()):
            mark = 0xFEED0000 + 0x100 * index               # unmapped marker served from the import slot
            m.memory.statics[slot] = mark
            hooks[mark] = self.memcmp if label == "memcmp" else self.memcpy
        self.memcpy_mark = m.memory.statics[0x64DF508]
        m.memory.statics.update(statics or {})
        m.slots, m.calls = dict(hooks), {}
        hooked = frozenset(hooks)

        class Native:
            """Every target runs as target code unless it is a hooked entry."""

            def __contains__(self, va):
                return va not in hooked

        m.real = Native()

    @staticmethod
    def halt(reason):
        def hook(m):
            raise x.Halt(reason)
        return hook

    def malloc(self, m):
        size = m.regs[x.RDI]
        self.allocations[self.bump] = size
        m.regs[x.RAX] = self.bump
        self.bump += (size + 15) & ~15

    def free(self, m):
        pointer, size = m.regs[x.RDI], m.regs[x.RSI]
        assert self.allocations.pop(pointer) == size, ("free of an unknown block", hex(pointer))

    def memcmp(self, m):
        left = m.memory.bytes_at(m.regs[x.RDI], m.regs[x.RDX])
        right = m.memory.bytes_at(m.regs[x.RSI], m.regs[x.RDX])
        m.regs[x.RAX] = 0 if left == right else (1 if left > right else (1 << 32) - 1)

    def memcpy(self, m):
        dst, src, count = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if count:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, count))
        m.regs[x.RAX] = dst

    def execute(self, start, stop, limit=200_000):
        m = self.machine
        pc, steps = start, 0
        self.exits = []
        while pc != stop:
            if pc in EXITS:
                self.exits.append(EXITS[pc])
            steps += 1
            if steps > limit:
                raise x.Halt("step limit")
            row = m.cache.get(pc)
            if row is None:
                row = x.decode(m.read_code, pc)
                m.cache[pc] = row
            m.seen.add(pc)
            pc = m.step(row)
        return steps

    def fresh(self, fill):
        m = self.machine
        m.memory.reset(x.HEAP_SIZE)
        m.regs = [x.POISON] * 16
        m.xmm = [x.POISON | x.POISON << 64] * 16
        m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
        m.regs[x.RSP] = FRAME
        m.memory.put_bytes(FRAME - 0x400, bytes([fill]) * 0x2400)
        m.memory.put_bytes(HEAP, bytes([fill]) * 0x50000)
        self.bump, self.allocations = ALLOC, {}
        return m

    # -- synthetic chain specs -------------------------------------------------------------
    def put_tree(self, conditions, fill):
        """BTreeMap<&str, ForkCondition> in the node layout read by 0x2692260; returns (root, height)."""
        memory = self.machine.memory
        blob, offset = self.image.blob, self.image.offset
        items = sorted(((self.names[variant], condition) for variant, condition in conditions.items()),
                       key=lambda item: blob[offset(item[0][0]):offset(item[0][0]) + item[0][1]])
        if not items:
            return 0, 0
        cursor = [NODES]

        def node(entries, edges=()):
            at = cursor[0]
            cursor[0] += 0x400
            memory.put_bytes(at, bytes([fill]) * NODE_SIZE)
            for index, ((pointer, length), condition) in enumerate(entries):
                memory.write(at + 16 * index, 8, pointer)
                memory.write(at + 16 * index + 8, 8, length)
                value = at + 0xB8 + 0x38 * index
                memory.write(value, 8, TAGS[condition[0]])
                if len(condition) > 1 and condition[1] is not None:
                    memory.write(value + 8, 8, condition[1])
            memory.write(at + 0x322, 2, len(entries))
            for index, child in enumerate(edges):
                memory.write(at + 0x328 + 8 * index, 8, child)
                memory.write(child + 0xB0, 8, at)
                memory.write(child + 0x320, 2, index)
            return at

        if len(items) <= 11:
            root = node(items)
            memory.write(root + 0xB0, 8, 0)
            return root, 0
        leaves = -(-(len(items) + 1) // 12)
        sizes = [(len(items) - (leaves - 1)) // leaves + (1 if i < (len(items) - (leaves - 1)) % leaves else 0)
                 for i in range(leaves)]
        children, separators, at = [], [], 0
        for index, size in enumerate(sizes):
            children.append(node(items[at:at + size]))
            at += size
            if index + 1 < leaves:
                separators.append(items[at])
                at += 1
        root = node(separators, children)
        memory.write(root + 0xB0, 8, 0)
        return root, 1

    def put_spec(self, arc, spec, fill):
        memory = self.machine.memory
        memory.put_bytes(arc, bytes([fill]) * ARC_SIZE)
        if spec[0] == "raw":
            memory.put_bytes(arc, spec[1])
            return
        if spec[0] == "constant":
            den, ela = spec[1]
            memory.write(arc + 0x6F0, 4, 0)
            memory.write(arc + 0x700, 16, den)
            memory.write(arc + 0x710, 16, ela)
            return
        entries, conditions = spec[1], spec[2]
        memory.write(arc + 0x6F0, 4, 1)
        memory.write(arc + 0x6F8, 8, max(len(entries), 1))   # capacity
        memory.write(arc + 0x700, 8, LIST)
        memory.write(arc + 0x708, 8, len(entries))
        memory.put_bytes(LIST, bytes([fill]) * 0x30 * 8)
        for index, (variant, den, ela) in enumerate(entries):
            data = BOXES + 0x10 * index
            memory.write(data, 1, variant)
            memory.write(LIST + 0x30 * index, 8, data)
            memory.write(LIST + 0x30 * index + 8, 8, VTABLE)
            memory.write(LIST + 0x30 * index + 0x10, 16, den)
            memory.write(LIST + 0x30 * index + 0x20, 16, ela)
        root, height = self.put_tree(conditions, fill)
        memory.write(arc + 0x738, 8, root)
        memory.write(arc + 0x740, 8, height)
        memory.write(arc + 0x748, 8, len(conditions))
        self.height = height

    def lookup(self, case, fill=FILLS[0], start=LOOKUP[0]):
        m = self.fresh(fill)
        memory = m.memory
        self.height = None
        specs = case.get("cells") or [("constant", SENTINELS[k]) for k in range(4)]
        specs = list(specs)
        if "spec" in case:
            specs[case["selector"]] = case["spec"]
        for k, cell in enumerate(CELLS):
            self.put_spec(ARCS[k], specs[k], fill)   # one variable spec at most: list and map buffers are shared
            memory.statics[cell] = ARCS[k]
            memory.statics[cell + 8] = case.get("once", {}).get(k, 0)
        memory.write(ST + 0x88, 8, CTX)
        memory.write(CTX + 0x3E8, 1, case["selector"])
        memory.write(HDR + 0x238, 8, case["timestamp"])
        memory.write(FRAME + 0x8, 8, ST)
        memory.write(FRAME + 0x188, 8, HDR + ROW)
        m.regs[x.R13], m.regs[x.R12], m.regs[x.RBP] = ST, HDR + ROW, HDR
        if start == PROBE[0]:
            m.regs[x.RBX] = ARCS[case["selector"]]
        try:
            steps = self.execute(start, LOOKUP[1])
        except x.Halt as halt:
            return {"outcome": f"halt:{halt}"}
        assert m.regs[x.RSP] == FRAME and m.regs[x.R13] == ST, "frame or future pointer not restored"
        assert m.regs[x.R12] == HDR + ROW and m.regs[x.RBP] == HDR, "row registers changed"
        assert not self.allocations, "clone not freed"
        return {"outcome": "ok", "steps": steps, "height": self.height, "exit": ",".join(self.exits),
                "den": m.regs[x.RCX] | m.regs[x.R8] << 64, "ela": m.regs[x.R10] | m.regs[x.R9] << 64}

    def build(self, fill):
        m = self.fresh(fill)
        memory = m.memory
        memory.put_bytes(OUT, bytes([fill]) * SPEC_SIZE)
        memory.write(FRAME + 0x10, 8, OUT)
        m.regs[x.RBP] = self.memcpy_mark
        m.regs[x.R13] = int.from_bytes(bytes([fill]) * 8, "little")
        steps = self.execute(*BUILD)
        return {"steps": steps, "out": memory.bytes_at(OUT, SPEC_SIZE)}


# -- static facts ----------------------------------------------------------------------------
def cell_references(image):
    """RIP-relative references to the four cells anywhere in .text (stdlib block search).

    A candidate is a 4-byte field whose value is the displacement to a cell for an instruction
    that ends 0, 1, 2 or 4 bytes after it. RIP-relative operands are encoded only by a ModRM
    byte with mod 00 and r/m 101 directly before the displacement, so candidates without that
    byte are no references. The remaining candidates must decode as the accessor's operands.
    """
    text = image.named[".text"]
    blob, base, size = image.blob, text["address"], text["size"]
    data = blob[text["offset"]:text["offset"] + size]
    low, high = CELLS[0], CELLS[-1] + 0x10
    block, candidates = 0x10000, set()
    for start in range(0, size, block):
        stop = min(size, start + block)
        first, last = base + start, base + stop - 1
        top = {((low - last - 8) & 0xFFFFFFFF) >> 16, ((high - first - 4) & 0xFFFFFFFF) >> 16}
        top.update(range(min(top), max(top) + 1))
        for value in top:
            pattern = re.compile(b"(?=" + re.escape(le(value, 2)) + b")")
            for match in pattern.finditer(data, max(0, start + 2 - 2), min(size, stop + 2)):
                at = match.start() - 2
                if at < 0 or at + 4 > size:
                    continue
                disp = struct.unpack_from("<i", data, at)[0]
                for extra in (0, 1, 2, 4):
                    if low <= base + at + 4 + extra + disp < high:
                        candidates.add(base + at)
    modrm = {va for va in candidates if data[va - base - 1] & 0xC7 == 0x05}
    start, end = FDES["chain-spec accessor"]
    rows = x.decode_range(image, start, end)
    decoded = {row.va + row.rip_at: row for row in rows if row.rip_at is not None}
    references = []
    for va in sorted(modrm):
        row = decoded.get(va)
        assert row is not None, ("cell displacement outside the accessor", hex(va))
        operand = row.b if row.b and row.b[0] == "m" else row.a
        target = (operand[4] if operand[1] is None else None)
        references.append((row.va, row.op, target))
    # an absolute 4- or 8-byte cell address starts with the 4-byte form [40..7f] da 4f 06
    assert high - low == 0x40 and low >> 8 == (high - 1) >> 8
    absolute = [m.start() for m in re.finditer(b"[\\x40-\\x7f]" + re.escape(le(low >> 8, 3)), data)
                if low <= int.from_bytes(data[m.start():m.start() + 4], "little") < high]
    return len(candidates), references, absolute


def static_facts(image):
    facts = []
    blob = image.blob
    read = lambda va, n: blob[image.offset(va):image.offset(va) + n]  # noqa: E731
    relative = image.relative()
    for label, (start, end) in FDES.items():
        assert image.exact_fde(start) == (start, end), (label, hex(start))
        facts.append(f"fde {label} {start:#x}..{end:#x}")
    for slot, target in SLOTS.items():
        assert relative[slot] == target, hex(slot)
        facts.append(f"slot {slot:#x} -> {target:#x}")
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    imports = {slot: (kind, symbol) for slot, kind, _, symbol in image.relocations() if slot in IMPORTS}
    for slot, label in IMPORTS.items():
        kind, symbol = imports[slot]
        name_at = struct.unpack_from("<I", blob, dynsym["offset"] + 24 * symbol)[0]
        name = blob[dynstr["offset"] + name_at:].split(b"\0", 1)[0].decode()
        assert kind == 6 and name == label and slot not in relative, (hex(slot), kind, name)
        facts.append(f"import {slot:#x} GLOB_DAT {name}")
    # accessor: jump table cases and cells, cells start incomplete with their initializer thunks
    for index, target in enumerate(CASE_TARGETS):
        entry = struct.unpack("<i", read(JUMP_TABLE + 4 * index, 4))[0]
        assert JUMP_TABLE + entry == target, index
        facts.append(f"jump table {JUMP_TABLE:#x}[{index}] -> {target:#x} (cell {CELLS[index]:#x})")
    for cell, (thunk, immediate) in THUNKS.items():
        assert relative[cell] == thunk and read(cell + 8, 8) == le(3, 8), hex(cell)
        row = x.decode(read, thunk)
        assert row.op == "mov" and row.b == ("i", immediate), hex(thunk)
        jump = x.decode(read, row.next)
        assert jump.op == "jmp" and jump.target == FDES["chain-spec constructor"][0], hex(thunk)
        facts.append(f"cell {cell:#x} initializer {thunk:#x} edi={immediate} -> 0x4345010, Once state 3")
    # lookup call sites and immediates
    for site, slot in ((0x2A212E3, 0x64E2200), (0x2A21356, None)):
        row = x.decode(read, site)
        assert row.op == "calli", hex(site)
        if slot is not None:
            assert row.a[0] == "m" and row.a[4] == slot, hex(site)
        facts.append(f"call {site:#x} -> " + (f"[{slot:#x}]" if slot else "[r12+0x20] (hardfork clone)"))
    row = x.decode(read, 0x2A2136B)
    assert row.op == "call" and row.target == 0x2692260
    facts.append("call 0x2a2136b -> 0x2692260")
    row = x.decode(read, 0x2A212EC)
    assert row.op == "cmp" and row.width == 4 and row.b == ("i", 1) and row.a[4] == 0x6F0, row.a
    facts.append("kind compare 0x2a212ec: dword [rbx+0x6f0] == 1 selects the list")
    for va, value in FALLBACK_IMMEDIATES:
        row = x.decode(read, va)
        assert row.op == "mov" and row.b == ("i", value), hex(va)
        facts.append(f"fallback immediate {va:#x} = {value}")
    # hardfork vtable and names
    assert read(VTABLE, 24) == le(0, 8) + le(1, 8) + le(1, 8)
    assert relative[VTABLE + 0x20] == FDES["hardfork clone"][0] and relative[VTABLE + 0x30] == FDES["hardfork name"][0]
    facts.append(f"vtable {VTABLE:#x}: drop none, size 1, align 1, +0x20 clone 0x5bd44c0, +0x30 name 0x144dcd0")
    # constructor: build into rsp+0x440, Arc header at rsp+0x430, 0x880-byte copy, nothing else stored
    rows = x.decode_range(image, *FDES["chain-spec constructor"])
    by_va = {row.va: row for row in rows}
    assert by_va[0x43453C5].op == "lea" and by_va[0x43453C5].b[4] == 0x440
    assert by_va[0x43453D0].op == "calli" and by_va[0x43453D0].a[4] == 0x64EA700
    tail = [row for row in rows if 0x43453D6 <= row.va < 0x4345417]
    stores = [(row.va, row.a[4], row.b) for row in tail if row.op == "mov" and row.a[0] == "m"]
    assert stores == [(0x43453D6, 0x430, ("i", 1)), (0x43453E2, 0x438, ("i", 1))], stores
    assert by_va[0x43453EE].b == ("i", 0x880) and by_va[0x4345406].b == ("i", 0x880)
    facts.append("constructor 0x4345010: build(rsp+0x440) via [0x64ea700]; only stores before the 0x880-byte "
                 "copy are strong=1 (rsp+0x430) and weak=1 (rsp+0x438); ArcInner data at +0x10")
    row = x.decode(read, 0x46E7E99)
    assert row.op == "calli" and row.a[1] == x.RBX
    row = x.decode(read, 0x46E7E9B)
    assert row.op == "mov" and row.a[0] == "m" and row.a[1] == x.RBX and row.b == ("r", x.RAX)
    facts.append("closure 0x46e7e80: call [cell] (initializer) at 0x46e7e99, store result to the cell at 0x46e7e9b")
    # build: memcpy pointer, output pointer, default kind stores, output stores
    rows = x.decode_range(image, *FDES["ChainSpecBuilder::build"])
    by_va = {row.va: row for row in rows}
    assert by_va[0x5BCCFB3].op == "mov" and by_va[0x5BCCFB3].a[4] == 0x10 and by_va[0x5BCCFB3].b == ("r", x.RDI)
    assert by_va[0x5BCD191].op == "mov" and by_va[0x5BCD191].a == ("r", x.RBP)
    writers = [row.va for row in rows if 0x5BCD191 < row.va <= 0x5BCD837 and row.a == ("r", x.RBP)
               and row.op not in ("cmp", "test", "push", "calli")]
    assert not writers, writers
    calls = [row.va for row in rows if 0x5BCD191 < row.va <= 0x5BCD837 and row.op == "calli" and row.a == ("r", x.RBP)]
    assert calls == [0x5BCD19D, 0x5BCD1B4, 0x5BCD56A, 0x5BCD581, 0x5BCD77A, 0x5BCD790, 0x5BCD837], calls
    for va, offset, value in BUILD_STORES:
        row = by_va[va]
        assert row.op == "mov" and row.a[1] == x.RSP and row.a[4] == offset and row.b == ("i", value), hex(va)
        facts.append(f"build default store {va:#x}: [rsp+{offset:#x}] = {value}")
    outputs = [(row.va, row.a[4]) for row in rows if row.a and row.a[0] == "m" and row.a[1] == x.RBX
               and row.a[2] is None and 0x6E0 <= row.a[4] < 0x710]
    assert outputs == [(0x5BCD807, 0x700), (0x5BCD80E, 0x6F0), (0x5BCD815, 0x6E0)], outputs
    rbx_writes = [row.va for row in rows if 0x5BCD759 < row.va < 0x5BCD89E and row.a == ("r", x.RBX)
                  and row.op not in ("cmp", "test", "push")]
    assert not rbx_writes, rbx_writes
    facts.append("build output stores to [rbx+0x6e0..0x70f]: only 0x5bcd807, 0x5bcd80e, 0x5bcd815; "
                 "rbx = output pointer ([rsp+0x10]) is not rewritten after 0x5bcd759")
    count, references, absolute = cell_references(image)
    assert len(references) == 16 and all(FDES["chain-spec accessor"][0] <= va < FDES["chain-spec accessor"][1]
                                         and CELLS[0] <= target < CELLS[-1] + 0x10
                                         for va, _, target in references), references
    assert not absolute and not [slot for slot, value in relative.items() if CELLS[0] <= value < CELLS[-1] + 0x10]
    facts.append(f"cell references: {count} displacement candidates in .text, {len(references)} with a RIP ModRM, "
                 "all operands of the accessor; no absolute or relocated pointer to a cell")
    # fork inserts of the shared constructor path (name inference for the condition tags)
    for function, inserts in FORK_INSERTS.items():
        rows = {row.va: row for row in x.decode_range(image, *function)}
        for call, (variant_at, variant), stores in inserts:
            assert rows[call].op == "call" and rows[call].target == WITH_FORK, hex(call)
            assert rows[variant_at].op == "mov" and rows[variant_at].a == ("r", x.RSI) \
                and rows[variant_at].b == ("i", variant), hex(variant_at)
            for va, offset, value in stores:
                row = rows[va]
                assert row.op == "mov" and row.a[1] == x.RSP and row.a[4] == offset and row.b == ("i", value), hex(va)
            facts.append(f"fork insert {call:#x} -> {WITH_FORK:#x}: variant {variant} with condition words "
                         + ", ".join(f"[rsp+{o:#x}]={v}" for _, o, v in stores))
    return facts


def names_table(image):
    blob, relative = image.blob, image.relative()
    out = []
    for index in range(NAME_COUNT):
        pointer = relative[NAME_PTRS + 8 * index]
        length = struct.unpack_from("<Q", blob, image.offset(NAME_LENS + 8 * index))[0]
        out.append((pointer, length))
    return out


# -- cases -----------------------------------------------------------------------------------
def constant(name, selector, den, ela, timestamp=1_700_000_000):
    return dict(name=name, selector=selector, timestamp=timestamp, spec=("constant", (den, ela)))


def variable(name, selector, timestamp, entries, conditions):
    return dict(name=name, selector=selector, timestamp=timestamp, spec=("variable", entries, conditions))


LONDON, PARIS, SHANGHAI, CANCUN, PRAGUE, OSAKA = 11, 14, 15, 16, 17, 18
T = 1_700_000_000


def lookup_cases(rng, count):
    cases = [
        constant("const-ethereum", 3, 8, 2),
        constant("const-optimism", 0, 50, 6),
        constant("const-250", 1, 250, 2),
        constant("const-zero", 2, 0, 0),
        constant("const-high-halves", 3, (1 << 64) + 3, (1 << 70) + 5),
        constant("const-u128-max", 1, U128, U128 - 1),
        constant("const-ts-max", 2, 9, 4, U64),
        variable("var-empty", 3, T, [], {}),
        variable("var-empty-map", 0, T, [(LONDON, 8, 2), (CANCUN, 250, 4)], {}),
        variable("var-one-active", 1, T, [(LONDON, 50, 6)], {LONDON: ("timestamp", T - 1)}),
        variable("var-one-at-ts", 2, T, [(LONDON, 50, 6)], {LONDON: ("timestamp", T)}),
        variable("var-one-after-ts", 3, T, [(LONDON, 50, 6)], {LONDON: ("timestamp", T + 1)}),
        variable("var-two-both-active", 0, T, [(LONDON, 8, 2), (CANCUN, 250, 4)],
                 {LONDON: ("timestamp", 0), CANCUN: ("timestamp", T)}),
        variable("var-two-last-inactive", 1, T, [(LONDON, 8, 2), (CANCUN, 250, 4)],
                 {LONDON: ("timestamp", 0), CANCUN: ("timestamp", T + 1)}),
        variable("var-two-first-inactive", 2, T, [(LONDON, 8, 2), (CANCUN, 250, 4)],
                 {LONDON: ("timestamp", T + 1), CANCUN: ("timestamp", T)}),
        variable("var-none-active", 3, T, [(LONDON, 7, 3), (CANCUN, 250, 4)],
                 {LONDON: ("timestamp", T + 1), CANCUN: ("timestamp", U64)}),
        variable("var-block-ignored", 0, T, [(LONDON, 7, 3), (CANCUN, 250, 4)],
                 {LONDON: ("block", 0), CANCUN: ("block", 0)}),
        variable("var-ttd-ignored", 1, T, [(PARIS, 7, 3), (SHANGHAI, 250, 4)],
                 {PARIS: ("ttd-none", None), SHANGHAI: ("ttd-some", 0)}),
        variable("var-never-ignored", 2, T, [(PRAGUE, 7, 3), (OSAKA, 250, 4)],
                 {PRAGUE: ("never",), OSAKA: ("never",)}),
        variable("var-absent-last", 3, T, [(LONDON, 7, 3), (OSAKA, 250, 4)], {LONDON: ("timestamp", 5)}),
        variable("var-middle", 0, T, [(LONDON, 7, 3), (CANCUN, 250, 4), (PRAGUE, 9, 9)],
                 {LONDON: ("timestamp", T + 5), CANCUN: ("timestamp", T - 5), PRAGUE: ("block", 1)}),
        variable("var-duplicate", 1, T, [(CANCUN, 7, 3), (CANCUN, 250, 4)], {CANCUN: ("timestamp", 1)}),
        variable("var-ts-zero", 2, 0, [(LONDON, 7, 3), (CANCUN, 250, 4)],
                 {LONDON: ("timestamp", 0), CANCUN: ("timestamp", 1)}),
        variable("var-ts-max", 3, U64, [(LONDON, 7, 3), (CANCUN, 250, 4)],
                 {LONDON: ("timestamp", 0), CANCUN: ("timestamp", U64)}),
        variable("var-wide-params", 0, T, [(LONDON, (1 << 64) + 1, (1 << 127) + 9), (CANCUN, U128, (1 << 64))],
                 {CANCUN: ("timestamp", T)}),
        variable("var-first-wide", 1, T, [(LONDON, (1 << 64) + 1, (1 << 127) + 9), (CANCUN, U128, (1 << 64))],
                 {CANCUN: ("timestamp", T + 1)}),
        variable("var-full-map", 2, T, [(v, 100 + v, 200 + v) for v in (0, 7, 12, 24, 3)],
                 {v: ("timestamp", T - 100 + 50 * (v % 3)) for v in range(NAME_COUNT)}),
        variable("var-full-map-first", 3, T, [(v, 100 + v, 200 + v) for v in (24, 7, 12, 0)],
                 {v: ("timestamp", T + 1 + v) for v in range(NAME_COUNT)}),
        # driven through eth_feeHistory by src/evm-rpc/tests/fee_history_handler.rs
        variable("handler-cancun-active", 3, T + 1, [(LONDON, 8, 2), (CANCUN, 250, 2)],
                 {LONDON: ("timestamp", 0), CANCUN: ("timestamp", T + 1)}),
        variable("handler-cancun-pending", 3, T + 1, [(LONDON, 8, 2), (CANCUN, 250, 2)],
                 {LONDON: ("timestamp", 0), CANCUN: ("timestamp", T + 2)}),
    ]
    kinds = ["block", "ttd-none", "ttd-some", "never", "timestamp", "timestamp", "timestamp"]
    for index in range(count):
        selector = rng.randrange(4)
        timestamp = rng.choice((0, 1, T, U64, rng.getrandbits(rng.choice((8, 32, 64)))))
        if rng.random() < 0.2:
            width = rng.choice((8, 64, 128))
            cases.append(constant(f"const-{index}", selector, rng.getrandbits(width), rng.getrandbits(width), timestamp))
            continue
        entries = [(rng.randrange(NAME_COUNT), rng.getrandbits(rng.choice((8, 64, 128))),
                    rng.getrandbits(rng.choice((8, 64, 128)))) for _ in range(rng.randrange(0, 7))]
        conditions = {}
        for variant in rng.sample(range(NAME_COUNT), rng.randrange(0, NAME_COUNT + 1)):
            kind = rng.choice(kinds)
            if kind == "timestamp":
                around = rng.choice((timestamp, max(timestamp - 1, 0), min(timestamp + 1, U64), 0, U64,
                                     rng.getrandbits(64)))
                conditions[variant] = ("timestamp", around)
            elif kind in ("block", "ttd-some"):
                conditions[variant] = (kind, rng.getrandbits(32))
            else:
                conditions[variant] = (kind, None) if kind == "ttd-none" else (kind,)
        cases.append(variable(f"var-{index}", selector, timestamp, entries, conditions))
    return cases


def probe_cases():
    return [
        variable("probe-empty", 0, T, [], {}),
        variable("probe-first", 3, T, [(LONDON, 50, 6), (CANCUN, 250, 4)], {}),
    ]


# -- serialisation ---------------------------------------------------------------------------
HEADER = (
    "# RE-011 node #115 fee-history base-fee parameter lookup 0x2a212d6..0x2a21414 (and the after-loop\n"
    "# block 0x2a213d3 entered directly), interpreted with tools/x86_115.py on synthetic chain specs.\n"
    "# Values are hex; u128 parameters are den:ela. Conditions: name=kind[:value]; kinds are block,\n"
    "# ttd-none, ttd-some, timestamp, never (ForkCondition tags 2, 0, 1, 4, 5); names missing from the\n"
    "# list are absent from the map. Entries: name:den:ela in list order. The other three cells hold\n"
    "# constant sentinels d0d00000+k:e0e00000+k.\n"
    "# kind\tname\tselector\ttimestamp\tspec\tentries_or_params\tconditions\tmap_height\toutcome\tden\tela\n"
    "# build\tfill\tbytes +0x6e0..+0x710 of the output chain spec\n"
)


def condition_text(names, condition):
    kind = condition[0]
    return kind if len(condition) == 1 or condition[1] is None else f"{kind}:{condition[1]:x}"


def lookup_line(kind, case, result, labels):
    spec = case["spec"]
    if spec[0] == "constant":
        body = ["constant", f"{spec[1][0]:x}:{spec[1][1]:x}", ""]
    elif spec[0] == "raw":
        body = ["build-output", "-", ""]
    else:
        body = ["variable", ";".join(f"{labels[v]}:{d:x}:{e:x}" for v, d, e in spec[1]),
                ";".join(f"{labels[v]}={condition_text(labels, c)}" for v, c in sorted(spec[2].items(),
                                                                                        key=lambda kv: labels[kv[0]]))]
    head = [kind, case["name"], str(case["selector"]), f"{case['timestamp']:x}"] + body
    height = "-" if result.get("height") is None else str(result["height"])
    if result["outcome"] != "ok":
        return "\t".join(head + [height, result["outcome"], "-", "-"])
    return "\t".join(head + [height, "ok", f"{result['den']:x}", f"{result['ela']:x}"])


def outcome(result):
    return (result["outcome"], result.get("den"), result.get("ela"))


# -- negative controls: each must change at least one interpreted outcome --------------------
def swapped_jump_table(blob, image):
    first = struct.unpack("<i", blob[image.offset(JUMP_TABLE):][:4])[0]
    second = struct.unpack("<i", blob[image.offset(JUMP_TABLE + 4):][:4])[0]
    # entries are relative to the table base, so swapping the words swaps the two targets
    return {JUMP_TABLE: second & 0xFFFFFFFF, JUMP_TABLE + 4: first & 0xFFFFFFFF}


CONTROLS = [
    ("kind-compare-zero", "dword tag 0 selects the list", "lookup", {0x2A212F2: 0x00}),
    ("empty-fallback-9", "empty list falls back to denominator 9", "lookup", {0x2A21307: 0x09}),
    ("timestamp-jae", "a fork is active only before its timestamp", "lookup", {0x2A21398: 0x73}),
    ("block-as-timestamp", "tag 2 (Block) compared like a timestamp", "lookup", {0x2A21380: 0x02}),
    ("none-check-4", "tag 4 handled as an absent fork", "lookup", {0x2A2137B: 0x04}),
    ("found-den-high", "selected entry denominator low qword read from +0x18", "lookup", {0x2A2139E: 0xE8}),
    ("first-ela-from-den", "first-entry elasticity read from +0x10", "lookup", {0x2A213F8: 0x10}),
    ("constant-ela-high-low", "constant elasticity high qword read from +0x710", "lookup", {0x2A213C6: 0x10}),
    ("btree-direction", "map search continues on Less instead of Greater", "lookup", {0x2692317: 0xFF}),
    ("jump-table-swap", "selectors 0 and 1 swap cells", "lookup", "jump-table"),
    ("cell-incomplete", "the selected cell has Once state 3", "lookup", "incomplete"),
    ("probe-den-9", "the 0x2a21409 immediate is 9", "probe", {0x2A2140A: 0x09}),
    ("probe-ela-3", "the 0x2a2140e immediate is 3", "probe", {0x2A21410: 0x03}),
    ("build-tag-1", "build stores kind tag 1", "build", {0x5BCD5C3: 0x01}),
    ("build-den-9", "build stores denominator 9", "build", {0x5BCD5E8: 0x09}),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="rewrite vectors.tsv instead of checking it")
    parser.add_argument("--count", type=int, default=240)
    args = parser.parse_args()
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    assert digest == SHA256, digest
    print("target", SHA256, len(blob), "bytes; python", sys.version.split()[0])
    for tool in ("x86_115.py", "elf_index.py", "fde_extents.py"):
        print("tool", tool, hashlib.sha256((ROOT / "tools" / tool).read_bytes()).hexdigest())
    image = x.Image(blob)
    for fact in static_facts(image):
        print(fact)
    names = names_table(image)
    labels = [blob[image.offset(p):image.offset(p) + n].decode() for p, n in names]
    print("hardfork names", ",".join(labels))
    base = Emulator(image, names)
    rng = random.Random(0x115BF)
    lines, reference, steps, exits = [], [], 0, {}
    for kind, cases in (("lookup", lookup_cases(rng, args.count)), ("probe", probe_cases())):
        start = LOOKUP[0] if kind == "lookup" else PROBE[0]
        for case in cases:
            result = base.lookup(case, FILLS[0], start)
            assert result["outcome"] == "ok", (case["name"], result)
            other = base.lookup(case, FILLS[1], start)
            assert outcome(other) == outcome(result), ("fill dependence", case["name"])
            steps += result["steps"]
            exits[(kind, result["exit"])] = exits.get((kind, result["exit"]), 0) + 1
            lines.append(lookup_line(kind, case, result, labels))
            reference.append((kind, case, outcome(result)))
    # build window and the HyperEVM resolution
    outputs = [base.build(fill) for fill in FILLS]
    region = [out["out"][0x6E0:0x710] for out in outputs]
    for fill, bytes_ in zip(FILLS, region):
        lines.append(f"build\t{fill:02x}\t{bytes_.hex()}")
    stable = [i for i in range(0x30) if region[0][i] == region[1][i]]
    assert stable == list(range(0, 8)) + list(range(0x10, 0x30)), stable
    assert region[0][:8] == le(0, 8) and region[0][0x10:] == le(8, 16) + le(2, 16)
    print("build window: tag qword 0 at +0x6e0, max_change_denominator 8 at +0x6f0, elasticity 2 at +0x700;"
          " +0x6e8..0x6ef follow the fill (padding)")
    arc = le(1, 8) + le(1, 8) + outputs[0]["out"]
    for selector in range(4):
        for timestamp in (0, T, U64):
            case = dict(name=f"hyperevm-{selector}-{timestamp:x}", selector=selector, timestamp=timestamp,
                        cells=[("raw", arc)] * 4, spec=("raw", arc))
            result = base.lookup(case)
            assert outcome(result) == ("ok", 8, 2), (case["name"], result)
            steps += result["steps"]
            lines.append(lookup_line("hyperevm", case, result, labels))
    text = HEADER + "".join(line + "\n" for line in lines)
    path = PACKET / "vectors.tsv"
    if args.write:
        path.write_text(text)
    elif path.read_text() != text:
        raise SystemExit("vectors.tsv differs from the emulation")
    counts = {}
    for kind, case, result in reference:
        key = (kind, case["spec"][0])
        counts[key] = counts.get(key, 0) + 1
    print("cases", len(reference), " ".join(f"{k[0]}/{k[1]}={v}" for k, v in sorted(counts.items())),
          "hyperevm=12, build=2")
    heights = {}
    for line in lines:
        if line.startswith(("lookup", "probe")):
            heights[line.split("\t")[7]] = heights.get(line.split("\t")[7], 0) + 1
    print("map heights (- is a constant kind)", " ".join(f"{k}={v}" for k, v in sorted(heights.items())))
    print("exit blocks", " ".join(f"{k[0]}/{k[1]}={v}" for k, v in sorted(exits.items())))
    print(f"interpreted instructions {steps}; distinct addresses {len(base.machine.seen)}")
    for va in (0x2A21300, 0x2A213FB, 0x2A2139A, 0x2A213E2, 0x2A213B5, 0x2A21403, 0x2A21409, 0x2692357,
               0x2692385, 0x269234A, 0x46F3ED7, 0x46F3EEE, 0x46F3F05, 0x46F3F1C, 0x5BD44D4, 0x144DCE8):
        assert va in base.machine.seen, hex(va)
    for va in (0x46F3F61, 0x46F3F29, 0x46F3F45, 0x46F3F7D):
        assert va not in base.machine.seen, hex(va)
    print("fill independence: every lookup and probe outcome equal under fills",
          " and ".join(f"{f:#04x}" for f in FILLS))
    print("vectors.tsv", hashlib.sha256(text.encode()).hexdigest(), "(written)" if args.write else "(matches)")
    for name, meaning, kind, patch in CONTROLS:
        statics = swapped_jump_table(blob, image) if patch == "jump-table" else {}
        emulator = Emulator(image, names, patch if isinstance(patch, dict) else {}, statics)
        changed = None
        if kind == "build":
            out = emulator.build(FILLS[0])["out"][0x6E0:0x710]
            changed = ("build", out.hex()) if out != region[0] else None
        else:
            start = LOOKUP[0] if kind == "lookup" else PROBE[0]
            for ref_kind, case, expected in reference:
                if ref_kind != kind:
                    continue
                if patch == "incomplete":
                    case = dict(case, once={case["selector"]: 3})
                got = outcome(emulator.lookup(case, FILLS[0], start))
                if got != expected:
                    changed = (case["name"], got, expected)
                    break
        assert changed, name
        print(f"control {name} ({meaning}): first differing case {changed[0]}")


if __name__ == "__main__":
    main()
