# SPDX-License-Identifier: MIT
"""Interpret the two cache releases from their own unmodified ELF sections."""
from collections import Counter
from hashlib import sha256
import json

from stage import need
from links import relative
import x86_115 as x

ROOT = 0x5A8EEF0
TREE, NEXT, SLICE = 0x5250480, 0x51DA3A0, 0x57D76B0
HEAD, TAIL, BYTES = 0x5A8D7C0, 0x5A8B3E0, 0x5A8E7C0
INPUTS = (ROOT, TREE, NEXT, SLICE, HEAD, TAIL, BYTES)
PARENT, OPTIONAL, TIMEOUT = 0x5A4FC50, 0x5A59DF0, 0x5A4C3B0
QC_NEXT, TC_TREE = 0x51DDA90, 0x524E570
INPUTS += (PARENT, OPTIONAL, TIMEOUT, QC_NEXT, TC_TREE)
FREE = 0x635DE30
IMPORT = 0xA110CA70


def machine(probe, local, patches=None):
    # The final link has an undefined _rjem_sdallocx. Bind only that
    # validated slot to the allocator recorder, never a null address.
    image = x.Image(probe.elf.b if local else probe.native.b)
    w = x.Machine(image, patches)
    address = lambda va: probe.nodes[va] if local else va
    w.real = {address(k) for k in INPUTS}
    def record(m):
        pointer, size, flags = (m.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        need(flags == 0, "deallocation flags")
        m.events.append(("free", pointer, size))
    w.slots[IMPORT if local else FREE] = record
    for va in INPUTS:
        start = probe.nodes[va]
        n = probe.measure(start, va).length
        for off, kind in probe.fields(start, n):
            if kind not in probe.v.GOT:
                continue
            slot = relative(probe.elf, start + off)
            ref = probe.refs[start + off][1]
            if ref[0] == "_rjem_sdallocx":
                need(not ref[2] and slot not in probe.slots, "allocator binding")
                dest = IMPORT
            elif ref[2]:
                dest = probe.local(start + off)
            else:
                continue
            if local:
                w.memory.statics[slot] = dest
    if not local:
        for slot, dest in probe.actual.items():
            if dest in (*INPUTS, FREE):
                w.memory.statics[slot] = dest
    w.entry = address(ROOT)
    return w


def certificates(w, body, k, design):
    """Populate the three map roles on one or both headers.
    Return the expected ordered frees from capacities and tree shapes.
    """
    place = x.HEAP_BASE + 0x50000 + k * 0x9000
    events = []
    tag = 1 << 63
    def words(at, *values):
        for j, value in enumerate(values):
            w.memory.write(at + j * 8, 8, value)
    def table(at, role, timeout=False):
        address = place + role * 0x1000
        layout = 0 if design < 0 else (design // 12 + role) % 6
        if layout < 2:
            # Ring with no live signatures, either unallocated or reserved.
            count = 3 if layout else 0
            words(at, count, address, 0, 0)
            if count:
                events.append(("free", address, count * (104 if timeout else 96)))
            return
        parent, edge, leaf = (0x370, 0x454, 1112) if timeout else (0, 0x3FC, 1024)
        def fill(p, up, index, count):
            words(p + parent, up)
            w.memory.write(p + edge, 2, index)
            w.memory.write(p + edge + 2, 2, count)
        if layout == 2:
            words(at, tag, 0, 0, 0)
        elif layout < 5:
            n = 0 if layout == 3 else 9
            words(at, tag, address, 0, n)
            fill(address, 0, 0, n)
            events.append(("free", address, leaf))
        else:
            words(at, tag, address, 1, 14)
            a, b = address + 0x500, address + 0xA00
            fill(address, 0, 0, 1)
            words(address + leaf, a, b)
            fill(a, address, 0, 6)
            fill(b, address, 1, 7)
            events.extend([("free", a, leaf), ("free", b, leaf), ("free", address, leaf + 96)])
    def parent(at, role, form):
        if form == 0:
            words(at, tag + 1)
            table(at + 8, role)
        else:
            table(at, role)
            table(at + 104, role + 1, True)
            if form == 1:
                words(at + 144, tag + 1)
            else:
                table(at + 144, role + 2)
    parent(body + 40, 0, 0 if design < 0 else design % 3)
    proof = 0 if design < 0 else (design // 3) % 4
    if proof:
        words(body + 392, 2, place + 0x7000, 0)
        events.append(("free", place + 0x7000, 64))
        parent(body + 416, 3, proof - 1)
        table(body + 768, 6)
    else:
        words(body + 392, tag)
    return events


def run(w, shape, capacity, first, n, shared, weak, design=-1):
    base = x.HEAP_BASE
    owner, rows, handle = base, base + 0x1000, base + 0x800
    w.memory.reset(0x50000 if design < 0 else 0x50000 + 0x9000 * 3)
    w.events = []
    def words(at, *values):
        for j, value in enumerate(values):
            w.memory.write(at + j * 8, 8, value)
    words(handle, owner)
    words(owner, 0, weak)
    wanted = []
    final = {owner + 8: weak - 1}
    # Consecutive values can share both Arcs. An extra external owner
    # keeps its payload and weak count alive.
    keys = [i if shared == 0 else i % 3 for i in range(n)]
    left = Counter(keys)
    def block(k):
        return base + 0x10000 + 0x2000 * k
    payloads = {}
    for k, count in left.items():
        a = block(k)
        b, item = a + 0x400, a + 0x800
        cap = k % 3
        outside = int(shared == 2 and k != 1)
        words(a, count + outside, weak, cap, a + 0x600, cap)
        payloads[k] = certificates(w, a, k, design)
        words(b, count + outside, weak, 2, item, 2)
        for j in range(2):
            data = a + 0x1000 + 0x100 * j
            words(item + j * 40 + 32, data)
            words(data, 1 + j, weak, 7, data + 0x40, 4)
            final[data] = j if not outside else 1 + j
            final[data + 8] = weak - int(not outside and not j)
        for ptr in (a, b):
            final[ptr] = outside
            final[ptr + 8] = weak - int(not outside)
    def expect_drop(k):
        left[k] -= 1
        if left[k] or (shared == 2 and k != 1):
            return
        a = block(k)
        cap = k % 3
        if cap:
            wanted.append(("free", a + 0x600, cap * 32))
        wanted.extend(payloads[k])
        if weak == 1:
            wanted.append(("free", a, 0x368))
        wanted.append(("free", a + 0x1040, 7))
        if weak == 1:
            wanted.append(("free", a + 0x1000, 40))
        wanted.append(("free", a + 0x800, 80))
        if weak == 1:
            wanted.append(("free", a + 0x400, 40))
    if shape == "ring":
        words(owner + 0x48, capacity, rows, first, n)
        for i, key in enumerate(keys):
            a = block(key)
            words(rows + 24 * ((first + i) % capacity), i, a, a + 0x400)
            expect_drop(key)
        if capacity:
            wanted.append(("free", rows, capacity * 24))
    else:
        # Branch elements are visited between children. The iterator
        # deallocates a leaf before yielding the next separator.
        top = rows if capacity else 0
        height = int(shape == "branch")
        words(owner + 0x48, 1 << 63, top, height, n)
        def fill(at, indices, parent=0, edge=0):
            words(at + 0xB0, parent)
            w.memory.write(at + 0x110, 2, edge)
            w.memory.write(at + 0x112, 2, len(indices))
            for j, index in enumerate(indices):
                a = block(keys[index])
                words(at + j * 16, a, a + 0x400)
                words(at + 0xB8 + 8 * j, index)
        if height:
            fill(rows, [first])
            words(rows + 0x118, rows + 0x200, rows + 0x400)
            fill(rows + 0x200, list(range(first)), rows, 0)
            fill(rows + 0x400, list(range(first + 1, n)), rows, 1)
        elif top:
            fill(rows, list(range(n)))
        for i, k in enumerate(keys):
            if height and i == first:
                wanted.append(("free", rows + 0x200, 0x118))
            expect_drop(k)
        if height:
            wanted.extend([("free", rows + 0x400, 0x118), ("free", rows, 0x178)])
        elif top:
            wanted.append(("free", rows, 0x118))
    if weak == 1:
        wanted.append(("free", owner, 128))
    w.run(w.entry, {x.RDI: handle})
    need(w.events == wanted, f"event order {shape, capacity, first, n, shared, weak}: {w.events[:6]} vs {wanted[:6]}")
    for ptr, value in final.items():
        need(w.memory.read(ptr, 8) == value, f"counter at {ptr:x}")
    return wanted


def check(p):
    target, linked = machine(p, False), machine(p, True)
    cases = [("ring", 0, 0, 0)]
    for cap in (1, 2, 3, 5, 8, 11):
        cases.extend(("ring", cap, start, n) for start in range(cap) for n in range(1, cap + 1))
    cases.extend(("ring", 8, first, 0) for first in (0, 5))
    cases.extend([("leaf", 0, 0, 0), ("leaf", 11, 0, 0)])
    cases.extend(("leaf", 11, 0, n) for n in range(1, 12))
    cases.extend(("branch", 11, a, a + b + 1) for a in (5, 8, 11) for b in (5, 8, 11))
    checksum = sha256()
    total = 0
    for case in cases:
        for shared in range(3):
            for weak in (1, 3):
                key = (*case, shared, weak)
                actual = run(target, *key)
                need(run(linked, *key) == actual, "different local release")
                checksum.update(json.dumps((key, actual), separators=(",", ":")).encode() + b"\n")
                total += 1
    for design in range(72):
        for shape in (("ring", 5, 4, 5), ("branch", 11, 5, 12)):
            for weak in (1, 3):
                key = (*shape, 1, weak, design)
                actual = run(target, *key)
                need(run(linked, *key) == actual, "different certificate release")
                checksum.update(json.dumps((key, actual), separators=(",", ":")).encode() + b"\n")
                total += 1
    for va in INPUTS:
        need(va in target.seen and p.nodes[va] in linked.seen, f"missing release path {va:x}")
    need((total, len(target.seen), len(linked.seen)) == (1782, 922, 920), "release coverage")
    need(checksum.hexdigest() == "912ed0bddd482f0ffdda923bc1ea6dec07d5d93b8e6c2d90b110c4d8bd23a9b1",
         "release events")
    print("release", total, "cases", len(target.seen), len(linked.seen), checksum.hexdigest())
    return checksum.hexdigest()


def mutations(p):
    # Only in the interpreter's view of the locally compiled graph.
    # A decoding failure is not a successful control.
    cases = [
        (ROOT, 0xF7, 0x80, 0x81, ("ring", 0, 0, 0, 0, 1)),
        (ROOT, 0xDC, 3, 4, ("ring", 3, 2, 2, 0, 1)),
        (ROOT, 0xF3, 8, 0, ("ring", 0, 0, 0, 0, 3)),
        (SLICE, 0x41, 0x75, 0x74, ("ring", 3, 2, 2, 0, 1)),
        (HEAD, 0x43, 0x68, 0x70, ("branch", 11, 6, 15, 0, 1)),
        (TAIL, 0x75, 0x28, 0x30, ("leaf", 11, 0, 9, 1, 1)),
        (BYTES, 0x27, 0x28, 0x30, ("ring", 5, 3, 5, 2, 1)),
    ]
    for va, offset, old, new, key in cases:
        at = p.nodes[va] + offset
        need(p.elf.read(at, 1) == bytes([old]), f"mutation location {va:x}+{offset:x}")
        try:
            run(machine(p, True, {at: new}), *key)
        except ValueError as e:
            need(str(e).startswith(("counter at ", "event order ")), f"unexpected control failure {e}")
        else:
            raise ValueError(f"release control survived {va:x}+{offset:x}")
    print(len(cases), "release controls rejected by counters or release order")
