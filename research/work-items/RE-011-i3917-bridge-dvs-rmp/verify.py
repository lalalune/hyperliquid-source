#!/usr/bin/env python3
"""RE-011 #3917: Bridge2 `dvs` MessagePack bytes, interpreted from the node #115 writer 0x3c6f090.

The Bridge2 state serializer 0x44d2370 writes the key `dvs` (0x7d0a0d) and calls 0x3c6f090 with
state +0x180 (call at 0x44d2620). 0x3c6f090 reads a two-form map: word 0 equal to
0x8000000000000000 selects a B-tree (root +8, height +0x10, length +0x18), any other value a deque
of 56-byte rows (capacity +0, pointer +8, head +0x10, length +0x18). It builds one iterator over
either form and hands it to the sequence writer 0x4193a90. This script runs 0x3c6f090 from the
pinned ELF bytes with tools/x86_115.py (the binary is read as data, never executed). As in
RE-011-i3917-bridge-dvp-rmp, only the allocator entry points and libc memcpy/memmove/memset are
served by Python, and every block the run allocates must be freed with its exact size.

    python3 verify.py --write      # regenerate oracle.tsv, functions.tsv, controls.tsv
    python3 verify.py              # recompute all three and compare with the committed files
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-011-i3917-bridge-dvp-rmp'))
import verify as D  # noqa: E402  (machine, allocator and chrono date packing of the dvp packet)

X, Fail, need, pack_date = D.X, D.Fail, D.need, D.pack_date
ORACLE = HERE / 'oracle.tsv'
WRITER, SEQ, STATE_SERIALIZER, CALL_SITE = 0x3C6F090, 0x4193A90, 0x44D2370, 0x44D2620
OK = 0x8000000000000004
TREE_TAG = 0x8000000000000000
H = X.HEAP_BASE
OUT, SER, VEC, MAP = H + 0x100, H + 0x200, H + 0x300, H + 0x400
ROW = 56                      # deque row: key [u8; 20] at +0, value at +24
# B-tree node of [u8; 20] -> 32-byte value, as the #115 iterator reads it (values +0, parent +0x160,
# keys +0x168, parent index +0x244, length +0x246, leaf size 0x248, edges of an internal node +0x248)
VALS, PARENT, KEYS, PIDX, NLEN, LEAF, EDGES = 0x0, 0x160, 0x168, 0x244, 0x246, 0x248, 0x248


def value_bytes(value):
    """Value (32 bytes): nv u64 +0, ne u64 +8, ms at +16 (packed date, secs, frac; date 0 = none)."""
    nv, ne, ms = value
    if ms is None:
        time = struct.pack('<III', 0, 0x11111111, 0x22222222)
    else:
        y, mo, d, secs, frac = ms
        time = struct.pack('<III', pack_date(y, mo, d), secs, frac)
    return struct.pack('<QQ', nv, ne) + time + b'\x5a' * 4


def row_bytes(key, value):
    return key + b'\xa5' * 4 + value_bytes(value)


def key_of(n):
    return bytes(((n * 29 + k * 7) ^ (n >> 3)) & 0xFF for k in range(20))


TIMES = [(2024, 3, 14, 3600, 0), (1970, 1, 1, 0, 0), (2016, 12, 31, 86399, 1_000_000_000),
         (10000, 1, 1, 1, 7), (-1, 12, 31, 59, 1_000), (2000, 2, 29, 82800, 120_000_000)]
UINTS = [1, 0x7F, 0x80, 0xFF, 0x100, 0xFFFF, 0x10000, 0xFFFFFFFF, 0x100000000, 0xFFFFFFFFFFFFFFFF]


def value_of(n):
    """Cycle through every omission combination (ms none/some, nv zero/nonzero, ne zero/nonzero)."""
    combo = n % 8
    ms = TIMES[n % len(TIMES)] if combo & 1 else None
    nv = UINTS[n % len(UINTS)] if combo & 2 else 0
    ne = UINTS[(n * 3 + 1) % len(UINTS)] if combo & 4 else 0
    return nv, ne, ms


def vectors():
    """(name, form, shape, rows in iteration order, struct_map)."""
    rows = []
    for named in (0, 1):
        rows.append(('flat-empty', 'flat', (0, 0), [], named))
        rows.append(('flat-empty-dangling-head', 'flat', (4, 3), [], named))
        rows.append(('tree-empty', 'tree', 0, [], named))
        for n in range(24):  # one row per value kind, both forms
            entry = [(key_of(n), value_of(n))]
            rows.append(('flat-single-%d' % n, 'flat', (1, 0), entry, named))
            rows.append(('tree-single-%d' % n, 'tree', 0, entry, named))
        for cap, head, count in [(4, 0, 4), (4, 3, 4), (5, 4, 2), (8, 6, 5), (16, 9, 15), (20, 13, 18),
                                 (32, 31, 20)]:
            entries = sorted((key_of(100 + k), value_of(100 + k)) for k in range(count))
            rows.append(('flat-c%d-h%d-n%d' % (cap, head, count), 'flat', (cap, head), entries, named))
        for count in (2, 11, 12, 13, 17, 23, 30, 40):
            entries = sorted((key_of(200 + k), value_of(200 + k)) for k in range(count))
            rows.append(('tree-n%d' % count, 'tree', 0, entries, named))
    return rows


def build_tree(m, heap, entries):
    """Height 0 for up to 11 rows, else one internal root over leaves of at least five rows."""
    mem = m.memory

    def node(items, internal):
        size = LEAF + (12 * 8 if internal else 0)
        at = heap.take(size)
        mem.put_bytes(at, b'\xa5' * size)
        mem.write(at + PARENT, 8, 0)
        for i, (key, value) in enumerate(items):
            mem.put_bytes(at + KEYS + 20 * i, key)
            mem.put_bytes(at + VALS + 32 * i, value_bytes(value))
        mem.write(at + NLEN, 2, len(items))
        return at

    n = len(entries)
    if n == 0:
        return 0, 0
    if n <= 11:
        return node(entries, False), 0
    leaves = -(-(n + 1) // 12)
    per = (n - (leaves - 1)) // leaves
    need(per >= 5, 'leaf occupancy')
    groups, seps, i = [], [], 0
    for k in range(leaves):
        take = per + (1 if k < (n - (leaves - 1)) % leaves else 0)
        groups.append(entries[i:i + take])
        i += take
        if k < leaves - 1:
            seps.append(entries[i])
            i += 1
    need(i == n, 'split')
    root = node(seps, True)
    for k, group in enumerate(groups):
        leaf = node(group, False)
        mem.write(leaf + PARENT, 8, root)
        mem.write(leaf + PIDX, 2, k)
        mem.write(root + EDGES + 8 * k, 8, leaf)
    return root, 1


def run(img, form, shape, entries, named, patches=None):
    m, heap = D.machine(img, patches)
    mem = m.memory
    mem.reset()
    buf = heap.take(16)
    mem.put_bytes(VEC, struct.pack('<3Q', 16, buf, 0))
    mem.put_bytes(SER, struct.pack('<QHBBB', VEC, 1024, 0, named, 0) + b'\x00' * 3)
    if form == 'flat':
        cap, head = shape
        data = 1 if cap == 0 else heap.take(ROW * cap)
        if cap:
            slots = [b'\xcc' * ROW] * cap
            for k, (key, value) in enumerate(entries):
                slots[(head + k) % cap] = row_bytes(key, value)
            mem.put_bytes(data, b''.join(slots))
        mem.put_bytes(MAP, struct.pack('<4Q', cap, data, head, len(entries)))
    else:
        root, height = build_tree(m, heap, entries)
        mem.put_bytes(MAP, struct.pack('<4Q', TREE_TAG, root, height, len(entries)))
    keep = set(heap.live) - {buf}
    m.run(WRITER, {X.RDI: OUT, X.RSI: MAP, X.RDX: SER})
    word = mem.read(OUT, 8)
    need(word == OK, 'result word %#x' % word)
    cap_out, ptr, length = struct.unpack('<3Q', mem.bytes_at(VEC, 24))
    out = mem.bytes_at(ptr, length)
    left = set(heap.live) - keep
    need(left == {ptr} and heap.live[ptr] == cap_out, 'leaked or missing blocks: %s' % sorted(map(hex, left)))
    need(set(heap.live) >= keep, 'input block freed')
    return out, m.steps, m.seen


def cell(entry):
    key, (nv, ne, ms) = entry
    if ms is None:
        time = '-'
    else:
        time = '%d/%d/%d/%d/%d=%08x' % (ms + (pack_date(*ms[:3]),))
    return '%s|%d|%d|%s' % (key.hex(), nv, ne, time)


def table(img):
    lines = ['# name\tform\tshape\tstruct_map\trows (iteration order; key|nv|ne|ms year/month/day/secs/frac=packed'
             ' or -)\tsteps\tmsgpack']
    for name, form, shape, entries, named in vectors():
        out, steps, _ = run(img, form, shape, entries, named)
        shape_cell = '%d/%d' % shape if form == 'flat' else 'tree'
        lines.append('\t'.join([name, form, shape_cell, str(named), ','.join(map(cell, entries)) or '-',
                                str(steps), out.hex()]))
    return '\n'.join(lines) + '\n'


def caller_join(img):
    """0x44d2370 writes the key `dvs` (3 bytes at 0x7d0a0d) and then calls 0x3c6f090 with state +0x180."""
    def raw(va, n):
        off = img.offset(va)
        return bytes(img.blob[off:off + n])
    need(raw(0x44D25F5, 3) == bytes.fromhex('488d35') and
         0x44D25FC + struct.unpack('<i', raw(0x44D25F8, 4))[0] == 0x7D0A0D, 'key literal operand')
    need(raw(0x7D0A0D, 3) == b'dvs' and raw(0x44D25FC, 5) == bytes.fromhex('ba03000000'), 'key literal')
    need(raw(0x44D2613, 7) == bytes.fromhex('498db680010000'), 'state +0x180 operand')
    need(raw(CALL_SITE, 1) == b'\xe8' and CALL_SITE + 5 + struct.unpack('<i', raw(CALL_SITE + 1, 4))[0] == WRITER,
         'call 0x3c6f090')
    need(raw(0x3C6F15D, 1) == b'\xe8' and 0x3C6F162 + struct.unpack('<i', raw(0x3C6F15E, 4))[0] == SEQ,
         'tail call 0x4193a90')
    # value writer 0x44d5af0 (reached for every value): keys ms, nv, ne at 0x7d30cb/cd/cf, in that order
    for at, literal in ((0x44D5B8B, 0x7D30CB), (0x44D5BE6, 0x7D30CD), (0x44D5C24, 0x7D30CF)):
        need(raw(at, 3) == bytes.fromhex('488d35') and at + 7 + struct.unpack('<i', raw(at + 3, 4))[0] == literal,
             'value key operand %#x' % at)
    need(raw(0x7D30CB, 6) == b'msnvne', 'value key literals')
    for start in (WRITER, SEQ, STATE_SERIALIZER, 0x44D5AF0):
        img.exact_fde(start)


def functions(img):
    reached = collections.defaultdict(set)
    for name, form, shape, entries, named in vectors():
        for pc in run(img, form, shape, entries, named)[2]:
            reached[img.fde(pc)].add(pc)
    lines = ['# fde_start\tfde_end\tinstructions_reached']
    for (start, end), pcs in sorted(reached.items()):
        lines.append('%#x\t%#x\t%d' % (start, end, len(pcs)))
    return '\n'.join(lines) + '\n'


# Byte patches of #115 code (address, original byte, patched byte, what it breaks).
CONTROLS = [
    (0x3C6F106, 0x38, 0x30, 'row stride 0x38 -> 0x30 (first slice start)'),
    (0x3C6F0DC, 0x43, 0x42, 'head normalisation cmovae -> cmovb'),
    (0x3C6F0A1, 0x71, 0x70, 'form test jno -> jo (deque read as tree and back)'),
]


def controls(img):
    rows = [v for v in vectors() if v[3]]
    baseline = {v[:2] + (v[4],): run(img, *v[1:])[0] for v in rows}
    lines = []
    for addr, before, after, what in CONTROLS:
        m, _ = D.machine(img)
        need(m.read_code(addr, 1)[0] == before, 'control byte at %#x' % addr)
        changed = failed = 0
        for v in rows:
            try:
                out = run(img, *v[1:], patches={addr: after})[0]
            except (Fail, X.Halt, X.EvidenceError):
                failed += 1
                continue
            changed += out != baseline[v[:2] + (v[4],)]
        need(changed + failed > 0, 'control %s left every row unchanged' % what)
        lines.append('%#x\t%02x->%02x\t%s\tchanged=%d\tstopped=%d\tof=%d' % (addr, before, after, what, changed,
                                                                         failed, len(rows)))
    return '\n'.join(lines) + '\n'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args()
    img = X.load_image()
    caller_join(img)
    outputs = {ORACLE: table(img), HERE / 'functions.tsv': functions(img), HERE / 'controls.tsv': controls(img)}
    for path, text in outputs.items():
        if a.write:
            path.write_text(text)
        else:
            need(path.read_text() == text, '%s differs from the interpretation' % path.name)
        print(path.name, 'rows', text.count('\n') - 1, 'sha256', hashlib.sha256(text.encode()).hexdigest())
    print('controls:')
    print(outputs[HERE / 'controls.tsv'], end='')
    print('ok' if not a.write else 'written')


if __name__ == '__main__':
    main()
