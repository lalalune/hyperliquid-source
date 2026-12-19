#!/usr/bin/env python3
"""RE-011 #3917: Bridge2 `dvp` MessagePack bytes, interpreted from the node #115 writer 0x413b940.

The Bridge2 state serializer 0x44d2370 writes the key `dvp` (0x7d0a0a) and then calls 0x413b940 with
state +0x60 (call at 0x44d259c). 0x413b940 is the rmp-serde sequence writer for a VecDeque of
80-byte records; every record goes through 0x41abee0 (a two-element tuple: Time at record +0, the
Ethereum event id at record +0x10). This script runs 0x413b940 from the pinned ELF bytes with
tools/x86_115.py; the binary is read as data and never executed. Every function it reaches runs
from #115 bytes (the tuple and Time writers, chrono's date and time Debug, core::fmt, the event id
writer 0x44d3300 with its hex writer, rmp's header, integer and string writers, RawVec growth);
only the allocator entry points (malloc, realloc, sdallocx) and libc memcpy/memmove/memset are
served by Python. The run must free every block it allocated with its exact size.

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
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402

ORACLE = HERE / 'oracle.tsv'
SEQ, ELEMENT, STATE_SERIALIZER, CALL_SITE = 0x413B940, 0x41ABEE0, 0x44D2370, 0x44D259C
OK = 0x8000000000000004
ALLOCATOR = {  # slot -> (RELATIVE target, role)
    0x64DF480: (0x6355830, 'malloc'),
    0x64DF588: (0x635A7A0, 'realloc'),
    0x64DF4A0: (0x635DE30, 'sdallocx'),
    0x64DF590: (0x63577F0, 'mallocx'),
    0x64DF580: (0x635A790, 'rallocx'),
    0x64DF498: (0x141E264, 'alloc_error'),
}
SERVED = ('malloc', 'realloc', 'sdallocx')
H = X.HEAP_BASE
OUT, SER, VEC, DEQUE, ARENA = H + 0x100, H + 0x200, H + 0x300, H + 0x400, H + 0x10000
STEP_LIMIT = 20_000_000
EVENTS = ['Deposit', 'InvalidatedWithdrawal', 'RequestedWithdrawal', 'FinalizedWithdrawal',
          'FinalizedValidatorSetUpdate', 'RequestedValidatorSetUpdateEvent']


class Fail(Exception):
    pass


def need(cond, why):
    if not cond:
        raise Fail(why)


class Heap:
    """Bump allocator that never reuses memory; a free must name a live block and its size."""

    def __init__(self):
        self.calls = collections.Counter()
        self.next, self.live = ARENA, {}

    def take(self, size):
        need(0 < size <= 0x200000, 'allocation of %#x bytes' % size)
        at = self.next
        self.next += -(-size // 16) * 16 + 16
        need(self.next <= H + X.HEAP_SIZE, 'arena exhausted')
        self.live[at] = size
        return at

    def malloc(self, m):
        self.calls['malloc'] += 1
        m.regs[X.RAX] = self.take(m.regs[X.RDI])

    def realloc(self, m):
        self.calls['realloc'] += 1
        old, size = m.regs[X.RDI], m.regs[X.RSI]
        need(old in self.live, 'realloc of %#x, not live' % old)
        at = self.take(size)
        m.memory.copy(at, old, min(size, self.live.pop(old)))
        m.regs[X.RAX] = at

    def sdallocx(self, m):
        self.calls['sdallocx'] += 1
        at, size, flags = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX] & 0xFFFFFFFF
        need(self.live.get(at) == size and flags == 0,
             'sdallocx(%#x, %#x, %#x), live %r' % (at, size, flags, self.live.get(at)))
        del self.live[at]


def refuse(role):
    def hook(m):
        raise Fail('unexpected %s call' % role)
    return hook


def memcpy(m):
    m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
    m.regs[X.RAX] = m.regs[X.RDI]


def memset(m):
    m.memory.put_bytes(m.regs[X.RDI], bytes([m.regs[X.RSI] & 0xFF]) * m.regs[X.RDX])
    m.regs[X.RAX] = m.regs[X.RDI]


def machine(img, patches=None):
    m = X.Machine(img, patches)
    m.step_limit = STEP_LIMIT
    relative = img.relative()
    m.memory.statics.update(relative)
    heap = Heap()
    replaced = set()
    for slot, (target, role) in ALLOCATOR.items():
        need(relative.get(slot) == target, 'allocator slot %#x' % slot)
        m.slots[target] = m.calls[target] = getattr(heap, role) if role in SERVED else refuse(role)
        replaced.add(target)
    dynsym, dynstr = img.named['.dynsym'], img.named['.dynstr']
    hooks = {b'memcpy': memcpy, b'memmove': memcpy, b'memset': memset}
    found = set()
    for slot, kind, _, sym in img.relocations():
        if kind in (6, 7) and sym:
            at = struct.unpack_from('<I', img.blob, dynsym['offset'] + 24 * sym)[0] + dynstr['offset']
            name = img.blob[at:img.blob.index(b'\0', at)]
            if name in hooks:
                fake = 0xFEED0000 + 8 * len(found)
                m.memory.statics[slot] = fake
                m.slots[fake] = hooks[name]
                found.add(name)
    need(found == set(hooks), 'libc slots %s' % sorted(found))
    m.real = frozenset(img.starts) - replaced
    return m, heap


# ------------------------------------------------------------------ chrono 0.4.38 packed dates

def year_start(y):
    return 365 * y + (y + 3) // 4 - (y + 99) // 100 + (y + 399) // 400


def leap(y):
    return y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)


def pack_date(year, month, day):
    """NaiveDate storage word: year << 13 | ordinal << 4 | YearFlags (common-year bit 8)."""
    low = year % 400
    flags = (0 if leap(year) else 8) | ((year_start(low) + 3) % 7 + 1)
    lengths = [31, 29 if leap(year) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    need(1 <= month <= 12 and 1 <= day <= lengths[month - 1], 'date')
    ordinal = sum(lengths[:month - 1]) + day
    return ((year << 13) | (ordinal << 4) | flags) & 0xFFFFFFFF


# ------------------------------------------------------------------ vectors

def record_bytes(rec):
    (y, mo, d, secs, frac), (b, t, e, i, h) = rec
    head = struct.pack('<IIIi', pack_date(y, mo, d), secs, frac, 0x5A5A5A5A)
    event = struct.pack('<QQQ', b, t, i) + h + bytes([e]) + b'\xa5' * 7
    need(len(event) == 64, 'event size')
    return head + event


def rec(n, year=2024, month=3, day=14, secs=0, frac=0, e=0, b=None, t=None, i=None, h=None):
    b = 0x1234 + n if b is None else b
    t = 0x60000000 + n if t is None else t
    i = n % 200 if i is None else i
    h = bytes((n * 37 + k * 11) & 0xFF for k in range(32)) if h is None else h
    return ((year, month, day, secs, frac), (b, t, e, i, h))


def vectors():
    """(name, cap, head, records in logical order, struct_map, bytes_mode)."""
    rows = []
    times = [  # year, month, day, seconds of day, frac
        (1970, 1, 1, 0, 0), (2024, 2, 29, 86399, 999_999_999), (2023, 12, 31, 86399, 1_000_000_000), (2016, 12, 31, 59, 1_000_000_000),
        (2025, 6, 30, 86399, 1_500_000_000), (0, 1, 1, 0, 5_000_000), (9999, 12, 31, 45296, 120_000),
        (10000, 1, 1, 1, 7), (-1, 12, 31, 59, 1_000), (-262000, 5, 17, 60, 999_000_000),
        (262000, 11, 9, 43200, 123_456_789), (1900, 3, 1, 7, 10_000_000), (2000, 2, 29, 82800, 1),
    ]
    uints = [0, 1, 0x7F, 0x80, 0xFF, 0x100, 0xFFFF, 0x10000, 0xFFFFFFFF, 0x100000000,
             0xFFFFFFFFFFFFFFFF]
    single = []
    for n, (y, mo, d, s, f) in enumerate(times):
        single.append(rec(n, y, mo, d, s, f, e=n % 6))
    for n, u in enumerate(uints):
        single.append(rec(100 + n, e=(n + 2) % 6, b=u, t=uints[-1 - n], i=uints[(n + 5) % len(uints)],
                          h=bytes([u & 0xFF]) * 32))
    single.append(rec(200, e=5, h=bytes(32)))
    single.append(rec(201, e=4, h=b'\xff' * 32))
    for mode in (0, 1, 2):
        for named in (0, 1):
            rows.append(('empty', 0, 0, [], named, mode))
            rows.append(('empty-dangling-head', 4, 3, [], named, mode))
    for named in (0, 1):
        for k, r in enumerate(single):
            rows.append(('single-%d' % k, 1, 0, [r], named, 0))
    # wrapped and unwrapped deques, logical order differs from physical order
    seq = [rec(300 + k, 2024, 1 + k % 12, 1 + k, 600 * k, (k * 1_000_000) % 1_000_000_000, e=k % 6)
           for k in range(20)]
    shapes = [(4, 0, 4), (4, 1, 3), (4, 3, 4), (5, 4, 2), (8, 6, 5), (8, 7, 8), (8, 2, 6),
              (16, 9, 15), (16, 15, 16), (20, 0, 16), (24, 13, 17), (24, 20, 20), (32, 31, 20)]
    for cap, head, n in shapes:
        for mode in (0, 1, 2):
            for named in (0, 1):
                rows.append(('ring-c%d-h%d-n%d' % (cap, head, n), cap, head, seq[:n], named, mode))
    return rows


def physical(cap, head, records):
    """Place logical records at (head + k) % cap; other slots get filler that must never be read."""
    slots = [b'\xcc' * 80] * cap
    for k, r in enumerate(records):
        slots[(head + k) % cap] = record_bytes(r)
    return b''.join(slots)


def run(img, cap, head, records, named, mode, patches=None):
    m, heap = machine(img, patches)
    mem = m.memory
    mem.reset()
    buf = heap.take(16)  # writer starts with a small buffer so RawVec growth runs on #115 code
    mem.put_bytes(VEC, struct.pack('<3Q', 16, buf, 0))
    # rmp-serde Serializer: writer, depth u16 at +8, is_human_readable +0xa, struct map +0xb, bytes mode +0xc
    mem.put_bytes(SER, struct.pack('<QHBBB', VEC, 1024, 0, named, mode) + b'\x00' * 3)
    data = 1 if cap == 0 else heap.take(80 * cap)
    if cap:
        mem.put_bytes(data, physical(cap, head, records))
    mem.put_bytes(DEQUE, struct.pack('<4Q', cap, data, head, len(records)))
    keep = set(heap.live) - {buf}
    m.run(SEQ, {X.RDI: OUT, X.RSI: SER, X.RDX: DEQUE})
    word = mem.read(OUT, 8)
    need(word == OK, 'result word %#x' % word)
    cap_out, ptr, length = struct.unpack('<3Q', mem.bytes_at(VEC, 24))
    out = mem.bytes_at(ptr, length)
    left = set(heap.live) - keep
    need(left == {ptr} and heap.live[ptr] == cap_out, 'leaked or missing blocks: %s' % sorted(map(hex, left)))
    need(set(heap.live) >= keep, 'input block freed')
    return out, m.steps, heap.calls, m.seen


def time_cell(t):
    return '%d/%d/%d/%d/%d' % t


def event_cell(e):
    b, t, kind, i, h = e
    return '%d/%d/%d/%d/%s' % (b, t, kind, i, h.hex())


def table(img):
    lines = ['# name\tcap\thead\tstruct_map\tbytes_mode\trecords (logical order; year/month/day/secs/frac'
             ' packed=hex | b/t/e/i/h)\tsteps\tmsgpack']
    for name, cap, head, records, named, mode in vectors():
        out, steps, _, _ = run(img, cap, head, records, named, mode)
        cells = ['%s=%08x|%s' % (time_cell(r[0]), pack_date(*r[0][:3]), event_cell(r[1])) for r in records]
        lines.append('\t'.join([name, str(cap), str(head), str(named), str(mode), ','.join(cells) or '-',
                                str(steps), out.hex()]))
    return '\n'.join(lines) + '\n'


# Byte patches of #115 code (address, original byte, patched byte, what it breaks). Each one must
# change the bytes of, or stop, at least one row; this shows the oracle depends on those instructions.
CONTROLS = [
    (0x413BAA6, 0x50, 0x48, 'first-slice record stride 0x50 -> 0x48'),
    (0x413BB00, 0x50, 0x48, 'wrapped-slice record stride 0x50 -> 0x48'),
    (0x413B96F, 0x43, 0x42, 'head normalisation cmovae -> cmovb'),
    (0x41AC060, 0x10, 0x18, 'event id at record +0x10 -> +0x18'),
    (0x41B0AF2, 0x54, 0x20, "date/time separator 'T' -> ' '"),
]


def caller_join(img):
    """0x44d2370 writes the key `dvp` (3 bytes at 0x7d0a0a) and then calls 0x413b940 with state +0x60."""
    def raw(va, n):
        off = img.offset(va)
        return bytes(img.blob[off:off + n])
    need(raw(0x44D2574, 3) == bytes.fromhex('488d35') and
         0x44D257B + struct.unpack('<i', raw(0x44D2577, 4))[0] == 0x7D0A0A, 'key literal operand')
    need(raw(0x7D0A0A, 3) == b'dvp' and raw(0x44D257B, 5) == bytes.fromhex('ba03000000'), 'key literal')
    need(raw(0x44D2592, 4) == bytes.fromhex('498d5660'), 'state +0x60 operand')
    need(raw(CALL_SITE, 1) == b'\xe8' and CALL_SITE + 5 + struct.unpack('<i', raw(CALL_SITE + 1, 4))[0] == SEQ,
         'call 0x413b940')
    for start in (SEQ, ELEMENT, STATE_SERIALIZER):
        img.exact_fde(start)


def functions(img):
    """FDE extents entered by the interpretation of every oracle row, with instructions reached."""
    reached = collections.defaultdict(set)
    for name, cap, head, records, named, mode in vectors():
        seen = run(img, cap, head, records, named, mode)[3]
        for pc in seen:
            reached[img.fde(pc)].add(pc)
    lines = ['# fde_start\tfde_end\tinstructions_reached']
    for (start, end), pcs in sorted(reached.items()):
        lines.append('%#x\t%#x\t%d' % (start, end, len(pcs)))
    return '\n'.join(lines) + '\n'


def controls(img):
    rows = [v for v in vectors() if v[3]]
    baseline = {}
    for v in rows:
        baseline[v[:2] + v[4:]] = run(img, *v[1:])[0]
    lines = []
    for addr, before, after, what in CONTROLS:
        m, _ = machine(img)
        need(m.read_code(addr, 1)[0] == before, 'control byte at %#x' % addr)
        changed = failed = 0
        for v in rows:
            try:
                out = run(img, *v[1:], patches={addr: after})[0]
            except (Fail, X.Halt, X.EvidenceError):
                failed += 1
                continue
            changed += out != baseline[v[:2] + v[4:]]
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
