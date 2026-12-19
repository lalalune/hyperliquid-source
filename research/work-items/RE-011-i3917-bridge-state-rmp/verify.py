#!/usr/bin/env python3
"""RE-011 #3917: whole Bridge2 state MessagePack bytes, interpreted from the node #115 serializer 0x44d2370.

0x44d2370(rdi=result, rsi=state, rdx=serializer) writes the 15 Bridge2 members. This script runs it
from the pinned ELF bytes with tools/x86_115.py (the binary is read as data, never executed) on
states that vary every member the Rust crate models (dvp, dvpd, dvs, lfd, bal,
last_pruned_deposit_block_number, oaw, r, the four tracker names and the deposit tracker's two hsc
f64 values), while the tracker vote maps (`i`) and the two finished maps are empty, in both empty
forms (deque and B-tree). As in RE-011-i3917-bridge-dvp-rmp, only the allocator entry points and
libc memcpy/memmove/memset are served by Python; the run must free every block it allocates.

    python3 verify.py --write      # regenerate oracle.tsv, functions.tsv, controls.tsv
    python3 verify.py              # recompute all three and compare with the committed files
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-011-i3917-bridge-dvp-rmp'))
import verify as D  # noqa: E402  (machine, allocator, chrono date packing, dvp records)

_spec = importlib.util.spec_from_file_location('dvs_verify', HERE.parent / 'RE-011-i3917-bridge-dvs-rmp' / 'verify.py')
S = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(S)  # dvs rows and B-tree layout

X, Fail, need, pack_date = D.X, D.Fail, D.need, D.pack_date
ORACLE = HERE / 'oracle.tsv'
SERIALIZER = 0x44D2370
OK = 0x8000000000000004
TREE_TAG = 0x8000000000000000
H = X.HEAP_BASE
OUT, SER, VEC, STATE = H + 0x100, H + 0x200, H + 0x300, H + 0x800
SIZE = 0x1E8
TRACKERS = (0x18, 0x80, 0xB8, 0xF0, 0x128)   # name String at +0, vote map `i` at +0x18
EMPTY_MAPS = (0x30, 0x98, 0xD0, 0x108, 0x140, 0x160, 0x1A0)  # tracker `i` maps and the finished maps
DVP, DVS, DVPD, BAL, LPDBN, LFD, OAW, HSC = 0x60, 0x180, 0x1C0, 0x1C8, 0x1D0, 0x1D8, 0x1E4, 0x50

UINTS = [0, 1, 0x7F, 0x80, 0xFF, 0x100, 0xFFFF, 0x10000, 0xFFFFFFFF, 0x100000000, 0xFFFFFFFFFFFFFFFF]
F64 = [0x0, 0x8000000000000000, 0x3FF8000000000000, 0x3FB999999999999A, 0x7FF0000000000000,
       0xFFF0000000000000, 0x7FF8000000000000, 0x7FF0000000000001, 0xFFF8DEADBEEF0001, 0x1,
       0x7FEFFFFFFFFFFFFF, 0x3FE5555555555555, 0xBFF0000000000000]
TIMES = [(1970, 1, 1, 0, 0), (2024, 2, 29, 86399, 999_999_999), (2016, 12, 31, 86399, 1_000_000_000),
         (10000, 1, 1, 1, 7), (-1, 12, 31, 59, 1_000), (2025, 6, 30, 43200, 120_000_000)]
NAMES = ['', 'a', 'eth_id_to_deposit_votes', 'x' * 31, 'y' * 32, 'z' * 255, 'w' * 256, 'hélène']


def base():
    return dict(r=None, names=[''] * 5, hsc=(0, 0), dvpd=0, bal=0, lpdbn=0, lfd=None, oaw=0, dvp=[],
                dvs=('flat', []), empty='flat')


def vectors():
    rows = []
    for named in (0, 1):
        def add(name, **kw):
            v = base()
            v.update(kw)
            rows.append((name, named, v))
        add('empty-flat')
        add('empty-tree', empty='tree', dvs=('tree', []))
        for k, bits in enumerate(F64):
            add('dvpd-%d' % k, dvpd=bits)
        for k, bits in enumerate(F64[:7]):
            add('hsc-%d' % k, hsc=(bits, F64[-1 - k]))
        for k, u in enumerate(UINTS):
            add('bal-%d' % k, bal=u, lpdbn=UINTS[-1 - k])
        add('oaw-true', oaw=1)
        add('r-c-zero', r=(0, 0))
        for k, u in enumerate(UINTS[1:]):
            add('r-c-%d' % k, r=(u, UINTS[(k * 3 + 2) % len(UINTS)]))
        for k, t in enumerate(TIMES):
            add('lfd-%d' % k, lfd=t)
        for k, nm in enumerate(NAMES):
            names = [NAMES[(k + j) % len(NAMES)] for j in range(5)]
            add('names-%d' % k, names=names, empty='tree' if k % 2 else 'flat')
        for n in (1, 2, 5):
            add('dvp-%d' % n, dvp=[D.rec(400 + j, *TIMES[j % len(TIMES)], e=j % 6) for j in range(n)])
        for n in (1, 3, 12):
            entries = sorted((S.key_of(500 + j), S.value_of(500 + j)) for j in range(n))
            add('dvs-flat-%d' % n, dvs=('flat', entries))
            add('dvs-tree-%d' % n, dvs=('tree', entries), empty='tree')
        add('full', r=(7, 0x1234567890), names=NAMES[1:6], hsc=(F64[2], F64[11]), dvpd=F64[3], bal=UINTS[9],
            lpdbn=UINTS[6], lfd=TIMES[1], oaw=1, dvp=[D.rec(600 + j, *TIMES[j], e=j) for j in range(3)],
            dvs=('tree', sorted((S.key_of(700 + j), S.value_of(700 + j)) for j in range(13))))
    return rows


def put_map(m, heap, at, form, entries):
    mem = m.memory
    if form == 'tree':
        root, height = S.build_tree(m, heap, entries)
        mem.put_bytes(at, struct.pack('<4Q', TREE_TAG, root, height, len(entries)))
    else:
        data = heap.take(S.ROW * len(entries)) if entries else 8
        if entries:
            mem.put_bytes(data, b''.join(S.row_bytes(k, v) for k, v in entries))
        mem.put_bytes(at, struct.pack('<4Q', len(entries), data, 0, len(entries)))


def time_words(t):
    if t is None:
        return struct.pack('<III', 0, 0x11111111, 0x22222222)
    y, mo, d, secs, frac = t
    return struct.pack('<III', pack_date(y, mo, d), secs, frac)


def run(img, v, named, patches=None):
    m, heap = D.machine(img, patches)
    mem = m.memory
    mem.reset()
    buf = heap.take(16)
    mem.put_bytes(VEC, struct.pack('<3Q', 16, buf, 0))
    mem.put_bytes(SER, struct.pack('<QHBBB', VEC, 1024, 0, named, 0) + b'\x00' * 3)
    mem.put_bytes(STATE, b'\xee' * SIZE)
    if v['r'] is None:
        mem.put_bytes(STATE, struct.pack('<IIQQ', 0, 0x33333333, 0x4444444444444444, 0x5555555555555555))
    else:
        mem.put_bytes(STATE, struct.pack('<IIQQ', 1, 0x33333333, *v['r']))
    for at, name in zip(TRACKERS, v['names']):
        raw = name.encode()
        ptr = heap.take(len(raw)) if raw else 1
        if raw:
            mem.put_bytes(ptr, raw)
        mem.put_bytes(STATE + at, struct.pack('<3Q', len(raw), ptr, len(raw)))
    for at in EMPTY_MAPS:
        if v['empty'] == 'tree':
            mem.put_bytes(STATE + at, struct.pack('<4Q', TREE_TAG, 0, 0, 0))
        else:
            mem.put_bytes(STATE + at, struct.pack('<4Q', 0, 8, 0, 0))
    mem.put_bytes(STATE + HSC, struct.pack('<QQ', *v['hsc']))
    recs = v['dvp']
    data = heap.take(80 * len(recs)) if recs else 8
    if recs:
        mem.put_bytes(data, b''.join(D.record_bytes(r) for r in recs))
    mem.put_bytes(STATE + DVP, struct.pack('<4Q', len(recs), data, 0, len(recs)))
    put_map(m, heap, STATE + DVS, *v['dvs'])
    mem.put_bytes(STATE + DVPD, struct.pack('<QQQ', v['dvpd'], v['bal'], v['lpdbn']))
    mem.put_bytes(STATE + LFD, time_words(v['lfd']))
    mem.put_bytes(STATE + OAW, struct.pack('<B', v['oaw']) + b'\xee' * 3)
    keep = set(heap.live) - {buf}
    m.run(SERIALIZER, {X.RDI: OUT, X.RSI: STATE, X.RDX: SER})
    word = mem.read(OUT, 8)
    need(word == OK, 'result word %#x' % word)
    cap_out, ptr, length = struct.unpack('<3Q', mem.bytes_at(VEC, 24))
    out = mem.bytes_at(ptr, length)
    left = set(heap.live) - keep
    need(left == {ptr} and heap.live[ptr] == cap_out, 'leaked or missing blocks: %s' % sorted(map(hex, left)))
    need(set(heap.live) >= keep, 'input block freed')
    return out, m.steps, m.seen


def time_cell(t):
    return '-' if t is None else '%d/%d/%d/%d/%d=%08x' % (t + (pack_date(*t[:3]),))


def cells(v):
    r = 'b' if v['r'] is None else 'c/%d/%d' % v['r']
    names = ','.join(n.encode().hex() for n in v['names'])
    dvp = ','.join('%s|%s' % (time_cell(t), D.event_cell(e)) for t, e in v['dvp']) or '-'
    form, entries = v['dvs']
    dvs = form + ':' + (','.join(map(S.cell, entries)) or '-')
    return [v['empty'], r, names, '%016x/%016x' % v['hsc'], '%016x' % v['dvpd'], str(v['bal']), str(v['lpdbn']),
            time_cell(v['lfd']), str(v['oaw']), dvp, dvs]


HEADER = ('# name\tstruct_map\tempty_maps\tr (b or c/i/a)\ttracker names (hex, +0x18 +0x80 +0xb8 +0xf0 +0x128)\t'
          'hsc q/i (f64 bits)\tdvpd (f64 bits)\tbal\tlast_pruned_deposit_block_number\tlfd\toaw\t'
          'dvp (time|b/t/e/i/h)\tdvs (form:key|nv|ne|ms)\tsteps\tmsgpack')


def table(img):
    lines = [HEADER]
    for name, named, v in vectors():
        out, steps, _ = run(img, v, named)
        lines.append('\t'.join([name, str(named)] + cells(v) + [str(steps), out.hex()]))
    return '\n'.join(lines) + '\n'


def raw(img, va, n):
    off = img.offset(va)
    return bytes(img.blob[off:off + n])


def rel(img, at, size=4):
    return struct.unpack('<i', raw(img, at, 4))[0]


def joins(img):
    """Call targets and operands of 0x44d2370 that the README cites, read from the ELF bytes."""
    calls = {0x44D240E: 0x3685970, 0x44D255D: 0x41682A0, 0x44D259C: 0x413B940, 0x44D25DF: 0x4199450,
             0x44D2620: 0x3C6F090, 0x44D263C: 0x44F9A70, 0x44D2658: 0x44FB690, 0x44D2674: 0x44F7B50,
             0x44D2690: 0x44F7D10, 0x44D26AC: 0x44F78F0, 0x44D26C8: 0x44F85B0, 0x44D26F0: 0x44FB970,
             0x44D270C: 0x44F6710, 0x44D2730: 0x44FB6F0, 0x44D2744: 0x44F9BD0}
    for at, target in calls.items():
        need(raw(img, at, 1) == b'\xe8' and at + 5 + rel(img, at + 1) == target, 'call at %#x' % at)
    need(raw(img, 0x44D25D0, 9) == bytes.fromhex('f2410f1086c0010000'), 'movsd 0x1c0(%r14),%xmm0 (dvpd)')
    need(raw(img, 0x44D2717, 7) == bytes.fromhex('458b86e4010000'), 'movl 0x1e4(%r14),%r8d (oaw)')
    # oaw writer 0x44fb6f0 keeps only the low byte: or $0xc2,%bpl (rmp write_bool)
    need(raw(img, 0x44FB73A, 4) == bytes.fromhex('4080cdc2'), 'or $0xc2,%bpl')
    # f64 writer 0x4199450: marker 0xcb, then the bswapped bits, with no narrowing to f32
    need(raw(img, 0x419947A, 4) == bytes.fromhex('c60431cb'), 'movb $0xcb')
    need(raw(img, 0x41995EB, 3) == bytes.fromhex('480fc9'), 'bswap %rcx')
    # deposit tracker hsc: 0x3685a50 lea 0x38(%r15) -> 0x420ccf0 writes q (+0) and i (+8) through 0x4199450
    need(raw(img, 0x3685A50, 4) == bytes.fromhex('498d7738'), 'hsc at tracker +0x38')
    for at in (0x420CD97, 0x420CDE0):
        need(at + 5 + rel(img, at + 1) == 0x4199450, 'hsc f64 call %#x' % at)
    for va, text in ((0x7D0A98, b'r'), (0x7D0C8D, b'c'), (0x7D0BD7, b'b'), (0x7D098D, b'i'), (0x7D098E, b'a'),
                     (0x459F80, b'dvpd'), (0x7D0A95, b'oaw'), (0x7D0A92, b'bal')):
        need(raw(img, va, len(text)) == text, 'literal %#x' % va)
    for start in set(calls.values()) | {SERIALIZER, 0x420CCF0}:
        img.exact_fde(start)


def functions(img):
    reached = collections.defaultdict(set)
    for name, named, v in vectors():
        for pc in run(img, v, named)[2]:
            reached[img.fde(pc)].add(pc)
    lines = ['# fde_start\tfde_end\tinstructions_reached']
    for (start, end), pcs in sorted(reached.items()):
        lines.append('%#x\t%#x\t%d' % (start, end, len(pcs)))
    return '\n'.join(lines) + '\n'


# Byte patches of #115 code (address, original byte, patched byte, what it breaks).
CONTROLS = [
    (0x44D25D5, 0xC0, 0xC8, 'dvpd read from +0x1c8 instead of +0x1c0'),
    (0x419947D, 0xCB, 0xCA, 'f64 marker 0xcb -> 0xca'),
    (0x44FB73D, 0xC2, 0xC0, 'bool marker or 0xc2 -> or 0xc0'),
    (0x44F9C16, 0x75, 0x74, 'r variant test jne -> je'),
    (0x3685A53, 0x38, 0x40, 'hsc at tracker +0x38 -> +0x40'),
]


def controls(img):
    rows = vectors()
    baseline = {(name, named): run(img, v, named)[0] for name, named, v in rows}
    lines = []
    for addr, before, after, what in CONTROLS:
        m, _ = D.machine(img)
        need(m.read_code(addr, 1)[0] == before, 'control byte at %#x' % addr)
        changed = failed = 0
        for name, named, v in rows:
            try:
                out = run(img, v, named, patches={addr: after})[0]
            except (Fail, X.Halt, X.EvidenceError):
                failed += 1
                continue
            changed += out != baseline[(name, named)]
        need(changed + failed > 0, 'control %s left every row unchanged' % what)
        lines.append('%#x\t%02x->%02x\t%s\tchanged=%d\tstopped=%d\tof=%d' % (addr, before, after, what, changed,
                                                                         failed, len(rows)))
    return '\n'.join(lines) + '\n'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args()
    img = X.load_image()
    joins(img)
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
