#!/usr/bin/env python3
"""Emulate the #115 snapshot conversions of custom margin tables.

Runs the target's own bytes with tools/x86_115.py (static image, no process):
  * 0x3896d80, the only conversion reached through GOT slot 0x64e4ce8, from a
    24-byte-tier snapshot table into the 64-byte stored table;
  * 0x2da0cd0, the table-ID map builder called by five readers;
  * the resolver 0x3c43150 with its search 0x4556c50, on a store whose map at
    +0x30 is the builder's output for converted tables (review correction:
    the resolver bound is ID 50, not 51).
Allocator calls are modelled (bump allocator, free is a no-op); every other
callee on the exercised paths executes as real target code.

usage: python3 emulate.py            # print vectors as JSON
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x  # noqa: E402

CONVERT = 0x3896d80
ID_MAP_BUILD = 0x2da0cd0
MALLOC_SLOT, FREE_SLOT, ALLOC_FAIL_SLOT = 0x64df480, 0x64df4a0, 0x64df498
REALLOC_SLOT = 0x64df588          # RELATIVE -> 0x635a7a0, called as (ptr, new size)
MEMCPY_SLOT, MEMMOVE_SLOT = 0x64df508, 0x64df568   # GLOB_DAT memcpy, memmove
# Real bodies on the exercised paths (FDE starts).
CONVERT_BODIES = (CONVERT, 0x3db1790, 0x37c0740, 0x3cc5bd0, 0x3d9a120,
                  0x4370370, 0x4565590)
ID_MAP_BODIES = (ID_MAP_BUILD, 0x26c7270, 0x24d49f0, 0x23289d0)
RESOLVE, SEARCH = 0x3c43150, 0x4556c50
RESOLVE_BODIES = CONVERT_BODIES + ID_MAP_BODIES + (RESOLVE, SEARCH)
# Built-in rows: lea rcx, [rip + 0x28b876e] at 0x3c4317b, index scaled by 32
# (shl r14, 5 at 0x3c43177). Their LazyLock state dword is read at 0x3c43169;
# the image holds 3 there (std futex Once INCOMPLETE). The harness sets it to
# 0 (COMPLETE) so the built-in arm returns its row pointer without running the
# initializer; only the selected arm and pointer are claimed.
BUILTIN_BASE, BUILTIN_STRIDE, BUILTIN_ONCE = 0x64fb8f0, 32, 0x64fd8f0
UNWRAP_FAILED_SLOT = 0x64df830    # call at 0x3c432ee: missing custom ID
DEFAULT_METADATA = 0x5858         # marker in store+0x58
TREE_TAG = 0x8000000000000000
DUPLICATE_TAG = 0x8000000000000001
U64 = (1 << 64) - 1


class Harness:
    def __init__(self, image, bodies, patches=None):
        self.m = x.Machine(image, patches)
        self.m.real = frozenset(bodies)
        st = self.m.memory.statics
        st[MALLOC_SLOT] = x.MARK_BASE + 1
        st[FREE_SLOT] = x.MARK_BASE + 2
        st[ALLOC_FAIL_SLOT] = x.MARK_BASE + 3
        st[REALLOC_SLOT] = x.MARK_BASE + 4
        st[MEMCPY_SLOT] = x.MARK_BASE + 5
        st[MEMMOVE_SLOT] = x.MARK_BASE + 6
        self.m.slots = {x.MARK_BASE + 1: self.malloc, x.MARK_BASE + 2: self.free,
                        x.MARK_BASE + 3: self.fail, x.MARK_BASE + 4: self.realloc,
                        x.MARK_BASE + 5: self.copy, x.MARK_BASE + 6: self.copy}
        if RESOLVE in self.m.real:
            st[UNWRAP_FAILED_SLOT] = x.MARK_BASE + 7
            self.m.slots[x.MARK_BASE + 7] = self.unwrap_failed
            st[BUILTIN_ONCE] = 0
        self.frees = []
        self.reallocs = []

    def reset(self):
        self.m.memory.reset()
        self.top = x.HEAP_BASE + 0x40
        self.frees = []
        self.reallocs = []

    def alloc(self, size, align=16):
        self.top = (self.top + align - 1) & -align
        at = self.top
        self.top += max(size, 1)
        if self.top > x.HEAP_BASE + x.HEAP_SIZE:
            raise x.Halt('heap exhausted')
        return at

    def malloc(self, m):
        m.regs[x.RAX] = self.alloc(m.regs[x.RDI])

    def free(self, m):
        self.frees.append((m.regs[x.RDI], m.regs[x.RSI]))

    def realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        new = self.alloc(size)
        if size:
            m.memory.copy(new, old, size)
        self.reallocs.append((old, size))
        m.regs[x.RAX] = new

    def copy(self, m):
        dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[x.RAX] = dst

    def fail(self, m):
        raise x.Halt('allocation failure path')

    def unwrap_failed(self, m):
        raise x.Panicked('unwrap on a missing custom table ID')

    def put(self, at, value, size=8):
        self.m.memory.write(at, size, value & ((1 << (8 * size)) - 1))

    def get(self, at, size=8):
        return self.m.memory.read(at, size)


def read_flat(h, at, stride, reader):
    cap, ptr, head, length = (h.get(at + 8 * i) for i in range(4))
    rows = []
    for i in range(length):
        rows.append(reader(ptr + ((head + i) % cap) * stride))
    return {'kind': 'flat', 'cap': cap, 'head': head, 'len': length, 'rows': rows}


def convert(h, desc_len, tiers, metadata):
    """tiers: list of (lower_bound, max_leverage, maintenance_deduction)."""
    h.reset()
    desc = h.alloc(max(desc_len, 1))
    arr = h.alloc(24 * max(len(tiers), 1), 8)
    for i, (lb, lev, ded) in enumerate(tiers):
        h.put(arr + 24 * i, lb)
        h.put(arr + 24 * i + 8, ded)
        h.put(arr + 24 * i + 16, lev, 1)
    src = h.alloc(0x38, 8)
    for i, v in enumerate((desc_len, desc, desc_len, len(tiers), arr, len(tiers), metadata)):
        h.put(src + 8 * i, v)
    out = h.alloc(0x40, 8)
    ret = h.m.run(CONVERT, {x.RDI: out, x.RSI: src})
    assert ret == out, 'return value is not the output pointer'
    word = [h.get(out + 8 * i) for i in range(8)]
    assert word[0:3] == [desc_len, desc, desc_len], 'description not moved verbatim'
    assert word[7] == metadata, 'metadata word not moved verbatim'
    if word[3] == TREE_TAG:
        tiers_out = {'kind': 'tree'}
    else:
        tiers_out = read_flat(h, out + 0x18, 40, lambda e: [
            h.get(e), h.get(e + 8), h.get(e + 16), h.get(e + 24), h.get(e + 32, 1)])
    freed = sorted({p for p, _ in h.frees})
    return {'description_len': desc_len, 'tiers_in': [list(t) for t in tiers],
            'metadata': metadata, 'tiers_out': tiers_out,
            'input_tier_buffer_freed': arr in freed}


def build_ids(h, ids):
    h.reset()
    arr = h.alloc(72 * max(len(ids), 1), 8)
    for i, ident in enumerate(ids):
        e = arr + 72 * i
        h.put(e, ident, 4)
        # Stored table with an empty description and an empty flat tier map;
        # the metadata word carries the input position as a marker.
        for k, v in enumerate((0, 1, 0, 0, 8, 0, 0, 0x1000 + i)):
            h.put(e + 8 + 8 * k, v)
    vec = h.alloc(0x18, 8)
    for k, v in enumerate((len(ids), arr, len(ids))):
        h.put(vec + 8 * k, v)
    out = h.alloc(0x20, 8)
    h.m.run(ID_MAP_BUILD, {x.RDI: out, x.RSI: vec})
    tag = h.get(out)
    if tag == DUPLICATE_TAG:
        return {'ids_in': ids, 'result': 'duplicate'}
    if tag == TREE_TAG:
        return {'ids_in': ids, 'result': 'tree'}
    flat = read_flat(h, out, 72, lambda e: [h.get(e, 4), h.get(e + 0x40) - 0x1000])
    return {'ids_in': ids, 'result': 'flat', 'rows': flat['rows'], 'head': flat['head']}


def resolve_loaded(h, tables, queries):
    """Convert `tables` (id, description length, tiers, metadata) with 0x3896d80,
    build their ID map with 0x2da0cd0, place it at store+0x30 and run the
    resolver 0x3c43150 once per query ID, all in one heap."""
    h.reset()
    pairs = []
    for ident, desc_len, tiers, metadata in tables:
        desc = h.alloc(max(desc_len, 1))
        arr = h.alloc(24 * max(len(tiers), 1), 8)
        for i, (lb, lev, ded) in enumerate(tiers):
            h.put(arr + 24 * i, lb)
            h.put(arr + 24 * i + 8, ded)
            h.put(arr + 24 * i + 16, lev, 1)
        src = h.alloc(0x38, 8)
        for i, v in enumerate((desc_len, desc, desc_len, len(tiers), arr, len(tiers), metadata)):
            h.put(src + 8 * i, v)
        out = h.alloc(0x40, 8)
        h.m.run(CONVERT, {x.RDI: out, x.RSI: src})
        pairs.append((ident, out))
    arr = h.alloc(72 * max(len(pairs), 1), 8)
    for i, (ident, out) in enumerate(pairs):
        h.put(arr + 72 * i, ident, 4)
        h.m.memory.copy(arr + 72 * i + 8, out, 0x40)
    vec = h.alloc(0x18, 8)
    for k, v in enumerate((len(pairs), arr, len(pairs))):
        h.put(vec + 8 * k, v)
    built = h.alloc(0x20, 8)
    h.m.run(ID_MAP_BUILD, {x.RDI: built, x.RSI: vec})
    if h.get(built) in (TREE_TAG, DUPLICATE_TAG):
        raise x.Halt('the ID map is not flat: the resolver vectors need a flat map')
    store = h.alloc(0x60, 8)
    for k in range(4):
        h.put(store + 0x30 + 8 * k, h.get(built + 8 * k))
    h.put(store + 0x58, DEFAULT_METADATA)
    entries = {r[0]: r[1] for r in read_flat(h, store + 0x30, 72, lambda e: (h.get(e, 4), e))['rows']}
    results = []
    for ident in queries:
        res = h.alloc(0x20, 8)
        try:
            h.m.run(RESOLVE, {x.RDI: res, x.RSI: store, x.RDX: ident})
        except x.Panicked:
            results.append({'id': ident, 'result': 'panic'})
            continue
        name_ptr, name_len, tiers_ptr, metadata = (h.get(res + 8 * i) for i in range(4))
        if tiers_ptr == BUILTIN_BASE + BUILTIN_STRIDE * ident:
            results.append({'id': ident, 'result': 'builtin',
                            'name_and_metadata': [name_ptr, name_len, metadata]})
            continue
        value = entries[ident] + 8 if ident in entries else None
        results.append({
            'id': ident, 'result': 'loaded',
            'borrows_map_entry': value is not None and [name_ptr, name_len, tiers_ptr, metadata] == [
                h.get(value + 8), h.get(value + 0x10), value + 0x18, h.get(value + 0x38)],
            'name_len': name_len, 'metadata': metadata,
            'rows': read_flat(h, tiers_ptr, 40, lambda e: [
                h.get(e), h.get(e + 8), h.get(e + 16), h.get(e + 24), h.get(e + 32, 1)])['rows']})
    return {'tables': [[i, d, [list(t) for t in tiers], m] for i, d, tiers, m in tables],
            'map_ids': sorted(entries), 'queries': results}


CONVERT_CASES = [
    ('empty_tiers', 0, [], 0),
    ('registration_shape', 11, [(0, 50, 0)], 7),
    ('two_valid_tiers', 5, [(0, 20, 0), (1000, 10, 25)], 0),
    ('first_bound_nonzero', 0, [(5, 3, 7)], 0),
    ('leverage_above_50', 0, [(0, 200, 0)], 0),
    ('leverage_255', 0, [(0, 255, 0)], 0),
    ('leverage_increasing', 0, [(0, 10, 0), (100, 20, 0)], 0),
    ('unsorted_bounds', 0, [(100, 10, 1), (0, 20, 2)], 0),
    ('duplicate_bound_last_wins', 0, [(0, 10, 1), (0, 20, 2)], 0),
    ('duplicate_then_more', 0, [(7, 1, 1), (3, 2, 2), (7, 3, 3), (9, 4, 4), (3, 5, 5)], 0),
    ('five_tiers', 0, [(0, 50, 0), (10, 40, 1), (20, 30, 2), (30, 20, 3), (40, 10, 4)], 0),
    ('deduction_unchecked', 0, [(0, 1, U64)], U64),
    ('bound_u64_max', 0, [(U64, 9, 0), (0, 8, 0)], 0),
    ('description_300', 300, [(0, 3, 0)], 0),
    ('twenty_descending', 0, [(1000 - 50 * i, i + 1, i) for i in range(20)], 0),
]

ID_CASES = [
    [], [0], [51], [0, 1, 49, 50, 51, 0xffffffff], [100, 3, 77], [51, 51],
    [60, 52, 60], list(range(20, 0, -1)),
]

# Loaded tables (id, description length, tiers, metadata) and the IDs resolved.
RESOLVE_QUERIES = [0, 7, 49, 50, 51, 0xffffffff]
RESOLVE_CASES = [
    ('id_50_loaded', [(7, 3, [(0, 2, 0)], 1), (0, 4, [(0, 3, 0)], 2), (50, 5, [(7, 200, 0)], 3)]),
    ('id_50_absent', [(7, 3, [(0, 2, 0)], 1), (0, 4, [(0, 3, 0)], 2)]),
]


PARTS = ('convert', 'id_map', 'resolve')


def run(patches=None, parts=PARTS):
    """Emulated vectors; `parts` selects harnesses, so a control can compare one
    part without another part's harness deciding it."""
    image = x.load_image(str(ROOT / 'artifacts/node/115/hl-node'))
    out = {}
    if 'convert' in parts:
        hc = Harness(image, CONVERT_BODIES, patches)
        out['convert'] = []
        for name, dlen, tiers, meta in CONVERT_CASES:
            row = convert(hc, dlen, tiers, meta)
            row['name'] = name
            out['convert'].append(row)
    if 'id_map' in parts:
        hi = Harness(image, ID_MAP_BODIES, patches)
        out['id_map'] = [build_ids(hi, case) for case in ID_CASES]
    if 'resolve' in parts:
        hr = Harness(image, RESOLVE_BODIES, patches)
        out['resolve'] = []
        for name, tables in RESOLVE_CASES:
            row = resolve_loaded(hr, tables, RESOLVE_QUERIES)
            row['name'] = name
            out['resolve'].append(row)
    return out


BEGIN = '// BEGIN EMULATED VECTORS (generated by emulate.py --rust; verify.py compares)'
END = '// END EMULATED VECTORS'


def rust_block(vectors):
    """The Rust test's vector block, regenerated from emulated results."""
    lines = [BEGIN, '#[rustfmt::skip]', 'const CONVERT: &[ConvertCase] = &[']
    for r in vectors['convert']:
        tin = ', '.join('(%d, %d, %d)' % tuple(t) for t in r['tiers_in'])
        tout = ', '.join('(%d, %d, %d, %d, %d)' % tuple(t) for t in r['tiers_out']['rows'])
        lines.append('    ("%s", %d, &[%s], %d, &[%s]),' % (
            r['name'], r['description_len'], tin, r['metadata'], tout))
    lines.append('];')
    lines.append('#[rustfmt::skip]')
    lines.append('const ID_MAP: &[IdCase] = &[')
    for r in vectors['id_map']:
        ids = ', '.join(str(i) for i in r['ids_in'])
        if r['result'] == 'duplicate':
            want = 'None'
        else:
            want = 'Some(&[%s])' % ', '.join('(%d, %d)' % tuple(t) for t in r['rows'])
        lines.append('    (&[%s], %s),' % (ids, want))
    lines.append('];')
    lines.append('const RESOLVE_DEFAULT_METADATA: u64 = %d;' % DEFAULT_METADATA)
    lines.append('#[rustfmt::skip]')
    lines.append('const RESOLVE: &[ResolveCase] = &[')
    for r in vectors['resolve']:
        tables = ', '.join('(%d, %d, &[%s], %d)' % (i, d, ', '.join('(%d, %d, %d)' % tuple(t) for t in tiers), m)
                           for i, d, tiers, m in r['tables'])
        got = []
        for q in r['queries']:
            if q['result'] == 'builtin':
                got.append('(%d, Builtin)' % q['id'])
            elif q['result'] == 'panic':
                got.append('(%d, Panics)' % q['id'])
            else:
                rows = ', '.join('(%d, %d, %d, %d, %d)' % tuple(t) for t in q['rows'])
                got.append('(%d, Loaded(%d, %d, &[%s]))' % (q['id'], q['name_len'], q['metadata'], rows))
        lines.append('    ("%s", &[%s], &[%s]),' % (r['name'], tables, ', '.join(got)))
    lines.append('];')
    lines.append(END)
    return '\n'.join(lines) + '\n'


if __name__ == '__main__':
    result = run()
    if sys.argv[1:] == ['--rust']:
        sys.stdout.write(rust_block(result))
    else:
        print(json.dumps(result, indent=1))
