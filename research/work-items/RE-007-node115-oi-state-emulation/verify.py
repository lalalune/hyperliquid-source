#!/usr/bin/env python3
"""RE-007 #3920: run the node #115 Main OI-state and Hip3 asset_to_oi_cap writers.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. Each vector builds a controlled rmp writer
(Vec<u8> plus config bytes) and container image on the interpreter heap, runs one
#115 function and records the bytes appended to the writer's Vec<u8>:

  0x2bc2700  Main/Hip3 envelope, Main arm (all four Main OI fields)
  0x2ce96a0  Hip3 schema field helper for asset_to_oi_cap (key + pair loop)
  0x25e9f10 / 0x25e8e80 / 0x25e7c10 / 0x25e8bf0  uint, sint, array header, str

The re-derived records must equal oracle.tsv, which
src/dex-registry/tests/oi_state_emulated.rs replays against the Rust encoders.
Negative controls patch single code bytes of the running functions and require
the affected vectors to change; a decoy check requires the pre-fix map form and
u32-truncated keys to differ from the #115 bytes.

    python3 research/work-items/RE-007-node115-oi-state-emulation/verify.py [--write]
"""
import argparse
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x  # noqa: E402

ORACLE = HERE / 'oracle.tsv'
M64 = (1 << 64) - 1
NONE = 0x8000000000000000          # niche tag: Main variant / B-tree form / no tuple buffer
OK = 0x8000000000000004            # Ok(()) of the compound serializers

MAIN_ARM = 0x2bc2700
OI_FIELD = 0x2ce96a0
UINT, SINT, ARRAY, STR = 0x25e9f10, 0x25e8e80, 0x25e7c10, 0x25e8bf0
GROW = 0x231e050                   # RawVec<u8> reserve slow path: modelled, not run
MEMCPY_SLOT = 0x64df508            # GOT slot of memcpy: modelled
MAP_HEADER = 0x25e7540             # only reached by the map-header control

# Every function the vectors run, with its .eh_frame extent and body SHA-256.
BODIES = {
    0x2bc2700: (0x2bc2e34, 'Main/Hip3 envelope'),
    0x21f4f80: (0x21f5093, 'asset_to_recent_oi field helper'),
    0x21f3d10: (0x21f3e23, 'override_max_oi_per_second field helper'),
    0x2251960: (0x2251c8f, '[uint, int] pair loop'),
    0x22896e0: (0x22898f8, '[uint, int] pair entry'),
    0x2202220: (0x220254f, '[uint, uint] pair loop'),
    0x22877f0: (0x2287928, '[uint, uint] pair entry'),
    0x2296160: (0x229629f, 'tuple key stage'),
    0x2296fa0: (0x22970df, 'tuple value stage'),
    0x22999e0: (0x2299b24, 'tuple end stage'),
    0x227e1b0: (0x227e2da, 'sequence end'),
    0x2388170: (0x2388380, 'B-tree map iterator next'),
    0x2386c70: (0x2386e47, 'B-tree set iterator next'),
    0x2c7dea0: (0x2c7e0a9, 'reset_recent_oi_bucket_guard struct'),
    0x2246990: (0x2246bdd, 'assets_at_open_interest_cap set'),
    0x2ce96a0: (0x2ce983f, 'Hip3 asset_to_oi_cap field helper'),
    0x25e7c10: (0x25e7d33, 'array header'),
    0x25eab50: (0x25eab9e, 'marker normaliser'),
    0x25e9f10: (0x25ea295, 'uint writer'),
    0x25e8e80: (0x25e92e7, 'sint writer'),
    0x25ea2a0: (None, 'sint 0xcc helper'),
    0x25ea640: (None, 'sint 0xcd helper'),
    0x25ea6e0: (None, 'sint 0xce helper'),
    0x25eaab0: (None, 'sint 0xcf helper'),
    0x2317660: (0x23176ca, 'Vec<u8> extend'),
    0x25e8bf0: (0x25e8e7a, 'str writer'),
}

# B-tree node layouts read by the two iterators (offsets observed in their bodies).
MAP_NODE = dict(keys=0x08, vals=0x60, pidx=0xb8, len=0xba, edges=0xc0, leaf=0xc0, internal=0x120)
SET_NODE = dict(keys=0x08, vals=None, pidx=0x60, len=0x62, edges=0x68, leaf=0x68, internal=0xc8)

# Single-byte code patches: (VA, new byte, what changes, vector ids that must change).
CONTROLS = [
    (0x228782e, 0x82, '[uint,uint] entry pair header 0x92 -> 0x82', ('main-ring', 'oi-ring-sorted')),
    (0x228971f, 0x93, '[uint,int] entry pair header 0x92 -> 0x93', ('main-ring',)),
    (0x25e8e8f, 0xde, 'sint fixint bound -0x21 -> -0x22', ('main-ring', 'sint--33')),
    (0x2c7dee4, 0x00, 'guard last_bucket load +8 -> +0', ('main-ring',)),
    (0x21f502e, 0x05, 'recent ring stride shl 4 -> shl 5', ('main-ring',)),
    (0x21f3dbe, 0x05, 'override ring stride shl 4 -> shl 5', ('main-ring',)),
    (0x2388338, 0x10, 'map iterator key offset +8 -> +0x10', ('main-tree', 'oi-tree')),
    (0x2386e00, 0x10, 'set iterator key offset +8 -> +0x10', ('main-ring', 'main-tree')),
    (0x2ce96ad, 0x75, 'oi field key gate je -> jne', ('oi-ring-sorted',)),
    (0x25e7c32, 0x80, 'array fixarray base 0x90 -> 0x80', ('array-1', 'main-empty')),
    (0x25e9f7b, 0x00, 'uint 0xcd payload rol 8 -> rol 0', ('uint-256',)),
]
# Redirect the set writer's array-header call to the envelope's map-header writer.
SET_HEADER_CALL = 0x2246a24


def put_call(patches, site, target):
    rel = (target - (site + 5)) & 0xFFFFFFFF
    for i, b in enumerate(rel.to_bytes(4, 'little')):
        patches[site + 1 + i] = b


class Harness:
    def __init__(self, image, patches=None, extra_real=()):
        self.image = image
        self.m = x.Machine(image, patches)
        self.m.real = frozenset(BODIES) | frozenset(extra_real)
        self.m.calls = {GROW: self.grow}
        self.m.memory.statics[MEMCPY_SLOT] = x.MARK_BASE + 1
        self.m.slots = {x.MARK_BASE + 1: self.memcpy}
        self.grows = 0

    # heap ------------------------------------------------------------
    def reset(self):
        self.m.memory.reset()
        self.top = x.HEAP_BASE + 0x40

    def alloc(self, size, align=16):
        self.top = (self.top + align - 1) & -align
        at = self.top
        self.top += max(size, 1)
        if self.top > x.HEAP_BASE + x.HEAP_SIZE:
            raise x.Halt('heap exhausted')
        return at

    def put(self, at, value, size=8):
        self.m.memory.write(at, size, value & ((1 << (8 * size)) - 1))

    def get(self, at, size=8):
        return self.m.memory.read(at, size)

    # modelled callees -------------------------------------------------
    def grow(self, m):
        vec, length, extra = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if (m.regs[x.RCX], m.regs[x.R8]) != (1, 1) or length != self.get(vec + 0x10):
            raise x.Halt('unexpected grow contract')
        cap, ptr = self.get(vec), self.get(vec + 8)
        new = max(2 * cap, length + extra, 8)
        dst = self.alloc(new)
        if length:
            m.memory.copy(dst, ptr, length)
        self.put(vec, new)
        self.put(vec + 8, dst)
        self.grows += 1

    def memcpy(self, m):
        dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if n:
            m.memory.copy(dst, src, n)
        m.regs[x.RAX] = dst

    # images -----------------------------------------------------------
    def writer(self, named, bytes_mode, cap):
        w = self.alloc(0x20)
        self.put(w, cap)
        self.put(w + 8, self.alloc(cap) if cap else 1)
        self.put(w + 0x10, 0)
        self.put(w + 0x18, 0, 2)           # u16 copied with the config by the buffered paths
        self.put(w + 0x1a, 0, 1)           # bool (masked to bit 0 by those paths)
        self.put(w + 0x1b, named, 1)       # struct-as-map bool: 0 array, 1 map
        self.put(w + 0x1c, bytes_mode, 1)  # byte; 2 selects the buffered tuple path
        self.put(w + 0x1d, 0, 3)
        return w

    def output(self, w):
        n = self.get(w + 0x10)
        return self.m.memory.bytes_at(self.get(w + 8), n) if n else b''

    def ring(self, at, cap, head, entries):
        """VecDeque<(u64, u64)> form: [cap, ptr, head, len], 16-byte slots."""
        assert len(entries) <= cap and (cap == 0 or head < cap)
        ptr = self.alloc(16 * cap, 8) if cap else 8
        for i, (k, v) in enumerate(entries):
            slot = ptr + 16 * ((head + i) % cap)
            self.put(slot, k)
            self.put(slot + 8, v)
        for word, value in enumerate((cap, ptr, head, len(entries))):
            self.put(at + 8 * word, value)

    def btree(self, spec, items, layout):
        """Build a B-tree from a nested shape (int = leaf key count, list = internal
        node children) with `items` assigned in order; returns (root, height, count)."""
        it = iter(items)

        def build(node_spec, parent, index):
            internal = isinstance(node_spec, list)
            node = self.alloc(layout['internal' if internal else 'leaf'], 8)
            self.put(node, parent)
            self.put(node + layout['pidx'], index, 2)
            keys = []
            if internal:
                for j, child in enumerate(node_spec):
                    self.put(node + layout['edges'] + 8 * j, build(child, node, j))
                    if j + 1 < len(node_spec):
                        keys.append(next(it))
            else:
                keys = [next(it) for _ in range(node_spec)]
            assert 1 <= len(keys) <= 11
            self.put(node + layout['len'], len(keys), 2)
            for j, item in enumerate(keys):
                if layout['vals'] is None:
                    self.put(node + layout['keys'] + 8 * j, item)
                else:
                    self.put(node + layout['keys'] + 8 * j, item[0])
                    self.put(node + layout['vals'] + 8 * j, item[1])
            return node

        def depth(s):
            return 1 + depth(s[0]) if isinstance(s, list) else 0

        root = build(spec, 0, 0)
        if next(it, None) is not None:
            raise ValueError('shape holds fewer items than given')
        return root, depth(spec), len(items)

    def pairs(self, at, form):
        """Hybrid pair container: ring form, or [NONE, root, height, len] B-tree form."""
        if form[0] == 'ring':
            _, cap, head, entries = form
            self.ring(at, cap, head, entries)
        else:
            _, spec, entries = form
            assert entries == sorted(entries) and len({k for k, _ in entries}) == len(entries)
            root, height, count = self.btree(spec, entries, MAP_NODE) if entries else (0, 0, 0)
            for word, value in enumerate((NONE, root, height, count)):
                self.put(at + 8 * word, value)

    def keyset(self, at, spec, keys):
        assert keys == sorted(set(keys))
        root, height, count = self.btree(spec, keys, SET_NODE) if keys else (0, 0, 0)
        for word, value in enumerate((root, height, count)):
            self.put(at + 8 * word, value)

    # runs -------------------------------------------------------------
    def run_main(self, named, bytes_mode, cap, recent, override, guard, aset):
        self.reset()
        w = self.writer(named, bytes_mode, cap)
        v = self.alloc(0x70, 8)
        self.put(v, NONE)                  # Main variant
        self.pairs(v + 0x08, recent)
        self.pairs(v + 0x28, override)
        self.put(v + 0x48, guard[1])       # bucket_millis
        self.put(v + 0x50, guard[0])       # last_bucket
        self.keyset(v + 0x58, *aset)
        out = self.alloc(0x18)
        self.m.run(MAIN_ARM, {x.RDI: out, x.RSI: v, x.RDX: w})
        if self.get(out) != OK:
            raise x.Halt('envelope result %#x' % self.get(out))
        return self.output(w)

    def run_oi(self, named, bytes_mode, cap, form):
        self.reset()
        w = self.writer(named, bytes_mode, cap)
        c = self.alloc(0x20, 8)
        self.pairs(c, form)
        out = self.alloc(0x18)
        self.m.run(OI_FIELD, {x.RDI: out, x.RSI: w, x.RDX: c})
        if self.get(out) != OK:
            raise x.Halt('field result %#x' % self.get(out))
        return self.output(w)

    def run_prim(self, fn, value, cap=0):
        self.reset()
        w = self.writer(0, 0, cap)
        out = self.alloc(0x18)
        if fn == STR:
            text = self.alloc(value)
            self.m.memory.put_bytes(text, str_payload(value))
            self.m.run(STR, {x.RDI: w, x.RSI: text, x.RDX: value})
            ok = self.m.regs[x.RAX] == 2
        else:
            self.m.run(fn, {x.RDI: out, x.RSI: w, x.RDX: value & M64})
            ok = self.get(out) == 2
        if not ok:
            raise x.Halt('primitive result')
        return self.output(w)


def str_payload(n):
    return bytes(0x61 + i % 26 for i in range(n))


# vectors -------------------------------------------------------------------
U64 = [0, 1, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x10000, 0xffffffff, 1 << 32, 1 << 63, M64]
I64 = [0, 1, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x10000, 0xffffffff, 1 << 32, (1 << 63) - 1,
       -1, -32, -33, -128, -129, -32768, -32769, -(1 << 31), -(1 << 31) - 1, -(1 << 63)]
ARRAYS = [0, 1, 15, 16, 0xffff, 0x10000, 0xffffffff]
STRS = [0, 1, 31, 32, 255, 256]

SIGNED = [-32769, -(1 << 31), -(1 << 31) - 1, -(1 << 63), (1 << 63) - 1, 0, -1, -32, 127, 128, -32768]
WIDE = [(1 << 32, 0xffffffff), (5, 1 << 32), (M64, M64)]


def main_cases():
    """(id, recent form, override form, (last_bucket, bucket_millis), (set shape, keys))."""
    yield ('main-empty', ('ring', 0, 0, []), ('tree', None, []), (0, 0), (None, []))
    yield ('main-ring',
           ('ring', 5, 3, [(7, -1), (3, -33), (100, 0x7f), (5, -129)]),        # wraps after 2
           ('ring', 4, 1, [(9, 0x80), (2, 0x10000), (1 << 40, 0)]),             # unsorted
           (1 << 40, 0x1234), (3, [1, 1 << 32, 1 << 63]))
    recent = list(zip(range(100, 111), SIGNED))
    keys = list(range(3, 3 + 71 * 7, 7))
    yield ('main-tree', ('tree', [5, 5], recent), ('tree', 3, sorted(WIDE)),
           (0xffff, 1 << 63), ([[5] * 6, [5] * 6], keys))
    sixteen = [(k, -k * 1000) for k in range(16)]
    yield ('main-16', ('ring', 16, 9, sixteen), ('tree', [5, 5, 4], [(k, k << 20) for k in range(16)]),
           (60_000, 60_000), ([7, 8], list(range(0, 32, 2))))


def oi_cases():
    """(id, container form, container order ascending?)."""
    yield ('oi-ring-empty', ('ring', 0, 0, []), True)
    yield ('oi-tree-empty', ('tree', None, []), True)
    asc = [(0, 0), (0x7f, 0x80), (0x100, 0xffff), (0x10000, 0xffffffff), (1 << 32, 1 << 32), (M64, M64)]
    yield ('oi-ring-sorted', ('ring', 8, 5, asc), True)
    tree = [(110000 + 7 * k, 10 ** k) for k in range(12)] + [(1 << 33, 3)]
    yield ('oi-tree', ('tree', [6, 6], tree), True)
    yield ('oi-tree-16', ('tree', [5, 5, 4], [(k << 32, k) for k in range(16)]), True)
    yield ('oi-ring-unsorted', ('ring', 4, 2, [(9, 1), (2, 2), (1 << 32, 3)]), False)


def fmt_pairs(entries, signed):
    return ';'.join('%d:%d' % (k, v) for k, v in entries) or '-'


def form_entries(form):
    return form[3] if form[0] == 'ring' else form[2]


def shape_text(form):
    if form[0] == 'ring':
        return 'ring(cap=%d,head=%d)' % (form[1], form[2])
    return 'tree(%s)' % ('empty' if not form[2] else repr(form[1]).replace(' ', ''))


def derive(h):
    rows = []
    for v in U64:
        rows.append(('uint', 'uint-%d' % v, str(v), h.run_prim(UINT, v)))
    for v in I64:
        rows.append(('sint', 'sint-%d' % v, str(v), h.run_prim(SINT, v)))
    for n in ARRAYS:
        rows.append(('array', 'array-%d' % n, str(n), h.run_prim(ARRAY, n)))
    for n in STRS:
        rows.append(('str', 'str-%d' % n, str(n), h.run_prim(STR, n)))
    cases = list(main_cases())
    for named in (0, 1):
        for mode in (0, 1, 2):
            for i, (cid, recent, override, guard, aset) in enumerate(cases):
                cap = 0 if (i + mode) % 2 else 4096
                got = h.run_main(named, mode, cap, recent, override, guard, aset)
                fields = ['array' if not named else 'map', str(mode),
                          shape_text(recent) + '|' + shape_text(override) + '|set' + (
                              repr(aset[0]).replace(' ', '') if aset[1] else '(empty)'),
                          fmt_pairs(form_entries(recent), True), fmt_pairs(form_entries(override), False),
                          '%d:%d' % guard, ';'.join(map(str, aset[1])) or '-']
                rows.append(('main', cid, '\t'.join(fields), got))
    for named in (0, 1):
        for mode in (0, 1, 2):
            for i, (cid, form, ordered) in enumerate(oi_cases()):
                cap = 0 if (i + mode) % 2 else 4096
                got = h.run_oi(named, mode, cap, form)
                fields = ['array' if not named else 'map', str(mode), shape_text(form),
                          fmt_pairs(form_entries(form), False), 'ascending' if ordered else 'unordered']
                rows.append(('oicap', cid, '\t'.join(fields), got))
    return rows


def render(rows):
    return ''.join('%s\t%s\t%s\t%s\n' % (kind, cid, fields, data.hex()) for kind, cid, fields, data in rows)


def by_id(rows):
    out = {}
    for kind, cid, fields, data in rows:
        out.setdefault(cid, []).append(data)
    return out


def check_bodies(image, failures):
    for start, (end, role) in sorted(BODIES.items()):
        s, e = image.exact_fde(start)
        if end is not None and e != end:
            failures.append('%s %#x FDE end %#x != %#x' % (role, start, e, end))
        body = bytes(image.blob[image.offset(s):image.offset(s) + (e - s)])
        print('%-40s %#x..%#x %4d B sha256 %s' % (role, s, e, e - s, hashlib.sha256(body).hexdigest()))


def decoys(rows, failures):
    """Plausible wrong models must not reproduce the #115 bytes."""
    caught = total = 0
    for kind, cid, fields, data in rows:
        if kind != 'oicap' or cid.endswith('empty'):
            continue
        named, _mode, _shape, pairs, _order = fields.split('\t')
        entries = [tuple(map(int, p.split(':'))) for p in pairs.split(';')]
        key = b'\xafasset_to_oi_cap' if named == 'map' else b''
        # 1. the pre-fix Rust form: a map header with bare keys and values
        old = bytearray(key + (bytes([0x80 | len(entries)]) if len(entries) < 16 else
                               b'\xde' + len(entries).to_bytes(2, 'big')))
        for k, v in sorted(entries):
            old += enc_u(k) + enc_u(v)
        # 2. keys truncated to u32 (the former BTreeMap<u32, u64> cannot hold k >= 2^32)
        trunc = bytearray(key + enc_array(len(entries)))
        for k, v in entries:
            trunc += b'\x92' + enc_u(k & 0xFFFFFFFF) + enc_u(v)
        for decoy, needed in ((bytes(old), True), (bytes(trunc), any(k >> 32 for k, _ in entries))):
            if not needed:
                continue
            total += 1
            caught += decoy != data
    print('decoy models rejected %d/%d' % (caught, total))
    if caught != total:
        failures.append('a decoy model reproduced #115 bytes')


def enc_u(v):
    if v < 0x80:
        return bytes([v])
    for limit, marker, width in ((0xff, 0xcc, 1), (0xffff, 0xcd, 2), (0xffffffff, 0xce, 4)):
        if v <= limit:
            return bytes([marker]) + v.to_bytes(width, 'big')
    return b'\xcf' + v.to_bytes(8, 'big')


def enc_array(n):
    if n < 16:
        return bytes([0x90 | n])
    return b'\xdc' + n.to_bytes(2, 'big') if n < 0x10000 else b'\xdd' + n.to_bytes(4, 'big')


def controls(image, base, failures):
    caught = 0
    results = []
    for va, byte, what, ids in CONTROLS:
        if image.blob[image.offset(va)] == byte:
            failures.append('control %#x does not change the byte' % va)
            continue
        h = Harness(image, {va: byte})
        changed = []
        for cid in ids:
            try:
                rows = mutated_rows(h, cid)
            except (x.Halt, x.EvidenceError) as err:
                changed.append('%s halted (%s)' % (cid, str(err)[:40]))
                continue
            if rows != base[cid]:
                changed.append(cid)
        ok = len(changed) == len(ids)
        caught += ok
        results.append('%#x %02x->%02x %-44s %s' % (va, image.blob[image.offset(va)], byte, what,
                                                    'caught: ' + ', '.join(changed) if ok else 'MISSED'))
    patches = {}
    put_call(patches, SET_HEADER_CALL, MAP_HEADER)
    h = Harness(image, patches, extra_real=(MAP_HEADER,))
    ok = all(mutated_rows(h, cid) != base[cid] for cid in ('main-ring', 'main-tree'))
    caught += ok
    results.append('%#x call -> %#x %-35s %s' % (SET_HEADER_CALL, MAP_HEADER, 'set array header -> map header',
                                                 'caught: main-ring, main-tree' if ok else 'MISSED'))
    print('\n'.join(results))
    print('code-byte controls caught %d/%d' % (caught, len(CONTROLS) + 1))
    if caught != len(CONTROLS) + 1:
        failures.append('a code-byte control was not detected')


def mutated_rows(h, cid):
    """Re-run every vector with this id on a patched harness."""
    out = []
    if cid.startswith(('uint-', 'sint-', 'array-', 'str-')):
        kind, value = cid.split('-', 1)
        fn = {'uint': UINT, 'sint': SINT, 'array': ARRAY, 'str': STR}[kind]
        return [h.run_prim(fn, int(value))]
    if cid.startswith('main'):
        cases = {c[0]: c for c in main_cases()}
        _, recent, override, guard, aset = cases[cid]
        index = [c[0] for c in main_cases()].index(cid)
        for named in (0, 1):
            for mode in (0, 1, 2):
                cap = 0 if (index + mode) % 2 else 4096
                out.append(h.run_main(named, mode, cap, recent, override, guard, aset))
        return out
    cases = list(oi_cases())
    index = [c[0] for c in cases].index(cid)
    form = cases[index][1]
    for named in (0, 1):
        for mode in (0, 1, 2):
            cap = 0 if (index + mode) % 2 else 4096
            out.append(h.run_oi(named, mode, cap, form))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--target', default=str(x.BINARY))
    ap.add_argument('--write', action='store_true', help='rewrite oracle.tsv')
    args = ap.parse_args()
    try:
        image = x.load_image(args.target)
    except x.EvidenceError as err:
        sys.exit('refusing input: %s' % err)
    failures = []
    check_bodies(image, failures)
    h = Harness(image)
    rows = derive(h)
    text = render(rows)
    print('vectors %d (uint %d, sint %d, array %d, str %d, main %d, oicap %d), grow calls %d, steps %d' % (
        len(rows), *(sum(r[0] == k for r in rows) for k in ('uint', 'sint', 'array', 'str', 'main', 'oicap')),
        h.grows, h.m.steps))
    covered = {}
    for va in h.m.seen:
        start, _ = image.fde(va)
        covered[start] = covered.get(start, 0) + 1
    print('instructions executed per body: ' + ', '.join('%#x:%d' % kv for kv in sorted(covered.items())))
    # Mode independence: the three +0x1c values give the same bytes per id and wire mode.
    for kind, cid in sorted({(r[0], r[1]) for r in rows if r[0] in ('main', 'oicap')}):
        group = [r for r in rows if r[1] == cid]
        for named in ('array', 'map'):
            outs = {r[3] for r in group if r[2].startswith(named + '\t')}
            if len(outs) != 1:
                failures.append('%s %s: +0x1c changes the bytes' % (cid, named))
    print('bytes-mode values 0, 1 and 2 give identical output for every main/oicap vector: %s' % (
        not any('+0x1c' in f for f in failures)))
    decoys(rows, failures)
    controls(image, by_id(rows), failures)
    if args.write:
        ORACLE.write_text(text)
    elif not ORACLE.exists() or ORACLE.read_text() != text:
        failures.append('oracle.tsv differs from the re-derived records')
    print('oracle.tsv sha256 %s' % hashlib.sha256(text.encode()).hexdigest())
    if failures:
        print('\n'.join('FAIL ' + f for f in failures))
        sys.exit(1)
    print('OK: oracle.tsv re-derived from #115 bytes')


if __name__ == '__main__':
    main()
