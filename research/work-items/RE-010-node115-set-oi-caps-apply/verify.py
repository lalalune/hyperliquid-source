#!/usr/bin/env python3
"""RE-010 #3920: run the node #115 setOpenInterestCaps apply step 0x2c44900.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. The deploy dispatcher's raw 7 body
(0x2c48fb3) converts the action through 0x24a4e60 and 0x2c4efa0, then calls
0x2c44900(rows = [ctx+0x7c8], count = [ctx+0x7d0], caps). Each vector builds
PerpDex rows (stride 0x510; +0x378 Main sentinel; +0x4a0 schema pointer) with
an asset_to_oi_cap map at schema+0x30, plus a resolved caps VecDeque of
24-byte (asset, Option tag, cap) entries, runs 0x2c44900 with the map insert
0x2dc3ef0, the map remove 0x2dcd2b0 and their callees from their own bytes, and
records every row's map afterwards together with the instructions that stored
each inserted key and value. Modelled: malloc, free, memcpy, memmove and the
unwrap panic slot.

The records must equal oracle.tsv, which
src/dex-registry/tests/oi_caps_apply_emulated.rs replays against
DexRegistry::apply_open_interest_caps.

    python3 research/work-items/RE-010-node115-set-oi-caps-apply/verify.py [--write]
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
NONE = 1 << 63
APPLY = 0x2c44900
BODIES = {
    0x2c44900: (0x2c44c42, 'setOpenInterestCaps apply'),
    0x2dc3ef0: (0x2dc432d, 'map insert'),
    0x2dcd2b0: (0x2dcd59e, 'map remove'),
    0x24c5280: (0x24c53a1, 'ring key search'),
    0x24b9e30: (0x24b9f3f, 'VecDeque insert at index'),
    0x24d9b90: (0x24d9e03, 'VecDeque remove'),
    0x23744a0: (0x2374721, 'B-tree to ring'),
    0x24465c0: (0x244696a, 'B-tree dying next'),
    0x44e0810: (0x44e0b5a, 'status drop'),
    0x57fca80: (0x57fcb18, 'VecDeque grow, through GOT 0x64e5c48'),
    0x43bbbf0: (0x43bbc54, 'RawVec grow_one, through GOT 0x64e66d8'),
    0x43bd550: (0x43bd639, 'RawVec finish_grow'),
}
GOT_REAL = {0x64e5c48: 0x57fca80, 0x64e66d8: 0x43bbbf0}  # R_X86_64_RELATIVE targets that run from their own bytes
SLOTS = {0x64df480: 'malloc', 0x64df4a0: 'free', 0x64df508: 'memcpy', 0x64df568: 'memmove',
         0x64df588: 'realloc', 0x64df6a0: 'unwrap_failed'}
MAP_NODE = dict(keys=0x08, vals=0x60, pidx=0xb8, len=0xba, edges=0xc0, leaf=0xc0, internal=0x120)

# name: (rows, caps). A row is 'main' or a map: ('ring', cap, head, pairs) | ('tree', pairs).
VECTORS = [
    ('apply', ['main', ('ring', 8, 0, [(10002, 3), (10003, 4)]), ('ring', 8, 0, [(20002, 3), (20003, 4)])],
     [(5, 9), (10001, 50), (10002, None), (20005, 7)]),
    ('overwrite', ['main', ('ring', 4, 1, [(10001, 1), (10004, 2)])], [(10001, 2), (10004, 0)]),
    ('remove-absent', ['main', ('ring', 4, 0, [(10001, 1)])], [(10009, None), (10000, None)]),
    ('remove-to-empty', ['main', ('ring', 4, 0, [(10001, 1)])], [(10001, None)]),
    ('middle-wrap', ['main', ('ring', 4, 3, [(10001, 1), (10003, 3), (10005, 5)])], [(10002, 2), (10004, 4)]),
    ('empty-map', ['main', ('ring', 0, 0, [])], [(19999, 1), (10000, 2 ** 64 - 1)]),
    ('main-only', ['main', ('ring', 0, 0, [])], [(0, 1), (9999, None)]),
    ('grow-64', ['main', ('ring', 64, 0, [(10000 + i, i) for i in range(63)])], [(10100, 100)]),
    ('tree-31', ['main', ('tree', [(10000 + 2 * i, i) for i in range(31)])], [(10001, 7)]),
    ('panic', ['main', ('ring', 0, 0, [])], [(10001, 1), (20001, 2)]),
]

# Single-byte code patches: (VA, new byte, what changes).
CONTROLS = [
    (0x2c44aa4, 0x0c, 'row index shr 11 -> 12 (asset / 20000)'),
    (0x2c44add, 0x80, 'Main test +0x378 -> +0x380'),
    (0x2c44af1, 0x38, 'map field schema+0x30 -> +0x38'),
    (0x2c44af6, 0x85, 'Option tag je -> jne (insert/remove swap)'),
    (0x2c44ac9, 0x18, 'row stride 0x510 -> 0x518'),
    (0x2dc4088, 0x3f, 'ring-to-tree threshold 64 -> 63 (B-tree path)'),
    (0x2dc3f24, 0x1f, 'tree-to-ring threshold 32 -> 31 (B-tree path)'),
]


class Panic(Exception):
    pass


class Harness:
    def __init__(self, image, patches=None):
        self.m = x.Machine(image, patches)
        self.m.real = frozenset(BODIES)
        for slot, target in GOT_REAL.items():
            if image.relative()[slot] != target:
                raise x.EvidenceError('GOT %#x does not relocate to %#x' % (slot, target))
            self.m.memory.statics[slot] = target
        self.m.slots = {}
        for k, (slot, name) in enumerate(sorted(SLOTS.items())):
            self.m.memory.statics[slot] = x.MARK_BASE + 1 + k
            self.m.slots[x.MARK_BASE + 1 + k] = getattr(self, name)
        base_step, base_write, base_put = self.m.step, self.m.memory.write, self.m.memory.put_bytes
        self.cur, self.writes, self.sizes = 0, {}, {}

        def step(row):
            self.cur = row.va
            return base_step(row)

        def write(addr, count, value):
            self.writes[addr] = (self.cur, count)
            base_write(addr, count, value)

        def put_bytes(addr, data):
            for i in range(0, len(data), 8):
                self.writes[addr + i] = (self.cur, min(8, len(data) - i))
            base_put(addr, data)
        self.m.step, self.m.memory.write, self.m.memory.put_bytes = step, write, put_bytes

    def alloc(self, size, align=16):
        self.top = (self.top + align - 1) & -align
        at = self.top
        self.top += max(size, 1)
        self.sizes[at] = size
        return at

    def put(self, at, value, size=8):
        self.m.memory.write(at, size, value & ((1 << (8 * size)) - 1))

    def get(self, at, size=8):
        return self.m.memory.read(at, size)

    def malloc(self, m):
        self.events.append('malloc:%d' % m.regs[x.RDI])
        m.regs[x.RAX] = self.alloc(m.regs[x.RDI])

    def realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        self.events.append('realloc:%d->%d' % (self.sizes[old], size))
        new = self.alloc(size)
        m.memory.put_bytes(new, m.memory.bytes_at(old, min(size, self.sizes[old])))
        m.regs[x.RAX] = new

    def free(self, m):
        self.events.append('free:%d' % m.regs[x.RSI])

    def memcpy(self, m):
        dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[x.RAX] = dst

    memmove = memcpy

    def unwrap_failed(self, m):
        raise Panic('unwrap_failed len %d status %#x' % (m.regs[x.RSI], self.get(m.regs[x.RDX], 2)))

    # images -----------------------------------------------------------
    def ring(self, at, cap, head, entries, width):
        ptr = self.alloc(8 * width * cap, 8) if cap else 8
        for i, entry in enumerate(entries):
            for j, word in enumerate(entry):
                self.put(ptr + 8 * width * ((head + i) % cap) + 8 * j, word)
        for j, value in enumerate((cap, ptr, head, len(entries))):
            self.put(at + 8 * j, value)

    def tree(self, at, pairs):
        """One-level B-tree (internal root over leaves of up to 11 keys) or a single leaf."""
        L = MAP_NODE

        def node(items, edges=()):
            n = self.alloc(L['internal'] if edges else L['leaf'], 8)
            self.put(n, 0)
            self.put(n + L['len'], len(items), 2)
            for i, (k, v) in enumerate(items):
                self.put(n + L['keys'] + 8 * i, k)
                self.put(n + L['vals'] + 8 * i, v)
            for i, e in enumerate(edges):
                self.put(n + L['edges'] + 8 * i, e)
                self.put(e, n)
                self.put(e + L['pidx'], i, 2)
            return n
        if len(pairs) <= 11:
            root, height = node(pairs), 0
        else:
            leaves, seps, rest = [], [], list(pairs)
            while rest:
                leaves.append(rest[:8])
                rest = rest[8:]
                if rest:
                    seps.append(rest.pop(0))
            root, height = node(seps, [node(leaf) for leaf in leaves]), 1
        for j, value in enumerate((NONE, root, height, len(pairs))):
            self.put(at + 8 * j, value)

    def read_map(self, at):
        word0, ptr, third, n = (self.get(at + 8 * j) for j in range(4))
        if word0 != NONE:
            return 'ring', [(self.get(ptr + 16 * ((third + i) % word0)), self.get(ptr + 16 * ((third + i) % word0) + 8))
                            for i in range(n)], [ptr + 16 * ((third + i) % word0) for i in range(n)]
        L, out, slots = MAP_NODE, [], []

        def walk(node, height):
            count = self.get(node + L['len'], 2)
            for i in range(count + 1):
                if height:
                    walk(self.get(node + L['edges'] + 8 * i), height - 1)
                if i < count:
                    out.append((self.get(node + L['keys'] + 8 * i), self.get(node + L['vals'] + 8 * i)))
                    slots.append(None)
        if n:
            walk(ptr, third)
        return 'tree', out, slots

    def writer(self, addr):
        """VA of the instruction whose last write covers addr, or '-' when nothing did."""
        for start in (addr, addr - 8):
            if start in self.writes and start + self.writes[start][1] > addr:
                return '%#x' % self.writes[start][0]
        return '-'

    def run(self, rows, caps):
        self.m.memory.reset()
        self.top = x.HEAP_BASE + 0x40
        self.events, self.writes = [], {}
        base = self.alloc(0x510 * len(rows), 8)
        maps = []
        for i, spec in enumerate(rows):
            row = base + 0x510 * i
            self.put(row + 0x378, NONE if spec == 'main' else 0)
            schema = self.alloc(0x90, 8)
            self.put(row + 0x4a0, schema)
            if spec == 'main':
                self.ring(schema + 0x30, 1, 0, [(7, 7)], 2)     # never touched
            elif spec[0] == 'ring':
                self.ring(schema + 0x30, *spec[1:], 2)
            else:
                self.tree(schema + 0x30, spec[1])
            maps.append(schema + 0x30)
        c = self.alloc(0x20, 8)
        self.ring(c, 8, 6, [(a, 0, 0) if v is None else (a, 1, v) for a, v in caps], 3)
        self.writes = {}
        try:
            self.m.run(APPLY, {x.RDI: base, x.RSI: len(rows), x.RDX: c})
            outcome = 'ok'
        except Panic as err:
            outcome = 'panic:' + str(err).split()[-1]
        result, stores = [], set()
        for i, at in enumerate(maps):
            form, pairs, slots = self.read_map(at)
            result.append((form, pairs))
            for (k, v), slot in zip(pairs, slots):
                if slot is not None and (k, v) in [(a, b) for a, b in caps if b is not None]:
                    stores.add('%s/%s' % (self.writer(slot), self.writer(slot + 8)))
        return outcome, result, sorted(stores), list(self.events)


def fmt_pairs(pairs):
    return ';'.join('%d:%d' % kv for kv in pairs) or '-'


def derive(h, safe=False):
    rows = []
    for name, specs, caps in VECTORS:
        try:
            outcome, result, stores, events = h.run(specs, caps)
        except x.Halt as err:
            if not safe:
                raise
            rows.append((name, 'halt: %s' % err))
            continue
        before = ['main' if s == 'main' else '%s:%s' % (s[0], fmt_pairs(s[-1])) for s in specs]
        after = ['%s:%s' % (form, fmt_pairs(pairs)) for form, pairs in result]
        caps_text = ';'.join('%d:%s' % (a, '-' if v is None else v) for a, v in caps)
        rows.append((name, ' '.join(before), caps_text, outcome, ' '.join(after), ','.join(stores) or '-', ','.join(events) or '-'))
    return rows


def render(rows):
    head = '# vector\trows before\tcaps (asset:cap, - = None)\toutcome\trows after\tkey/value store VAs\tallocator'
    return '\n'.join([head] + ['\t'.join(r) for r in rows]) + '\n'


def check_bodies(image, failures):
    for start, (end, role) in sorted(BODIES.items()):
        s, e = image.exact_fde(start)
        if end is not None and e != end:
            failures.append('%s %#x FDE end %#x != %#x' % (role, start, e, end))
        body = bytes(image.blob[image.offset(s):image.offset(s) + (e - s)])
        print('%-28s %#x..%#x %5d B sha256 %s' % (role, s, e, e - s, hashlib.sha256(body).hexdigest()))
    # The raw 7 body hands [ctx+0x7c8], [ctx+0x7d0] and the converted caps to 0x2c44900.
    want = {0x2c49015: 0x24a4e60, 0x2c490a3: 0x2c4efa0, 0x2c4912b: 0x2c44900}
    for site, target in want.items():
        raw = bytes(image.blob[image.offset(site):image.offset(site) + 5])
        got = site + 5 + int.from_bytes(raw[1:], 'little', signed=True)
        if raw[0] != 0xe8 or got != target:
            failures.append('raw 7 body call at %#x -> %#x' % (site, got))
    loads = bytes(image.blob[image.offset(0x2c490e7):image.offset(0x2c490e7) + 14])
    if loads != bytes.fromhex('488bb8c8070000488bb0d0070000'):
        failures.append('raw 7 body row-slice loads differ')
    print('raw 7 body 0x2c48fb3: calls 0x24a4e60, 0x2c4efa0, then 0x2c44900(rdi=[ctx+0x7c8], rsi=[ctx+0x7d0])')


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
    for r in rows:
        print('%-16s %s -> %s %s | stores %s | %s' % (r[0], r[2], r[3], r[4][:90], r[5], r[6][:60]))
    covered = {}
    for va in h.m.seen:
        covered[image.fde(va)[0]] = covered.get(image.fde(va)[0], 0) + 1
    print('steps %d; instructions executed per body: %s' % (
        h.m.steps, ', '.join('%#x:%d' % kv for kv in sorted(covered.items()))))
    for va, byte, what in CONTROLS:
        other = derive(Harness(image, {va: byte}), safe=True)
        changed = sum(a != b for a, b in zip(rows, other))
        print('control %#x %02x->%02x %-45s %2d/%d vectors change' % (
            va, image.blob[image.offset(va)], byte, what, changed, len(rows)))
        if not changed:
            failures.append('control %#x not detected' % va)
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
