#!/usr/bin/env python3
"""RE-010 #3920: run the node #115 sub-deployer table decoder 0x2da2f60 and its two twins.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. The Hip3Schema field visitor 0x1af49d0
sends field 6 (`sub_deployers`) to 0x1b56d40. A MessagePack array goes to the
sequence visitor 0x281b430 and a map to the map visitor 0x279a260. Both collect
32-byte (action byte, BTreeSet<Address>) elements into a Vec and pass it to
0x2da2f60, which sorts, rejects equal actions and builds the table. A rejection
becomes the error "duplicate key" (0x5f7454) in both visitors. 0x3cb9cd0 and
0x4db1490 are two more compiled copies of 0x2da2f60.

Each vector builds the Vec (empty address sets, a marker in each element's
unused height word so the payload can be followed), runs one copy from its own
bytes with the sorts, the VecDeque conversion and the element drop it reaches,
and records the table order or the rejection, the sort that ran and the heap
calls. The three copies must give the same records, which must equal
oracle.tsv; src/dex-registry/tests/sub_deployer_table_decode_emulated.rs
replays them against SubDeployers::from_entries.

Modelled: malloc, free, realloc, memcpy, memmove and the panic slots.

    python3 research/work-items/RE-010-node115-sub-deployer-table-decode/verify.py [--write]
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
ERROR = (1 << 63) + 1                  # out word 0 when an equal action is found (0x2da305e)
BTREE = 1 << 63                        # out word 0 of the B-tree form (0x2da30cd)
MARK = 0x1000

# Per compiled copy: entry, VecDeque-from-Vec, insertion sort, element drop and its B-tree drain.
COPIES = {
    1: (0x2da2f60, 0x24d83f0, 0x26d1fd0, 0x2328ce0, 0x2447f90),
    2: (0x3cb9cd0, 0x456aad0, 0x4370b40, 0x3da3f60, 0x39094e0),
    3: (0x4db1490, 0x5806e70, 0x53ee1b0, 0x5b4c2a0, 0x51dc470),
}
ROLES = ('table from Vec', 'VecDeque from Vec', 'insertion sort', 'element drop', 'B-tree drain')
DRIFT = {
    0x36f4870: (0x36f499a, 'driftsort main (GOT 0x64e8308)'),
    0x3e453f0: (0x3e45be7, 'drift sort'),
    0x427ae00: (0x427b49a, 'stable quicksort (GOT 0x64e9de8)'),
    0x4365620: (0x4365823, 'small sort'),
    0x43a8460: (0x43a8a4f, 'merge step'),
}
ENDS = {0x2da2f60: 0x2da3147, 0x3cb9cd0: 0x3cb9eb7, 0x4db1490: 0x4db1677,
        0x24d83f0: 0x24d853e, 0x456aad0: 0x456ac1e, 0x5806e70: 0x5806fbe,
        0x26d1fd0: 0x26d2188, 0x4370b40: 0x4370cf8, 0x53ee1b0: 0x53ee368,
        0x2328ce0: 0x2328df4, 0x3da3f60: 0x3da4074, 0x5b4c2a0: 0x5b4c3b4,
        0x2447f90: 0x244833a, 0x39094e0: 0x390988a, 0x51dc470: 0x51dc81a}
GOT_REAL = {0x64e8308: 0x36f4870, 0x64e9de8: 0x427ae00}
SLOTS = {0x64df480: 'malloc', 0x64df4a0: 'free', 0x64df508: 'memcpy', 0x64df568: 'memmove',
         0x64df588: 'realloc', 0x64df498: 'alloc_error', 0x64df4c0: 'abort', 0x64df520: 'panic_520',
         0x64df848: 'panic_848', 0x64df490: 'alloc_490'}

STAR_FIRST_23 = list(range(23))
VECTORS = [
    ('empty', [], 0),
    ('single-star', [5], 0),
    ('single-outer', [14], 0),
    ('rank-pair', [8, 0], 0),
    ('raw-pair', [0, 8], 0),
    ('star-pair', [7, 0], 0),
    ('outer-pair', [22, 9], 0),
    ('raw-20', list(range(20)), 0),
    ('raw-21', list(range(21)), 0),
    ('raw-23', STAR_FIRST_23, 0),
    ('reversed-23', list(range(22, -1, -1)), 0),
    ('rank-23', list(range(8, 23)) + list(range(8)), 0),
    ('shuffled-23', [5, 18, 21, 15, 7, 14, 22, 20, 6, 19, 13, 16, 8, 0, 9, 11, 3, 17, 2, 1, 12, 4, 10], 0),
    ('shuffled-12', [19, 2, 11, 0, 21, 7, 8, 15, 4, 13, 22, 1], 0),
    ('spare-capacity', [3, 9, 1, 20, 0], 25),
    ('dup-outer', [9, 9], 0),
    ('dup-star', [3, 3], 0),
    ('dup-apart', [3, 10, 15, 3], 0),
    ('dup-mixed', [8, 0, 8], 0),
    ('dup-22', list(range(21)) + [4], 0),
    ('dup-24', STAR_FIRST_23 + [4], 0),
    ('dup-all-46', STAR_FIRST_23 + STAR_FIRST_23, 0),
]

# Single-byte code patches in copy 1: (VA, new byte, what changes).
CONTROLS = [
    (0x2da2f86, 0x03, 'sort threshold len >= 2 -> len >= 3'),
    (0x2da2ff0, 0x18, 'driftsort threshold 21 -> 24'),
    (0x2da3036, 0x07, 'duplicate-check rank offset k - 8 -> k - 7 (previous entry)'),
    (0x2da3056, 0x0e, 'duplicate-check star rank 15 -> 14'),
    (0x2da3051, 0x74, 'duplicate-check rank compare jne -> je'),
    (0x2da309c, 0x10, 'B-tree threshold 64 -> 16 (builder not run: halts)'),
    (0x26d203f, 0x09, 'insertion-sort rank offset k - 8 -> k - 9 (current entry)'),
    (0x26d2060, 0x0e, 'insertion-sort star rank 15 -> 14'),
]

# Static anchors: (VA, instruction kind, expected target or immediate, what it shows).
ANCHORS = [
    (0x1af4ff9, 'jne', 0x1af73ff, 'Hip3Schema field 6 already set -> duplicate field error'),
    (0x1af500e, 'call', 0x1b56d40, 'Hip3Schema field 6 value -> container decoder'),
    (0x1af73ff, 'lea', 0x5c891e, "duplicate field name 'sub_deployers'"),
    (0x1b56e75, 'call', 0x279a260, 'MessagePack map -> map visitor'),
    (0x1b56f23, 'call', 0x281b430, 'MessagePack array -> sequence visitor'),
    (0x281b4f4, 'call', 0x1a996a0, 'sequence element (action, address set)'),
    (0x281b534, 'cmp al', 0x17, 'element tag 0x17 ends the sequence'),
    (0x281b5b2, 'call', 0x2da2f60, 'sequence Vec -> table'),
    (0x281b72e, 'lea', 0x5f7454, "rejection text 'duplicate key'"),
    (0x279a453, 'call', 0x2da2f60, 'map Vec -> table'),
    (0x279a61d, 'lea', 0x5f7454, "rejection text 'duplicate key'"),
    (0x2da2f83, 'cmp r12', 0x02, 'len < 2: no sort'),
    (0x2da2fed, 'cmp r12', 0x15, 'len < 21: insertion sort, else driftsort'),
    (0x2da3099, 'cmp r12', 0x40, 'len <= 64: VecDeque, else B-tree'),
]


def anchor_value(blob, image, va, kind):
    raw = bytes(blob[image.offset(va):image.offset(va) + 7])
    rel = lambda at: int.from_bytes(raw[at:at + 4], 'little', signed=True)  # noqa: E731
    if kind == 'call' and raw[0] == 0xe8:
        return va + 5 + rel(1)
    if kind == 'jne' and raw[:2] == bytes((0x0f, 0x85)):
        return va + 6 + rel(2)
    if kind == 'lea' and raw[0] in (0x48, 0x4c) and raw[1] == 0x8d and raw[2] & 0xc7 == 5:
        return va + 7 + rel(3)
    if kind == 'cmp al' and raw[0] == 0x3c:
        return raw[1]
    if kind == 'cmp r12' and raw[:3] == bytes((0x49, 0x83, 0xfc)):
        return raw[3]
    return None


STRINGS = [(0x5f7454, b'duplicate key'), (0x5f7437, b'a map or a sequence of tuples'), (0x5c891e, b'sub_deployers')]
CALLERS_2DA2F60 = [0x279a453, 0x27c0cbd, 0x27ed456, 0x28113c4, 0x281b5b2]


class Harness:
    def __init__(self, image, copy, patches=None):
        self.m = x.Machine(image, patches)
        self.copy = COPIES[copy]
        self.m.real = frozenset(self.copy) | frozenset(DRIFT)
        relative = image.relative()
        for slot, target in GOT_REAL.items():
            if relative.get(slot) != target:
                raise x.EvidenceError('GOT %#x does not relocate to %#x' % (slot, target))
            self.m.memory.statics[slot] = target
        self.m.slots = {}
        for k, (slot, name) in enumerate(sorted(SLOTS.items())):
            self.m.memory.statics[slot] = x.MARK_BASE + 1 + k
            self.m.slots[x.MARK_BASE + 1 + k] = getattr(self, name)
        self.events, self.sizes = [], {}

    def alloc(self, size, align=16):
        self.top = (self.top + align - 1) & -align
        at = self.top
        self.top += max(size, 1)
        self.sizes[at] = size
        return at

    def put(self, at, value):
        self.m.memory.write(at, 8, value)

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

    def _panic(name):
        def hook(self, m):
            raise x.Halt('panic slot ' + name)
        return hook
    alloc_error = _panic('alloc_error')
    abort = _panic('abort')
    panic_520 = _panic('0x64df520')
    panic_848 = _panic('0x64df848')
    alloc_490 = _panic('0x64df490')

    def run(self, tags, spare):
        self.m.memory.reset()
        self.top = x.HEAP_BASE + 0x40
        self.events = []
        self.m.seen = set()
        cap = len(tags) + spare
        ptr = self.alloc(32 * cap, 8) if cap else 8
        for i, tag in enumerate(tags):
            element = ptr + 32 * i
            self.put(element, tag)                 # action byte; padding zero
            self.put(element + 8, 0)               # BTreeSet root: None (empty set)
            self.put(element + 16, MARK + i)       # unused height word: input position
            self.put(element + 24, 0)              # BTreeSet length
        vec = self.alloc(24, 8)
        for j, value in enumerate((cap, ptr, len(tags))):
            self.put(vec + 8 * j, value)
        out = self.alloc(32, 8)
        self.m.run(self.copy[0], {x.RDI: out, x.RSI: vec})
        words = [self.get(out + 8 * j) for j in range(4)]
        insertion = any(self.copy[2] <= va < ENDS[self.copy[2]] for va in self.m.seen)
        drift = any(0x36f4870 <= va < 0x36f499a for va in self.m.seen)
        sort = 'drift' if drift else 'insertion' if insertion else 'none'
        if words[0] == ERROR:
            return 'duplicate key', '-', sort, ' '.join(self.events) or '-'
        if words[0] == BTREE:
            return 'btree', '-', sort, ' '.join(self.events) or '-'
        cap2, ring, head, n = words
        order = []
        for i in range(n):
            element = ring + 32 * ((head + i) % cap2)
            order.append('%d@%d' % (self.get(element, 1), self.get(element + 16) - MARK))
        return 'ring cap=%d head=%d' % (cap2, head), ' '.join(order) or 'empty', sort, ' '.join(self.events) or '-'


def derive(image, copy, patches=None, safe=False):
    h = Harness(image, copy, patches)
    rows = []
    for name, tags, spare in VECTORS:
        try:
            result = h.run(tags, spare)
        except x.Halt as err:
            if not safe:
                raise
            result = ('halt: %s' % err, '-', '-', '-')
        rows.append((name, ','.join(map(str, tags)) or '-', str(len(tags) + spare)) + result)
    return rows, h


def render(rows):
    head = '# vector\tinput tags (position = index)\tVec capacity\toutcome\ttable order (tag@input position)\tsort\theap calls'
    return '\n'.join([head] + ['\t'.join(r) for r in rows]) + '\n'


def check_static(image, failures):
    blob = image.blob
    for start, (end, role) in sorted({**{a: (ENDS[a], '%s copy %d' % (ROLES[i], c))
                                         for c, row in COPIES.items() for i, a in enumerate(row)},
                                      **DRIFT}.items()):
        s, e = image.exact_fde(start)
        if e != end:
            failures.append('%s %#x FDE end %#x != %#x' % (role, start, e, end))
        body = bytes(blob[image.offset(s):image.offset(s) + (e - s)])
        print('%-34s %#x..%#x %5d B sha256 %s' % (role, s, e, e - s, hashlib.sha256(body).hexdigest()))
    for va, kind, want, what in ANCHORS:
        got = anchor_value(blob, image, va, kind)
        print('anchor %#x %-7s %-10s %s' % (va, kind, '-' if got is None else '%#x' % got, what))
        if got != want:
            failures.append('anchor %#x: %s != %#x' % (va, got, want))
    for va, text in STRINGS:
        if bytes(blob[image.offset(va):image.offset(va) + len(text)]) != text:
            failures.append('string at %#x differs' % va)
    table = image.offset(0x562f7c)
    case6 = 0x562f7c + int.from_bytes(blob[table + 24:table + 28], 'little', signed=True)
    print('Hip3Schema field jump table 0x562f7c[6] = %#x' % case6)
    if case6 != 0x1af4fe9:
        failures.append('field 6 case %#x' % case6)
    # The rank comparator bytes of the duplicate check are equal in all three copies.
    ref = bytes(blob[image.offset(0x2da302d):image.offset(0x2da305e)])
    for start in (0x3cb9cd0, 0x4db1490):
        at = start + (0x2da302d - 0x2da2f60)
        if bytes(blob[image.offset(at):image.offset(at) + len(ref)]) != ref:
            failures.append('copy %#x duplicate check differs' % start)


def call_sites(image, target):
    """Direct rel32 calls to `target` inside FDE bodies."""
    text = image.named['.text']
    data = bytes(image.blob[text['offset']:text['offset'] + text['size']])
    found = []
    at = data.find(b'\xe8')
    while at >= 0 and at + 5 <= len(data):
        va = text['address'] + at
        if va + 5 + int.from_bytes(data[at + 1:at + 5], 'little', signed=True) == target:
            try:
                s, e = image.fde(va)
                if s <= va < e:
                    found.append(va)
            except x.EvidenceError:
                pass
        at = data.find(b'\xe8', at + 1)
    return found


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
    check_static(image, failures)
    sites = call_sites(image, 0x2da2f60)
    print('direct calls to 0x2da2f60: %s' % ' '.join('%#x' % s for s in sites))
    if sites != CALLERS_2DA2F60:
        failures.append('0x2da2f60 call sites differ')
    rows, h = derive(image, 1)
    text = render(rows)
    for r in rows:
        print('%-15s %-28s -> %-20s %-9s %s' % (r[0], r[1][:28], r[3], r[5], r[4][:70]))
    for copy in (2, 3):
        other, _ = derive(image, copy)
        same = sum(a == b for a, b in zip(rows, other))
        print('copy %d (%#x): %d/%d records equal copy 1' % (copy, COPIES[copy][0], same, len(rows)))
        if other != rows:
            failures.append('copy %d records differ' % copy)
    for va, byte, what in CONTROLS:
        other, _ = derive(image, 1, {va: byte}, safe=True)
        changed = sum(a != b for a, b in zip(rows, other))
        print('control %#x %02x->%02x %-50s %2d/%d records change' % (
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
