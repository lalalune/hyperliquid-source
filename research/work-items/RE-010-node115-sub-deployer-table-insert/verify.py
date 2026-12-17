#!/usr/bin/env python3
"""RE-010 #3920: run the node #115 setSubDeployers apply step 0x448cad0 on rank-ordered rings.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. The deploy dispatcher's raw 11
(setSubDeployers, owner-only selector 0x17) body calls 0x448cad0 through GOT
0x64e7c68 at 0x2c4a7ef with the row that the name lookup (GOT 0x64e6c18)
returned and the decoded Vec of 22-byte SetSubDeployerInput items (allowed
byte, action byte, 20-byte user). 0x448cad0 refuses a Main row, passes the
schema's sub_deployers map (schema+0x50) and Some(deployer) (schema+0x70) to
0x469e2e0, and on success replaces the map with the returned one.

0x469e2e0 clones the map, then for each item: refuses the deployer
("cannot set deployer as sub-deployer"), refuses a repeated (action, user)
pair ("duplicate sub-deployer"), and calls the map entry 0x3cc80a0 and
or_default 0x3f195e0, which inserts a missing action into the ring at the
index the rank binary search 0x4552d70 returned (VecDeque insert 0x4547e30,
32-byte elements). An allowed item inserts the user into the action's set, a
refused one removes it (0x3903190). After the list, 0x3ce9710 drops every
action whose set is empty (VecDeque retain 0x454e780) and every set with more
than three users fails the whole list ("too many sub-deployers").

Each vector builds a row, its schema with a rank-ordered ring map whose
address sets are real one-leaf B-trees, and the input Vec, runs 0x448cad0 with
everything it reaches from their own bytes, and records the status, the
message, and the map left at schema+0x50 (action order with each set in tree
order). The records must equal oracle.tsv, which
src/dex-registry/tests/sub_deployer_table_insert_emulated.rs replays against
SubDeployers::apply_changes.

Modelled: malloc, free, realloc, memcpy, memmove, memcmp/bcmp and the panic slots.

    python3 research/work-items/RE-010-node115-sub-deployer-table-insert/verify.py [--write]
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
APPLY = 0x448cad0
LEAF = 0xe8                              # BTreeSet<[u8; 20]> leaf: keys +8 (stride 20), len u16 +0xe6

BODIES = {
    0x448cad0: (0x448cd4a, 'setSubDeployers apply on a row (GOT 0x64e7c68)'),
    0x469e2e0: (0x469eb74, 'sub-deployer changes on a cloned map'),
    0x3cc80a0: (0x3cc83be, 'map entry by action'),
    0x4552d70: (0x4553089, 'ring rank binary search'),
    0x3f195e0: (0x3f19759, 'entry or_default'),
    0x4547e30: (0x4547f51, 'VecDeque insert at index (32-byte elements)'),
    0x3ce9710: (0x3ce9c75, 'retain non-empty sets'),
    0x454e780: (0x454ec8c, 'VecDeque retain (32-byte elements)'),
    0x3903190: (0x3903309, 'address set remove'),
    0x3708fc0: (0x37090d5, 'address set vacant insert'),
    0x35be0b0: (0x35be2e8, 'seen (action, user) search'),
    0x370c600: (0x370c712, 'seen (action, user) vacant insert'),
    0x4583fd0: (0x458434f, 'ring map clone'),
    0x4590c70: (0x4590ee8, 'ring map element drop'),
    0x3930870: (0x3930bad, 'seen set drop'),
    # Reached from the code above (found by running it; roles from the call sites).
    0x4507c30: (0x4507e1e, 'address set clone (from 0x45842dc)'),
    0x391c6a0: (0x391ca68, 'address set clone subtree (from 0x4507cb9)'),
    0x4560f20: (0x4560fb8, 'VecDeque grow (GOT 0x64eac50, from 0x4547e59)'),
    0x43bbe20: (0x43bbe84, 'RawVec grow_one (GOT 0x64e6700)'),
    0x43bd550: (0x43bd639, 'RawVec finish_grow'),
    0x456e4d0: (0x456e743, 'VecDeque wrap copy (from 0x4547ed6)'),
    0x3506430: (0x3506dca, 'address set insert recursing (from 0x3709013)'),
    0x350fbf0: (0x35105cd, 'seen set insert recursing (from 0x370c654)'),
    0x35bac20: (0x35baeab, 'address set remove_kv (from 0x3903288)'),
    0x359ff90: (0x35a0675, 'address set rebalance (from 0x35bae1d)'),
    0x39094e0: (0x390988a, 'address set drain for drop (from 0x4590d96)'),
}
GOT_REAL = {0x64e7c68: 0x448cad0, 0x64eac50: 0x4560f20, 0x64e6700: 0x43bbe20}
SLOTS = {0x64df480: 'malloc', 0x64df4a0: 'free', 0x64df508: 'memcpy', 0x64df568: 'memmove',
         0x64df588: 'realloc', 0x64dfb50: 'memcmp', 0x64df9f8: 'bcmp', 0x64df498: 'alloc_error',
         0x64df4c0: 'abort', 0x64df770: 'panic_770', 0x64df830: 'panic_830', 0x64df520: 'panic_520',
         0x64df848: 'panic_848', 0x64df490: 'alloc_490', 0x64df620: 'bounds_panic',
         0x64df6a0: 'unwrap_failed', 0x64df570: 'slice_panic'}

# 20-byte users. E differs from A only in its last byte; Z is the deployer.
USERS = {'A': bytes([0x10] * 20), 'E': bytes([0x10] * 19 + [0x11]), 'B': bytes([0x20] * 20),
         'C': bytes([0x30] * 20), 'D': bytes([0x40] * 20), 'Z': bytes([0x7f] * 20)}
for k in range(12):
    USERS['u%d' % k] = bytes([0x60, k] + [0] * 18)
NAME = {v: k for k, v in USERS.items()}


def m(*entries):
    """A map in ring order: (action, 'users') pairs; users are names joined by '+'; '' is empty."""
    return [(a, [u for u in users.split('+') if u]) for a, users in entries]


def g(action, user):
    return (1, action, user)


def r(action, user):
    return (0, action, user)


# name: (row kind, ring (cap, head) or None for the length, map, inputs)
VECTORS = [
    ('grant-new-action', 'hip3', None, m(), [g(9, 'A')]),
    ('grant-second-user', 'hip3', None, m((9, 'A')), [g(9, 'B')]),
    ('grant-present-user', 'hip3', None, m((9, 'A')), [g(9, 'A')]),
    ('grant-sorted-users', 'hip3', None, m(), [g(9, 'C'), g(9, 'A'), g(9, 'E')]),
    ('grant-rank-middle', 'hip3', None, m((8, 'A'), (22, 'A'), (0, 'A')), [g(14, 'B')]),
    ('grant-rank-front', 'hip3', None, m((14, 'A'), (0, 'A')), [g(8, 'B')]),
    ('grant-rank-star-last', 'hip3', None, m((8, 'A'), (22, 'A'), (0, 'A')), [g(7, 'B')]),
    ('grant-rank-star-between', 'hip3', None, m((22, 'A'), (0, 'A'), (7, 'A')), [g(5, 'B')]),
    ('grant-many-actions', 'hip3', None, m(), [g(5, 'A'), g(22, 'A'), g(0, 'B'), g(9, 'C'), g(8, 'D')]),
    ('grant-wrapped-ring', 'hip3', (4, 3), m((9, 'A'), (14, 'B'), (2, 'C')), [g(10, 'D')]),
    ('revoke-last-user', 'hip3', None, m((9, 'A')), [r(9, 'A')]),
    ('revoke-one-of-two', 'hip3', None, m((9, 'A+B')), [r(9, 'A')]),
    ('revoke-absent-user', 'hip3', None, m((9, 'A')), [r(9, 'B')]),
    ('revoke-absent-action', 'hip3', None, m((14, 'A')), [r(9, 'A')]),
    ('revoke-middle-action', 'hip3', None, m((8, 'A'), (9, 'B'), (22, 'C')), [r(9, 'B')]),
    ('revoke-all', 'hip3', None, m((9, 'A'), (10, 'B')), [r(9, 'A'), r(10, 'B')]),
    ('grant-then-revoke', 'hip3', None, m((9, 'A')), [g(9, 'B'), r(9, 'A')]),
    ('untouched-empty-set', 'hip3', None, m((9, ''), (10, 'A')), [g(10, 'B')]),
    ('no-items-empty-set', 'hip3', None, m((9, ''), (14, 'A'), (3, '')), []),
    ('no-items', 'hip3', None, m((9, 'A'), (2, 'B')), []),
    ('three-users', 'hip3', None, m((9, 'A+B')), [g(9, 'C')]),
    ('four-users', 'hip3', None, m((9, 'A+B+C')), [g(9, 'D')]),
    ('four-then-revoke', 'hip3', None, m((9, 'A+B+C')), [g(9, 'D'), r(9, 'A')]),
    ('untouched-four-users', 'hip3', None, m((9, 'A+B+C+D'), (10, '')), [g(10, 'A')]),
    ('twelve-grants', 'hip3', None, m(), [g(9, 'u%d' % k) for k in range(12)]),
    ('deployer-grant', 'hip3', None, m((9, 'A')), [g(9, 'Z')]),
    ('deployer-revoke', 'hip3', None, m((9, 'A')), [r(9, 'Z')]),
    ('deployer-after-change', 'hip3', None, m((9, 'A')), [g(9, 'B'), g(10, 'Z')]),
    ('duplicate-grant', 'hip3', None, m(), [g(9, 'A'), g(9, 'A')]),
    ('duplicate-grant-revoke', 'hip3', None, m((9, 'A')), [g(9, 'A'), r(9, 'A')]),
    ('same-user-two-actions', 'hip3', None, m(), [g(9, 'A'), g(10, 'A')]),
    ('same-user-star-and-outer', 'hip3', None, m(), [g(1, 'A'), g(9, 'A')]),
    ('main-row', 'main', None, m((9, 'A')), [g(9, 'B')]),
    ('grant-wrapped-ring-grow', 'hip3', (3, 2), m((9, 'A'), (14, 'B'), (2, 'C')), [g(10, 'D')]),
    ('revoke-on-empty-map', 'hip3', None, m(), [r(9, 'A')]),
    ('four-then-deployer', 'hip3', None, m((9, 'A+B+C')), [g(9, 'D'), g(10, 'Z')]),
    ('four-then-duplicate', 'hip3', None, m((9, 'A+B+C')), [g(9, 'D'), g(9, 'D')]),
    ('duplicate-apart', 'hip3', None, m(), [g(9, 'A'), g(10, 'B'), r(9, 'A')]),
]

# Single-byte code patches: (VA, new byte, what changes).
CONTROLS = [
    (0x448cb2b, 0x00, 'deployer option Some -> None (0x448cb27)'),
    (0x448caf5, 0xf4, 'Main row status 0xf3 -> 0xf4 (0x448caf1)'),
    (0x469e661, 0x85, 'allowed test je -> jne (0x469e660)'),
    (0x469e54c, 0x85, 'seen-pair found je -> jne (0x469e54b)'),
    (0x469e9a6, 0x04, 'users per action 3 -> 4 (0x469e9a2)'),
    (0x3ce9710, 0xc3, 'empty-set retain skipped (ret at 0x3ce9710)'),
    (0x4552e89, 0x09, 'search-loop element rank k - 8 -> k - 9 (0x4552e86)'),
]

# Static anchors: (VA, kind, expected target or immediate, what it shows).
ANCHORS = [
    (0x2c4a7ef, 'callgot', 0x448cad0, 'raw 11 body -> apply step through GOT 0x64e7c68'),
    (0x2c4a7a4, 'callgot', 0x446b070, 'raw 11 body -> row by DEX name through GOT 0x64e6c18'),
    (0x2c489db, 'cmp r14', 0x65, 'raw 11: more than 100 items -> 0x158'),
    (0x2c49cf0, 'cmp rbp', 0x65, 'raw 11: DEX name longer than 100 bytes -> 0x158'),
    (0x448cb46, 'call', 0x469e2e0, 'apply step -> changes on a cloned map'),
    (0x469e674, 'call', 0x3cc80a0, 'allowed: map entry'),
    (0x469e67e, 'call', 0x3f195e0, 'allowed: or_default'),
    (0x469e76e, 'call', 0x3cc80a0, 'refused: map entry'),
    (0x469e778, 'call', 0x3f195e0, 'refused: or_default'),
    (0x469e788, 'call', 0x3903190, 'refused: remove the user'),
    (0x469e460, 'call', 0x3708fc0, 'allowed: insert the user'),
    (0x469e7a4, 'call', 0x3ce9710, 'after the list: drop empty sets'),
    (0x3cc81bd, 'call', 0x4552d70, 'entry: ring rank binary search'),
    (0x3cc8307, 'call', 0x35bf6c0, 'entry: B-tree search'),
    (0x3f19656, 'call', 0x4547e30, 'or_default: ring insert at the searched index'),
    (0x3ce976c, 'call', 0x454e780, 'retain: ring form'),
]
STRINGS = [(0x7db323, b'cannot set deployer as sub-deployer'), (0x7db346, b'SetSubDeployerInput'),
           (0x7db359, b'variant'), (0x7db360, b'allowed'), (0x7db367, b'too many sub-deployers'),
           (0x7db37d, b'duplicate sub-deployer')]
BODY_TABLE = 0x60a848            # post-authorization raw-tag table of the deploy dispatcher
RAW11_BODY = 0x2c489c7


class Harness:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = x.Machine(image, patches)
        self.m.real = frozenset(BODIES)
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

    # allocator and libc ------------------------------------------------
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

    def memcmp(self, m):
        a, b, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        left, right = m.memory.bytes_at(a, n), m.memory.bytes_at(b, n)
        m.regs[x.RAX] = 0 if left == right else (1 if left > right else (1 << 64) - 1)

    def bcmp(self, m):
        a, b, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        m.regs[x.RAX] = int(m.memory.bytes_at(a, n) != m.memory.bytes_at(b, n)) if n else 0

    def _panic(name):
        def hook(self, m):
            raise x.Halt('panic slot ' + name)
        return hook
    alloc_error = _panic('alloc_error')
    abort = _panic('abort')
    panic_770 = _panic('0x64df770')
    panic_830 = _panic('0x64df830')
    panic_520 = _panic('0x64df520')
    panic_848 = _panic('0x64df848')
    alloc_490 = _panic('0x64df490')
    bounds_panic = _panic('bounds')
    unwrap_failed = _panic('unwrap')
    slice_panic = _panic('slice')

    # images -----------------------------------------------------------
    def address_set(self, at, users):
        """BTreeSet<[u8; 20]> {root, height, length} at `at`; at most 11 users fit one leaf."""
        keys = sorted(USERS[u] for u in users)
        if not keys:
            for j, value in enumerate((0, 0, 0)):
                self.put(at + 8 * j, value)
            return
        leaf = self.alloc(LEAF, 8)
        self.put(leaf, 0)
        for i, key in enumerate(keys):
            self.m.memory.put_bytes(leaf + 8 + 20 * i, key)
        self.put(leaf + 0xe4, 0, 2)
        self.put(leaf + 0xe6, len(keys), 2)
        for j, value in enumerate((leaf, 0, len(keys))):
            self.put(at + 8 * j, value)

    def read_set(self, at):
        root, height, length = (self.get(at + 8 * j) for j in range(3))
        out = []

        def walk(node, h):
            n = self.get(node + 0xe6, 2)
            for i in range(n + 1):
                if h:
                    walk(self.get(node + 0xe8 + 8 * i), h - 1)
                if i < n:
                    out.append(self.m.memory.bytes_at(node + 8 + 20 * i, 20))
        if root:
            walk(root, height)
        if len(out) != length:
            raise x.Halt('set length %d != %d keys' % (length, len(out)))
        return out

    def ring(self, at, ring, entries):
        cap, head = ring or (max(len(entries), 1), 0)
        ptr = self.alloc(32 * cap, 8)
        for i, (action, users) in enumerate(entries):
            element = ptr + 32 * ((head + i) % cap)
            self.put(element, action)
            self.address_set(element + 8, users)
        for j, value in enumerate((cap, ptr, head, len(entries))):
            self.put(at + 8 * j, value)

    def read_ring(self, at):
        cap, ptr, head, n = (self.get(at + 8 * j) for j in range(4))
        if cap == NONE:
            raise x.Halt('B-tree map form not decoded here')
        out = []
        for i in range(n):
            element = ptr + 32 * ((head + i) % cap)
            out.append((self.get(element, 1), [NAME.get(k, k.hex()) for k in self.read_set(element + 8)]))
        return out

    def run(self, kind, ring, entries, items):
        self.m.memory.reset()
        self.top = x.HEAP_BASE + 0x40
        self.events = []
        row = self.alloc(0x510, 8)
        self.put(row + 0x378, NONE if kind == 'main' else 0)
        schema = self.alloc(0x90, 8)
        self.put(row + 0x4a0, schema)
        self.ring(schema + 0x50, ring, entries)
        self.m.memory.put_bytes(schema + 0x70, USERS['Z'])
        before = self.read_ring(schema + 0x50)
        vec = self.alloc(24, 8)
        data = self.alloc(22 * len(items), 1) if items else 1
        for i, (allowed, action, user) in enumerate(items):
            self.m.memory.put_bytes(data + 22 * i, bytes([allowed, action]) + USERS[user])
        for j, value in enumerate((len(items), data, len(items))):
            self.put(vec + 8 * j, value)
        out = self.alloc(0x70, 8)
        self.m.run(APPLY, {x.RDI: out, x.RSI: row, x.RDX: vec})
        status = self.get(out, 2)
        outcome = '%#x' % status
        if status == 0xf0:
            n = self.get(out + 0x18)
            outcome += ':' + self.m.memory.bytes_at(self.get(out + 0x10), n).decode()
        after = self.read_ring(schema + 0x50)
        if status != 0x1a2 and after != before:
            raise x.Halt('map changed on a rejection')
        return outcome, after


def check_static(image, failures):
    blob = image.blob
    relative = image.relative()
    for start, (end, role) in sorted(BODIES.items()):
        s, e = image.exact_fde(start)
        if e != end:
            failures.append('%s %#x FDE end %#x != %#x' % (role, start, e, end))
        body = bytes(blob[image.offset(s):image.offset(s) + (e - s)])
        print('%-48s %#x..%#x %5d B sha256 %s' % (role, s, e, e - s, hashlib.sha256(body).hexdigest()))
    for va, kind, want, what in ANCHORS:
        raw = bytes(blob[image.offset(va):image.offset(va) + 8])
        got = None
        if kind == 'call' and raw[0] == 0xe8:
            got = va + 5 + int.from_bytes(raw[1:5], 'little', signed=True)
        elif kind == 'callgot' and raw[:2] == bytes((0xff, 0x15)):
            got = relative.get(va + 6 + int.from_bytes(raw[2:6], 'little', signed=True))
        elif kind == 'cmp r14' and raw[:3] == bytes((0x49, 0x83, 0xfe)):
            got = raw[3]
        elif kind == 'cmp rbp' and raw[:3] == bytes((0x48, 0x83, 0xfd)):
            got = raw[3]
        print('anchor %#x %-8s %-10s %s' % (va, kind, '-' if got is None else '%#x' % got, what))
        if got != want:
            failures.append('anchor %#x: %s != %#x' % (va, got, want))
    for va, text in STRINGS:
        got = bytes(blob[image.offset(va):image.offset(va) + len(text)])
        print('string %#x %2d B %r' % (va, len(text), got.decode('latin-1')))
        if got != text:
            failures.append('string at %#x differs' % va)
    at = image.offset(BODY_TABLE + 4 * 11)
    body = BODY_TABLE + int.from_bytes(blob[at:at + 4], 'little', signed=True)
    print('dispatcher body table %#x[11] = %#x' % (BODY_TABLE, body))
    if body != RAW11_BODY:
        failures.append('body table entry 11 is %#x' % body)


def fmt_map(entries):
    return ' '.join('%d:{%s}' % (a, ','.join(users)) for a, users in entries) or 'empty'


def fmt_items(items):
    return ' '.join('%s%d:%s' % ('+' if allowed else '-', action, user) for allowed, action, user in items) or '-'


def derive(image, patches=None, safe=False):
    h = Harness(image, patches)
    rows = []
    for name, kind, ring, entries, items in VECTORS:
        try:
            outcome, after = h.run(kind, ring, entries, items)
            rows.append((name, kind, '-' if ring is None else '%d/%d' % ring, fmt_map(entries),
                         fmt_items(items), outcome, fmt_map(after) if outcome == '0x1a2' else 'unchanged'))
        except x.Halt as err:
            if not safe:
                raise
            rows.append((name, kind, '-', fmt_map(entries), fmt_items(items), 'halt: %s' % err, '-'))
    return rows, h


def render(rows):
    users = ['# user\t%s\t%s' % (name, USERS[name].hex()) for name in sorted(USERS)]
    head = ('# vector\trow\tring cap/head (- = packed)\tmap before (action:{users} in ring order)'
            '\titems (+ allowed, - refused; action:user)\toutcome\tmap after')
    return '\n'.join(users + ['# deployer (schema+0x70)\tZ', head] + ['\t'.join(r) for r in rows]) + '\n'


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
    rows, h = derive(image)
    text = render(rows)
    for r in rows:
        print('%-26s %-40s -> %-40s %s' % (r[0], r[4][:40], r[5][:40], r[6][:60]))
    covered = {}
    for va in h.m.seen:
        start = image.fde(va)[0]
        covered[start] = covered.get(start, 0) + 1
    print('steps %d; instructions executed per body: %s' % (
        h.m.steps, ', '.join('%#x:%d' % kv for kv in sorted(covered.items()))))
    for start in BODIES:
        if start not in covered:
            failures.append('body %#x never runs' % start)
    for va, byte, what in CONTROLS:
        other, _ = derive(image, {va: byte}, safe=True)
        changed = sum(a != b for a, b in zip(rows, other))
        print('control %#x %02x->%02x %-44s %2d/%d records change' % (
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
