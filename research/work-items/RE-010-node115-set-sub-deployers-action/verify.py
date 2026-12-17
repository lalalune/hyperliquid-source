#!/usr/bin/env python3
"""RE-010 #3920: run node #115 raw 11 (setSubDeployers) from the deploy dispatcher entry to its return.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. Each vector builds an exchange context
whose row vector (context +0x7c0: cap, ptr, len; 0x510-byte rows) holds a Main
row and HIP-3 rows, a raw 11 action image (tag byte 11, DEX name String at +8,
Vec of 22-byte items at +0x20) and a caller, then runs the dispatcher 0x2c47660
from its real entry until it returns.

Real code: the dispatcher, both row lookups by name (0x446af70 through GOT
0x64e6a68 in the payload stage, 0x446b070 through GOT 0x64e6c18 in the raw 11
body), and the apply step 0x448cad0 with the 26 functions it reaches. Those 26
and the allocator, libc and panic models are imported from
research/work-items/RE-010-node115-sub-deployer-table-insert/verify.py, so this
packet re-checks their FDE extents and digests too. Modelled: malloc, free,
realloc, memcpy, memmove, memcmp/bcmp and the panic slots.

The record is the dispatcher's result: byte +0 (0xe success, 0xf error), then
for an error the status word at +0x10 and, for 0x158, the word at +0x28 or,
for 0xf0, the message (+0x20 ptr, +0x28 len); and the sub-deployer map of every
HIP-3 row afterwards. A rejection must leave every map as it was. The records
must equal oracle.tsv, which
src/dex-registry/tests/set_sub_deployers_action_emulated.rs replays against
DexRegistry::set_sub_deployers.

Item specs are space-separated tokens: `refuse*N` stands for N refused items,
item k (from 0 within the token) naming action k % 23 and user u(k // 23); the
other tokens list items as in the insert packet (`+action:user`,
`-action:user`); `-` alone is the empty list. Name specs: `N*100` is 100 bytes
of `N`; `""` is the empty name.

    python3 research/work-items/RE-010-node115-set-sub-deployers-action/verify.py [--write]
"""
import argparse
import hashlib
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
INSERT = ROOT / 'research' / 'work-items' / 'RE-010-node115-sub-deployer-table-insert' / 'verify.py'
_spec = importlib.util.spec_from_file_location('sub_deployer_table_insert', INSERT)
ins = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ins)
x = ins.x

ORACLE = HERE / 'oracle.tsv'
NONE = 1 << 63
DISPATCH = 0x2c47660

BODIES = dict(ins.BODIES)
BODIES.update({
    DISPATCH: (0x2c4d2e9, 'deploy dispatcher'),
    0x446af70: (0x446b06e, 'row by name, payload stage (GOT 0x64e6a68)'),
    0x446b070: (0x446b16e, 'row by name, raw 11 body (GOT 0x64e6c18)'),
    0x44e0810: (0x44e0b5a, 'status drop (empty name, from 0x446b002)'),
})
GOT_REAL = dict(ins.GOT_REAL)
GOT_REAL.update({0x64e6a68: 0x446af70, 0x64e6c18: 0x446b070})

ANCHORS = [
    (0x2c4799d, 'cmp rcx', 0x64, 'raw 11 payload arm: DEX name longer than 100 bytes -> 0x158'),
    (0x2c47a0d, 'callgot', 0x446af70, 'name arm: row by name'),
    (0x2c489db, 'cmp r14', 0x65, 'raw 11 body: more than 100 items -> 0x158'),
    (0x2c49cf0, 'cmp rbp', 0x65, 'raw 11 body: DEX name longer than 100 bytes -> 0x158'),
    (0x2c4a7a4, 'callgot', 0x446b070, 'raw 11 body: row by name'),
    (0x2c4a7ef, 'callgot', 0x448cad0, 'raw 11 body: apply step'),
]
BODY_TABLE, RAW11_BODY = 0x60a848, 0x2c489c7    # post-authorization raw-tag table
RAW_TABLE, RAW11_ARM = 0x60a7a8, 0x2c47994       # payload-stage raw-tag table

# Code patches ({VA: new byte}, what changes). The second one lets 101-byte
# names past the payload arm, so the raw 11 body's own name check answers; the
# third also raises that check's bound.
CONTROLS = [
    ({0x2c489de: 0x66}, 'item bound 0x65 -> 0x66 (cmp r14 at 0x2c489db)'),
    ({0x2c479a0: 0x65}, 'arm name bound 0x64 -> 0x65 (cmp rcx at 0x2c4799d)'),
    ({0x2c479a0: 0x65, 0x2c49cf3: 0x66}, 'arm and body name bounds +1 (also 0x2c49cf0)'),
    ({0x2c4a800: 0x84}, 'apply status jne -> je (0x2c4a7ff)'),
    ({0x2c4b0a4: 0x0d}, 'success byte 0xe -> 0xd (0x2c4b0a1)'),
    ({0x2c483db: 0x84}, 'owner-only test jne -> je (0x2c483da)'),
]


def refuse(n):
    return [(0, k % 23, 'u%d' % (k // 23)) for k in range(n)]


def mixed(*parts):
    """(spec, items) for explicit items followed by refusal runs: a list part
    is explicit items, an int part is refuse(that many), counted from k = 0."""
    specs, items = [], []
    for part in parts:
        if isinstance(part, int):
            specs.append('refuse*%d' % part)
            items += refuse(part)
        else:
            specs.append(ins.fmt_items(part))
            items += part
    return ' '.join(specs), items


def expand(spec):
    if spec == '""':
        return b''
    if '*' in spec:
        byte, count = spec.split('*')
        return byte.encode() * int(count)
    return spec.encode()


STD = [('main', '""', 0, []), ('hip3', 'abc', 0, [(9, ['A'])])]


def std(state):
    return [STD[0], ('hip3', 'abc', state, [(9, ['A'])])]


B = [(1, 9, 'B')]
VECTORS = [
    # (name, rows, caller, DEX name spec, items or (spec, items))
    ('ok-grant', STD, 'Z', 'abc', B),
    ('ok-no-items', STD, 'Z', 'abc', []),
    ('revoke-to-empty', STD, 'Z', 'abc', [(0, 9, 'A')]),
    ('items-100', STD, 'Z', 'abc', ('refuse*100', refuse(100))),
    ('items-101', STD, 'Z', 'abc', ('refuse*101', refuse(101))),
    # The item bound comes before the apply step even when applying would
    # matter: the same first item at 100 items grants B, and with 101 items
    # under the item-bound control it grants B or answers the deployer 0xf0.
    ('items-100-grant-first', STD, 'Z', 'abc', mixed(B, 99)),
    ('items-101-grant-first', STD, 'Z', 'abc', mixed(B, 100)),
    ('items-101-deployer-first', STD, 'Z', 'abc', mixed([(1, 9, 'Z')], 100)),
    ('items-101-stranger', STD, 'B', 'abc', ('refuse*101', refuse(101))),
    ('items-101-unknown-dex', STD, 'Z', 'qqq', ('refuse*101', refuse(101))),
    ('items-101-disabled', std(1), 'Z', 'abc', ('refuse*101', refuse(101))),
    ('name-100', [STD[0], ('hip3', 'N*100', 0, [])], 'Z', 'N*100', B),
    ('name-101', [STD[0], ('hip3', 'N*101', 0, [])], 'Z', 'N*101', B),
    ('name-101-items-102', [STD[0], ('hip3', 'N*101', 0, [])], 'Z', 'N*101', ('refuse*102', refuse(102))),
    ('name-101-stranger', [STD[0], ('hip3', 'N*101', 0, [])], 'B', 'N*101', B),
    ('name-101-unregistered', STD, 'Z', 'N*101', B),
    ('unknown-dex', STD, 'Z', 'qqq', B),
    ('prefix-name', STD, 'Z', 'ab', B),
    ('empty-name', STD, 'Z', '""', B),
    ('user-disabled', std(1), 'Z', 'abc', B),
    ('validator-disabled', std(2), 'Z', 'abc', B),
    ('migrated', std(3), 'Z', 'abc', B),
    ('disabled-stranger', std(1), 'B', 'abc', B),
    ('stranger', STD, 'B', 'abc', B),
    ('sub-deployer-caller', STD, 'A', 'abc', B),
    ('deployer-item', STD, 'Z', 'abc', [(1, 9, 'Z')]),
    ('too-many', STD, 'Z', 'abc', [(1, 9, 'B'), (1, 9, 'C'), (1, 9, 'D')]),
    ('duplicate', STD, 'Z', 'abc', [(1, 9, 'B'), (0, 9, 'B')]),
    ('second-row', [STD[0], STD[1], ('hip3', 'xyz', 0, [(10, ['B'])])], 'Z', 'xyz', [(1, 10, 'C')]),
]


class Harness(ins.Harness):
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
        for k, (slot, name) in enumerate(sorted(ins.SLOTS.items())):
            self.m.memory.statics[slot] = x.MARK_BASE + 1 + k
            self.m.slots[x.MARK_BASE + 1 + k] = getattr(self, name)
        self.events, self.sizes = [], {}

    def zeroed(self, size, align=16):
        at = self.alloc(size, align)
        self.m.memory.put_bytes(at, bytes(size))
        return at

    def string(self, at, text):
        ptr = self.zeroed(len(text), 1) if text else 1
        if text:
            self.m.memory.put_bytes(ptr, text)
        for j, value in enumerate((len(text), ptr, len(text))):
            self.put(at + 8 * j, value)

    def run(self, rows, caller, dex, items):
        self.m.memory.reset()
        self.top = x.HEAP_BASE + 0x40
        self.events = []
        ctx = self.zeroed(0x800)
        table = self.zeroed(0x510 * len(rows), 8)
        schemas = []
        for i, (kind, name, state, entries) in enumerate(rows):
            row = table + 0x510 * i
            self.put(row + 0x378, NONE if kind == 'main' else 0)
            self.put(row + 0x468, state, 1)
            schema = self.zeroed(0x90, 8)
            self.put(row + 0x4a0, schema)
            self.string(schema, expand(name))
            self.ring(schema + 0x50, None, entries)
            self.m.memory.put_bytes(schema + 0x70, ins.USERS['Z'])
            if kind == 'hip3':
                schemas.append(schema)
        for j, value in enumerate((len(rows), table, len(rows))):
            self.put(ctx + 0x7c0 + 8 * j, value)
        before = [self.read_ring(s + 0x50) for s in schemas]
        action = self.zeroed(0xa0, 8)
        self.put(action, 11, 1)
        self.string(action + 8, expand(dex))
        data = self.zeroed(22 * len(items), 1) if items else 1
        for i, (allowed, act, user) in enumerate(items):
            self.m.memory.put_bytes(data + 22 * i, bytes([allowed, act]) + ins.USERS[user])
        for j, value in enumerate((len(items), data, len(items))):
            self.put(action + 0x20 + 8 * j, value)
        who = self.zeroed(0x18)
        self.m.memory.put_bytes(who, ins.USERS[caller])
        out = self.zeroed(0x100)
        self.m.run(DISPATCH, {x.RDI: out, x.RSI: ctx, x.RDX: who, x.RCX: action})
        tag = self.get(out, 1)
        if tag == 0xe:
            result = '0xe'
        elif tag == 0xf:
            status = self.get(out + 0x10, 2)
            result = '0xf:%#x' % status
            if status == 0x158:
                result += ':%d' % self.get(out + 0x28)
            elif status == 0xf0:
                result += ':' + self.m.memory.bytes_at(self.get(out + 0x20), self.get(out + 0x28)).decode()
        else:
            raise x.Halt('result byte %#x' % tag)
        after = [self.read_ring(s + 0x50) for s in schemas]
        if tag != 0xe and after != before:
            raise x.Halt('a map changed on a rejection')
        return result, after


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
        if kind == 'callgot' and raw[:2] == bytes((0xff, 0x15)):
            got = relative.get(va + 6 + int.from_bytes(raw[2:6], 'little', signed=True))
        elif kind == 'cmp rcx' and raw[:3] == bytes((0x48, 0x83, 0xf9)):
            got = raw[3]
        elif kind == 'cmp r14' and raw[:3] == bytes((0x49, 0x83, 0xfe)):
            got = raw[3]
        elif kind == 'cmp rbp' and raw[:3] == bytes((0x48, 0x83, 0xfd)):
            got = raw[3]
        print('anchor %#x %-8s %-10s %s' % (va, kind, '-' if got is None else '%#x' % got, what))
        if got != want:
            failures.append('anchor %#x: %s != %#x' % (va, got, want))
    for table, want, what in ((RAW_TABLE, RAW11_ARM, 'payload-stage'), (BODY_TABLE, RAW11_BODY, 'body')):
        at = image.offset(table + 4 * 11)
        got = table + int.from_bytes(blob[at:at + 4], 'little', signed=True)
        print('dispatcher %s table %#x[11] = %#x' % (what, table, got))
        if got != want:
            failures.append('%s table entry 11 is %#x' % (what, got))


def fmt_rows(rows):
    return '; '.join('main' if kind == 'main' else '%s state=%d %s' % (name, state, ins.fmt_map(entries))
                     for kind, name, state, entries in rows)


def derive(image, patches=None, safe=False):
    h = Harness(image, patches)
    out = []
    for name, rows, caller, dex, items in VECTORS:
        spec, items = items if isinstance(items, tuple) else (ins.fmt_items(items), items)
        try:
            result, after = h.run(rows, caller, dex, items)
            maps = '; '.join(ins.fmt_map(m) for m in after) if result == '0xe' else 'unchanged'
        except x.Halt as err:
            if not safe:
                raise
            result, maps = 'halt: %s' % err, '-'
        out.append((name, fmt_rows(rows), caller, dex, spec, result, maps))
    return out, h


def render(rows):
    users = ['# user\t%s\t%s' % (name, ins.USERS[name].hex()) for name in sorted(ins.USERS)]
    head = ('# vector\trows (Main, then name state=byte +0x468 map)\tcaller\tDEX name'
            '\titems\tresult (+0 [: +0x10 status [: 0x158 word +0x28 | 0xf0 message]])'
            '\tHIP-3 maps after, in row order')
    return '\n'.join(users + ['# deployer of every row (schema+0x70)\tZ', head]
                     + ['\t'.join(r) for r in rows]) + '\n'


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
        print('%-22s %-6s %-3s %-12s %-40s -> %-44s %s' % (
            r[0], r[3][:6], r[2], r[4][:12], r[1][:40], r[5][:44], r[6][:40]))
    covered = {}
    for va in h.m.seen:
        start = image.fde(va)[0]
        covered[start] = covered.get(start, 0) + 1
    print('steps %d; instructions executed per body: %s' % (
        h.m.steps, ', '.join('%#x:%d' % kv for kv in sorted(covered.items()))))
    for start in BODIES:
        if start not in covered:
            failures.append('body %#x never runs' % start)
    for start in covered:
        if start not in BODIES:
            failures.append('code outside the listed bodies ran: %#x' % start)
    for patches, what in CONTROLS:
        other, _ = derive(image, patches, safe=True)
        changed = [a[0] for a, b in zip(rows, other) if a != b]
        print('control %-26s %-46s %2d/%d records change%s' % (
            ' '.join('%#x:%02x->%02x' % (va, image.blob[image.offset(va)], byte) for va, byte in patches.items()),
            what, len(changed), len(rows), (' (' + ', '.join(changed[:4]) + ')') if changed else ''))
        for a, b in [(a, b) for a, b in zip(rows, other) if a != b][:4]:
            print('    %-22s %s -> %s' % (a[0], a[5], b[5]))
        if not changed:
            failures.append('control %s not detected' % what)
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
