#!/usr/bin/env python3
"""RE-007 #3920: run node #115 raw 5 (setFeeRecipient) from the deploy dispatcher entry to its return.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. Each vector builds an exchange image, a
raw 5 action image (tag byte 5, recipient at +1, DEX name String at +0x18) and
a caller, then runs the dispatcher 0x2c47660 from its entry until it returns.

Exchange fields the arm reads (offsets from the dispatcher's second argument):
  +0x80    spot clearinghouse; user states +0x378 ptr, +0x380 len, +0x388 table,
           +0x3a8/+0x3b0 hash keys, 0x70-byte entries, address at +0x58
  +0x7b8, +0x7b9  the two account-class flags
  +0x7c0   DEX rows (cap, ptr, len), 0x510 bytes each; user states of a row
           +0x68 ptr, +0x70 len, +0x78 table, +0x98/+0xa0 hash keys, 0x98-byte
           entries, address at +0x80
  +0x968   account records, 0x60-byte entries (+0x970 ptr, +0x978 len, +0x980
           table, +0x9a0/+0x9a8 keys), address at +0x48, class byte at +0x44
  +0xa18   vaults by address, ring (0xd0-byte elements) or B-tree

Real code: every body in BODIES. Tables with more than one entry are built with
the hash that the target's own hasher returns in the interpreter. Modelled:
malloc, free, memcmp/bcmp, memcpy and the panic slots (packet
RE-010-node115-sub-deployer-table-insert), and the completed state of the Once
word of the fallback account record 0x64fd9b0 (as in
RE-007-i3920-register-asset-adapter).

The record is the result (byte +0, status word +0x10) and the fee recipient
override of every HIP-3 row (schema +0x99 tag, +0x9a address). All other bytes
of the exchange image, rows, schemas and tables must be unchanged, and a
rejection must change nothing.

    python3 research/work-items/RE-007-i3920-set-fee-recipient/verify.py [--write]
"""
import argparse
import hashlib
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ACTION = ROOT / 'research' / 'work-items' / 'RE-010-node115-set-sub-deployers-action' / 'verify.py'
_spec = importlib.util.spec_from_file_location('set_sub_deployers_action', ACTION)
act = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(act)
ins, x = act.ins, act.x

ORACLE = HERE / 'oracle.tsv'
NONE = 1 << 63
DISPATCH = 0x2c47660
HASH_USERS, HASH_CLASS = 0x4717440, 0x2b6e540

BODIES = {
    DISPATCH: (0x2c4d2e9, 'deploy dispatcher'),
    0x446af70: (0x446b06e, 'row by name, payload stage (GOT 0x64e6a68)'),
    0x446b070: (0x446b16e, 'row by name, raw 5 body (GOT 0x64e6c18)'),
    0x44e0810: (0x44e0b5a, 'status drop (from 0x446b002)'),
    0x469e170: (0x469e2d2, 'sub-deployer membership'),
    0x4552d70: (0x4553089, 'ring rank binary search'),
    HASH_USERS: (0x47175ab, 'address hash (user tables)'),
    0x45927a0: (0x4592977, 'hasher write (from 0x47174b4)'),
    0x3ee6740: (0x3ee687c, 'find in a DEX user table'),
    0x3bfcf60: (0x3bfd012, 'spot user state exists (GOT 0x64e7880)'),
    0x3ee69c0: (0x3ee6aec, 'find in the spot user table'),
    0x2d9a810: (0x2d9a8f2, 'vault map contains'),
    0x24cd450: (0x24cd62d, 'vault ring binary search'),
    0x2a8a770: (0x2a8a8df, 'account record or static fallback'),
    HASH_CLASS: (0x2b6e6ab, 'address hash (account table)'),
    0x2b41610: (0x2b417e7, 'hasher write (from 0x2b6e5b4)'),
    0x26fe6d0: (0x26fe80c, 'find in the account table'),
}
GOT_REAL = {0x64e6a68: 0x446af70, 0x64e6c18: 0x446b070, 0x64e7880: 0x3bfcf60}
FALLBACK_SLOT, FALLBACK = 0x64e71a8, 0x64fd9b0

# (VA, kind, expected target or immediate, what it shows)
ANCHORS = [
    (0x2c4799d, 'cmp rcx', 0x64, 'payload arm: DEX name longer than 100 bytes -> 0x158'),
    (0x2c47a0d, 'callgot', 0x446af70, 'payload arm: row by name'),
    (0x2c494b5, 'call', HASH_USERS, 'body: hash the recipient for a DEX user table'),
    (0x2c494e5, 'call', 0x3ee6740, 'body: find it in the DEX user table'),
    (0x2c49b17, 'callgot', 0x3bfcf60, 'body: no DEX user, spot user state'),
    (0x2c49b59, 'call', 0x2d9a810, 'body: vault map contains'),
    (0x2c4a750, 'call', 0x2a8a770, 'body: account record of the recipient'),
    (0x2c4aff1, 'callgot', 0x446b070, 'body: row by name again'),
]
TABLES = [(0x60a7a8, 0x2c4798f, 'payload-stage'), (0x60a800, 0x2c48345, 'permission selector'),
          (0x60a848, 0x2c493ad, 'body'), (0x5fe5ac, 0x2948163, 'admission selection 0x2947ff0')]
ERROR_TEXT = (0x7de047, b'Invalid perp DEX fee recipient')     # Display arm 0x46f127d of status 377

CONTROLS = [
    ({0x2c47990: 0x10}, 'name String offset +0x18 -> +0x10 (mov ebp at 0x2c4798f)'),
    ({0x2c48346: 0x0c}, 'permission selector 11 -> 12 (0x2c48345)'),
    ({0x2c49458: 0x85}, 'DEX user compare je -> jne (0x2c49457)'),
    ({0x2c49463: 0x05}, 'DEX row step 0x510 broken (0x2c4945d)'),
    ({0x2c49aeb: 0x88}, 'spot table +0x80 -> +0x88 (0x2c49ae8)'),
    ({0x2c49b24: 0x00}, 'spot miss je +0x45 -> +0 (0x2c49b23)'),
    ({0x2c49b65: 0x85}, 'vault test je -> jne (0x2c49b64)'),
    ({0x2c4a71d: 0x85}, 'zero recipient je -> jne (0x2c4a71c)'),
    ({0x2c4a75a: 0x05}, 'class 4 -> 5 (0x2c4a759)'),
    ({0x2c4a768: 0xb9}, 'class 4 flag +0x7b8 -> +0x7b9 (0x2c4a765)'),
    ({0x2c4af8f: 0x03}, 'class bound 2 -> 3 (0x2c4af8e)'),
    ({0x2c4b048: 0x00}, 'override tag 1 -> 0 (0x2c4b042)'),
    ({0x2c4b056: 0x9b}, 'override address +0x9a -> +0x9b (0x2c4b052)'),
]


def seq(start):
    return bytes(range(start, start + 20))


# R is the usual recipient; R2 differs from it in the last byte, R3 in the
# first byte. Z is every row's deployer, A a sub-deployer.
USERS = {'0': bytes(20), 'R': seq(0x40), 'R2': seq(0x40)[:19] + b'\x99', 'R3': b'\x99' + seq(0x41)[:19],
         'S': seq(0x60), 'T': seq(0x80), 'U': seq(0xa0), 'V': seq(0xc0), 'Z': ins.USERS['Z'],
         'A': ins.USERS['A'], 'B': ins.USERS['B']}
NAME = {v: k for k, v in USERS.items()}
MAIN = ('', 'main', 0, '', '', '-')


def dex(name, state=0, users='', grants='', fee='-'):
    """name spec, kind, disabled byte, users of the row, 'action:user' grants, override before"""
    return (name, 'hip3', state, users, grants, fee)


def case(label, rows=None, caller='Z', name='abc', to='R', spot='', vaults='', tree=False, classes='', flags=(0, 0)):
    return (label, rows or [MAIN, dex('abc')], caller, name, to, spot, vaults, tree, classes, flags)


TWO = [MAIN, dex('abc', fee='S'), dex('xyz', users='U')]


def vectors():
    yield case('spot-one', spot='R')
    yield case('spot-many', spot='S T R U')
    yield case('spot-other', spot='S')
    yield case('spot-many-others', spot='S T R2 R3')
    yield case('nowhere')
    yield case('main-user', [(*MAIN[:3], 'R', '', '-'), dex('abc')])
    yield case('main-users', [(*MAIN[:3], 'S T R', '', '-'), dex('abc')])
    yield case('own-user', [MAIN, dex('abc', users='R')])
    yield case('last-dex-user', [MAIN, dex('abc', users='R2'), dex('xyz', users='S R3'), dex('pqr', users='T R')])
    yield case('dex-near-misses', [MAIN, dex('abc', users='R2'), dex('xyz', users='R3 R2 S')])
    yield case('near-misses-then-spot', [MAIN, dex('abc', users='R2')], spot='R')
    yield case('to-deployer', to='Z', spot='Z')
    yield case('to-deployer-unknown', to='Z')
    yield case('to-self-sub-deployer', [MAIN, dex('abc', grants='11:A')], caller='A', to='A', spot='A')
    yield case('zero-known', to='0', spot='0')
    yield case('zero-unknown', to='0')
    yield case('zero-class-4', to='0', spot='0', classes='0:4')
    yield case('zero-class-3', to='0', spot='0', classes='0:3')
    yield case('zero-vault', to='0', spot='0', vaults='0')
    yield case('replace', [MAIN, dex('abc', fee='S')], spot='R')
    yield case('same-again', [MAIN, dex('abc', fee='R')], spot='R')
    yield case('refused-keeps', [MAIN, dex('abc', fee='S')])
    yield case('first-row-only', TWO, spot='R')
    yield case('second-row-only', TWO, name='xyz', spot='R')
    for tree in (False, True):
        tag = '-tree' if tree else '-ring'
        yield case('vault' + tag, spot='R', vaults='R', tree=tree)
        yield case('vault-many' + tag, spot='R', vaults='S R T U', tree=tree)
        yield case('vault-others' + tag, spot='R', vaults='S R2 T R3', tree=tree)
        yield case('vault-unknown' + tag, vaults='R', tree=tree)
        yield case('vault-class-4' + tag, spot='R', vaults='R', tree=tree, classes='R:4')
    for klass in range(7):
        for flags in ((0, 0), (0, 1), (1, 0), (1, 1)):
            yield case('class-%d-%d%d' % (klass, *flags), spot='R', classes='R:%d' % klass, flags=flags)
    yield case('class-of-other', spot='R', classes='R2:4')
    yield case('class-many', spot='R', classes='S:0 R:4 T:1')
    yield case('class-many-pass', spot='R', classes='S:4 R:1 T:4')
    yield case('class-of-caller', spot='R', classes='Z:4')
    yield case('unknown-class-4', classes='R:4')
    yield case('stranger', caller='B', spot='R')
    yield case('stranger-unknown', caller='B')
    yield case('granted-11', [MAIN, dex('abc', grants='11:A')], caller='A', spot='R')
    yield case('granted-11-unknown', [MAIN, dex('abc', grants='11:A')], caller='A')
    yield case('granted-others', [MAIN, dex('abc', grants='9:A 10:A 12:A 17:A')], caller='A', spot='R')
    yield case('granted-other-dex', [MAIN, dex('abc'), dex('xyz', grants='11:A')], caller='A', spot='R')
    for state in (1, 2, 3):
        yield case('disabled-%d' % state, [MAIN, dex('abc', state)], spot='R')
    yield case('disabled-stranger', [MAIN, dex('abc', 1)], caller='B')
    yield case('other-dex-disabled', [MAIN, dex('abc'), dex('xyz', 1)], spot='R')
    yield case('main-row', name='""', spot='R')
    yield case('unknown-dex', name='qqq', spot='R')
    yield case('prefix', name='ab', spot='R')
    yield case('name-100', [MAIN, dex('N*100')], name='N*100', spot='R')
    yield case('name-101', [MAIN, dex('N*101')], name='N*101', spot='R')
    yield case('name-101-stranger', caller='B', name='N*101')


VECTORS = list(vectors())


class Harness(act.Harness):
    def __init__(self, image, patches=None):
        self.image = image
        self.m = x.Machine(image, patches)
        self.m.real = frozenset(BODIES)
        relative = image.relative()
        for slot, target in {**GOT_REAL, FALLBACK_SLOT: FALLBACK}.items():
            if relative.get(slot) != target:
                raise x.EvidenceError('GOT %#x does not relocate to %#x' % (slot, target))
            self.m.memory.statics[slot] = target
        # The Once word of the lazy fallback record reads as completed (3 in the file).
        self.m.memory.statics[FALLBACK + 0x40] = 0
        self.m.slots = {}
        for k, (slot, name) in enumerate(sorted(ins.SLOTS.items())):
            self.m.memory.statics[slot] = x.MARK_BASE + 1 + k
            self.m.slots[x.MARK_BASE + 1 + k] = getattr(self, name)
        self.events, self.sizes = [], {}

    def user_table(self, at, hasher, stride, key, users, fill=None):
        """IndexMap {cap, ptr, len, table {ctrl, mask, growth, items}, keys} at `at`; 16 buckets."""
        ptr = self.zeroed(stride * len(users), 8) if users else 8
        for i, user in enumerate(users):
            self.m.memory.put_bytes(ptr + stride * i + key, USERS[user])
            if fill:
                fill(ptr + stride * i, i)
        for j, value in enumerate((len(users), ptr, len(users))):
            self.put(at + 8 * j, value)
        buckets = self.zeroed(8 * 16 + 32, 16)
        ctrl = buckets + 8 * 16
        self.m.memory.put_bytes(ctrl, b'\xff' * 32)
        k0, k1 = 0x0123456789abcdef, 0xfedcba9876543210
        self.put(at + 0x38, k0)
        self.put(at + 0x40, k1)
        used = set()
        for i, user in enumerate(users):
            if len(users) < 2:
                break                     # length 1 is compared in place, without the table
            probe = self.zeroed(24)
            self.m.memory.put_bytes(probe, USERS[user])
            self.m.run(hasher, {x.RDI: k0, x.RSI: k1, x.RDX: probe})
            h = self.m.regs[x.RAX]
            slot = h & 15
            while slot in used:
                slot = (slot + 1) & 15
            used.add(slot)
            for mirror in (slot, slot + 16):
                self.put(ctrl + mirror, h >> 57, 1)
            self.put(ctrl - 8 * (slot + 1), i)
        for j, value in enumerate((ctrl, 15, 14 - len(users), len(users))):
            self.put(at + 0x18 + 8 * j, value)

    def vault_map(self, at, users, tree):
        keys = sorted(USERS[u] for u in users)
        if tree:
            # Leaf keys at +0x7f0, length u16 at +0x8ce, edges at +0x8d0.
            def node(items, edges=()):
                n = self.zeroed(0x930, 8)
                for i, key in enumerate(items):
                    self.m.memory.put_bytes(n + 0x7f0 + 20 * i, key)
                self.put(n + 0x8ce, len(items), 2)
                for i, edge in enumerate(edges):
                    self.put(n + 0x8d0 + 8 * i, edge)
                return n
            if len(keys) > 2:
                root, height = node(keys[1:2], (node(keys[:1]), node(keys[2:]))), 1
            else:
                root, height = node(keys), 0
            values = (NONE, root, height, len(keys))
        else:
            cap = len(keys) + 2           # packed at the end, so longer rings wrap
            head = cap - 1 if keys else 0
            ptr = self.zeroed(0xd0 * cap, 8)
            for i, key in enumerate(keys):
                self.m.memory.put_bytes(ptr + 0xd0 * ((head + i) % cap), key)
            values = (cap, ptr, head, len(keys))
        for j, value in enumerate(values):
            self.put(at + 8 * j, value)

    def run(self, vector):
        _, rows, caller, name, to, spot, vaults, tree, classes, flags = vector
        self.m.memory.reset()
        self.top = x.HEAP_BASE + 0x40
        self.events = []
        ctx = self.zeroed(0x1000)
        table = self.zeroed(0x510 * len(rows), 8)
        schemas = []
        for i, (label, kind, state, users, grants, fee) in enumerate(rows):
            row = table + 0x510 * i
            self.user_table(row + 0x60, HASH_USERS, 0x98, 0x80, users.split())
            self.put(row + 0x50, i)
            self.put(row + 0x378, NONE if kind == 'main' else 0)
            self.put(row + 0x468, state, 1)
            schema = self.zeroed(0xb0, 8)
            self.put(row + 0x4a0, schema)
            self.string(schema, act.expand(label or '""'))
            pairs = sorted((int(g.split(':')[0]), [g.split(':')[1]]) for g in grants.split())
            self.ring(schema + 0x50, None, pairs)
            self.m.memory.put_bytes(schema + 0x70, USERS['Z'])
            if fee != '-':
                self.put(schema + 0x99, 1, 1)
                self.m.memory.put_bytes(schema + 0x9a, USERS[fee])
            if kind == 'hip3':
                schemas.append(schema)
        for j, value in enumerate((len(rows), table, len(rows))):
            self.put(ctx + 0x7c0 + 8 * j, value)
        self.put(ctx + 0x7b8, flags[0], 1)
        self.put(ctx + 0x7b9, flags[1], 1)
        self.user_table(ctx + 0x80 + 0x370, HASH_USERS, 0x70, 0x58, spot.split())
        records = [c.split(':') for c in classes.split()]
        self.user_table(ctx + 0x968, HASH_CLASS, 0x60, 0x48, [u for u, _ in records],
                        lambda at, i: self.put(at + 0x44, int(records[i][1]), 1))
        self.vault_map(ctx + 0xa18, vaults.split(), tree)
        action = self.zeroed(0xa0, 8)
        self.put(action, 5, 1)
        self.m.memory.put_bytes(action + 1, USERS[to])
        self.string(action + 0x18, act.expand(name))
        who = self.zeroed(0x18)
        self.m.memory.put_bytes(who, USERS[caller])
        out = self.zeroed(0x100)
        first, size = x.HEAP_BASE + 0x40, out - x.HEAP_BASE - 0x40
        before = bytes(self.m.memory.bytes_at(first, size))
        self.m.run(DISPATCH, {x.RDI: out, x.RSI: ctx, x.RDX: who, x.RCX: action})
        after = bytes(self.m.memory.bytes_at(first, size))
        tag = self.get(out, 1)
        if tag == 0xe:
            result = '0xe'
        elif tag == 0xf:
            result = '0xf:%#x' % self.get(out + 0x10, 2)
        else:
            raise x.Halt('result byte %#x' % tag)
        overrides = {s + 0x99 + k - first for s in schemas for k in range(21)}
        moved = {k for k in range(size) if before[k] != after[k]}
        if not moved <= overrides or (moved and tag != 0xe):
            raise x.Halt('bytes outside the override changed')
        fees = []
        for s in schemas:
            present, user = self.get(s + 0x99, 1), self.m.memory.bytes_at(s + 0x9a, 20)
            if present > 1:
                raise x.Halt('override tag %d' % present)
            fees.append(NAME.get(bytes(user), bytes(user).hex()) if present else '-')
        return result, ' '.join(fees)


def check_static(image, failures):
    blob, relative = image.blob, image.relative()
    for start, (end, role) in sorted(BODIES.items()):
        s, e = image.exact_fde(start)
        if e != end:
            failures.append('%s %#x FDE end %#x != %#x' % (role, start, e, end))
        body = bytes(blob[image.offset(s):image.offset(s) + (e - s)])
        print('%-44s %#x..%#x %5d B sha256 %s' % (role, s, e, e - s, hashlib.sha256(body).hexdigest()))
    for va, kind, want, what in ANCHORS:
        raw = bytes(blob[image.offset(va):image.offset(va) + 8])
        got = None
        if kind == 'call' and raw[0] == 0xe8:
            got = va + 5 + int.from_bytes(raw[1:5], 'little', signed=True)
        elif kind == 'callgot' and raw[:2] == b'\xff\x15':
            got = relative.get(va + 6 + int.from_bytes(raw[2:6], 'little', signed=True))
        elif kind == 'cmp rcx' and raw[:3] == b'\x48\x83\xf9':
            got = raw[3]
        print('anchor %#x %-8s %-10s %s' % (va, kind, '-' if got is None else '%#x' % got, what))
        if got != want:
            failures.append('anchor %#x: %s != %#x' % (va, got, want))
    for base, want, what in TABLES:
        at = image.offset(base + 4 * 5)
        got = base + int.from_bytes(blob[at:at + 4], 'little', signed=True)
        print('table %#x[5] = %#x (%s)' % (base, got, what))
        if got != want:
            failures.append('table %#x entry 5 is %#x' % (base, got))
    at, text = ERROR_TEXT
    got = bytes(blob[image.offset(at):image.offset(at) + len(text)])
    print('string %#x %r' % (at, got.decode('latin-1')))
    if got != text:
        failures.append('string at %#x differs' % at)
    byte = blob[image.offset(FALLBACK + 0x3c)]
    print('static account record %#x class byte +0x3c = %d' % (FALLBACK, byte))
    if byte:
        failures.append('static record class byte is %d' % byte)


def fmt_rows(rows):
    return '; '.join('%s,%s,%d,%s,%s,%s' % (n or '""', k, s, u.replace(' ', '+') or '-', g.replace(' ', '+') or '-', f)
                     for n, k, s, u, g, f in rows)


def derive(image, patches=None, safe=False):
    h = Harness(image, patches)
    out = []
    for vector in VECTORS:
        label, rows, caller, name, to, spot, vaults, tree, classes, flags = vector
        try:
            result, fees = h.run(vector)
        except (x.Halt, x.EvidenceError, x.Panicked) as err:
            if not safe:
                raise
            result, fees = 'halt: %s' % err, '-'
        out.append((label, fmt_rows(rows), caller, name, to, spot or '-', vaults or '-', 'tree' if tree else 'ring',
                    classes or '-', '%d %d' % flags, result, fees))
    return out, h


def render(rows):
    users = ['# user\t%s\t%s' % (name, USERS[name].hex()) for name in sorted(USERS)]
    head = ('# vector\trows (name,kind,disabled byte,users,sub-deployers,override before)\tcaller\tDEX name\trecipient'
            '\tspot users\tvaults\tvault map\taccount classes\tflags +0x7b8 +0x7b9\tresult\toverrides after, HIP-3 rows')
    return '\n'.join(users + ['# deployer of every row\tZ', head] + ['\t'.join(r) for r in rows]) + '\n'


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
    counts = {}
    for r in rows:
        counts[r[10]] = counts.get(r[10], 0) + 1
    print('%d records: %s' % (len(rows), ', '.join('%s %d' % kv for kv in sorted(counts.items()))))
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
        print('control %-20s %-52s %2d/%d records change%s' % (
            ' '.join('%#x:%02x->%02x' % (va, image.blob[image.offset(va)], byte) for va, byte in patches.items()),
            what, len(changed), len(rows), (' (' + ', '.join(changed[:3]) + ')') if changed else ''))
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
