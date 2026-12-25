"""Which component a copy belongs to, from the copy's own evidence.

A copy inherits the owner of its source window only when nothing about the copy itself names one. Evidence, in
this order: a reviewed caller chain with key literals (REVIEWED); the variant names that a derived Debug body
prints; a row of the storage owner audit; a proved row of RE-001-node115-function-owners that rests on the
function's own type string or panic Locations; the other methods of a vtable that holds the copy; the functions
that reference the copy.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
import csv
import gzip
import re
import struct

from equiv import ROOT

TABLE = ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'
MOVES = ROOT / 'research/work-items/RE-001-node115-function-owners/moved-windows.tsv'
OWN = ('own-type', 'own-location', 'crate-location')
AUDIT = ROOT / 'research/work-items/RE-009-i3910-storage-owner-audit/audit.tsv'
# The derived Debug of a fieldless enum is the same 44 bytes for every enum; only its two name tables differ.
# First variants -> (component, dependency or None, enum). The variant lists are read from the node. That they
# belong to the named enum is an inference from the published crate sources, except for LogSettings: its Debug
# body 0x1544270 prints this enum as the `level` field.
ENUMS = {
    ('EmptyHost', 'IdnaError', 'InvalidPort'): ('foundation', 'vendored-crates', 'url ParseError'),
    ('Idle', 'Busy', 'Disabled'): ('foundation', 'vendored-crates', 'hyper h1 KA'),
    ('Size', 'SizeLws', 'Extension'): ('foundation', 'vendored-crates', 'hyper ChunkedState'),
    ('Start', 'Size', 'SizeLws'): ('foundation', 'vendored-crates', 'hyper ChunkedState with Start'),
    ('InactiveStreamId', 'UnexpectedFrameType', 'PayloadTooBig'): ('foundation', 'vendored-crates', 'h2 UserError'),
    ('User', 'Library', 'Remote'): ('foundation', 'vendored-crates', 'h2 Initiator'),
    ('Data', 'Headers', 'Priority'): ('foundation', 'vendored-crates', 'h2 frame Kind'),
    ('Call', 'CallCode', 'DelegateCall'): ('foundation', 'vendored-crates', 'revm CallScheme'),
    ('NotFound', 'PermissionDenied', 'ConnectionRefused'): ('foundation', 'rust-std', 'std io ErrorKind'),
    ('Error', 'Warn', 'Info'): ('foundation', None, 'level enum of LogSettings'),
}
SYSROOT = {'sysroot:core': 'rust-core', 'sysroot:alloc': 'rust-alloc', 'sysroot:std': 'rust-std'}
# Containers, codecs and small shared types. Their callers say who uses the code, not whose it is.
SHARED = ('foundation', 'serialization', 'l1-shared', 'constants')


def recorded_moves():
    """start -> (component, dependency or None) of the last reviewed owner move recorded for a copy of this packet."""
    with MOVES.open() as f:
        return {int(r['start_va'], 16): (r['new_component'], r['new_dependency'] or None)
                for r in csv.DictReader(f, delimiter='\t') if r['window_id'].startswith(('node115-xcopy-', 'node115-dcopy-'))}


# start: (component, key literals the copy loads, its caller chain up to a registered serializer)
REVIEWED = {
    0x24019c0: ('orderbook', 'sn', (0x23ffcc0, 0x253c230, 0x25a08a0, 0x23f93d0)),
    0x2401c00: ('orderbook', 'sn', (0x24000f0, 0x257b380, 0x25a8ab0, 0x23f91c0)),
    0x4496bf0: ('orderbook', 'sn', (0x4495c70, 0x4612fc0, 0x465fc00, 0x38ce3e0)),
    0x4496e30: ('orderbook', 'sn', (0x4496060, 0x4611990, 0x465d9c0, 0x38ce1d0)),
    0x5191ae0: ('orderbook', 'sn', (0x5190f00, 0x5064030, 0x507e130, 0x5915720, 0x5090450, 0x5914780)),
    0x5191d20: ('orderbook', 'sn', (0x51905a0, 0x5013e50, 0x5070a40, 0x5915930, 0x507e2a0, 0x5914090)),
    0x276f530: ('staking', 'et', (0x2577080, 0x25a3bf0, 0x276fba0)),
    0x4225c80: ('staking', 'et', (0x4625830, 0x46501e0, 0x4226880)),
    0x593e680: ('staking', 'et', (0x4ffef60, 0x50902f0, 0x593e940)),
}


NEWTYPE = {
    'Oid': 'orderbook', 'BridgeEpoch': 'bridge', 'TokenName': 'assets', 'ScaledVlm': 'fees', 'RawVlm': 'fees',
    'FpDecimal': 'l1-shared', 'Pdi': 'assets', 'Round': 'l1-shared', 'NRounds': 'l1-shared', 'CSigner': 'staking',
    'MaxLeverage': 'risk', 'RawLeverage': 'risk'}
H2 = ('foundation', 'vendored-crates')
NAMED_DOC = '''start: (component, dependency or None, kind, name). newtype: the copy loads the type name it passes to
deserialize_newtype_struct. variants: the copy indexes a .data.rel.ro table whose first entry is this variant name.
twin-dependency: the source window now carries this dependency tag.
decoded-variants: 'Type: names'; the name visitor of this unit-enum decoder, at most two calls away, loads the table
that starts with these variant names (types: RE-001-node115-unit-enum-type-ties, RE-015-node115-chain-awsname-decoders).'''
NAMED = {
    **{s: (NEWTYPE[n], None, 'newtype', n) for s, n in (
        (0x23f6e00, 'Oid'), (0x38ccc40, 'Oid'), (0x25d5db0, 'BridgeEpoch'), (0x4469d40, 'BridgeEpoch'),
        (0x5a02000, 'MaxLeverage'), (0x5aee600, 'RawLeverage'), (0x25e1f20, 'TokenName'), (0x421b240, 'TokenName'),
        (0x4d7e5b0, 'TokenName'), (0x28957b0, 'ScaledVlm'), (0x469a340, 'ScaledVlm'), (0x5479ac0, 'ScaledVlm'),
        (0x57cdde0, 'RawVlm'), (0x2bbbb20, 'FpDecimal'), (0x4215150, 'FpDecimal'), (0x2bc8ef0, 'Pdi'),
        (0x4527380, 'Pdi'), (0x4d7e420, 'Pdi'), (0x2d15bc0, 'Round'), (0x4524ae0, 'Round'),
        (0x535eac0, 'NRounds'), (0x53d4ab0, 'CSigner'))},
    0x15a0230: (*H2, 'variants', 'InactiveStreamId'), 0x16f0f60: (*H2, 'variants', 'InactiveStreamId'),
    0x16c67c0: (*H2, 'variants', 'User'), 0x24a7840: (*H2, 'variants', 'User'),
    0x17aab70: (*H2, 'variants', 'Data'), 0x177dc70: (*H2, 'variants', 'UnexpectedEndOfStream'),
    0x15ea2a0: ('foundation', 'rust-std', 'variants', 'NotFound'),
    0x16c6e70: ('foundation', 'rust-std', 'variants', 'NotFound'),
    0x24a63b0: ('foundation', 'rust-std', 'variants', 'NotFound'),
    0x51ad190: ('action-wire', None, 'variants', 'Alo'), 0x25eacf0: ('action-wire', None, 'variants', 'Alo'),
    **{s: ('foundation', 'rust-core', 'twin-dependency', 'rust-core') for s in (
        0x15ea8c0, 0x162a720, 0x1629a30, 0x16a0de0, 0x2c7bfa0)},
    **{s: ('constants', None, 'decoded-variants', 'Chain: Local/Sandbox/Testnet/Mainnet') for s in (0x14bcbe0, 0x467f590)},
    0x3d4f010: ('exchange', None, 'decoded-variants', 'BoleOperation: borrow/supply/repay/withdraw'),
    **{s: ('action-wire', None, 'decoded-variants', 'SignatureTrackerName: d/v/l/a') for s in (0x28dca60, 0x46aefe0)},
}


class Owners:
    def __init__(self, im, windows, starts):
        """windows: registered node115 windows without this packet's own; starts: the copies to place."""
        self.im = im
        with gzip.open(TABLE, 'rt') as f:
            self.table = {int(r['start_va'], 16): r for r in csv.DictReader(f, delimiter='\t')}
        with AUDIT.open() as f:
            self.audit = {int(r['start'], 16): r for r in csv.DictReader(f, delimiter='\t')
                          if r['state'] == 'registered' and r['owner']}
        self.registered = {w['start']: w for w in windows}
        self.moves = recorded_moves()
        self.slots, self.callers = defaultdict(list), defaultdict(set)
        wanted = set(starts)
        relro = next(s for s in im.sec if s['name'] == '.data.rel.ro')
        got = {}
        for slot, v in im.rel.items():
            if v in wanted:
                if relro['address'] <= slot < relro['address'] + relro['size']:
                    self.slots[v].append(slot)
                else:
                    got[slot] = v
        text = next(s for s in im.sec if s['name'] == '.text')
        code, base = im.read(text['address'], text['size']), text['address']
        order = sorted(im.frames)
        # rel32 calls and jumps, LEA, and loads or calls through a GOT slot; each hit is then decoded.
        pattern = rb'(?=(?:([\xe8\xe9])|[\x48\x4c][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]|\xff[\x15\x25])(....))'
        for m in re.finditer(pattern, code, re.S):
            dst = base + m.end(2) + struct.unpack('<i', m[2])[0]
            s = dst if dst in wanted else got.get(dst)
            if s is None:
                continue
            i = bisect_right(order, base + m.start()) - 1
            at, field = order[i], base + m.start(2)
            if at != s and any(at + o == field for o, _, _, _ in im.refs(at)[1]):
                self.callers[s].add(at)

    def component(self, f):
        """The first-party component that owns f, or None."""
        w = self.registered.get(f)
        if w is not None:
            return None if 'dependency' in w else w['component']
        r = self.table.get(f)
        if r and r['class'] == 'proved' and r['rule'] in OWN and r['owner'].startswith('component:'):
            return r['owner'].split(':', 1)[1]
        return None

    def header(self, p):
        """p starts a vtable: a destructor or null, then size and alignment."""
        im = self.im
        raw = im.read(p, 24)
        if raw is None or len(raw) < 24 or p + 8 in im.rel or p + 16 in im.rel:
            return False
        drop, size, align = struct.unpack('<QQQ', raw)
        if p in im.rel:
            if im.rel[p] not in im.frames:
                return False
        elif drop:
            return False
        return 0 < align <= 4096 and align & (align - 1) == 0 and size % align == 0 and size < 1 << 24

    def vtable(self, slot):
        """(vtable address, its methods) for the vtable that holds slot, or None."""
        im, p = self.im, slot
        while not self.header(p):
            if im.rel.get(p) not in im.frames or slot - p > 512:
                return None
            p -= 8
            if p not in im.rel and not self.header(p):
                p -= 16             # skip back over alignment and size to the destructor slot
                if not self.header(p):
                    return None
        out, q = [], p + 24
        while im.rel.get(q) in im.frames and not self.header(q):
            out.append(im.rel[q])
            q += 8
        return (p, out) if out and (slot == p or p + 24 <= slot < q) else None

    def enum_names(self, s):
        """Variant names printed by s, if s is the 44-byte derived Debug of a fieldless enum; else None."""
        im = self.im
        if im.frames[s] - s != 44:
            return None
        data = sorted(x[2] for x in im.refs(s)[1] if x[1] != 'c')
        if len(data) != 2:
            return None
        for lengths, offsets in (data, data[::-1]):
            out = []
            while len(out) < 64:
                i = len(out)
                if lengths < offsets <= lengths + 8 * i or offsets < lengths <= offsets + 4 * i:
                    break
                n, d = im.read(lengths + 8 * i, 8), im.read(offsets + 4 * i, 4)
                if not n or not d or not 0 < int.from_bytes(n, 'little') < 60:
                    break
                name = im.read(offsets + struct.unpack('<i', d)[0], int.from_bytes(n, 'little'))
                if not name or not re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]*', name):
                    break
                out.append(name.decode())
            if len(out) > 1:
                return out
        return None

    def place(self, r):
        """(component, dependency or None, rule, evidence) for record r. A recorded move wins over the rules below it."""
        found = self.placed_by_rule(r)
        move = self.moves.get(r['start'])
        if move is None or found[2] in ('own-name', 'reviewed') or found[:2] == move:
            return found
        return *move, 'recorded-move', f'{MOVES.relative_to(ROOT)}; without it: {found[0]}/{found[1] or "-"} by {found[2]}'

    def placed_by_rule(self, r):
        s, inherited = r['start'], r['component']
        if s in NAMED:
            component, dependency, kind, name = NAMED[s]
            return component, dependency, 'own-name', {'kind': kind, 'name': name}
        if s in REVIEWED:
            component, keys, chain = REVIEWED[s]
            return component, None, 'reviewed', {'keys': keys, 'chain': list(chain)}
        if 'dependency' in r:
            return inherited, r['dependency'], 'dependency', 'shared upstream code; the component is the research allocation'
        names = self.enum_names(s)
        own = names and ENUMS.get(tuple(names[:3]))
        if own:
            return own[0], own[1], 'enum-names', own[2] + ': ' + ' '.join(names)
        if s in self.audit:
            t = self.audit[s]
            return t['owner'], None, 'owner-audit', t['rule'] + ': ' + t['basis']
        t = self.table[s]
        if t['class'] == 'proved' and t['rule'] in OWN:
            kind, name = t['owner'].split(':', 1)
            if kind == 'component':
                return name, None, t['rule'], t['evidence']
            return 'foundation', SYSROOT.get(t['owner'], 'vendored-crates'), t['rule'], f"{t['owner']}: {t['evidence']}"
        votes, seen = Counter(), []
        for slot in sorted(self.slots[s]):
            v = self.vtable(slot)
            if v:
                for m in v[1]:
                    c = self.component(m) if m != s else None
                    if c:
                        votes[c] += 1
                        seen.append([v[0], m, c])
        if len(votes) == 1:
            return next(iter(votes)), None, 'vtable', seen[:6]
        if inherited not in SHARED:
            votes, seen = Counter(), []
            for f in sorted(self.callers[s]):
                c = self.component(f)
                if c:
                    votes[c] += 1
                    seen.append([f, c])
            if len(votes) == 1 and next(iter(votes)) not in SHARED:
                return next(iter(votes)), None, 'callers', seen[:6] + ([f'of {len(self.callers[s])} references'])
        return inherited, None, 'inherited', f'no single owner in its own type strings, vtables or {len(self.callers[s])} references'
