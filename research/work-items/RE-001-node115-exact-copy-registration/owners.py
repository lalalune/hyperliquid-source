"""Which component a copy belongs to, from the copy's own evidence.

A copy inherits the owner of its source window only when nothing about the copy itself names one. Evidence, in
this order: a reviewed caller chain with key literals (REVIEWED); a proved row of RE-001-node115-function-owners that rests on the function's own type string or panic
Locations; the other methods of a vtable that holds the copy; the functions that reference the copy.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
import csv
import gzip
import re
import struct

from equiv import ROOT

TABLE = ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'
OWN = ('own-type', 'own-location', 'crate-location')
SYSROOT = {'sysroot:core': 'rust-core', 'sysroot:alloc': 'rust-alloc', 'sysroot:std': 'rust-std'}
# Containers, codecs and small shared types. Their callers say who uses the code, not whose it is.
SHARED = ('foundation', 'serialization', 'l1-shared', 'constants')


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


class Owners:
    def __init__(self, im, windows, starts):
        """windows: registered node115 windows without this packet's own; starts: the copies to place."""
        self.im = im
        with gzip.open(TABLE, 'rt') as f:
            self.table = {int(r['start_va'], 16): r for r in csv.DictReader(f, delimiter='\t')}
        self.registered = {w['start']: w for w in windows}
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

    def place(self, r):
        """(component, dependency or None, rule, evidence) for record r."""
        s, inherited = r['start'], r['component']
        if s in REVIEWED:
            component, keys, chain = REVIEWED[s]
            return component, None, 'reviewed', {'keys': keys, 'chain': list(chain)}
        if 'dependency' in r:
            return inherited, r['dependency'], 'dependency', 'shared upstream code; the component is the research allocation'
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
