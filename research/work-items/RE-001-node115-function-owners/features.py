"""Evidence that a function of node #115 carries itself: Locations, serde type names, vtable slots, copies."""
import collections, hashlib, json, re, struct, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from catalogue import owner as path_owner  # noqa: E402

FIRST = re.compile(r'(?:base|db|evm_rpc|global_constants|info_server|l1|net_utils|node)/src/')
BINCODE = 'z_forks/bincode-fork/src/'
# Code that every other layer calls: shared collections and locks, number types, the wire codec, constants.
LOW = re.compile(r'base/|global_constants/|l1/src/qtys/|l1/src/asset/|l1/src/wire_qty|z_forks/bincode-fork/')
KIND = r'(?:tuple struct|unit struct|newtype struct|struct variant|tuple variant|newtype variant|unit variant|struct|enum)'
COUNTED = re.compile(KIND + r' ([A-Z]\w*)(?:::\w+)? with \d+ elements?')
PLAIN = re.compile(KIND + r' ([A-Z]\w*)(?:::\w+)?')


class Features:
    def __init__(self, image, functions):
        self.image, self.functions = image, functions
        self.by = {f[0]: f for f in functions}
        self.size = {f[0]: f[1] - f[0] for f in functions}
        self.index = {f[0]: i for i, f in enumerate(functions)}
        self.components = json.loads((ROOT / 'research/components.json').read_text())['components']
        self.locations, self.types, self.texts = {}, {}, {}
        for va, end, _, _, _, refs, texts, _, _ in functions:
            locs, strings = set(), {t for _, _, t in texts}
            for _, kind, to in refs:
                if kind != 'branch' and image.inside('.data.rel.ro', to, 16):
                    loc = image.location(to)
                    if loc:
                        locs.add(loc)
                    elif kind == 'lea':
                        t = image.slice_at(to)
                        if t:
                            strings.add(t)
            named = {m[1] for t in strings for m in [COUNTED.fullmatch(t)] if m}
            if not named and end - va <= 64:
                named = {m[1] for t in strings for m in [PLAIN.fullmatch(t)] if m}
            self.locations[va], self.types[va], self.texts[va] = locs, named, strings
        self._name_tables()
        self.component = {}
        for p in {x[0] for s in self.locations.values() for x in s}:
            if p.startswith(BINCODE):
                self.component[p] = path_owner('bincode_fork/' + p[len(BINCODE):], self.components)
            elif FIRST.match(p):
                self.component[p] = path_owner(p.replace('/src/', '/', 1), self.components)
        self._travel()
        self._callers()
        self._vtables()
        self._classes()

    def _name_tables(self):
        """Static arrays of two or more identifiers (serde's field and variant lists) and the one type that uses each."""
        length, users = {}, collections.defaultdict(set)
        self.name_tables = collections.defaultdict(set)
        for f in self.functions:
            for _, kind, to in f[5]:
                if kind != 'lea' or not self.image.inside('.data.rel.ro', to, 16):
                    continue
                if to not in length:
                    n = 0
                    while n < 2:
                        t = self.image.slice_at(to + 16 * n)
                        if not t or not re.fullmatch(r'\w+', t):
                            break
                        n += 1
                    length[to] = n
                if length[to] == 2:
                    self.name_tables[f[0]].add(to)
                    users[to] |= self.types[f[0]]
        self.table_type = {p: next(iter(t)) for p, t in users.items() if len(t) == 1}

    def _travel(self):
        """A Location travels when functions holding it also hold Locations of two or more other components.

        That is what inlining a small accessor into many callers looks like, so such a Location does not show the owner.
        """
        beside = collections.defaultdict(set)
        for locs in self.locations.values():
            first = {x for x in locs if x[0] in self.component}
            for x in first:
                beside[x] |= {self.component[y[0]] for y in first} - {self.component[x[0]]}
        self.travels = {x for x, s in beside.items() if len(s) >= 2}

    def _callers(self):
        self.callers = collections.defaultdict(set)
        for f in self.functions:
            for _, _, to in f[4]:
                if to in self.by and to != f[0]:
                    self.callers[to].add(f[0])
            for _, kind, to in f[5]:
                if kind == 'lea' and to in self.by and to != f[0]:
                    self.callers[to].add(f[0])

    def _vtables(self):
        """Vtables in .data.rel.ro: drop glue or null, size, alignment, then methods."""
        self.vtables, rel, im = [], self.image.relative, self.image
        self.drop_slots, self.method_slots = set(), collections.defaultdict(set)
        base, _, length, _ = im.sections['.data.rel.ro']
        for p in range(base, base + length - 24, 8):
            drop = rel.get(p)
            if drop is not None and drop not in self.by or p + 8 in rel or p + 16 in rel or rel.get(p + 24) not in self.by:
                continue
            size, align = struct.unpack('<QQ', im.read('.data.rel.ro', p + 8, 16))
            null = struct.unpack('<Q', im.read('.data.rel.ro', p, 8))[0]
            if align not in (1, 2, 4, 8, 16, 32, 64, 128) or size % align or size >= 1 << 24 or (drop is None and null):
                continue
            methods, q = [], p + 24
            while q < base + length and rel.get(q) in self.by and len(methods) < 64:
                if methods and q + 8 not in rel and q + 16 not in rel and q + 16 < base + length:
                    s, a = struct.unpack('<QQ', im.read('.data.rel.ro', q + 8, 16))
                    if a in (1, 2, 4, 8, 16, 32, 64, 128) and s % a == 0 and s < 1 << 24 and rel.get(q + 24) in self.by:
                        break
                methods.append(rel[q])
                q += 8
            self.vtables.append((p, drop, size, align, tuple(methods)))
            if drop is not None:
                self.drop_slots.add(drop)
            for m in methods:
                self.method_slots[m].add(p)

    def _operand(self, to):
        loc = self.image.location(to) if self.image.inside('.data.rel.ro', to, 24) else None
        if loc:
            return repr(loc)
        t = self.image.slice_at(to)
        return 'text ' + t if t else '%x' % to

    def _classes(self):
        """Coarsest grouping where members have equal masked bytes and equal or same-group destinations."""
        group = {f[0]: f[3] for f in self.functions}
        operands = {}
        for f in self.functions:
            operands[f[0]] = [to if to in self.by else self._operand(to) for _, _, to in sorted(
                [(a, 0, t) for a, _, t in f[4]] + [(a, 1, t) for a, _, t in f[5]])]
        count = len(set(group.values()))
        while True:
            new = {}
            for va, ops in operands.items():
                h = hashlib.blake2b(group[va], digest_size=10)
                for o in ops:
                    h.update(group[o] if isinstance(o, int) else o.encode() + b'\0')
                new[va] = h.digest()
            n = len(set(new.values()))
            group = new
            if n == count:
                break
            count = n
        self.group = group
        self.members = collections.defaultdict(list)
        for va, g in group.items():
            self.members[g].append(va)
        self.masked = collections.defaultdict(list)
        for f in self.functions:
            self.masked[f[3]].append(f[0])
