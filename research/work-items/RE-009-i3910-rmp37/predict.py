"""Prediction receives only the redacted image and the compiler inputs."""
from collections import Counter, defaultdict
from functools import cache
import re
from struct import iter_unpack, pack_into, unpack_from

import capstone as cs
from inputs import ROOTS, ENUM, SYSTEM, MAP, RECEIPT, LENGTH, frame, sha
from unwind_compare_115 import require

PARENT = 0x1968f20
BIN = 0x183e710
INFO = 0x1fba100


def one(values, why):
    s = set(values)
    require(len(s) == 1, f'{why} has {len(s)} candidates')
    return next(iter(s))


def place(row, a, targets):
    b = bytearray.fromhex(row['raw'])
    assignments = []
    require(set(targets) == {f[0] for f in row['fields']}, 'complete prediction')
    for k, kind, add in row['fields']:
        target = targets[k]
        # targets are effective instruction references. In the second switch,
        # both references name the same symbol, at offsets 0 and 900.
        symbol = target - (add+4)
        d = symbol + add - (a+k)
        pack_into('<i', b, k, d)
        assignments.append(dict(offset=k, kind=kind, addend=add, symbol_base=hex(symbol),
                                destination=hex(target), displacement=d))
    return bytes(b), assignments


class Search:
    def __init__(self, t, compiler):
        self.t = t
        self.compiled = compiler
        self.fd = {a: row['end']-a for a, row in t.fdes.items()}
        require(set(ROOTS).isdisjoint(self.fd), 'withheld FDE entered search')
        self.bylen = defaultdict(list)
        for a, n in self.fd.items():
            self.bylen[n].append(a)
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.md.detail = True
        self.rel = {loc: value for loc, kind, value in iter_unpack('<QQq', self.section('.rela.dyn')[1])
                    if kind == 8}
        self.ro, self.content = self.section('.rodata')
        self.got, table = self.section('.got')
        self.got_end = self.got + len(table)
        self.notes = defaultdict(dict)

    def section(self, key):
        q = self.t.secs[key]
        return q['address'], self.t.data[q['offset']:q['offset']+q['size']]

    def raw(self, a):
        return self.t.body(a, self.fd[a])

    @cache
    def refs(self, a):
        found = {}
        end = a
        for i in self.md.disasm(self.raw(a), a):
            end = i.address + i.size
            for op in i.operands:
                if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                    found[i.address-a+i.disp_offset] = (i.mnemonic, end+op.mem.disp)
                elif op.type == cs.CS_OP_IMM and i.mnemonic in ('call', 'jmp') and not (
                        a <= op.imm < a+self.fd[a]):
                    found[i.address-a+i.imm_offset] = (i.mnemonic, op.imm)
        require(end == a+self.fd[a], f'linear decode {a:x}')
        return found

    def edge(self, a, k):
        op, dest = self.refs(a)[k]
        self.notes['external'][f'{a:x}+{k}'] = [op, hex(dest)]
        return dest

    def calls(self, a):
        return {v for op, v in self.refs(a).values() if op in ('call', 'jmp') and v in self.fd}

    def same(self, *items):
        return one((self.edge(a, k) for a, k in items), 'external agreement')

    def literal(self, addr, symbol):
        return self.ro <= addr < self.ro+len(self.content) and self.content.startswith(symbol, addr-self.ro)

    def uses(self, a, prefix):
        return any(self.literal(dest, prefix) for _, dest in self.refs(a).values())

    def record(self, addr, prefix):
        return addr in self.rel and self.literal(self.rel[addr], prefix)

    def expected(self, a, text):
        return {dest for _, dest in self.refs(a).values()
                if self.rel.get(dest+24) in self.fd and self.uses(self.rel[dest+24], text)}

    def grouped(self, body, offsets):
        def normalize(b):
            out = bytearray(b)
            for k in offsets:
                out[k:k+4] = bytes(4)
            return bytes(out)
        template = normalize(body)
        return sorted(h for h in self.bylen[len(body)] if normalize(self.raw(h)) == template)

    @cache
    def peers(self, a):
        doc = self.compiled[a]
        candidates = self.grouped(bytes.fromhex(doc['raw']), [v[0] for v in doc['fields']])
        require(len(candidates) == {ENUM: 1, SYSTEM: 28, RECEIPT: 28, MAP: 461, LENGTH: 5}[a],
                'compiler peer count')
        identity = frame(self.t, candidates[0])
        require(all(frame(self.t, x) == identity for x in candidates), 'outside peer frames differ')
        if 'object_frame' in doc:
            require(identity == doc['object_frame'], 'enum object unwind')
        self.notes['peers'][hex(a)] = dict(count=len(candidates), frame=identity,
                                           addresses=list(map(hex, candidates)))
        return candidates

    def analogs(self, a):
        return self.grouped(self.raw(a), list(self.refs(a)))

    def scan(self, targets, lo=0, hi=1 << 64, sizes=None, rip=False):
        # Byte filter is a superset. Re-decode from the complete disjoint
        # FDE start before accepting any call, branch or RIP-relative LEA.
        pre = re.compile(rb'[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]'
                         if rip else rb'\xe8|\xe9')
        hits = defaultdict(list)
        for a, size in self.fd.items():
            if not lo <= a < hi or (sizes and size not in sizes):
                continue
            b = self.raw(a)
            for m in pre.finditer(b):
                k = m.end()
                if k+4 > size:
                    continue
                dest = a+k+4+unpack_from('<i', b, k)[0]
                if dest not in targets:
                    continue
                op, addr = self.refs(a).get(k, ('', None))
                if addr == dest and op in (('lea',) if rip else ('call', 'jmp')):
                    hits[dest].append((a, k))
        return hits

    def enum(self):
        sibling, = self.peers(ENUM)
        shared = {k: self.edge(sibling, k) for k in (376, 655, 715, 721)}
        left = max(a for a in self.fd if a < ENUM)
        right = min(a for a in self.fd if a > ENUM)
        short = self.same((left, 143), (right, 156), (PARENT, 100))
        fail = self.same((left, 472), (left, 514), (right, 411), (right, 541))
        cleanup = self.same((left, 477), (left, 519), (right, 416), (right, 546))
        require(short != fail and self.record(short, b'failed to fill whole buffer') and
                self.record(fail, b'failed to fill whole buffer') and self.fd[cleanup] == 206,
                'distinct short-read descriptors')
        # In the other 725-byte enum, +249/+477 identify the name reader,
        # +273 the payload and +496 the unit-variant failure.
        others = self.analogs(self.same((sibling, 249), (sibling, 477)))
        def named(a):
            r = self.refs(a)
            if r[761][1] != short or r[1046] != r[1184]:
                return False
            name = r[1046][1]
            return self.fd[name] == 203 and self.record(self.refs(name)[104][1], b'Reth115')
        reader = one((a for a in others if named(a)), 'Reth115 reader')
        payloads = self.analogs(self.edge(sibling, 273))
        payload = one((q for q in payloads if self.refs(q)[100][1] == short and
                       self.record(self.refs(q)[3397][1], b'struct SealedBlockWire with 2 elements')),
                      'matching SealedBlockWire')
        # Outside branch counts are evidence for a layout hypothesis, not a
        # uniqueness proof for all possible Rust instantiations.
        candidates = self.analogs(self.edge(sibling, 496))
        custom = self.edge(PARENT, 1084)
        local = [q for q in candidates if self.refs(q)[98][1] == custom and
                 self.record(self.refs(q)[16][1], b'newtype variant')]
        require(len(candidates) == 24 and len(local) == 8, 'unit error cohort')
        direct, addresses = self.scan(set(candidates)), self.scan(set(candidates), rip=True)
        pointer = set(self.rel.values())
        absent = [q for q in candidates if not direct[q] and not addresses[q] and q not in pointer]
        unit = one(absent, 'unused enum helper in 24')
        require(unit in local and len(direct[self.edge(sibling, 496)]) == 1, 'enum local consistency')
        self.notes['enum'] = dict(peer=hex(sibling), name_candidates=list(map(hex, others)),
                                  payload_candidates=list(map(hex, payloads)), local=list(map(hex, local)),
                                  unit_inbound={hex(q): dict(branch=[[hex(a), k] for a, k in direct[q]],
                                                              lea=[[hex(a), k] for a, k in addresses[q]],
                                                              pointer=q in pointer)
                                                for q in candidates}, assumed=hex(unit))
        return {**shared, 149: short, 249: reader, 273: payload, 477: reader, 496: unit,
                667: fail, 672: cleanup, 702: fail, 707: cleanup}

    def info(self):
        peers = self.peers(LENGTH)
        count, text = [one((self.refs(a)[k][1] for a in peers), 'length consensus') for k in (29, 63)]
        require(self.literal(text, b'\x0finvalid length \xc0\x0b, expected \xc0\0'), 'length text')
        left = max(a for a in self.fd if a < LENGTH)
        right = min(a for a in self.fd if a > LENGTH)
        custom = self.same((left, 54), (left, 130), (right, 54), (right, 130),
                           (INFO, 2224), (INFO, 2527), (INFO, 3993))
        require(all(self.fd[a] == 139 for a in (left, right)) and
                self.uses(left, b'\x0funknown field ') and self.uses(right, b'\x11unknown variant '),
                'two adjacent JSON custom siblings')
        bodies = {self.raw(self.refs(a)[51][1]) for a in peers}
        method = one(bodies, 'identical display thunk')
        matches = {a for a in self.bylen[len(method)] if self.raw(a) == method}
        outward = self.scan(matches, LENGTH-0x1000, LENGTH+0x1000, rip=True)
        name = one(outward, 'local Display')
        require(len(outward[name]) >= 2 and self.edge(0x21df0a0, 78) == name, 'Display sibling')
        self.notes['info'] = dict(adjacent=[hex(left), hex(right)], thunks=list(map(hex, sorted(matches))),
                                  uses=[[hex(a), k] for a, k in outward[name]])
        return {29: count, 51: name, 63: text, 73: custom}

    def shared(self, a):
        short = self.edge(PARENT, 100)
        cohort = [x for x in self.peers(a) if self.refs(x)[888 if a == MAP else 900][1] == short]
        shared = {}
        for k, _, _ in self.compiled[a]['fields']:
            values = {self.refs(x)[k][1] for x in cohort}
            if len(values) == 1:
                shared[k], = values
        require((len(cohort), len(shared)) == ((155, 22) if a == MAP else (10, 20)), 'consensus')
        self.notes['consensus'][hex(a)] = dict(cohort=list(map(hex, cohort)), offsets=sorted(shared))
        return cohort, shared

    def switch(self, a, cohort):
        k = 135 if a == MAP else 134
        def relative(x, base):
            # The last 18 entries are relative to the second LEA, base+900.
            return tuple(n + base - x + (900 if j >= 225 else 0)
                         for j, n in enumerate(unpack_from('<243i', self.content, base-self.ro)))
        signatures = set()
        for x in cohort:
            base = self.refs(x)[k][1]
            require(self.refs(x)[k+66][1] == base+900, 'split switch')
            signatures.add(relative(x, base))
        labels = one(signatures, 'switch labels')
        b = bytes.fromhex(self.compiled[a]['raw'])
        require(set(labels) <= {i.address for i in self.md.disasm(b, 0)}, 'case boundary')
        words = iter_unpack('<i', self.content[:len(self.content)//4*4])
        candidates = [self.ro+j*4 for j, (v,) in enumerate(words)
                      if self.ro+j*4+v == a+labels[0] and j*4+243*4 <= len(self.content)]
        loc = one((q for q in candidates if relative(a, q) == labels), 'complete .rodata switch')
        data = self.content[loc-self.ro:loc-self.ro+972]
        self.notes['switch'][hex(a)] = dict(first_word=list(map(hex, candidates)), labels=list(labels),
                                            base=hex(loc), sha256=sha(data))
        return {k: loc, k+66: loc+900}

    def numeric(self, a, cohort):
        from bisect import bisect_left
        k = 167 if a == MAP else 166
        starts = sorted(self.fd)
        def first(x):
            for off, (op, slot) in self.refs(x).items():
                if 145 <= off <= 211 and op == 'call' and self.got <= slot < self.got_end and (
                        self.fd.get(self.rel.get(slot), 0) >= 600):
                    return slot, off
            return None, None
        def gap(x):
            n = bisect_left(starts, x)
            lo, hi = starts[n-1], starts[n+int(x in self.fd)]
            left, lk = first(lo)
            right, rk = first(hi)
            if left is None or right is None:
                return 'missing'
            if right-left != 16:
                return 'spacing'
            return left+8, (lo, lk), (hi, rk)
        eligible, skipped = [], Counter()
        for x in cohort:
            g = gap(x)
            if isinstance(g, str):
                skipped[g] += 1
                continue
            require(g[0] == self.refs(x)[k][1], 'peer interpolation')
            eligible.append(hex(x))
        require(len(eligible) == (99 if a == MAP else 7), 'eligible neighbors')
        g = gap(a)
        require(not isinstance(g, str), 'numeric missing neighbors')
        slot, left, right = g
        require(slot == self.edge(*left)+8 == self.edge(*right)-8 and slot in self.rel,
                'numeric GOT midpoint')
        body = self.rel[slot]
        peers = {self.rel[self.refs(x)[k][1]] for x in cohort}
        require(body in self.analogs(min(peers)) and self.fd[body] == (715 if a == MAP else 699),
                'numeric child')
        self.notes['numeric'][hex(a)] = dict(slot=hex(slot), child=hex(body), sha256=sha(self.raw(body)),
                                             eligible=eligible, skipped=dict(skipped))
        return {k: slot}

    def defaults(self, a, cohort):
        off = {SYSTEM: 489, RECEIPT: 360, MAP: 872}[a]
        text = b'a map or a sequence of tuples' if a == MAP else b'a sequence'
        byte = self.edge(BIN, off)
        table = one(self.expected(byte, text), 'byte reader Expected')
        custom = self.edge(PARENT, 1084)
        require(custom in self.calls(byte), 'byte reader error')
        keys = [1620, 1732, 1819, 1841] if a == MAP else [303, 1449, 1552, 1608, 1630]
        result, witness = {}, {}
        for k in keys:
            ex = self.refs(cohort[0])[k][1]
            family = self.analogs(ex)
            require({self.refs(x)[k][1] for x in cohort} <= set(family), 'default peer mismatch')
            matching = [q for q in family if any(
                q+f+4+unpack_from('<i', self.raw(q), f)[0] == table for f in self.refs(ex))]
            found = one(matching, 'default Expected')
            require(self.expected(found, text) == {table} and custom in self.calls(found),
                    'default invalid type')
            result[k] = found
            witness[str(k)] = [hex(ex), len(family), hex(found)]
        self.notes['expected'][hex(a)] = dict(table=hex(table), text=text.decode(),
                                              method=hex(self.rel[table+24]), families=witness)
        return result

    def drops(self, a, cleanup):
        b, p, q = {SYSTEM: (1847, 11500, 12176), RECEIPT: (1862, 11513, 12209),
                   MAP: (1832, 11420, 12143)}[a]
        d = self.same((BIN, b), (PARENT, p), (PARENT, q))
        calls = self.calls(d)
        inward = self.scan(calls, 0x1800000, 0x18c0000)
        wrappers = {x for rows in inward.values() for x, _ in rows}
        child = one((x for x in wrappers if self.calls(x) == calls | {cleanup}), 'Result drop')
        self.notes['drops'][hex(a)] = dict(collection=hex(d), result=hex(child),
                                           inner=list(map(hex, sorted(calls))),
                                           candidates=list(map(hex, sorted(wrappers))))
        plain = [419, 1027, 2011, 2029] if a == MAP else [366, 510, 1871]
        err = [1993, 2042, 2055] if a == MAP else [1841, 1856, 1884]
        return d, {**dict.fromkeys(plain, d), **dict.fromkeys(err, child)}

    def elements(self):
        def lookup(size, offset, desc):
            return one((x for x in self.bylen[size] if offset in self.refs(x)
                        and self.record(self.refs(x)[offset][1], desc)), desc)
        sys = lookup(9443, 4435, b'struct SystemTxWire with 3 elements')
        rec = lookup(8132, 5373, b'struct ReceiptWire with 4 elements')
        require(self.edge(sys, 3292) == rec, 'system receipt')
        self.notes['elements'] = dict(system=hex(sys), receipt=hex(rec))
        return {SYSTEM: sys, RECEIPT: rec}

    def sequence(self, a, d, elements):
        element = elements[a]
        text = b'struct SystemTxWire' if a == SYSTEM else b'struct ReceiptWire'
        def local(z):
            return {x for x, _ in self.scan({z}, 0x2600000, 0x2890000)[z]}
        seq = one(local(element), 'array visitor')
        dups = set(self.analogs(d)) & self.calls(seq)
        drop = one(dups, 'array cleanup')
        require(self.calls(d) == self.calls(drop), 'same element drop')
        sites = local(drop)
        require(len(sites) == 3 and seq in sites, 'two visitors and archive cleanup')
        byte = one((x for x in sites-{seq} if self.expected(x, text)
                    or any(self.expected(child, text) for child in self.calls(x))), 'byte visitor')
        self.notes['sequence'][hex(a)] = dict(array=hex(seq), binary=hex(byte), other=hex(one(
            sites-{seq, byte}, 'archive cleanup')), drop=hex(drop))
        return {440: seq, 1203: byte}

    def maps(self, elements):
        address = self.edge(elements[SYSTEM], 3011)
        direct = {x for x, _ in self.scan({address}, 0x2600000, 0x2890000)[address]}
        nested = [q for q in self.peers(MAP)
                  if self.uses(self.refs(q)[310][1], b'ReadPrecompileResult')
                  and self.uses(self.refs(q)[310][1], b'duplicate key')]
        cases = [(x, q) for x in direct if self.uses(x, b'duplicate key')
                 for q in nested if q in self.calls(x)]
        visitor, inner = one(cases, 'address / precompile visitor')
        sort = self.edge(visitor, 635)
        users = {x for x, _ in self.scan({sort}, 0x2600000, 0x2890000)[sort]}
        cleanup = {self.edge(visitor, k) for k in (857, 997, 1018)}
        require(len(users) == 3 and all(cleanup <= self.calls(x) and self.uses(x, b'duplicate key')
                                        for x in users), 'map builder users')
        seq, pair = one(((x, q) for x in users for q in self.calls(x)
                         if {address, inner} <= self.calls(q)), 'tuple-array reader')
        # Expected text alone admits both the array and the byte reader.
        tuple_users = {(x, q) for x in users for q in self.calls(x)
                       if self.expected(q, b'a tuple of size 2')}
        require(len(tuple_users) == 2 and (seq, pair) in tuple_users, 'ambiguous tuple label')
        byte, invalid = one(tuple_users-{(seq, pair)}, 'tuple-byte reader')
        require(users == {visitor, seq, byte} and self.edge(PARENT, 1084) in self.calls(invalid),
                'distinct tuple forms')
        self.notes['map'] = dict(key=hex(address), direct=list(map(hex, sorted(direct))),
                                 inner=list(map(hex, nested)), selected=hex(inner),
                                 array=hex(pair), binary=hex(invalid),
                                 cleanup=list(map(hex, sorted(cleanup))))
        return {310: visitor, 484: seq, 1273: byte}

    def run(self):
        assignments = {ENUM: self.enum(), LENGTH: self.info()}
        elements = self.elements()
        for a in (SYSTEM, MAP, RECEIPT):
            cohort, shared = self.shared(a)
            drop, drops = self.drops(a, assignments[ENUM][672])
            readers = self.maps(elements) if a == MAP else self.sequence(a, drop, elements)
            groups = [shared, self.switch(a, cohort), self.numeric(a, cohort),
                      self.defaults(a, cohort), drops, readers]
            all_fields = {k: value for part in groups for k, value in part.items()}
            require(len(all_fields) == sum(map(len, groups)), 'disjoint reasons')
            assignments[a] = all_fields
        output = {}
        for a in ROOTS:
            b, assigned = place(self.compiled[a], a, assignments[a])
            output[a] = b
            self.notes['placements'][hex(a)] = dict(assigned=assigned, sha256=sha(b))
        require(len({self.notes['sequence'][hex(a)]['other'] for a in (SYSTEM, RECEIPT)}) == 1,
                'same archive cleanup')
        return output, dict(self.notes)
