"""Prediction receives only the redacted image and the compiler inputs."""
from collections import Counter, defaultdict
from functools import cache
import re
import json
from struct import iter_unpack, pack_into, unpack_from

import capstone as cs
from inputs import HERE, canonical, ROOTS, VEC, VISITOR, UINT, FIXED, WRITE, LOG, OPT, DROP, frame, sha
from unwind_compare_115 import require


ACCOUNT = 0x3262b90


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
        self.account = json.loads((HERE/'objects.json').read_bytes())
        self.alternatives = defaultdict(dict)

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

    def descriptor(self, address):
        offset = self.t._offset('.data.rel.ro', address)
        n, line, col = unpack_from('<QII', self.t.data, offset+8)
        start = self.rel[address]-self.ro
        require(n < 1024 and 0 <= start <= len(self.content)-n, 'descriptor bounds')
        return self.content[start:start+n].decode(), line, col

    def imm(self, a, k, n):
        insn = next(i for i in self.md.disasm(self.raw(a), 0) if i.address == k)
        require(any((op.type == cs.CS_OP_IMM and op.imm == n) or
                    (op.type == cs.CS_OP_MEM and op.mem.disp == n)
                    for op in insn.operands), f'stride {a:x}+{k}')
        self.notes['layout'][f'{a:x}+{k}'] = [insn.mnemonic, insn.op_str]

    def alternatives_for(self, a, why, changes):
        self.alternatives[hex(a)][why] = {str(k): hex(v) for k, v in changes.items()}

    def shared(self, a):
        co = self.peers(a)
        require(len(co) == dict(zip(ROOTS, (7, 2, 2, 2, 2, 3, 6, 1)))[a], 'peer census')
        fields = {k for k, *_ in self.compiled[a]['fields']}
        for q in co:
            require(set(self.refs(q)) == fields and frame(self.t, q) == frame(self.t, co[0]),
                    'peer frame and reference shape')
        consensus = {}
        for k, kind, _ in self.compiled[a]['fields']:
            values = {self.refs(q)[k][1] for q in co}
            if kind == 9:
                require(len(values) == 1, 'GOT peer disagreement')
            if len(values) == 1 and (a, k) != (DROP, 378):
                consensus[k] = next(iter(values))
        self.notes['peers'][hex(a)] = dict(candidates=list(map(hex, co)), frame=frame(self.t, co[0]),
                                            shared=sorted(consensus),
                                            disjoint={hex(q): {str(k): hex(v) for k, (_, v)
                                                               in self.refs(q).items()} for q in co})
        return consensus

    def vector(self):
        collector, outer = 0x176ef00, 0x176bde0
        require(self.edge(collector, 390) == VEC, 'collector cleanup')
        for a, offsets, stride in [(collector, [208, 233], 304), (collector, [240, 256], 336),
                                   (outer, [38, 66, 341, 370], 336)]:
            for k in offsets:
                self.imm(a, k, stride)
        incoming = self.same((collector, 295), (collector, 380), (collector, 409))
        reject = self.same((incoming, 65), (incoming, 144))
        converter = self.rel[self.edge(collector, 229)]
        child = self.same((outer, 49), (outer, 353))
        require(self.fd[child] == 1056 and self.fd[reject] == 637, 'element cleanup shapes')
        copies = self.analogs(child)
        tab = self.edge(converter, 95)
        require(child == one((q for q in copies if self.refs(q)[27][1] == tab+20),
                             'adjacent output enum switch'), 'drop selector')
        for a, base, count in [(converter, tab, 5), (child, self.edge(child, 27), 4)]:
            labels = [d+base-a for d in unpack_from(f'<{count}i', self.content, base-self.ro)]
            starts = {i.address for i in self.md.disasm(self.raw(a), 0)}
            require(set(labels) <= starts, 'enum switch bounds')
            self.notes['enum'][hex(a)] = dict(base=hex(base), labels=labels)
        self.notes['enum']['copies'] = list(map(hex, copies))
        self.alternatives_for(VEC, 'input destructor', {49: reject, 145: reject})
        for other in copies:
            if other != child:
                self.alternatives_for(VEC, f'other output copy {other:x}', {49: other, 145: other})
        return {49: child, 145: child}

    def task(self):
        def members(base):
            return [self.rel.get(base+k) for k in (0, 16, 32, 48)]

        def method(base):
            joint = set.intersection(*(self.calls(q) for q in members(base)))
            return one(joint, 'common task destructor')

        body = self.compiled[VISITOR]
        family = self.grouped(bytes.fromhex(body['raw']), [k for k, *_ in body['fields']]+[48, 102])
        control = []
        for loc, dest in sorted(self.rel.items()):
            base = loc-40
            if dest in family and all(q in self.fd for q in members(base)):
                predicted = method(base)
                require(self.refs(dest)[43] == ('call', predicted), 'disjoint table prediction')
                control.append(list(map(hex, (base, dest, predicted))))
        require((len(family), len(control)) == (52, 100), 'task table controls')
        base = self.edge(0x2b3ddb0, 196)
        require([slot for slot in self.rel if self.rel[slot] == VISITOR] == [base+40],
                'task vtable link')
        cleanup = method(base)
        self.notes['task'].update(base=hex(base), entries=list(map(hex, members(base))),
                                   controls=control, eligible_functions=len({r[1] for r in control}),
                                   all_variants=len(family), cleanup=hex(cleanup))
        for q in self.peers(VISITOR):
            self.alternatives_for(VISITOR, f'same size task {q:x}', {43: self.refs(q)[43][1]})
        return {43: cleanup}

    def receipt(self):
        primary, alternate = 0x51c4ee0, 0x57e3180
        peer_entry = 0x3fbb420
        peer, = self.peers(DROP)
        require(self.same((primary, 56), (alternate, 56)) == DROP
                and self.edge(peer_entry, 56) == peer, 'receipt sibling path')
        for a in (primary, alternate, peer_entry):
            require(self.edge(self.edge(a, 569), 8) == self.edge(a, 56), 'receipt secondary path')
        parent = self.same((primary, 102), (alternate, 102))
        base = self.edge(peer_entry, 102)
        require(self.analogs(parent) == sorted([parent, base]), 'two disjoint 431 byte parents')
        require(self.edge(parent, 293) == OPT and self.edge(parent, 400) == LOG, 'two cleanups')
        child, log_element = self.edge(parent, 101), self.edge(parent, 334)
        other_opt, other_log = self.edge(base, 293), self.edge(base, 400)
        require(other_opt in self.peers(OPT) and other_log in self.peers(LOG)
                and self.edge(other_log, 187) == other_opt
                and self.edge(base, 101) == self.edge(other_log, 13) in self.analogs(child)
                and self.same((base, 334), (other_log, 221), (other_opt, 173))
                in self.analogs(log_element), 'parent and destructor role correspondence')
        for q in self.peers(LOG):
            target = self.edge(q, 187)
            require(target in self.peers(OPT) and self.edge(target, 173) == self.edge(q, 221),
                    'nested log vector role')
        for k, n in ((164, 80), (282, 224), (325, 80)):
            self.imm(parent, k, n)
        # A 239-byte owner cleanup and the Option<Vec<Log>> cleanup can
        # have the same code. Distinguish them by independent callers.
        model = self.edge(peer, 378)
        role = self.analogs(model)
        require(self.edge(model, 189) == self.edge(base, 334), 'reference log cleanup')
        def partition(inner, option, parent_log):
            candidates = [q for q in role if self.refs(q)[189][1] == inner]
            adjacent = option-240
            selected = max(q for q in candidates if q < inner)
            require(len(candidates) == 5 and adjacent == min(q for q in candidates if q > inner),
                    'two nearest bracketing cleanups')
            require(selected < inner < parent_log < adjacent, 'layout order')
            self.notes['receipt'][hex(option)] = dict(candidates=list(map(hex, candidates)),
                                                     adjacent=hex(adjacent), earlier=hex(selected))
            return selected, adjacent
        reference, ref_adjacent = partition(self.edge(base, 334), other_opt, other_log)
        chosen, adjacent = partition(log_element, OPT, LOG)
        require(reference == model, 'peer receipt cleanup')
        other_family = self.analogs(0x3d7c040)
        for a in [ref_adjacent, adjacent]:
            parent377 = one((v for v in other_family if self.refs(v)[359][1] == a), '377-byte sibling')
            self.edge(parent377, 359)
        require(not any(self.refs(v)[359][1] in (model, chosen) for v in other_family),
                'distinct 377 byte path')
        vector = 0x5b225a0
        require(self.edge(vector, 458) == chosen, 'receipt alternative vector')
        for k, n in [(49, 40), (85, 40), (172, 80), (336, 80), (453, 40)]:
            self.imm(vector, k, n)
        for q in role:
            if q != chosen and self.refs(q)[189][1] == log_element:
                self.alternatives_for(DROP, f'same element cleanup {q:x}', {378: q})
        self.alternatives_for(DROP, 'other receipt unit', {378: model})
        self.alternatives_for(LOG, 'three roles in peer unit',
                              {13: self.edge(base, 101), 187: other_opt, 221: self.edge(base, 334)})
        self.alternatives_for(OPT, 'other element copy', {173: self.edge(base, 334)})
        return {LOG: {13: child, 187: OPT, 221: log_element}, OPT: {173: log_element},
                DROP: {378: chosen}}
    def write(self):
        principal, nearby = 0x46545c0, 0x46708b0
        require(self.edge(principal, 79) == WRITE, 'serializer direct caller')
        inner = self.edge(principal, 12)
        reserve = self.same((principal, 141), *((inner, k) for k in (241, 403, 436, 469, 506)),
                            *((nearby, k) for k in (338, 385, 431, 535)))
        offsets = (254, 555, 588, 624, 752, 836, 875, 917)
        out = dict.fromkeys(offsets, reserve)
        digits = b''.join(f'{j:02d}'.encode() for j in range(100))
        copies = {self.ro+m.start() for m in re.finditer(digits, self.content)}
        locations = set()
        for q in self.peers(WRITE):
            other = self.same(*[(q, k) for k in offsets])
            require(reserve in self.analogs(other), 'reserve call shape')
            require(self.same((q, 356), (q, 419)) in copies, 'digit-pair lookup')
            locations.add(self.descriptor(self.edge(q, 933)))
            self.alternatives_for(WRITE, f'peer reserve {q:x}', dict.fromkeys(offsets, other))
        path, line, column = one(locations, 'formatter assertion')
        require(path.endswith('/serde_json/src/ser.rs') and (line, column) == (1979, 9),
                'serde_json assertion')
        ro = self.t.secs['.data.rel.ro']
        candidates = {q for q in self.rel if ro['address'] <= q < ro['address']+ro['size']-23
                      and self.record(q, path.encode()) and self.descriptor(q) == (path, line, column)}
        hits = self.scan(copies | candidates, WRITE-0x80000, WRITE+0x80000, rip=True)
        ordered = sorted((q, k, v) for v in copies for q, k in hits.get(v, []))
        lower = max(r for r in ordered if r[0] < WRITE)
        upper = min(r for r in ordered if r[0] > WRITE)
        digit = one([lower[2], upper[2]], 'neighbor digit tables')
        site = one(candidates & set(hits), 'local Location')
        self.notes['write'].update(digits=list(map(hex, sorted(copies))),
                                   sites=list(map(hex, sorted(candidates))), assertion=[path, line, column],
                                   uses={hex(q): len(x) for q, x in sorted(hits.items())},
                                   neighbors=[list(map(hex, q)) for q in (lower, upper)])
        for q in sorted(copies-{digit}):
            self.alternatives_for(WRITE, f'digit twin {q:x}', {356: q, 419: q})
        for q in sorted(candidates-{site}):
            self.alternatives_for(WRITE, f'assertion twin {q:x}', {933: q})
        return out | {356: digit, 419: digit, 933: site}

    def switch(self, a, cohort):
        k = 138 if a == UINT else 136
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

    def account_caller(self):
        decoder = self.account['roots']
        parent = decoder['5937']
        stripped = bytearray(self.raw(ACCOUNT))
        require(len(stripped) == parent['length'] and frame(self.t, ACCOUNT) == parent['frame'],
                'account parent extent or unwind')
        require(set(self.refs(ACCOUNT)) == {k for k, *_ in parent['fields']}, 'parent field shape')
        self.symbols = {}
        for k, _, add, symbol in parent['fields']:
            stripped[k:k+4] = bytes(4)
            base = self.refs(ACCOUNT)[k][1] - add - 4
            require(self.symbols.setdefault(symbol, base) == base, 'parent symbol consistency')
        require(sha(stripped) == parent['sha256'], 'account parent unlinked section')
        for a, offsets in [(UINT, [1086]), (FIXED, [799, 5405])]:
            n = len(self.compiled[a]['raw'])//2
            row = decoder[str(n)]
            require([k for k, _, _, sym in parent['fields'] if sym == row['name']] == offsets
                    and self.same(*[(ACCOUNT, j) for j in offsets]) == a,
                    'account symbol and direct calls')
            require(row['sha256'] == self.compiled[a]['sha256'] and
                    sorted(f[:3] for f in row['fields']) == sorted(self.compiled[a]['fields']) and
                    row['frame'] == self.notes['peers'][hex(a)]['frame'], 'new decoder object')
            self.notes['account'][hex(a)] = dict(symbol=row['name'], references=offsets,
                                                  frame=sha(canonical(row['frame'])))
        self.notes['account'][hex(ACCOUNT)] = dict(fields=len(parent['fields']), sha256=sha(stripped))

    def child(self, a, k):
        fields = self.account['roots'][str(len(self.compiled[a]['raw'])//2)]['fields']
        name = one((name for j, kind, _, name in fields if (j, kind) == (k, 4)), 'child symbol')
        return self.account['children'][name]

    def compiler_family(self, a, k):
        obj = self.child(a, k)
        body = bytes.fromhex(obj['unlinked'])
        require(sha(body) == obj['sha256'], 'child integrity')
        return self.grouped(body, [f[0] for f in obj['fields']])

    def decoder_common(self, a, short, cleanup):
        co = self.peers(a)
        switch = self.switch(a, co)
        first = 138 if a == UINT else 136
        self.alternatives_for(a, 'ignore second switch addend', {first+66: switch[first]})
        out = dict(switch)
        numeric = one((self.refs(q)[first+32][1] for q in co), 'numeric slot')
        number = self.rel.get(numeric)
        require(number in self.fd and self.fd[number] in (715, 707), 'numeric helper slot')
        self.notes['numeric'][hex(a)] = [hex(numeric), hex(number), self.fd[number]]
        self.alternatives_for(a, 'numeric neighbor', {first+32: numeric+8})
        for k in ([858, 1045] if a == UINT else [918, 1164]):
            require(all(self.descriptor(self.refs(q)[k][1]) == self.descriptor(short)
                        for q in co), 'short read')
            out[k] = short
        for k in ([1912, 2006, 2025, 2048] if a == UINT else [1804, 1999, 2021, 2040]):
            require('drop_in_place$LT$rmp_serde..decode..Error' in self.child(a, k)['name'],
                    'error destructor identity')
            out[k] = cleanup
        pool = {self.edge(ACCOUNT, k) for k in (5669, 5682, 5695, 5736)}
        require(len(pool) == 4, 'distinct decoder Locations')
        for k, kind, _ in self.compiled[a]['fields']:
            if kind != 2 or k in out or (a, k) == (UINT, 1838):
                continue
            desc = one((self.descriptor(self.refs(q)[k][1]) for q in co), 'Location peers')
            require(desc[0].endswith('/rmp-serde/src/decode.rs'), 'decoder file')
            selected = one((d for d in pool if self.descriptor(d) == desc), 'account Location')
            self.notes['locations'][hex(selected)] = desc
            out[k] = selected
        return out

    def by_expected(self, a, k, custom, table):
        co = self.compiler_family(a, k)
        require(all(self.refs(q)[k][1] in co for q in self.peers(a)), 'default visitor peers')
        found = [q for q in co if custom in self.calls(q) and table in
                 {value for op, value in self.refs(q).values() if op == 'lea'}]
        self.notes['expected'][f'{a:x}+{k}'] = [len(co), hex(table), list(map(hex, found))]
        return found

    def uint(self, custom, sibling):
        invalid = one((q for q in self.compiler_family(UINT, 1854)
                       if custom in self.calls(q) and self.uses(q, b'\x0finvalid length ')),
                      'account invalid length')
        byte = one((q for q in self.compiler_family(UINT, 1144) if invalid in self.calls(q)),
                   'uint byte visitor')
        require(self.edge(byte, 89) == invalid, 'byte length error')
        expected = self.edge(byte, 70)
        method = self.rel.get(expected+24)
        require(method in self.fd and self.uses(method, b'\xc0( bits of binary data in big endian order')
                and self.literal(self.edge(method, 14), (256).to_bytes(8, 'little')), 'uint Expected')
        for peer in self.peers(UINT):
            h = self.edge(peer, 1144)
            require(self.edge(h, 70) == self.edge(peer, 1838)
                    and self.edge(h, 89) == self.edge(peer, 1854), 'shared uint length paths')
        out = {1144: byte, 1838: expected, 1854: invalid}
        for k in (307, 1488, 1559):
            out[k] = one(self.by_expected(UINT, k, custom, expected), 'uint defaults')
        candidates = self.by_expected(UINT, 454, custom, expected)
        require(len(candidates) == 2 and candidates == self.by_expected(UINT, 1655, custom, expected),
                'two sequence overloads')
        # Both candidates link identical roles. This selection is conditional
        # on retaining the local order observed in the independent object,
        # in both disjoint replicas and in the account's other uint visitor.
        pair = [self.child(UINT, k) for k in (454, 1655)]
        require(pair[0]['object'] == pair[1]['object'] and pair[0]['index'] < pair[1]['index']
                and pair[0]['sha256'] == pair[1]['sha256'], 'two compiler overloads')
        order = [(self.edge(q, 454), self.edge(q, 1655)) for q in self.peers(UINT)]
        order.append((self.edge(sibling, 452), self.edge(sibling, 1762)))
        require(all(x < y and x in self.analogs(y) and self.refs(x) == self.refs(y)
                    for x, y in order), 'disjoint sequence order')
        x, y = candidates
        require(self.refs(x) == self.refs(y), 'identical sequence destinations')
        self.notes['uint_order'] = dict(peer_order=[list(map(hex, p)) for p in order],
                                        compiler_order=[v['index'] for v in pair], object=pair[0]['object'])
        self.alternatives_for(UINT, 'swap identical sequence roles', {454: y, 1655: x})
        self.alternatives_for(UINT, 'first sequence twice', {1655: x})
        self.alternatives_for(UINT, 'second sequence twice', {454: y})
        return out | {454: x, 1655: y}

    def fixed(self, custom, short, invalid):
        # The separate account sequence accessor passes the array visitor
        # a reader+count. A binary marker instead passes a byte iterator.
        accessor = 0x2f71f60
        require(self.edge(accessor, 54) == FIXED and
                self.same((accessor, 176), (accessor, 236)) == short, 'same reader unit')
        array = self.edge(accessor, 528)
        read = self.same((array, 66), (array, 118))
        require(self.edge(read, 126) == short and self.edge(read, 275) == custom,
                'array marker read')
        invalid32 = self.same((array, 306), (array, 348))
        require(self.edge(invalid32, 101) == invalid and self.uses(invalid32, b'\x08exactly ')
                and self.literal(self.edge(invalid32, 18), (32).to_bytes(8, 'little')),
                'exactly 32 bytes')
        value = self.edge(ACCOUNT, 3863)
        site = self.edge(value, 433)
        require(self.descriptor(site)[0].endswith('/serde_core/src/de/value.rs'), 'value visitor')
        peers = self.peers(FIXED)
        templates = {q for v in peers for q in self.analogs(self.edge(v, 1476))}
        binary = one((q for q in templates if invalid32 in self.calls(q)), 'other sequence adapter')
        require(self.same((binary, 277), (binary, 329)) == invalid32
                and self.edge(binary, 344) == site, 'binary error paths')
        for q, start, stop in ((array, 92, 342), (binary, 171, 317)):
            self.imm(q, start, 32)
            self.imm(q, stop, 33)
        self.alternatives_for(FIXED, 'exchange array and byte sequence', {421: binary, 1476: array})
        candidates = self.compiler_family(FIXED, 302)
        expected = []
        for q in candidates:
            if custom not in self.calls(q):
                continue
            tab = self.refs(q)[30][1]
            method = self.rel.get(tab+24)
            if method in self.fd and self.uses(method, b'\xc0. bytes, represented as a hex string of length '):
                if all(self.literal(self.edge(method, k), n.to_bytes(8, 'little'))
                       for k, n in ((14, 32), (38, 64))):
                    expected.append(tab)
        tab = one(expected, 'FixedBytes<32> Expected')
        out = {k: one(self.by_expected(FIXED, k, custom, tab), 'fixed defaults') for k in (302, 1627)}
        # Transfer the relative metadata order from two disjoint units.
        pool = self.analogs(self.edge(peers[0], 1745))
        delta = one((self.edge(q, 1892)-self.edge(self.edge(q, 1745), 57) for q in peers),
                    'format vtable spacing')
        vtable = self.edge(ACCOUNT, 5669)-delta
        convert = one((q for q in pool if self.refs(q)[57][1] == vtable
                       and self.uses(q, b'could not convert slice to array')), 'slice to array')
        # The hex parse error constructor shares three data records with
        # the slice length conversion error in each independent replica.
        def paired(method, convert):
            err = self.refs(method)[99][1]
            return self.uses(err, b'Invalid string length') and all(
                self.refs(err)[k][1] == self.refs(convert)[j][1]
                for k, j in ((137, 57), (178, 133), (185, 140)))
        for q in peers:
            require(paired(self.edge(q, 1369), self.same((q, 1745), (q, 1873))),
                    'replica error data')
        text = one((q for q in self.compiler_family(FIXED, 1369) if paired(q, convert)),
                   'hex visitor error data')
        self.notes['fixed'].update(table=hex(tab), display=hex(vtable), display_spacing=delta,
                                   invalid32=hex(invalid32), value_site=hex(site),
                                   convert=hex(convert), hex_error=hex(self.edge(text, 99)))
        return out | {421: array, 1369: text, 1476: binary, 1745: convert, 1873: convert}

    def decoders(self):
        self.account_caller()
        sibling = self.edge(ACCOUNT, 766)
        short = self.same((ACCOUNT, 2866), (ACCOUNT, 3334), (sibling, 856), (sibling, 1043))
        require(self.descriptor(short) == ('failed to fill whole buffer', 37, 0), 'short read record')
        cleanup = self.same((ACCOUNT, 1805), (ACCOUNT, 4651), (sibling, 1662), (sibling, 2176),
                            (sibling, 2195), (sibling, 2218))
        custom = self.same((ACCOUNT, 5657), (sibling, 2074))
        out = {a: self.decoder_common(a, short, cleanup) for a in (UINT, FIXED)}
        out[UINT].update(self.uint(custom, sibling))
        out[FIXED].update(self.fixed(custom, short, out[UINT][1854]))
        return out
    def imports(self):
        syms = self.section('.dynsym')[1]
        strings = self.section('.dynstr')[1]
        def symbol(info):
            pos, = unpack_from('<I', syms, (info >> 32)*24)
            return strings[pos:strings.index(b'\0', pos)]
        resume, = [(j, q) for j, (q, kind, _) in enumerate(iter_unpack('<QQq', self.section('.rela.plt')[1]))
                   if kind & 0xffffffff == 7 and symbol(kind) == b'_Unwind_Resume']
        offset = 16*(resume[0]+1)
        plt, data = self.section('.plt')
        require(data[offset:offset+2] == b'\xff\x25' and
                plt+offset+6+unpack_from('<i', data, offset+2)[0] == resume[1], 'PLT stub')
        copies = [q for q, kind, _ in iter_unpack('<QQq', self.section('.rela.dyn')[1])
                  if kind & 0xffffffff == 6 and symbol(kind) == b'memcpy']
        self.notes['imports'] = dict(resume=hex(plt+offset), memcpy=list(map(hex, copies)))
        return plt+offset, copies

    def check_child(self, a, k, dest):
        obj = self.child(a, k)
        actual = self.raw(dest)
        require(sha(bytes.fromhex(obj['unlinked'])) == obj['sha256'], 'child hash')
        stripped = bytearray(actual)
        for j, *_ in obj['fields']:
            if j+4 <= len(actual):
                stripped[j:j+4] = bytes(4)
        match = sha(stripped) == obj['sha256']
        self.notes['children'][f'{a:x}+{k}'] = dict(symbol=obj['name'], compiler=obj['length'],
                                                    destination=hex(dest), observed=len(actual),
                                                    unlinked_body_match=match)
        if not match:
            require('drop_in_place' in obj['name'] or (a == FIXED and k in (421, 1476, 1745, 1873)),
                    'unexpected child mismatch')

    def run(self):
        shared = {a: self.shared(a) for a in ROOTS}
        specific = {VEC: self.vector(), VISITOR: self.task(), WRITE: self.write(),
                    **self.receipt(), **self.decoders()}
        resume, external = self.imports()
        bodies = {}
        for a in ROOTS:
            require(not (specific[a].keys() & shared[a].keys()), 'overlapping predictions')
            chosen = specific[a] | shared[a]
            b, assigned = place(self.compiled[a], a, chosen)
            bodies[a] = b
            for k, kind, _ in self.compiled[a]['fields']:
                dest = chosen[k]
                if kind == 9:
                    require(self.got <= dest < self.got_end and dest % 8 == 0 and
                            (dest in external or self.rel.get(dest) in self.fd), 'GOT binding')
                    if dest in self.rel:
                        self.notes['got'][hex(dest)] = hex(self.rel[dest])
                if kind == 4:
                    require(dest == resume or dest in self.fd or (a == LOG and dest == OPT),
                            'unexpected branch')
                if kind == 2:
                    sec = self.t.secs['.data.rel.ro']
                    require(self.ro <= dest < self.ro+len(self.content) or
                            sec['address'] <= dest < sec['address']+sec['size'], 'data section')
            if a in (UINT, FIXED):
                for k, kind, add, sym in self.account['roots'][str(len(b))]['fields']:
                    base = chosen[k]-add-4
                    require(self.symbols.setdefault(sym, base) == base, 'common object symbol')
                    if kind == 4 and chosen[k] != resume:
                        self.check_child(a, k, chosen[k])
            self.notes['placements'][hex(a)] = dict(assigned=assigned, sha256=sha(b))
        # Shared code pointers must also agree across unrelated cohorts.
        for role, pairs in {'drop': [(VEC, 94), (VISITOR, 69), (DROP, 50), (OPT, 36), (LOG, 52)],
                            'unwind': [(VEC, 184), (VISITOR, 124), (UINT, 2056), (FIXED, 2048),
                                       (LOG, 269), (OPT, 210), (DROP, 391)],
                            'panic': [(VEC, 190), (DROP, 397), (LOG, 195), (UINT, 2062), (FIXED, 2054)],
                            'overflow': [(UINT, 1721), (FIXED, 1937), (WRITE, 939)]}.items():
            dest = one((shared[a][k] for a, k in pairs), 'joint '+role)
            if role == 'unwind':
                require(dest == resume, 'unwind import')
        require(shared[WRITE][111] in external, 'memcpy import')
        self.notes['alternatives'] = self.alternatives
        self.notes['compiler_inputs'] = sha(canonical(self.compiled))
        self.notes['account_inputs'] = sha((HERE/'objects.json').read_bytes())
        return bodies, self.notes
