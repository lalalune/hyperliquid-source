"""Prediction receives only the redacted image and the compiler inputs."""
from collections import Counter, defaultdict
from functools import cache
import json
import re
from struct import iter_unpack, pack_into, unpack_from

import capstone as cs
from inputs import HERE, canonical, ROOTS, STATIC, HASH, ARCHIVE, GROUP_A, GROUP_B, REFS, DROPS, EXPECTED, frame, sha
from unwind_compare_115 import require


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
        # Every displacement in this compiler set is four bytes, addend -4.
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
        self.slots = defaultdict(list)
        for slot, value in self.rel.items():
            self.slots[value].append(slot)
        self.ro, self.content = self.section('.rodata')
        self.got, table = self.section('.got')
        self.got_end = self.got + len(table)
        self.notes = defaultdict(dict)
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

    def alt(self, a, label, **kw):
        self.alternatives[hex(a)][label] = {k[1:]: hex(v) for k, v in kw.items()}

    def imm(self, a, offset, n):
        body = self.raw(a) if a in self.fd else bytes.fromhex(self.compiled[a]['raw'])
        insn = next(i for i in self.md.disasm(body, 0) if i.address == offset)
        require(any((op.type == cs.CS_OP_IMM and op.imm == n) or
                    (op.type == cs.CS_OP_MEM and op.mem.disp == n) for op in insn.operands),
                f'operand {a:x}+{offset}')
        self.notes['operands'][f'{a:x}+{offset}'] = [insn.mnemonic, insn.op_str]

    def cohort(self, a):
        group = self.peers(a)
        first = group[0]
        for q in group:
            require(set(self.refs(q)) == {k for k, *_ in self.compiled[a]['fields']}
                    and frame(self.t, q) == frame(self.t, first), 'peer fields and frame')
        self.notes['cohorts'][hex(a)] = dict(peers=list(map(hex, group)), frame=frame(self.t, first))

    def vote(self, a, offsets):
        results = {}
        for k in offsets:
            results[k] = one((self.refs(q)[k][1] for q in self.peers(a)), f'vote {a:x}+{k}')
        self.notes['votes'][hex(a)] = {str(k): hex(v) for k, v in results.items()}
        return results

    def static(self):
        slot = one(self.slots[STATIC], 'bytes clone slot')
        require(self.rel.get(slot) == STATIC, 'bytes clone entry')
        for q in self.peers(STATIC):
            table = one(self.slots[q], 'clone table')
            require(self.refs(q)[22] == ('lea', table), 'clone self table control')
            self.alt(STATIC, f'other clone {q:x}', f22=table)
        require(len(self.peers(STATIC)) == 55 and
                [self.fd[self.rel[slot+k]] for k in (8, 16, 24, 32)] == [120, 153, 3, 1],
                'static table shape')
        self.notes['clone'].update(slot=hex(slot), disjoint_controls=len(self.peers(STATIC)))
        return {22: slot}

    def display(self):
        data = json.loads((HERE/'display.json').read_bytes())
        obj = data['thin']
        require('ValueWriteError' in obj['name'] and obj['raw'] == self.compiled[EXPECTED]['raw']
                and [rel[:3] for rel in obj['fields']] == self.compiled[EXPECTED]['fields']
                and obj['frame'] == frame(self.t, self.peers(EXPECTED)[0]), 'Display compiler body')
        require(len(data['plain']['raw']) == 42 and data['plain']['literal'] == obj['literal'],
                'retained non-LTO control')
        caller = 0x5c3f000
        require(self.edge(caller, 70) == EXPECTED and
                self.literal(self.edge(caller, 89), b'\x15invalid value write: \xc0\x00')
                and self.literal(self.edge(caller, 212), b'depth limit exceeded') and
                self.literal(self.edge(caller, 241), b'attempt to serialize struct, sequence or map'),
                'rmp-serde encoder Display arm')
        literal = obj['literal'].encode()
        self.imm(EXPECTED, 18, len(literal))
        require(len(literal) == 48 and self.content.count(literal) == 1, 'unique Display literal')
        dest = self.ro+self.content.index(literal)
        for q in sorted({self.refs(q)[14][1] for q in self.peers(EXPECTED)}):
            self.alt(EXPECTED, f'other 48-byte message {q:x}', f14=q)
        self.notes['display'].update(address=hex(dest), literal=obj['literal'],
                                     name=obj['name'], compiler=sha(canonical(data)))
        return {14: dest}

    def anyhow(self):
        # ErrorVTable entries at +8 and +24 give object_ref and
        # object_downcast. The latter compares a 16-byte TypeId.
        # The returned dyn Error table has a type-id getter at +56.
        peers = self.peers(REFS[0])
        def downcast(slot):
            method = self.rel[slot+24]
            require(self.fd[method] == 33 and self.refs(method)[8][0] == 'pcmpeqb',
                    'TypeId comparator')
            return self.refs(method)[8][1]
        def typeid(tab):
            return self.refs(self.rel[tab+56])[6][1]
        def table(method):
            return one(self.slots[method], 'object_ref slot')-8
        def plain(method):
            return method in self.fd and self.fd[method] == 14 and self.raw(method).startswith(
                b'\x48\x89\xf8\x0f\x10\x05') and self.refs(method).get(6, ('',))[0] == 'movups'
        observed = [(v, self.refs(v)[7][1]) for v in peers]
        delta = Counter(self.refs(v+16)[7][1]-ref for v, ref in observed if v+16 in peers)
        step, assignments = delta.most_common(1)[0]
        require((step, assignments) == (120, 30), 'object_ref run spacing')
        checks = sum(downcast(table(q)) == typeid(tab) for q, tab in observed)
        require(checks == 31 and len(observed) == 44, 'TypeId transfer controls')
        self.notes['anyhow']['controls'] = dict(downcast_equals_typeid=checks, slots=len(observed),
                                                adjacent_steps={str(k): v for k, v in delta.items()})
        out, drops = {}, set()
        for a in REFS:
            base = table(a)
            require(self.rel[base+8] == a and self.rel[base] == DROPS[0]
                    and self.rel[base+32] == DROPS[1], 'shared anyhow table')
            getter, checker = self.rel[base+16], self.rel[base+24]
            self.imm(checker, 16, 56)
            self.imm(a, 0, 56)
            token = downcast(base)
            matches = sorted(loc-56 for loc, method in self.rel.items()
                             if plain(method) and self.refs(method)[6][1] == token
                             and self.rel.get(loc-16) == loc-88)
            require(a-16 in peers and a+16 in peers, 'bracketing references')
            predicted = self.same_spacing(a, step)
            require(predicted in matches, 'anyhow local spacing and TypeId disagree')
            info = self.rel[self.edge(getter, 6)]
            require(self.fd[info] == 16 and self.refs(info)[11][0] == 'jmp',
                    'object_boxed Error drop')
            self.imm(info, 6, 16)
            drops.add(self.edge(info, 11))
            self.notes['anyhow'][hex(a)] = dict(table=hex(base), checker=hex(checker),
                                                 token=hex(token), same_id=list(map(hex, matches)),
                                                 info=hex(info), chosen=hex(predicted))
            for q in matches:
                if q != predicted:
                    self.alt(a, f'other same TypeId {q:x}', f7=q)
            out[a] = {7: predicted}
        reclaim = one(drops, 'anyhow cleanup')
        require(reclaim in self.analogs(self.refs(self.peers(DROPS[0])[0])[18][1]),
                'same cleanup shape')
        siblings = sorted(q for q in self.bylen[72] if abs(q-DROPS[0]) < 4096
                          and self.refs(q).get(18) == ('call', reclaim))
        require(len(siblings) == 5, 'local error deallocation controls')
        self.notes['anyhow']['release_controls'] = list(map(hex, siblings))
        for a in REFS:
            self.alt(a, 'other zero-size error', f7=out[one(set(REFS)-{a}, 'other')][7])
        for a in DROPS:
            out[a] = self.vote(a, (41, 60, 68)) | {18: reclaim}
            require(all(self.edge(q, k) == dest for q in siblings for k, dest in out[a].items()),
                    'neighbor agrees with all release fields')
            for q in self.analogs(reclaim):
                if q != reclaim:
                    self.alt(a, f'other cleanup {q:x}', f18=q)
        return out

    def same_spacing(self, a, step):
        return one((self.edge(a-16, 7)+step, self.edge(a+16, 7)-step), 'bracketing error tables')

    def stripped(self, a):
        b = bytearray(self.raw(a))
        for k in self.refs(a):
            b[k:k+4] = bytes(4)
        return bytes(b)

    def checkpoints(self):
        # The outer caller passes the same output buffer to the initializer
        # that it passes to the second cleanup during unwind.
        owner = 0x518d140
        bridge = self.rel[self.edge(owner, 38)]
        ctor = self.rel[self.edge(bridge, 454)]
        p, q = self.edge(ctor, 826), self.edge(owner, 287)
        require(self.analogs(p) == sorted([p, q]), 'checkpoint parent twins')
        self.imm(owner, 31, 56)
        self.imm(owner, 281, 56)
        self.imm(bridge, 83, 120)
        self.imm(bridge, 393, 120)
        self.imm(ctor, 682, 0x1b20)
        for a in (p, q):
            for k, count in ((12, 1), (24, 2), (93, 1), (105, 2), (36, 3)):
                self.imm(a, k, count*0x908)
            require(self.edge(a, 20) == self.edge(a, 101) and self.edge(a, 32) == self.edge(a, 113),
                    'same checkpoint reentry')
        primary = [self.edge(p, off) for off in (8, 20, 32)]
        other = [self.edge(q, off) for off in (8, 20, 32)]
        require(set(primary) == set(GROUP_A) and set(other)-{other[1]} == set(GROUP_B)
                and other[1] in self.peers(GROUP_A[0]), 'child scopes')
        require(primary[0] == self.edge(ctor, 872) and primary[1] == self.edge(ctor, 851),
                'partial construction unwind')
        readers, trees, children = [], [], []
        original = bytes.fromhex(self.compiled[primary[0]]['raw'])
        for idx, (key, call, buffer, value, copied, count) in enumerate([
                (434, 472, 447, 0x45a0, 581, 596), (484, 522, 497, 0x2c68, 615, 623),
                (534, 569, 547, 0x28, 639, 644)]):
            self.imm(ctor, key, 26+idx)
            self.imm(ctor, buffer, value)
            self.imm(ctor, copied, value)
            self.imm(ctor, count, 0x908)
            reader = self.edge(ctor, call)
            clean = self.edge(reader, 718)
            # Each 139-byte method omits the sign checks at +48 and
            # +100 in the compiler's 153-byte method.
            require(self.fd[reader] == 736 and self.stripped(clean) ==
                    original[:48]+original[55:100]+original[107:], 'reader drop shape')
            leaf = self.same((clean, 53), (clean, 98))
            tree = self.same((clean, 78), (clean, 121))
            require(self.fd[leaf] == 370 and self.fd[tree] == 849, 'reader child shapes')
            readers.append([hex(reader), hex(clean)])
            children.append(leaf)
            trees.append(tree)
        self.imm(ctor, 842, 0x2c68)
        self.imm(ctor, 863, 0x45a0)
        gated = one(children, 'three guarded drops')
        neighbor = self.same((other[1], 60), (other[1], 112))
        # In the other compiler shape the sign check moves to the 370-byte
        # child. Remove these ten bytes for comparison only.
        guarded = self.stripped(gated)
        require(guarded[8:14] == bytes.fromhex('48833f000f88')
                and guarded[:8]+guarded[18:] == self.stripped(neighbor), 'guard motion')
        related = self.analogs(neighbor)
        matches = [x for x in related if all(self.refs(x)[k][1] == self.refs(gated)[k+10][1]
                                           for k in (27, 35, 52, 80))]
        child = one(matches, 'four ordinary leaf calls')
        # Transfer the BTree layouts through the common middle member.
        other_tree = self.same((other[1], 85), (other[1], 135))
        location = self.edge(other_tree, 835)
        unit = one((self.edge(x, 835) for x in trees), 'BTree family site')
        require(location != unit and other_tree in self.analogs(trees[1]), 'middle tree anchor')
        chosen, variants = [], []
        for tree in trees:
            co = self.analogs(tree)
            variants.append(list(map(hex, co)))
            chosen.append(one((v for v in co if self.refs(v)[835][1] == location), 'other tree unit'))
        require(chosen[1] == other_tree and len(set(trees+chosen)) == 6, 'distinct tree roles')
        self.notes['checkpoint'].update(primary=list(map(hex, primary)), other=list(map(hex, other)),
                                        readers=readers, guarded=hex(gated), matches=list(map(hex, matches)),
                                        candidates=list(map(hex, related)), variants=variants,
                                        trees=[list(map(hex, group)) for group in (trees, chosen)],
                                        sites=[hex(unit), hex(location)])
        out = {}
        for roots, layouts, cleanup in ((primary, trees, child), (other, chosen, neighbor)):
            for a, tree in zip(roots, layouts):
                if a == other[1]:
                    continue
                out[a] = self.vote(a, [24, 44, 143, 149]) | {60: cleanup, 112: cleanup,
                                                               85: tree, 135: tree}
                for v in trees+chosen:
                    if v != tree:
                        self.alt(a, f'other BTree {v:x}', f85=v, f135=v)
                for v in related+[gated]:
                    if v != cleanup:
                        self.alt(a, f'other leaf {v:x}', f60=v, f112=v)
        return out

    def switch(self):
        def cases(root, tab):
            return tuple(tab+d-root for d in unpack_from('<5i', self.content, tab-self.ro))
        labels = one((cases(q, self.edge(q, 7)) for q in self.peers(HASH)), 'dispatch labels')
        starts = {i.address for i in self.md.disasm(bytes.fromhex(self.compiled[HASH]['raw']), 0)}
        require(len(set(labels)) == 5 and set(labels) <= starts, 'switch boundaries')
        possible = [self.ro+4*j for j, (delta,) in enumerate(
            iter_unpack('<i', self.content[:len(self.content)//4*4]))
                    if self.ro+4*j+delta == HASH+labels[0] and 4*j+20 <= len(self.content)]
        chosen = one((v for v in possible if cases(HASH, v) == labels), 'complete envelope table')
        self.notes['switch'].update(labels=labels, first_words=list(map(hex, possible)),
                                    selected=hex(chosen))
        return chosen

    def closure(self, q):
        tab = self.refs(q)[48][1]
        offsets = []
        for k in (24, 32):
            method = self.rel.get(tab+k)
            if self.fd.get(method) not in (77, 80, 82):
                return None
            instr = next((i for i in self.md.disasm(self.raw(method), 0) if i.address == 27), None)
            if instr is None or instr.mnemonic != 'lea' or instr.operands[0].reg != cs.x86.X86_REG_RDX:
                return None
            base = instr.operands[1].mem
            if base.base != cs.x86.X86_REG_RSI:
                return None
            offsets.append(base.disp)
        return one(offsets, 'both Once thunks')

    def envelope(self):
        peers = self.peers(HASH)
        offsets = (75, 116, 157, 202, 226)
        group = self.analogs(self.edge(peers[0], offsets[0]))
        require(len(group) == 47 and len(peers) == 3, 'envelope and Once census')
        callers = self.scan(set(group))
        residual = sorted(set(group)-set(callers))
        require(len(residual) == 5 and all(not self.slots[q] for q in residual),
                'residual 73-byte initializer family')
        loc = one((self.edge(x, 55) for x in residual), 'single initializer unit')
        require(all(self.edge(x, 64) == self.edge(residual[0], 64) for x in group), 'Once GOT')
        assignments = {7: self.switch()}
        roster = {}
        for k in offsets:
            examples = [self.edge(p, k) for p in peers]
            require(set(examples) <= set(group), 'same Once template')
            role = one((self.closure(x) for x in examples), 'initializer argument offset')
            selected = one((x for x in residual if self.closure(x) == role), 'envelope variant')
            tab = self.edge(selected, 48)
            roster[str(k)] = dict(offset=role, table=hex(tab),
                                  methods=[hex(self.rel[tab+v]) for v in (24, 32)])
            assignments[k] = selected
            for other in residual:
                if selected != other:
                    self.alt(HASH, f'other initializer {k} {other:x}', **{f'f{k}': other})
        require(set(assignments.values())-{assignments[7]} == set(residual), 'distinct initializers')
        self.notes['envelope'].update(roles=roster, location=hex(loc), census={
            hex(x): [[hex(v), k] for v, k in callers.get(x, [])] for x in group})
        for q in peers:
            self.alt(HASH, f'other enum table {q:x}', f7=self.edge(q, 7))
        return assignments

    def archive(self):
        source = bytes.fromhex(self.compiled[ARCHIVE]['raw'])
        # Enumerate complete 620-byte counterparts by the matching prologue.
        replicas = [a for a in self.bylen[620] if self.raw(a)[:33] == source[:33]]
        require(len(replicas) == 2, 'archive replicas')
        for q in replicas:
            for k, n in ((33, 0x330), (45, 0x378), (91, 0x390),
                         (549, 0x330), (561, 0x378), (573, 0x390)):
                self.imm(q, k, n)
            require(self.edge(q, 41) == self.edge(q, 557)
                    and self.edge(q, 56) == self.edge(self.edge(q, 569), 8)
                    and self.edge(q, 102) == self.edge(self.edge(q, 581), 8), 'drop counterparts')
        for k, n in ((33, 0x330), (45, 0x378), (57, 0x390), (484, 0x330), (496, 0x378),
                     (508, 0x390), (520, 0x3a8)):
            self.imm(ARCHIVE, k, n)
        peer, = self.peers(ARCHIVE)
        def agreement(*keys):
            return self.same(*[(a, k) for a in replicas for k in keys])
        tx = self.same(*[(self.edge(a, 41), k) for a in replicas for k in (49, 353)])
        receipts = agreement(56)
        receipt = self.edge(receipts, 378)
        log = agreement(102)
        require(self.edge(receipt, 189) == self.edge(log, 334), 'receipt to log child')
        first, second = agreement(301), agreement(332, 343, 416)
        require(first in self.analogs(self.edge(peer, 267))
                and second in self.analogs(self.edge(peer, 298)), 'iterator family')
        # The same 297-byte cleanup delegates to these children at +150
        # and +186/+197/+259. The 94-byte cleanup delegates at +8.
        slice_candidates = [x for x in self.analogs(self.edge(peer, 531))
                            if self.refs(x)[150][1] == first
                            and all(self.refs(x)[k][1] == second for k in (186, 197, 259))]
        log_candidates = [x for x in self.analogs(self.edge(peer, 516)) if self.refs(x)[8][1] == log]
        parents = self.scan({tx, receipt})
        body_candidates = {x for x, k in parents[tx] if k == 49 and
                           self.refs(x).get(353) == ('call', tx)
                           and self.fd.get(self.refs(x).get(393, ('', 0))[1]) == 208}
        receipt_candidates = {x for x, _ in parents[receipt]}
        families = {41: sorted(body_candidates), 53: sorted(receipt_candidates),
                    516: log_candidates, 531: slice_candidates}
        require([len(v) for v in families.values()] == [7, 2, 4, 4], 'archive candidate counts')
        callers = self.scan(set().union(*families.values()))
        selected = {}
        for key, family in families.items():
            selected[key] = one((q for q in family if q not in callers and not self.slots[q]),
                                'no other direct user of archive cleanup')
            for q in family:
                if q != selected[key]:
                    self.alt(ARCHIVE, f'other cleanup {key} {q:x}', **{f'f{key}': q})
        for k, n in ((38, 336), (130, 768)):
            self.imm(selected[41], k, n)
        for k, n in ((49, 40), (172, 80), (336, 80), (453, 40)):
            self.imm(selected[53], k, n)
        require(self.same((selected[41], 49), (selected[41], 353)) == tx
                and self.edge(selected[53], 458) == receipt and self.edge(selected[516], 8) == log,
                'vector hierarchy')
        self.notes['archive'].update(replicas=list(map(hex, replicas)), tx=hex(tx), receipt=hex(receipt),
                                     log=hex(log), alternatives={str(k): list(map(hex, vs))
                                     for k, vs in families.items()}, external_users={
                                         hex(x): [[hex(v), k] for v, k in callers[x]]
                                         for x in sorted(callers)})
        out = dict(selected)
        out.update({492: out[41], 504: out[53], 68: log, 267: first,
                    298: second, 309: second, 382: second})
        # Map common allocator, cleanup and unwinder calls from the two
        # disjoint counterparts. Also require the sole 555-byte peer to agree.
        for offsets, roles in [([99, 351, 417, 465], (87, 133, 385, 451, 499, 535)),
                               ([425, 539], (459, 604)), ([431, 545, 551], (465, 610, 616))]:
            target = agreement(*roles)
            for k in offsets:
                require(self.edge(peer, k) == target, 'archive common library call')
                out[k] = target
        self.alt(ARCHIVE, 'alternate iterator family', f267=self.edge(peer, 267),
                 f298=self.edge(peer, 298), f309=self.edge(peer, 309), f382=self.edge(peer, 382))
        return out

    def run(self):
        for a in ROOTS:
            self.cohort(a)
        proposals = {STATIC: self.static(), EXPECTED: self.display(), **self.anyhow(),
                     **self.checkpoints(), HASH: self.envelope(), ARCHIVE: self.archive()}
        require(set(proposals) == set(ROOTS), 'joint coverage')
        bodies = {}
        for a in ROOTS:
            row = self.compiled[a]
            data, assigned = place(row, a, proposals[a])
            for k, kind, _ in row['fields']:
                dest = proposals[a][k]
                if kind in (9, 41):
                    require(self.got <= dest < self.got_end and dest in self.rel
                            and self.rel[dest] in self.fd, 'dynamic GOT reference')
                    self.notes['got'][hex(dest)] = hex(self.rel[dest])
                if kind == 4:
                    require(dest in self.fd or dest == proposals[ARCHIVE][425], 'code destination')
                if kind == 2:
                    sec = self.t.secs['.data.rel.ro']
                    require(self.ro <= dest < self.ro+len(self.content) or
                            sec['address'] <= dest < sec['address']+sec['size'], 'read-only section')
            self.notes['placements'][hex(a)] = dict(assigned=assigned, sha256=sha(data))
            bodies[a] = data
        require(len({proposals[a][k] for a, k in [(ARCHIVE, 425), (GROUP_A[0], 143),
                                                  (DROPS[0], 68)]}) == 1, 'unwind agreement')
        self.notes['compiled'] = sha(canonical(self.compiled))
        self.notes['alternatives'] = self.alternatives
        return bodies, self.notes
