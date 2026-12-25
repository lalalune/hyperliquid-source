"""Static decisions from compiled roles and intact disjoint code and data."""
from bisect import bisect_left
from collections import Counter
import struct
from common import (ALL, ARC, BOOL, DEALLOC, DEBUG, DESER, DRIFT, HERE, INPLACE, INSERT, LIST, NUM,
                    ONCE, SHUT, TAG, UINT, VISIT, json, one, require, sha, signature, zeroed)


class Roles:
    def __init__(self, v, inputs, external):
        self.v, self.inputs, self.external = v, inputs, external
        self.rows = json.loads((HERE/'objects.json').read_bytes())['functions']
        self.units, self.peers, self.dests, self.audit = {}, {}, {}, {}
        self.alts = {a: [] for a in ALL}
        for a, (code, fields) in inputs.items():
            group = {TAG: 'tagged', INPLACE: 'pair', ARC: 'arc', DEALLOC: 'niche', SHUT: 'niche',
                     NUM: 'census'}.get(a, 'types-4' if a in (DESER, BOOL, VISIT, LIST, UINT) else 'std16')
            choices = [r for r in self.rows if r['group'] == group and hex(a) in r['matches']]
            for row in choices:
                require(row['length'] == len(code) and row['code_sha256'] == sha(code) and
                        [signature(x) for x in row['relocations']] == fields, 'compiler input')
            require(len(choices) == (2 if a == INSERT else 1), (hex(a), 'compiler choices'))
            self.units[a] = choices[0]
            self.peers[a] = v.copies(code, [k for k, _, _ in fields])

    def vals(self, a):
        return list(self.v.refs(a).values())

    def ptr(self, slot):
        return int(self.v.image.slots[slot], 16)

    def compiled(self, group, n, symbol=None):
        """Require a single code/relocation shape even with alternate monomorphizations."""
        rows = [r for r in self.rows if r['group'] == group and r['length'] == n and
                (symbol is None or r['symbol'] == symbol)]
        digest, offsets = one({(r['code_sha256'], tuple(k['offset'] for k in r['relocations']))
                               for r in rows}, (group, n))
        return [p for p in self.v.by_size[n] if sha(zeroed(self.v.body(p), offsets)) == digest]

    def variants(self, a):
        fields = list(self.v.refs(a))
        data = zeroed(self.v.body(a), fields)
        return [p for p in self.v.by_size[len(data)] if zeroed(self.v.body(p), fields) == data]

    def assign(self, a, *values):
        fields = [k for k, _, _ in self.inputs[a][1]]
        require(len(fields) == len(values) and a not in self.dests, 'destination count')
        self.dests[a] = dict(zip(fields, values))

    def alt(self, a, keys, choice):
        require(all(self.dests[a][k] != choice for k in keys), 'not a negative')
        self.alts[a].append(dict(offsets=keys, choice=choice))

    def jump_table(self, a):
        v = self.v
        trans = self.units[a]['relocations'][0]['targets']
        s = v.image.secs['.rodata']
        start, data = s['address'], v.rodata(s['address'], s['size'])
        require(start % 4 == 0, 'switch alignment')
        matches = [start+k for k in range(0, len(data)-4*len(trans)+1, 4)
                   if struct.unpack_from('<i', data, k)[0]+start+k == a+trans[0]
                   and all(struct.unpack_from('<i', data, k+4*j)[0]+start+k == a+t
                           for j, t in enumerate(trans))]
        base = one(matches, ('relative jump table', hex(a)))
        self.audit['table_'+hex(a)] = dict(offsets=trans, base=base, sha256=sha(v.rodata(base, 4*len(trans))))
        return base

    def constants(self):
        # A visible 68-byte deallocation family, a pair of bracketing list drops,
        # both 287-byte sort peers and two MapDeserializer peers agree.
        v = self.v
        left, right = v.adjacent(LIST)
        sources = left+right+self.peers[LIST]
        alloc = one({one(self.vals(x), 'list field') for x in sources}, 'list allocator')
        drift_tails = {tuple(self.vals(p)[j] for j in (0, 1, 3, 4, 6)) for p in self.peers[DRIFT]}
        self.handle, self.malloc, self.alloc, same, self.resume = one(drift_tails, 'drift tails')
        self.panic = one({self.vals(p)[-1] for p in self.peers[DESER]}, 'panic cleanup')
        require(self.handle == same and alloc == self.alloc and
                all(self.vals(p)[1:] == [alloc, alloc, self.resume] for p in self.peers[DEALLOC])
                and self.external[self.resume] == '_Unwind_Resume', 'common library roles')
        self.assign(LIST, alloc)
        self.alt(LIST, [30], self.malloc)
        self.audit['list'] = dict(sources=sources, allocator=alloc)

    def debug(self):
        v = self.v
        displays = self.compiled('std16', 23)
        paired = {}
        for k, value in v.image.slots.items():
            if value.startswith('0x') and int(value, 16) in displays and k-8 in v.image.slots:
                paired[k-32] = (self.ptr(k-8), self.ptr(k))
        visible = {p for p, _ in paired.values() if p not in DEBUG}
        require(len(displays) == 8 and visible <= set(self.peers[DEBUG[0]]) and
                set(DEBUG) <= {p for p, _ in paired.values()}, 'anyhow dispatch pairs')
        got = one({one(self.vals(p), 'Debug jump') for p in visible}, 'Debug GOT')
        for a in DEBUG:
            require('debug' in self.units[a]['relocations'][0]['symbol'], 'debug symbol')
            self.assign(a, got)
        self.audit['anyhow'] = dict(display=displays, pairs=paired, debug_functions=sorted(visible), got=got)

    def init_and_insert(self):
        v = self.v
        peers = self.peers[ONCE]
        stride = one({self.ptr(self.vals(p)[0]+32)-p for p in peers}, 'initializer displacement')
        require(len(peers) == 6 and stride == 80, 'closure alignment')
        table = one((k-32 for k, val in v.image.slots.items() if val == hex(ONCE+stride)), 'Once closure')
        self.assign(ONCE, table, one({self.vals(p)[1] for p in peers}, 'initialize_or_wait'))
        memcmp = one((p for p, sym in self.external.items() if sym == 'memcmp'), 'dynamic comparison')
        candidates = {}
        for row in self.rows:
            if row['group'] == 'std16' and hex(INSERT) in row['matches']:
                sym = row['relocations'][2]['symbol']
                require('VacantEntry' in sym, 'BTree insertion')
                candidates[sym] = one(self.compiled('std16', 368, sym), sym)
        target = one(set(candidates.values()), 'insert_entry')
        require(len(candidates) == 2, 'distinct insert monomorphizations')
        self.assign(INSERT, memcmp, self.alloc, target)
        self.alt(INSERT, [394], min((p for p in v.by_size[368] if p != target), key=lambda p: abs(p-target)))
        self.audit['library'] = dict(closure=table, stride=stride, comparison=memcmp, vacants=candidates)

    def serde(self):
        v = self.v
        parent = 0x1fba100
        direct = set(self.vals(parent))
        content = self.compiled('types-4', 445, self.units[BOOL]['relocations'][0]['symbol'])
        invalid = self.compiled('types-4', 100)
        # The only parent child of each of the three independently predicted shapes.
        c = one(set(content) & direct, 'Content')
        err = one(set(invalid) & direct, 'invalid_type')
        peer = one(self.peers[BOOL], 'bool deserialize')
        require(self.vals(err)[2:4] == [c, c] and self.vals(peer)[0] in content and
                self.vals(peer)[2] in invalid, 'invalid_type destructor')
        iters = self.variants(self.vals(self.peers[DESER][0])[0])
        drop_iter = one(set(iters) & direct, 'MapDeserializer iterator')
        require(all(self.vals(p)[0] in iters and self.vals(p)[1] in content and
                    self.vals(p)[1] == self.vals(p)[2] for p in self.peers[DESER]), 'Map peers')
        self.assign(DESER, drop_iter, c, c, self.resume, self.panic)
        fmt = self.ptr(self.vals(peer)[1]+24)
        booleans = {p for p in self.variants(fmt)
                    if any(v.in_section('.rodata', q, 9) and v.rodata(q, 9) == b'a boolean'
                           for q in self.vals(p))}
        tables = sorted(k-24 for k, val in v.image.slots.items()
                        if val.startswith('0x') and int(val, 16) in booleans)
        table = one(set(tables) & direct, 'bool vtable')
        calls = v.refs(parent)
        # Every parent occurrence is immediately paired with the same error call.
        ks = [k for k, x in calls.items() if x == table]
        require(len(ks) == 4 and all(calls[k+15] == err for k in ks), 'invalid bool vtable xrefs')
        self.assign(BOOL, c, table, err)
        jump = self.jump_table(VISIT)
        self.assign(VISIT, jump, self.alloc)
        self.alt(VISIT, [518], self.malloc)
        self.audit['serde'] = dict(parent=parent, content=content, invalid_type=invalid, iterators=iters,
                                   bool_headers=tables, header_leas=ks, parent_fields={
                                       k:x for k, x in calls.items() if x in (drop_iter, c, err, table)})
        parent = 0x3262b90
        pairs = {}
        for n, record in zip([2236, 2066], self.units[UINT]['relocations']):
            siblings = self.compiled('types-4', n, record['symbol'])
            selected = one(set(siblings) & set(self.vals(parent)), 'ruint caller and compiler')
            pairs[n] = dict(siblings=siblings, caller_offset=one(
                (k for k, q in v.refs(parent).items() if q == selected), 'ruint call'), selected=selected)
        self.assign(UINT, *(item['selected'] for item in pairs.values()))
        self.audit['ruint'] = dict(parent=parent, helpers=pairs)

    def tags(self):
        v = self.v
        parent = 0x22b6220
        refs = self.vals(parent)
        outer = one({p for p in refs if p in v.image.fdes and len(v.body(p)) == 297}, 'outer value')
        owner = one({p for p in refs if p in v.image.fdes and len(v.body(p)) == 194}, 'other owner')
        require(self.vals(owner) == [outer, self.alloc, outer, self.alloc, self.resume, self.panic] and
                refs.count(owner) == refs.count(outer) == 2, 'outer value use')
        offsets = list(v.refs(outer))
        inner = one({v.refs(outer)[k] for k in (97, 209)}, 'recursive value')
        require(zeroed(v.body(outer), offsets) == zeroed(v.body(inner), offsets) and
                set(offsets)-set(v.refs(inner)) == {97, 209}, 'recursive wrapper shape')
        # Use a contiguous code slice of the common tagged arm to search full sibling FDEs.
        kernel = self.inputs[TAG][0][32:70]
        siblings = [p for p in v.by_size[202] if zeroed(v.body(p), [47])[32:70] == kernel]
        require(len(siblings) == 8 and self.variants(siblings[0]) == siblings, 'owner arm')
        counts = Counter(self.vals(p)[0] for p in siblings)
        require(counts[inner] == 7 and all(self.vals(p) == [self.vals(p)[0], self.alloc,
                self.vals(p)[0], self.alloc, self.resume, self.panic] for p in siblings), 'owner cluster')
        self.assign(TAG, inner, self.alloc, inner, self.alloc, self.resume, self.panic)
        self.assign(INPLACE, outer, outer, self.resume, self.panic)
        self.alt(TAG, [47, 140], outer)
        self.alt(TAG, [47, 140], one(set(counts)-{inner}, 'distant owner'))
        self.alt(INPLACE, [63, 108], inner)
        self.audit['tagged'] = dict(parent=parent, calls=v.refs(parent), other_owner=owner, outer=outer,
                                    inner=inner, outer_fields=v.refs(outer), siblings={p:self.vals(p) for p in siblings})

    def task(self):
        v = self.v
        table = one([k-16 for k, ptr in v.image.slots.items() if ptr == hex(DEALLOC) and
                     v.image.slots.get(k+32) == hex(SHUT)], 'task methods')
        worker, join, abort = [self.ptr(table+k) for k in (0, 32, 40)]
        callers = [set(self.vals(x)) for x in (worker, join, abort)]
        cells = [one(self.compiled(group, 209), 'unique compiled Cell') for group in ('niche','typed','buffer')]
        cell = one(set.intersection(*callers, set(cells)), 'task destroy')
        require(cells == [cell]*3, 'task Cell variants')
        cancel, complete = [one({p for p in callers[0] if p in v.image.fdes and len(v.body(p)) == n},
                                'poll child') for n in (547, 900)]
        nearby = sum(v.adjacent(SHUT, 2), [])
        tail = self.vals(abort)[1:]
        require(len(tail) == 6 and all(self.vals(p)[4:10] == tail for p in nearby) and
                self.vals(join)[9:12] == tail[1:4] and self.vals(abort)[0] == cell and
                v.rodata(tail[1], 39) == b'assertion failed: prev.ref_count() >= 1', 'shutdown suffix')
        desc = v.descriptors(tail[2])
        require(desc['value'].endswith('/tokio/src/runtime/task/state.rs') and desc['arg1'] == 502 and
                desc['arg2'] == 9 and desc['copies'] == [tail[2]], 'Tokio line')
        self.assign(DEALLOC, cell, self.alloc, self.alloc, self.resume)
        self.assign(SHUT, cancel, complete, cell, *tail)
        for p in nearby:
            self.alt(SHUT, [92], self.vals(p)[0])
            self.alt(SHUT, [107], self.vals(p)[2])
        self.audit['task'] = dict(table=table, methods=[self.ptr(table+k) for k in range(0,56,8)],
                                  poll={k:x for k,x in v.refs(worker).items() if x in (cancel,complete,cell)},
                                  abort=v.refs(abort), siblings={p:self.vals(p)[:10] for p in nearby},
                                  line=desc['arg1'], column=desc['arg2'])

    def coverage(self):
        """Choose orphans only inside known sibling families. Never scan held roots as callers."""
        v = self.v
        # Ten adjacent driftsort dispatches, nine still visible. Their distinct direct
        # children span one contiguous ten-entry block elsewhere in .text.
        left, right = v.adjacent(DRIFT, 8)
        dispatch = left[-1:]+right
        require(all(self.vals(x)[:2] == [self.handle, self.malloc] for x in dispatch), 'sort neighborhood')
        visible = {self.vals(x)[2] for x in dispatch}
        band = [p for p in v.starts if min(visible) <= p <= max(visible)]
        require(len(band) == 10 and len(visible) == 9, 'sort cluster')
        strings = self.compiled('std16', 124)
        # The optional-prefix Arc probe matches one visible owner and anchors its destructor family.
        option = one(self.compiled('arc', 126), 'optional byte buffer')
        tails = self.variants(self.vals(option)[1])
        # Group by full helper bytes at all compiler-selected visitor call positions.
        roots = self.peers[NUM]
        offsets = [r['offset'] for r in self.units[NUM]['relocations'] if r['kind'] == 4]
        require(len(roots) == 22 and len(offsets) == 9 and
                all(v.refs(x)[336] == v.refs(x)[658] for x in roots), 'numeric aliases')
        shape = {k:self.variants(v.refs(roots[0])[k]) for k in offsets if k != 658}
        require(all(v.refs(p)[k] in candidates for p in roots for k,candidates in shape.items()),
                'numeric visitor classes')
        all_shapes = {p for group in shape.values() for p in group}
        users = v.inbound(all_shapes | set(tails) | set(band) | set(strings))
        # Validate every in-family direct site used by the numeric census, plus
        # the complete sort block and at least one site per visible Arc sibling.
        for p in sorted(all_shapes | set(band)):
            for site in users[p]:
                v.validate(p, site, ('call','jmp'))
        for p in tails:
            for site in users[p][:1]:
                v.validate(p, site, ('call','jmp'))
        # The sole hole also has the full normalized inner-sort body of one
        # disjoint sibling, despite the shorter fresh inner-sort control.
        sort = one(set(band)-visible, 'unpaired sort')
        require(all(len(users[p]) == 1+(p in visible) for p in band) and
                any(sort in self.variants(v.refs(p)[195]) for p in self.peers[DRIFT]), 'sort child')
        cleanup = min(strings, key=lambda p: abs(p-DRIFT))
        control = max(p for p in strings if p < cleanup)
        # Cross-check the nearest cleanup against an actual string visitor and
        # a reserve bound for a 24-byte element. Test a nearby 40-byte alternative.
        visitors = {}
        for child, caller, size, description in ((cleanup,0x151bf30,24,b'a string'),
                                                  (control,0x151ac80,40,b'struct Ignore')):
            sites = [site for site in users[child] if site[0] == caller]
            require(sites and struct.pack('<I', (1 << 20)//size) in v.body(caller), 'reserve bound')
            for site in sites:
                v.validate(child, site, ('call','jmp'))
            found = []
            for parent in set(self.vals(caller)):
                if parent not in v.image.fdes or parent == child:
                    continue
                for table in self.vals(parent):
                    if not v.in_section('.data.rel.ro',table) or table+24 not in v.image.slots:
                        continue
                    fn = self.ptr(table+24)
                    if fn in v.image.fdes and any(v.in_section('.rodata',p,len(description)) and
                            v.rodata(p,len(description)) == description for p in self.vals(fn)):
                        found.append([parent,table,fn])
            visitors[caller] = dict(cleanup=child, stride=size, formatter=one(found, 'formatter role'),
                                    expected=description.decode(), sites=sites)
        self.assign(DRIFT, self.handle, self.malloc, sort, self.alloc, self.handle, cleanup, self.resume)
        self.alt(DRIFT, [275], control)
        # A plausible sibling cleanup used by both immediate sort callers is a different address.
        older = one(set(strings) & set(self.vals(0x15b58c0)) & set(self.vals(0x15b59e0)), 'outer cleanup')
        self.alt(DRIFT, [275], older)
        self.audit['drift'] = dict(dispatch={x:self.vals(x)[2] for x in dispatch},
                                   incoming={p:users[p] for p in band}, string_candidates=strings,
                                   visitors=visitors, caller_choice=older)
        empty = one([t for t in tails if not users[t]], 'Arc unpaired cleanup')
        require(len(tails) == 9 and self.vals(option)[0::2][:2] == [self.alloc]*2 and
                self.vals(option)[2:] == [self.alloc,self.alloc,self.resume] and
                self.vals(empty)[1] == self.vals(self.vals(option)[1])[1], 'Arc allocator and object family')
        twin = one([t for t in tails if t != empty and self.vals(t) == self.vals(empty)], 'BTree twin')
        self.assign(ARC, self.alloc, empty, self.alloc, self.alloc, self.resume)
        self.alt(ARC, [33], twin)
        self.alt(ARC, [33], self.vals(option)[1])
        self.audit['arc'] = dict(optional=option, candidates={
            p:dict(targets=self.vals(p), count=len(users[p]), first=users[p][:1]) for p in tails})
        selected = {k:one([p for p in group if not users[p]], 'unreferenced visitor')
                    for k,group in shape.items()}
        signatures = {tuple(self.vals(p)) for p in selected.values()}
        table = one(signatures, 'common failure path')[0]
        fmt = self.ptr(table+24)
        require(any(v.in_section('.rodata',x,16) and v.rodata(x,16) == b'field identifier'
                    for x in self.vals(fmt)), 'identifier expectation')
        selected[658] = selected[336]
        selected[20] = self.jump_table(NUM)
        for p in roots:
            base = v.refs(p)[20]
            rel = struct.unpack('<33i',v.rodata(base,132))
            require([base+x-p for x in rel] == self.units[NUM]['relocations'][0]['targets'],
                    'MessagePack switch agreement')
        left, right = v.adjacent(NUM)
        neighboring = left+right
        desc = one({self.vals(p)[8] for p in neighboring}, 'neighbor descriptor')
        alternative = one({v.refs(p)[557] for p in roots}, 'other descriptor')
        descriptor = v.descriptors(desc)
        require(all(len(v.body(p)) == 699 for p in neighboring) and
                descriptor == v.descriptors(alternative) and descriptor['value'] == 'failed to fill whole buffer'
                and self.vals(left[0])[0]+132 == selected[20] == self.vals(right[0])[0]-132, 'local table choice')
        selected[557] = desc
        self.assign(NUM, *(selected[k] for k, _, _ in self.inputs[NUM][1]))
        self.alt(NUM, [557], alternative)
        self.audit['number'] = dict(neighbors=neighboring, descriptor=descriptor,
                                    formatter=fmt, common=one(signatures, 'signature'), groups={
            k:dict(seed=v.refs(roots[0])[k], count=len(items), members_sha256=sha(
                b''.join(struct.pack('<Q',p) for p in items)), incoming=sum(len(users[p]) for p in items),
                orphan=selected[k]) for k,items in shape.items()})
