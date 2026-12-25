"""Role and placement evidence from disjoint code and data, compile-time controls."""
from bisect import bisect_left
from collections import defaultdict
from common import (COMMAND, WRITER, DEBUG, ONCE, LAZY, SPLIT, MAPS, ITER, HERE,
                    json, one, require, section, sha, unpack_frame, u, zeroed)


def norm(f):
    return dict(f, cfa=u.trimmed(f['cfa']))


def symbol(row, index):
    return one((r['symbol'] for r in row['relocations'] if r['offset'] == index), 'relocation')


class Roles:
    def __init__(self, view, peers):
        self.v, self.peers = view, peers
        self.objects = json.loads((HERE/'objects.json').read_bytes())['functions']
        self.limits = view.cfi_divisions(view.image.fdes[peers[COMMAND][0]]['cie'])
        self.descriptors = {}
        self.audit = {}

    def block(self, a):
        return bisect_left(self.limits, a)

    def compiler(self, group, length, literal=None):
        def relevant(r):
            return (r['group'] == 'obj-' + group and r['length'] == length and
                    (literal is None or literal in [x.get('literal') for x in r['relocations']]))
        return one(filter(relevant, self.objects), (group, length, literal))

    def function(self, label, record, anchor):
        # Search with compiler length, field list and pre-link digest only.
        v = self.v
        require(len(v.body(anchor)) == record['length'], (label, 'length'))
        ks = [r['offset'] for r in record['relocations']]
        seed = zeroed(v.body(anchor), ks)
        require(sha(seed) == record['code_sha256'], (label, 'helper body'))
        group = v.copies(seed, ks)
        require(anchor in group, (label, 'anchor'))
        fr = unpack_frame(record['frame'])
        mismatches = {}
        for p in group:
            diff = u.differences(norm(fr), norm(v.image.frame(p)))
            if diff:
                mismatches[hex(p)] = diff
        self.audit[label] = dict(symbol=record['symbol'], digest=sha(seed), fields=ks,
                                 group=group, unwind_disagreement=mismatches)
        return group

    def constants(self):
        v = self.v
        def add(label, root, field, suffix, x, y):
            address = v.refs(self.peers[root][0])[field]
            desc = v.descriptors(address)
            require(desc['value'].endswith(suffix) and desc['arg1'] == x and desc['arg2'] == y,
                    (label, 'descriptor mismatch'))
            self.descriptors[label] = desc
            return desc['copies']

        split = add('split', SPLIT[0], 475, '/str/pattern.rs', 521, 55)
        once = add('once', ONCE[0], 86, '/sync/once.rs', 219, 49)
        writer = add('writer', WRITER, 249, 'failed to write the buffered data', 23, 0)
        lazy = add('lazy', LAZY[0], 197, '/sync/once/futex.rs', 91, 18)
        add('map', ITER[2], 835, '/btree/navigate.rs', 600, 48)
        add('next', ITER[0], 444, '/btree/navigate.rs', 534, 47)
        add('edge', ITER[0], 459, '/btree/navigate.rs', 161, 36)
        msg = v.rodata(v.refs(self.peers[LAZY[0]][0])[190], 60)
        messages = v.literals(msg)
        require(len(messages) == len(lazy) == 36, 'panic message and location multiplicity')
        uses = v.inbound(set(split + once + writer + lazy + messages), lea=True)
        for target, sites in uses.items():
            for z in sites:
                v.validate(target, z, ['lea'])
        for group in self.descriptors.values():
            if group['copies'] in (split, once, writer, lazy):
                group['lea_counts'] = [len(uses[t]) for t in group['copies']]
        for addr, data in zip(lazy, messages):
            require(uses[data] == [(p, k-7) for p, k in uses[addr]], 'panic pairing order')
        self.audit['constants'] = self.descriptors
        self.audit['futex'] = dict(text=msg.decode('ascii'), messages=messages,
                                   visible=sum(bool(uses[t]) for t in lazy),
                                   pairs=sum(len(uses[t]) for t in lazy))
        self.msg = dict(zip(lazy, messages))
        gap = lambda group: [t for t in group if not uses[t]]
        self.split = gap(split)
        require(len(self.split) == len(SPLIT), 'split ambiguity')
        self.once = one(gap(once), 'once ambiguity')
        self.writer = one(gap(writer), 'writer ambiguity')
        order = []
        for t in split:
            p, k = (SPLIT[self.split.index(t)], 475) if not uses[t] else one(uses[t], 'split use')
            order.append((p, k, t))
        require(order == sorted(order) and set(p for p, k, t in order if k == 475) ==
                set(self.peers[SPLIT[0]]) | set(SPLIT), 'split text and location order')
        self.audit['split_order'] = order
        require(self.once-24 in v.refs(0x16929b0).values() and self.once+24 in v.refs(0x1692ca0).values(),
                'once neighboring records')
        self.audit['once_neighbors'] = [0x16929b0, self.once-24, self.once+24, 0x1692ca0]

    def helpers(self):
        v = self.v
        # Tie each repeated call and each landing-pad call to a Rust relocation.
        cmd = self.compiler('focused', 699)
        box = self.compiler('focused', 86)
        drain = self.compiler('focused', 235)
        frame = self.compiler('focused', 186)
        error = self.compiler('writer', 206)
        lazy = self.compiler('focused', 316)
        writer = self.compiler('writer', 442)
        require(symbol(cmd, 580) == box['symbol'] and
                symbol(cmd, 250) == symbol(box, 8) == drain['symbol'], 'Command compiler graph')
        require({symbol(lazy, k) for k in (78, 126, 238, 270)} == {frame['symbol']} and
                {symbol(writer, k) for k in (156, 335)} == {error['symbol']}, 'cleanup graph')
        cmdpeer = one(self.peers[COMMAND], 'Command peer')
        outside = v.refs(cmdpeer)
        wrappers = self.function('boxed', box, outside[580])
        drains = self.function('drain', drain, outside[250])
        frames = self.function('frame', frame, v.refs(self.peers[LAZY[0]][0])[78])
        errors = self.function('error', error, v.refs(self.peers[WRITER][0])[156])
        require(len(wrappers) == 26 and len(frames) == 6 and len(errors) == 77, 'helper scope')
        groups = defaultdict(list)
        for w in wrappers:
            groups[v.refs(w)[8]].append(w)
        users = v.inbound(set(wrappers+frames+errors) | set(groups))
        for t, sites in users.items():
            for z in sites:
                v.validate(t, z, ['call', 'jmp'])
        self.command = self.command_graph(groups, users, drains, outside)
        # Diagnose locality independently of the original nearest-*caller* rule.
        anchored = [(abs(p-WRITER), p, k, x) for x in errors for p, k in users[x]]
        chosen = min(anchored)
        self.error = one((x for x in errors if self.block(x) == self.block(WRITER)), 'writer CFI')
        nearest_wrong = min(errors, key=lambda x: abs(x-WRITER))
        require(chosen[3] == self.error and nearest_wrong != self.error, 'error locality')
        self.audit['error_choice'] = dict(direct_sites=len(anchored),
                                          nearest_callers=sorted(anchored)[:8],
                                          nearest_function=nearest_wrong,
                                          cfi_choice=self.error)
        missing = [p for p in frames if not users[p]]
        require(len(missing) == len(LAZY), 'frame ambiguity')
        self.cleanup = dict(zip(LAZY, missing))
        ordered = sorted(list(LAZY) + self.peers[LAZY[0]])
        for p, f in zip(ordered, frames):
            if p in self.cleanup:
                require(self.cleanup[p] == f and min(frames, key=lambda x: abs(x-p)) == f,
                        'frame order or locality')
            else:
                require(users[f] == [(p, k) for k in (78, 126, 238, 270)], 'frame callers')
        self.audit['frame_choice'] = list(zip(ordered, frames))

    def command_graph(self, groups, users, drains, outside):
        v = self.v
        d = outside[250]
        require(d in drains and len(groups[d]) == 5, 'normal cleanup')
        # Same 258-byte carrier, with two compiler-identified cleanup roles.
        copies = v.variants(0x1538ec0)
        edges = []
        for p in copies:
            normal, landing = v.refs(p)[105], v.refs(p)[211]
            require(landing in groups[normal] and normal in drains, 'carrier and wrapper disagree')
            edges.append((p, normal, landing))
        carrier, _, chosen = one((x for x in edges if x[1] == d), 'competing Command carriers')
        local = [w for w in groups[d] if self.block(w) == self.block(COMMAND)]
        require(local == [chosen] and self.block(carrier) == self.block(COMMAND), 'CFI disagreement')
        # Retain every ambiguity and counterexample on disjoint sites having
        # both a direct call to the normal drain and a direct wrapper call.
        trials = []
        for drain, ws in sorted(groups.items()):
            if len(ws) < 2:
                continue
            paired = {p for p, k in users[drain]}
            for wrapper in ws:
                for p, k in users[wrapper]:
                    if p not in paired:
                        continue
                    interval = [w for w in ws if min(p, drain) < w < max(p, drain)]
                    bounded = [w for w in ws if self.block(p) == self.block(w)]
                    require(wrapper in bounded, 'CFI rule discarded a known wrapper')
                    trials.append(dict(parent=p, field=k, drain=drain, observed=wrapper,
                                       between=interval, cfi=bounded))
        n = self.block(COMMAND)
        require(len(trials) == 22 and sum(len(x['cfi']) == 1 for x in trials) == 16,
                'Command disjoint controls')
        self.audit['command_choice'] = dict(candidates=groups[d], carriers=edges,
                                            cfi_boundaries=len(self.limits),
                                            cfi_interval=self.limits[n-1:n+1],
                                            cfi_choice=local, different_peer=outside[580],
                                            disjoint_trials=trials)
        return chosen

    def maps(self):
        v = self.v
        cleanup = self.compiler('sys40', 255)
        dying = self.compiler('sys40', 938)
        require(symbol(cleanup, 105) == symbol(cleanup, 178) == dying['symbol'] and
                symbol(cleanup, 122) == 'rocksdb_column_family_handle_destroy', 'map compiler graph')
        peer = one(self.peers[MAPS[0]], 'map example')
        self.function('dying_probe', dying, v.refs(peer)[105])
        # This second implementation of dying_next uses a different block
        # order. The digest and compiler section predate this analysis. No
        # references from its own node comparison are used.
        prefix = 'research/work-items/RE-002-node115-rust-vendor-wave5-census/'
        compiler = dict(path=prefix+'bodies.bin', offset=175554, encoding='binary',
                        body_sha256='54a7281d198cb683ebce2478dc15c9b1bb01251d69bf432fff6c8de557b1ba59')
        candidate = section(compiler, 938)
        record = json.loads(open(prefix+'census.json', 'rb').read())['records'][137]
        require(record['source_offset'] == compiler['offset'] and
                record['source_body_sha256'] == compiler['body_sha256'] and
                'dying_next' in record['symbol'], 'dying_next stored compiler role')
        eligible = v.copies(candidate, [r['offset'] for r in record['relocations']])
        self.audit['dying_alternate'] = dict(source=compiler, symbol=record['symbol'], peers=eligible)
        self.maps_choice = {}
        wide = [p for p in v.by_size[938] if v.body(p).count((0x170).to_bytes(4, 'little')) == 31]
        for a in MAPS:
            left, right = v.adjacent(a, 8)
            def locations(ps):
                return [(p, d) for p in ps for d in v.refs(p).values()
                        if d in self.descriptors['map']['copies']]
            l, r = locations(left), locations(right)
            require(l and r, 'missing bracketing map calls')
            loc = one({d for _, d in l+r}, 'map Location ambiguity')
            local = [p for p in wide if loc in v.refs(p).values()]
            # Parent pointer @0x160 would alias value slot ten. The String
            # array starts at +8; eleven value pointers follow at +0x110.
            p = one((q for q in local if (0x160).to_bytes(4, 'little') not in v.body(q)),
                    'map parent field')
            require(len(local) == 2 and p in eligible and
                    [q for q in eligible if self.block(a) == self.block(q)] == [p],
                    'map role / CFI disagreement')
            wrong = one((q for q in local if q != p), 'map control')
            require(v.body(p)[512:515] == bytes.fromhex('4c8b3f') and
                    (0x160).to_bytes(4, 'little') in v.body(wrong), 'map parent access')
            self.maps_choice[a] = p
            self.audit[hex(a)] = dict(nearby=l+r, same_leaf_size=wide, local=local,
                                      choice=p, conflicting_offset=wrong)

    def debug(self):
        v = self.v
        key = self.compiler('sys40', 296, 'BookOrderKey')
        other = self.compiler('sys40', 296, 'PriorityRate')
        long = self.compiler('sys40', 296, 'LongOrderLabel')
        indirect = self.compiler('sys40', 299, 'BookOrderKey')
        u64, u32 = self.compiler('sys40', 421), self.compiler('sys40', 419)
        require(key['code_sha256'] == other['code_sha256'] != long['code_sha256'] and
                symbol(key, 113) == symbol(key, 226) == symbol(indirect, 116) ==
                symbol(indirect, 229) == u64['symbol'] and
                symbol(other, 113) == symbol(other, 226) == u32['symbol'], 'Debug graph')
        # Both BookOrderKey and PriorityRate have 12 letters. Parent invokes
        # the 8-byte key iterator before and between formatting those keys.
        parent = v.refs(0x50ee060)
        require([k for k, x in parent.items() if x == DEBUG] == [168, 277, 469, 544] and
                [k for k, x in parent.items() if x in self.peers[ITER[0]]] == [76, 331, 396],
                'Debug caller')
        doubles = self.function('extra_reference', indirect, 0x241f9e0)
        primitive = self.function('fmt_u64', u64, v.refs(doubles[0])[116])
        wrong = self.function('fmt_u32', u32, v.refs(self.peers[DEBUG][0])[113])
        pairs = []
        for p in doubles:
            ds = v.refs(p)
            require(v.rodata(ds[41], 12) == b'BookOrderKey' and ds[116] == ds[229] and
                    ds[116] in primitive, 'Debug pair')
            pairs.append((p, ds[41], ds[116]))
        for p in self.peers[DEBUG]:
            ds = v.refs(p)
            name = v.rodata(ds[38], 12)
            require(ds[113] == ds[226] and
                    ((name == b'PriorityRate' and ds[113] in wrong) or
                     (name == b'BookOrderKey' and (ds[38], ds[113]) in
                      [(label, primitive) for _, label, primitive in pairs])), 'typed alternative')
        self.debug_peer = min(doubles, key=lambda p: abs(DEBUG-p))
        self.audit['debug_choice'] = dict(parent=0x50ee060, iterator=parent[76], candidates=pairs,
                                          extra_reference=self.debug_peer,
                                          longer_literal_digest=long['code_sha256'])

    def destinations(self, a):
        v = self.v
        refs = [v.refs(p) for p in self.peers[a]]
        resolved = dict(refs[0])
        adjustable = set()
        def put(keys, value):
            for k in keys:
                require(k in resolved, 'no compiler field')
                adjustable.add(k)
                resolved[k] = value

        if a in ITER:
            left, right = v.adjacent(a, 1 if a == ITER[2] else 2)
            choices = [list(v.refs(p).values()) for p in left+right]
            require(all(x == choices[0] and len(x) == len(resolved) for x in choices),
                    'bracketing agreement')
            places = {835: 'map'} if a == ITER[2] else (
                {444: 'next', 459: 'edge'} if a == ITER[0] else {507: 'next', 522: 'edge'})
            for (k, template), x in zip(refs[0].items(), choices[0]):
                if k in places:
                    require(x in self.descriptors[places[k]]['copies'], 'iterator location')
                    put([k], x)
                else:
                    require(template == x, 'shared callee')
            self.audit[hex(a)] = dict(bracketing=left+right, values=choices[0])
        elif a in SPLIT:
            put([475], self.split[SPLIT.index(a)])
        elif a in ONCE:
            put([86], self.once)
        elif a in MAPS:
            put([105, 178], self.maps_choice[a])
        elif a in LAZY:
            prev = v.adjacent(a, 2)[0]
            anchors = [(p, k, x) for p in prev for k, x in v.refs(p).items()
                       if x+24 in self.msg]
            loc = one({x+24 for _, _, x in anchors}, 'adjacent futex Location')
            put([78, 126, 238, 270], self.cleanup[a])
            put([190], self.msg[loc])
            put([197], loc)
            self.audit[hex(a)] = dict(preceding=anchors, location=loc)
        elif a == WRITER:
            put([156, 335], self.error)
            put([249, 319], self.writer)
        elif a == COMMAND:
            put([580], self.command)
        elif a == DEBUG:
            second = v.refs(self.debug_peer)
            for k in resolved:
                require(k+3 in second, 'one extra indirection')
                if k in (38, 113, 226):
                    put([k], second[k+3])
                else:
                    require(resolved[k] == second[k+3], 'formatter constants')
        else:
            raise ValueError(a)
        require(all(all(r[k] == x for r in refs) for k, x in resolved.items() if k not in adjustable),
                'unresolved peer disagreement')
        return resolved, sorted(adjustable)
