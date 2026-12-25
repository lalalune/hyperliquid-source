"""Link from the fresh compiler export and a physically redacted ELF only."""
from collections import defaultdict
from functools import cache
from struct import iter_unpack, pack_into, unpack_from

from capture import sha, unwind
from unwind_compare_115 import require


def raw(item):
    return bytes.fromhex(item['raw'])


def one(values, why):
    items = set(values)
    require(len(items) == 1, f'{why}: {len(items)} candidates')
    return next(iter(items))


def place(row, start, bindings):
    data, used, plan = bytearray(raw(row)), set(), []
    for off, kind, add, sym in row['fields']:
        require(0 <= off <= len(data)-4 and kind in (2, 4, 9) and add == -4 and
                data[off:off+4] == bytes(4) and not used.intersection(range(off, off+4)),
                'unmodified compiler fields')
        used.update(range(off, off+4))
        dest = bindings[sym]
        delta = dest + add - start - off
        pack_into('<i', data, off, delta)
        plan.append(dict(offset=off, kind=kind, addend=add, symbol=sym,
                         destination=hex(dest), displacement=delta))
    return bytes(data), plan


class Search:
    def __init__(self, image, compiler):
        self.elf, self.fn, self.constants = image, compiler['functions'], compiler['constants']
        self.by_length = defaultdict(list)
        for a, f in image.fdes.items():
            self.by_length[f['end']-a].append(a)
        self.ro, self.literal = self.section('.rodata')
        self.dr, self.data = self.section('.data.rel.ro')
        self.got, slots = self.section('.got')
        self.got_end = self.got + len(slots)
        self.rel = {}
        for addr, info, value in iter_unpack('<QQq', self.section('.rela.dyn')[1]):
            if info == 8:
                require(addr not in self.rel, 'one RELATIVE per pointer')
                self.rel[addr] = value

    def section(self, name):
        s = self.elf.secs[name]
        return s['address'], self.elf.data[s['offset']:s['offset']+s['size']]

    def inside_got(self, address):
        return self.got <= address <= self.got_end - 8 and address % 8 == 0

    def got_target(self, slot):
        require(self.inside_got(slot) and self.rel[slot] in self.elf.fdes,
                'GOT with RELATIVE to disjoint FDE')
        return self.rel[slot]

    @cache
    def matches(self, key):
        row = self.fn[key]
        body = raw(row)
        n = len(body)
        result = set()
        for a in self.by_length[n]:
            linked = bytearray(self.elf.body(a, n))
            for k, kind, add, _ in row['fields']:
                require(kind in (2, 4, 9) and body[k:k+4] == bytes(4),
                        'peer compiler RELA')
                linked[k:k+4] = bytes(4)
            if body == linked and ('unwind' not in row or unwind(self.elf.frame(a)) == row['unwind']):
                result.add(a)
        return result

    def origin(self, name):
        return one(self.matches(name), name)

    def peer_field(self, name, start, off):
        require(start in self.matches(name), 'unknown peer')
        row = self.fn[name]
        _, _, add, _ = next(f for f in row['fields'] if f[0] == off)
        return start + off + unpack_from('<i', self.elf.body(start, len(raw(row))), off)[0] - add


    def reference(self, key, off):
        start = self.fn[key]['disjoint'] if 'disjoint' in self.fn[key] else self.origin(key)
        result = self.peer_field(key, start, off)
        self.notes['references'][key+'+'+str(off)] = [hex(start), hex(result)]
        return result

    def consensus(self, *items):
        return one((self.reference(k, x) for k, x in items), 'disjoint agreement')

    def slot(self, key, *witnesses):
        start = self.origin(key)
        result = one((a for a, b in self.rel.items() if b == start and self.inside_got(a)), key+' GOT')
        if witnesses:
            require(self.consensus(*witnesses) == result, key+' GOT reference')
        self.notes['GOT'][key] = [hex(result), hex(start)]
        return result

    def external(self, name):
        syms = list(self.elf._symtab('.dynsym', '.dynstr'))
        jump = name == '_Unwind_Resume'
        key, kind = ('.rela.plt', 7) if jump else ('.rela.dyn', 6)
        ptr = one((a for a, info, v in iter_unpack('<QQq', self.section(key)[1])
                   if info & 0xffffffff == kind and not v and syms[info >> 32][0] == name), key+' '+name)
        if jump:
            start, code = self.section('.plt')
            slot = one((start+i for i in range(len(code)-6)
                        if code[i:i+2] == b'\xff\x25' and
                        start+i+6+unpack_from('<i', code, i+2)[0] == ptr), 'PLT')
        else:
            require(self.inside_got(ptr), 'GLOB_DAT slot')
            slot = ptr
        self.notes['externals'][name] = dict(kind=kind, slot=hex(ptr), code_reference=hex(slot))
        return slot

    def instruction(self, addr, off):
        import capstone as cs
        decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        decoder.detail = True
        size = self.elf.fdes[addr]['end'] - addr
        body = self.elf.body(addr, size)
        ins = list(decoder.disasm(body, addr))
        require(ins[-1].address+ins[-1].size == addr+size, 'auxiliary complete decode')
        hit, = [i for i in ins if i.address+i.imm_offset == addr+off and i.imm_size == 4 and
                i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM]
        result = hit.operands[0].imm
        self.notes['coupled_drop'][str(off)] = [hex(addr), sha(body), hit.bytes.hex(), hex(result)]
        return result

    def writes(self):
        # Compare a complete writer peer to two independent shorter compiler records.
        # Test the distance rule on *all* surviving copies, without the measured one.
        peers, files, regs = [self.matches(name) for name in ('writer', 'file', 'registration')]
        require((len(peers), len(files), len(regs)) == (10, 29, 31), 'writer peer counts')
        require(self.matches('registration_drop') == regs, 'registration agreement')

        def nearest(a, others):
            delta = min(abs(a-x) for x in others)
            return one((x for x in others if abs(a-x) == delta), 'nearest nested peer')

        def nested(a):
            f = nearest(a, files)
            return {80: self.peer_field('file', f, 23), 284: f, 336: nearest(a, regs)}

        common = {}
        for off, _, _, _ in self.fn['writer']['fields']:
            if off not in (80, 284, 336):
                common[off] = one((self.peer_field('writer', a, off) for a in peers), 'writer consensus')
        for a in sorted(peers):
            sub = nested(a)
            require(all(self.peer_field('writer', a, k) == x for k, x in sub.items()),
                    'held-out peer violates nested rule')
            self.notes['ten_peers'][hex(a)] = {str(k): hex(v) for k, v in sub.items()}
        require(all(self.peer_field('file', a, k) == common[l] for a in files
                    for k, l in [(43, 101), (59, 110), (82, 101), (91, 110), (99, 272)]) and
                all(self.peer_field('registration', a, k) == common[l] for a in regs
                    for k, l in [(9, 163), (36, 101), (67, 101), (75, 272)]), 'nested calls')
        require(common[110] == self.external('close') and common[272] == self.external('_Unwind_Resume'),
                'writer imports')
        for field, release, inp in ((27, 8, 384), (35, 16, 392), (52, 33, 412),
                                    (101, 69, 113), (272, 122, 482)):
            require(common[field] == self.consensus(('release', release), ('input', inp)),
                    'writer and its stream sibling')
        return {**common, **nested(self.address['writer'])}

    def occurrences(self, needle):
        start = self.literal.find(needle)
        while start >= 0:
            yield self.ro + start
            start = self.literal.find(needle, start+1)

    def literal_at(self, key, expected=None):
        needle = raw(self.constants[key])
        hits = list(self.occurrences(needle))
        if key == 'open189':
            # The other spelling is embedded in the independently identified source path.
            path = self.constants['open685']['refs'][0][2].encode()
            skip = one(self.occurrences(path), 'daily source') + path.index(needle)
            hits.remove(skip)
            self.notes['literals']['embedded_path'] = hex(skip)
        result = one(hits, 'literal '+key) if expected is None else expected
        require(result in hits, 'peer literal '+key)
        self.notes['literals'][key] = dict(address=hex(result), occurrences=len(hits))
        return result

    def locations(self, key):
        c = self.constants[key]
        (n, kind, path), = c['refs']
        body = raw(c)
        require(n == 0 and kind == 'path' and len(body) == 24 and
                unpack_from('<Q', body, 8)[0] == len(path), 'typed Location')
        path_addr = one(self.occurrences(path.encode()), 'Location path')
        found = {a for a, x in self.rel.items() if x == path_addr and a >= self.dr and
                 self.data[a-self.dr:a-self.dr+24] == body}
        self.notes['locations'][key] = dict(path=hex(path_addr), candidates=list(map(hex, sorted(found))))
        return found

    def table(self, key, addr, names):
        c = self.constants[key]
        body = raw(c)
        require(self.data[addr-self.dr:addr-self.dr+len(body)] == body, 'table layout')
        methods = {}
        for (k, kind, symbol), name in zip(c['refs'], names, strict=True):
            method = self.rel[addr+k]
            require(kind == 'method' and method in self.matches(name), 'table method '+name)
            if name == 'debug':
                require(method == self.fn['debug']['disjoint'], 'anyhow Debug')
            else:
                require(symbol == self.fn[name]['symbol'], 'vtable compiler symbol')
            methods[name] = hex(method)
        require({k for k in range(0, len(body), 8) if addr+k in self.rel} ==
                {x[0] for x in c['refs']}, 'table pointer mask')
        self.notes['tables'][hex(addr)] = methods
        return addr

    def configuration(self, first_daily):
        cases = {}
        for name, offsets in [('config', (1907, 1938, 5036, 5043, 5049)),
                              ('tracker', (26, 54, 978, 985, 1001)),
                              ('tracker2', (26, 54, 978, 985, 1001))]:
            static, string, table, loc, once = [self.reference(name, v) for v in offsets]
            require(string in self.matches('string') and loc in self.locations('open729'),
                    'STATIC_CONFIG tuple')
            self.table('open722', table, ['once_shim', 'once_force'])
            nested = one((self.peer_field(key, self.rel[table+k], 86)
                          for key, k in [('once_shim', 24), ('once_force', 32)]), 'inner Once Location')
            require(self.rel[nested] == self.rel[loc], 'same once.rs')
            cases[name] = {91: static, 119: string, 722: table, 729: loc, 745: once}
            self.notes['config'][name] = dict(inner=hex(nested), gap=first_daily-nested-24,
                                              fields={str(k): hex(v) for k, v in cases[name].items()})
        require(cases['tracker'] == cases['tracker2'] and cases['tracker'] != cases['config'],
                'separate configuration paths')
        require(self.notes['config']['config']['gap'] == 0 and
                self.notes['config']['tracker']['gap'] != 0, 'immediately preceding Once Location')
        for k in (91, 745):
            require(cases['config'][k] == cases['tracker'][k], 'shared static and once')
        require(self.consensus(('grace', 424), ('isfile', 258)) == cases['config'][745],
                'same futex call')
        return cases['config'], cases['tracker']

    def directory(self, display, writer):
        peers = self.matches('ensure')
        use = {a for a in peers if self.peer_field('ensure', a, 18) == display}
        require(len(peers) == 15 and len(use) == 4, 'directory peer counts')
        self.notes['directory'] = {hex(a): [hex(self.peer_field('ensure', a, k)) for k in (18, 52, 62, 75)]
                                   for a in sorted(peers)}
        targets = {52: self.literal_at('ensure52')}
        for off, _, _, _ in self.fn['ensure']['fields']:
            if off != 52:
                targets[off] = one((self.peer_field('ensure', a, off) for a in use), 'directory consensus')
        require(targets[62] in self.matches('any_fmt') and targets[75] in self.matches('general_error') and
                targets[75] == targets[97] == self.consensus(('isfile', 116), ('isfile', 273)) and
                targets[40] == self.reference('remove', 264) and
                targets[105] == writer[272] and targets[111] == writer[350], 'directory contexts')
        return targets

    def daily(self, writer):
        ref = self.reference
        utc = self.slot('utc', ('grace', 15))
        day = self.slot('day', ('rotate', 119), ('rotate', 288))
        hour = self.slot('hour', ('rotate', 141))
        fmt = self.slot('format', ('rotate', 172), ('rotate', 316), ('remove', 336))
        fmt_day = self.literal_at('open315', ref('rotate', 300))
        require(self.literal_at('hourly162', fmt_day) == fmt_day, 'identical daily format')
        display = self.consensus(('rotate', 97), ('rotate', 266), ('tracker', 78),
                                 ('tracker2', 78), ('remove', 242))
        narrow = self.fn['display']
        linked = bytearray(self.elf.body(display, len(raw(narrow))))
        for off, _, _, _ in narrow['fields']:
            linked[off:off+4] = bytes(4)
        ext = unwind(self.elf.frame(display))
        require(linked == raw(narrow) and self.elf.fdes[display]['end']-display == len(linked),
                'display wrapper')
        self.notes['display_unwind'] = dict(compiled=narrow['unwind'], observed=ext)
        wr_open = self.slot('writer_open', ('input', 199))
        memcpy = self.external('memcpy')
        require(memcpy == self.consensus(('alloc', 444), ('isfile', 92)), 'copy import')
        # Coupled cleanup calls in an outside optional writer FDE.
        release = self.origin('release')
        auxiliary = 0x154f790
        require(release == self.instruction(auxiliary, 40) == ref('input', 207), 'release witness')
        registration = self.instruction(auxiliary, 139)
        require(registration in self.matches('registration_drop'), 'registration witness')
        err = ref('release', 33)
        require(err in self.matches('general_error') and
                next(f[3] for f in self.fn['release_variant']['fields'] if f[0] == 34) ==
                next(f[3] for f in self.fn['hourly']['fields'] if f[0] == 548),
                'shared drop symbol in fresh CGU')
        neg = {k: sorted(map(hex, self.matches(k))) for k in
               ['retry_variant', 'release_variant', 'specific_error']}
        require(not neg['retry_variant'] and not neg['release_variant'], 'variant controls')
        self.notes['variants'] = neg
        unwr = self.slot('unwrap', ('tracker', 1108), ('tracker2', 1108), ('config', 5273))
        debug = self.consensus(('tracker', 1089), ('tracker2', 1089), ('config', 5247))
        self.table('hourly677', debug, ['anyhow_drop', 'debug'])
        msg = self.consensus(('tracker', 1082), ('tracker2', 1082), ('config', 5240))
        panic = self.slot('panic', ('checks', 1753), ('checks', 1783))
        panic_text = self.consensus(('tracker', 715), ('tracker2', 715), ('remove', 320))
        loc_open = one(self.locations('open685'), 'open Location')
        loc_hour = one(self.locations('hourly684'), 'hourly Location')
        require(loc_hour+24 == loc_open, 'adjacent daily Locations')
        config, alt = self.configuration(loc_hour)
        free, resume, cleanup = [writer[k] for k in (101, 272, 350)]
        require(cleanup == self.consensus(('release', 128), ('isfile', 287)), 'cleanup import')
        opened = {
            **config, 50: utc, 144: display, 156: self.literal_at('open156'),
            172: fmt, 189: self.literal_at('open189'), 211: self.slot('retry'), 232: free,
            303: day, 315: fmt_day, 331: fmt, 347: wr_open, 422: ref('alloc', 397),
            435: ref('alloc', 417), 462: memcpy, 481: utc, 666: display,
            678: self.literal_at('open678', panic_text), 685: loc_open, 696: panic,
            782: free, 808: free, 816: resume, 843: release, 856: registration,
            864: resume, 870: cleanup}
        hourly = {
            35: utc, 57: ref('rotate', 44), 116: display, 147: day, 162: fmt_day, 181: fmt,
            260: hour, 275: self.literal_at('hourly275', ref('rotate', 153)), 294: fmt,
            318: wr_open, 411: release, 485: self.slot('isfile', ('tracker', 162), ('tracker2', 162)),
            509: self.consensus(('isfile', 31), ('isfile', 148)), 548: err,
            581: self.slot('remove'), 608: memcpy, 629: free, 670: self.literal_at('hourly670', msg),
            677: debug, 684: loc_hour, 700: unwr, 802: free, 827: release, 847: free,
            859: registration, 867: resume, 873: cleanup, 879: cleanup}
        return opened, hourly, {**opened, **alt}, display

    def link(self, key, fields):
        row = self.fn[key]
        require(set(fields) == {f[0] for f in row['fields']}, 'complete ELF field map')
        symbols = {}
        for k, kind, _, symbol in row['fields']:
            value = fields[k]
            if kind == 9:
                require(self.inside_got(value), 'GOT field')
            if symbol in symbols:
                require(symbols[symbol] == value, 'single binding for repeated symbol')
            symbols[symbol] = value
        body, plan = place(row, self.address[key], symbols)
        for f in plan:
            dest = int(f['destination'], 16)
            if f['kind'] == 9 and dest in self.rel:
                f['effective'] = hex(self.rel[dest])
        return body, dict(assigned=plan, sha256=sha(body))

    def run(self, scope):
        self.notes = defaultdict(dict)
        self.address = {k: a for a, k in scope.items()}
        for name, row in self.fn.items():
            candidates = self.matches(name)
            if 'disjoint' in row:
                require(row['disjoint'] in candidates, 'archived disjoint peer '+name)
            self.notes['peer_matches'][name] = list(map(hex, sorted(candidates)))
        w = self.writes()
        o, h, alt, display = self.daily(w)
        d = self.directory(display, w)
        outputs = {}
        for name, bindings in (('open', o), ('hourly', h), ('writer', w), ('ensure', d)):
            addr = self.address[name]
            outputs[addr], self.notes['placements'][hex(addr)] = self.link(name, bindings)
        alternative, self.notes['tracker_control'] = self.link('open', alt)
        require(alternative != outputs[self.address['open']], 'tracker alternative distinct')
        return outputs, dict(self.notes), alternative

    def filesystem(self, base_plan):
        """Second experiment after the release sibling failed. No unredacted input."""
        import capstone as cs
        import re

        root = self.address['hourly']
        fields = {f['offset']: int(f['destination'], 16)
                  for f in base_plan['placements'][hex(root)]['assigned']}
        metadata = self.peer_field('isfile', self.origin('isfile'), 31)
        require(fields[509] == metadata, 'metadata slot')
        peers = self.matches('general_error')
        distance = min(abs(root-a) for a in peers)
        nearest = one((a for a in peers if abs(root-a) == distance), 'nearest error')
        decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        decoder.detail = True
        witnesses, evidence = [], {}
        for a, fde in sorted(self.elf.fdes.items()):
            if abs(a-root) > 0x100000:
                continue
            body = self.elf.body(a, fde['end']-a)
            # Prefilter exact six-byte ff 15 disp32 calls, then decode each whole FDE.
            if not any(m.end()+4 <= len(body) and
                       a+m.end()+4+unpack_from('<i', body, m.end())[0] == metadata
                       for m in re.finditer(rb'\xff\x15', body)):
                continue
            meta, usages = [], []
            ins = list(decoder.disasm(body, a))
            require(ins[-1].address+ins[-1].size == fde['end'], 'metadata caller decode')
            for i in ins:
                if i.mnemonic != 'call':
                    continue
                op = i.operands[0]
                if (op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP and
                        i.address+i.size+op.mem.disp == metadata):
                    meta.append([i.address+i.disp_offset-a, i.bytes.hex()])
                if op.type == cs.CS_OP_IMM and op.imm in peers:
                    usages.append([i.address+i.imm_offset-a, i.bytes.hex(), hex(op.imm)])
            if meta:
                evidence[hex(a)] = dict(body=sha(body), metadata=meta, error=usages)
                witnesses.extend(int(t[2], 16) for t in usages)
        chosen = one(witnesses, 'local filesystem consensus')
        require(len(evidence) == 8 and len(witnesses) == 10 and
                sum(bool(x['error']) for x in evidence.values()) == 6, 'filesystem peer counts')
        require(chosen == self.peer_field('isfile', self.origin('isfile'), 116) and
                chosen != nearest and chosen != fields[548], 'separate hypotheses')
        alternatives, reports = {}, {}
        for dest in sorted([chosen, nearest]):
            alternatives[dest], reports[hex(dest)] = self.link('hourly', {**fields, 548: dest})
        return alternatives[chosen], alternatives[nearest], dict(
            fdes=evidence, reports=reports, selected=hex(chosen), nearest=hex(nearest))
