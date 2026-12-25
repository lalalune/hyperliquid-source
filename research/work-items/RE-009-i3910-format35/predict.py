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
                require(kind in (2, 4, 9) and add == -4 and body[k:k+4] == bytes(4),
                        'peer compiler RELA')
                linked[k:k+4] = bytes(4)
            if body == linked and unwind(self.elf.frame(a)) == row['unwind']:
                result.add(a)
        return result

    def origin(self, name):
        return one(self.matches(name), name)

    def peer_field(self, name, start, off):
        require(start in self.matches(name), 'unknown peer')
        row = self.fn[name]
        _, _, add, _ = next(f for f in row['fields'] if f[0] == off)
        return start + off + unpack_from('<i', self.elf.body(start, len(raw(row))), off)[0] - add

    def imports(self):
        # These symbols occur in other complete, uniquely matched alloc bodies.
        # Multiple observations from one FDE do not count as separate witnesses.
        rows, shared, notes = ['lossy', 'grow', 'cstring'], {}, {}
        for symbol in ('_rjem_malloc', '_rjem_sdallocx', '_Unwind_Resume'):
            uses = []
            for key in rows:
                start = self.origin(key)
                for off, kind, _, sym in self.fn[key]['fields']:
                    if sym == symbol:
                        require(kind == (4 if symbol == '_Unwind_Resume' else 9), 'peer kind')
                        uses.append((start, off, self.peer_field(key, start, off)))
            require(len({s for s, _, _ in uses}) >= 2, 'distinct peer witnesses')
            slot = one((dest for _, _, dest in uses), symbol)
            shared[symbol] = slot
            notes[symbol] = dict(witnesses=[[hex(s), k] for s, k, _ in uses], address=hex(slot))
            if symbol.startswith('_rjem_'):
                notes[symbol]['effective'] = hex(self.got_target(slot))
            else:
                dyn = list(self.elf._symtab('.dynsym', '.dynstr'))
                ptr = one((a for a, info, add in iter_unpack('<QQq', self.section('.rela.plt')[1])
                           if info & 0xffffffff == 7 and not add and dyn[info >> 32][0] == symbol),
                          'unwind JUMP_SLOT')
                p, code = self.section('.plt')
                j = slot - p
                require(0 <= j <= len(code)-6 and code[j:j+2] == b'\xff\x25'
                        and slot+6+unpack_from('<i', code, j+2)[0] == ptr, 'unwind PLT stub')
                notes[symbol]['jump_slot'] = hex(ptr)
        for key in ('raw_error', 'write', 'unwrap', 'pad'):
            addr = self.origin(key)
            symbol = self.fn[key]['symbol']
            slot = one((k for k, v in self.rel.items() if v == addr and self.inside_got(k)), key+' GOT')
            shared[symbol] = slot
            notes[symbol] = dict(address=hex(slot), effective=hex(addr))
        return shared, notes

    def occurrences(self, needle):
        pos = self.literal.find(needle)
        while pos >= 0:
            yield self.ro+pos
            pos = self.literal.find(needle, pos+1)

    def data_matches(self, key):
        row = self.constants[key]
        template = raw(row)
        offsets = {off for off, _, _ in row['fields']}
        require(row['alignment'] == 8 and row['flags'] == 3 and len(template) % 8 == 0,
                'data alignment')
        for j in range(0, len(self.data)-len(template)+1, 8):
            a = self.dr+j
            if (self.data[j:j+len(template)] == template and
                    {k for k in range(0, len(template), 8) if a+k in self.rel} == offsets):
                yield a

    def location(self, label):
        obj = self.constants[label]
        (k, form, value), = obj['fields']
        payload = value.encode()
        require(k == 0 and form == 'path' and len(raw(obj)) == 24 and
                unpack_from('<Q', raw(obj), 8)[0] == len(payload), 'Location descriptor')
        pointers = set(self.occurrences(payload+b'\0'))
        loc = one((x for x in self.data_matches(label) if self.rel[x] in pointers), 'Location')
        return loc, dict(location=hex(loc), path=hex(self.rel[loc]), text=value,
                         line_column=list(unpack_from('<II', raw(obj), 16)))

    def method_table(self, key, methods):
        label = one((k for k, row in self.constants.items()
                     if row['fields'] == [[offset, 'fn', self.fn[m]['symbol']]
                                          for offset, m in methods.items()]), key+' compiler table')
        possible = list(self.data_matches(label))
        addresses = [a for a in possible if all(self.rel[a+off] in self.matches(name)
                                                for off, name in methods.items())]
        return label, possible, addresses

    def constants_for_format(self, bindings):
        # The two *compiler* tables are selected by every symbol and offset.
        methods = {0: 'string_drop', 24: 'writer', 32: 'character', 40: 'write_fmt'}
        key, alternatives, addresses = self.method_table('String', methods)
        writer = one(addresses, 'String method matches')
        write_fmt = self.rel[writer+40]
        for off, kind, _, sym in self.fn['write_fmt']['fields']:
            expect = {key: writer, self.fn['write']['symbol']: bindings[self.fn['write']['symbol']]}
            require(self.peer_field('write_fmt', write_fmt, off) == expect[sym], 'write_fmt back edge')
        require(len(self.fn['write_fmt']['fields']) == 2, 'writer self reference and write method')
        drop = self.rel[writer]
        (off, _, _, symbol), = self.fn['string_drop']['fields']
        require(symbol == '_rjem_sdallocx' and self.peer_field('string_drop', drop, off) == bindings[symbol],
                'String drop corroboration')

        def literal(which):
            return one((sym for _, kind, _, sym in self.fn[which]['fields']
                        if kind == 2 and sym.startswith('.rodata.')), which+' literal')

        left, middle, right = [literal(n) for n in ('overflow', 'format', 'error')]
        order = sorted((v['section'], k) for k, v in self.constants.items()
                       if k.startswith('.rodata.') and v['alignment'] == 1 and v['flags'] == 2)
        # Order refers to plain, non-SHF_MERGE bytes in the compiler CGU.
        require([k for _, k in order[-3:]] == [left, middle, right], 'three compiler literals')
        prefix, message, suffix = [raw(self.constants[k]) for k in (left, middle, right)]
        joined = prefix+message+suffix
        base = one(self.occurrences(joined), 'ordered three literal run')
        (lo, _, _, _), = [r for r in self.fn['overflow']['fields'] if r[3] == left]
        require(self.peer_field('overflow', self.origin('overflow'), lo) == base, 'prefix code anchor')
        msg = base + len(prefix)
        suffix_addr = msg+len(message)
        error_name, slots, error_tables = self.method_table('Debug', {24: 'error'})
        (off, _, _, _), = self.fn['error']['fields']
        candidates = [a for a in error_tables
                      if self.peer_field('error', self.rel[a+24], off) == suffix_addr]
        table = one(candidates, 'Debug method referencing suffix')
        # A second filter, independent of the literal-run search. The only
        # relevant Debug entry aligned immediately before write_char agrees.
        contiguous = [a for a in error_tables if (self.rel[a+24]+len(raw(self.fn['error']))+15) & -16
                      == self.origin('character')]
        require(contiguous == [table], 'independent aligned Debug neighbour')
        suffixes = set(self.occurrences(suffix))
        exact_error = sum(self.peer_field('error', self.rel[a+24], off) in suffixes
                          for a in error_tables)
        loc_name = one((sym for _, kind, _, sym in self.fn['format']['fields'] if kind == 2 and
                        sym not in (middle, error_name, key)), 'format Location definition')
        location, descriptor = self.location(loc_name)
        require(writer+len(raw(self.constants[key])) == location, 'adjacent writer and Location')
        details = dict(
            writer=dict(address=hex(writer), layout_candidates=len(alternatives),
                        method_matches=len(addresses), methods={name: hex(self.rel[writer+k])
                                                               for k, name in methods.items()}),
            literal=dict(base=hex(base), message=hex(msg), suffix=hex(suffix_addr),
                         full=joined.hex(), message_copies=len(list(self.occurrences(message))),
                         prior_extension_copies=len(list(self.occurrences(
                             raw(self.constants[order[-4][1]])+joined)))),
            error=dict(address=hex(table), method=hex(self.rel[table+24]),
                       layout_candidates=len(slots), body_candidates=len(error_tables),
                       correct_text=exact_error, anchored=len(candidates), aligned=len(contiguous)),
            location=descriptor)
        return {key: writer, middle: msg, error_name: table, loc_name: location}, details

    def run(self, scope):
        addresses, imports = self.imports()
        constants, data = self.constants_for_format(addresses)
        addresses.update(constants)
        out, rows = {}, {}
        for start, name in scope.items():
            compiled = self.fn[name]
            body, relas = place(compiled, start, addresses)
            out[start] = body
            rows[hex(start)] = dict(symbol=compiled['symbol'], compiler_sha256=sha(raw(compiled)),
                                    assigned=relas, linked_sha256=sha(body))
        witnesses = {}
        for key, row in self.fn.items():
            if key in scope.values():
                continue
            hits = self.matches(key)
            witnesses[key] = dict(candidates=len(hits), compiler_sha256=sha(raw(row)))
            if len(hits) == 1:
                a = self.origin(key)
                witnesses[key].update(start=hex(a), body_sha256=sha(self.elf.body(a, len(raw(row)))))
        return out, dict(placements=rows, witnesses=witnesses, imports=imports, constants=data)
