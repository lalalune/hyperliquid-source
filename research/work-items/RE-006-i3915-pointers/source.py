"""Extract independent Rust sections. Takes only new ELF objects, never the node."""
import hashlib
import io
import struct

from elftools.elf.elffile import ELFFile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(test, where):
    if not test:
        raise ValueError(where)


class Unit:
    def __init__(self, path):
        data = path.read_bytes()
        self.name = path.name
        self.digest = sha(data)
        elf = ELFFile(io.BytesIO(data))
        check(elf['e_machine'] == 'EM_X86_64' and elf['e_type'] == 'ET_REL', self.name)
        self.sec = list(elf.iter_sections())
        self.sym = elf.get_section_by_name('.symtab')
        self.rela = {}
        for section in self.sec:
            if section['sh_type'] == 'SHT_RELA':
                entries = [(r['r_offset'], r['r_info_type'], r['r_addend'],
                            self.sym.get_symbol(r['r_info_sym'])) for r in section.iter_relocations()]
                self.rela[section['sh_info']] = sorted(entries, key=lambda entry: entry[0])

    def function(self, token):
        symbol, = [s for s in self.sym.iter_symbols()
                   if s['st_info']['type'] == 'STT_FUNC' and token in s.name]
        n = symbol['st_shndx']
        check(symbol['st_value'] == 0 and symbol['st_size'] == self.sec[n]['sh_size'], token)
        return n

    def addresses(self, fn):
        for off, kind, add, sym in self.rela[fn]:
            sec = sym['st_shndx']
            if not isinstance(sec, int):
                continue
            name = self.sec[sec].name
            if kind == 2 and name.startswith('.data.rel.ro.'):
                check(add == -4 and sym['st_value'] == 0, 'interior reference from probe')
                yield fn, off, sec
            if kind == 4 and ('14empty_sequence17' in name or '9visit_seq17' in name):
                check(add == -4 and sym['st_value'] == 0, 'PLT32 visitor reference')
                yield from self.addresses(sec)

    def strings(self, probe):
        fn = self.function('_metadata' + str(len(probe)) + probe + '17h')
        candidates = []
        for user, pc, sec in self.addresses(fn):
            body = self.sec[sec].data()
            rels = self.rela[sec]
            n, tail = divmod(len(body), 16)
            if tail or not n or [off for off, *_ in rels] != list(range(0, len(body), 16)):
                continue
            fields = []
            for off, kind, add, sym in rels:
                dest = self.sec[sym['st_shndx']]
                check(dest.name.startswith('.rodata.') and kind == 1, 'R_X86_64_64 to text')
                base = sym['st_value'] + add
                ptr, size = struct.unpack_from('<QQ', body, off)
                check(not ptr and size and 0 <= base < base + size <= dest['sh_size'], 'string extent')
                text = dest.data()[base:base + size].decode('ascii')
                fields.append(dict(offset=off, source_section=dest.name, source_offset=base, text=text))
            candidates.append((sec, user, pc, fields))
        (sec, user, pc, fields), = candidates
        row, body = self.excerpt(sec, fields, fn, pc)
        row["pc32_section"] = self.sec[user].name
        return row, body

    def excerpt(self, sec, fields, fn, pc):
        body = self.sec[sec].data()
        return dict(unit=self.name, entry=self.sec[fn].name, section=self.sec[sec].name,
                    pc32=pc, size=len(body), body_sha256=sha(body), fields=fields), body

    def map_rows(self):
        # Follow actual PC-relative uses from HashMap::new. Preserve the second
        # load at +16 as a use of the same section, never a second object.
        entry, = [i for i, s in enumerate(self.sec)
                  if s.name.startswith('.text.') and '5empty17h' in s.name]
        tls, call, first, second = self.rela[entry]
        check([(k, a) for _, k, a, _ in self.rela[entry]] == [(2, -4), (4, -4), (2, -4), (2, 12)]
              and 'LocalKey' in call[3].name and '4with' in call[3].name, 'map constructor')
        tab = first[3]['st_shndx']
        cell = tls[3]['st_shndx']
        check(tab == second[3]['st_shndx'] and self.sec[tab]['sh_size'] == 32
              and self.sec[cell]['sh_size'] == 8, 'map inputs')
        for index in [tab, cell]:
            check(self.sec[index].name.startswith('.data.rel.ro.') and len(self.rela[index]) == 1
                  and self.rela[index][0][:3] == (0, 1, 0), 'map R_X86_64_64')
        controls = self.rela[tab][0][3]
        at = controls['st_value']
        source = self.sec[controls['st_shndx']]
        check(source.name == '.rodata.cst16' and at + 16 <= source['sh_size'], 'control group')
        raw = source.data()[at:at + 16]
        table = self.excerpt(tab, [dict(offset=0, source_section=source.name,
                                        source_offset=at, controls=raw.hex())], entry, first[0])
        once = self.rela[cell][0][3]
        fn = once['st_shndx']
        check(once['st_value'] == 0 and 'FnOnce9call_once' in self.sec[fn].name, 'LocalKey callback')
        fields = [dict(offset=o, kind=k, addend=a, symbol=s.name) for o, k, a, s in self.rela[fn]]
        check('11RandomState3new4KEYS' in fields[0]['symbol'] == fields[1]['symbol']
              and '16get_or_init_slow' in fields[2]['symbol'], 'RandomState TLS')
        cell_row = self.excerpt(cell, [dict(offset=0, source_section=self.sec[fn].name,
                                       code=self.sec[fn].data().hex(), code_rela=fields)], entry, tls[0])
        return table, cell_row, call[3].name


def extract(directory):
    state, wire, map0, map1 = [Unit(directory / f'{name}.o')
                               for name in ('state', 'wire', 'maps0', 'maps1')]
    items = {name: state.strings(name) for name in
             ('slab', 'book', 'twap', 'perp', 'order_core', 'level', 'description', 'oracle_key')}
    items.update({name: wire.strings(name) for name in
                  ('order_type', 'retracement', 'cancel', 'modify', 'twap_order', 'twap_cancel',
                   'order', 'batch_modify', 'modify_wire', 'cancel_field', 'order_field')})
    also, other = wire.strings('cancel_by_cloid')
    check(other == items['cancel'][1] and
          also['fields'] == items['cancel'][0]['fields'], 'two cancel models')
    items['cancel'][0]['other_entry'] = also['entry']
    tab, cell, symbol = map0.map_rows()
    peer, short, other_symbol = map1.map_rows()
    check(peer[1] == tab[1] and peer[0]['fields'] == tab[0]['fields']
          and symbol == other_symbol, 'map CGUs')
    items.update(map=tab, tls=cell)
    f = map1.function(symbol)
    with_code = map1.sec[f].data()
    check([(o, k, a) for o, k, a, _ in map1.rela[f]] == [(35, 2, -4), (41, 9, -4)]
          and 'panic_access_error' in map1.rela[f][-1][-1].name, 'LocalKey::with')
    data = bytearray()
    sources = {}
    for key, (src, body) in sorted(items.items()):
        sources[key] = dict(src, source_offset=len(data))
        data += body
    evidence = dict(objects={u.name: u.digest for u in (state, wire, map0, map1)},
                    sources=sources, local_key_with=with_code.hex(),
                    alternate_tls=short[0]['fields'][0], blob_sha256=sha(data))
    return bytes(data), evidence
