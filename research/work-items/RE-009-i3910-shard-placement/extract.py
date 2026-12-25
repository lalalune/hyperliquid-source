#!/usr/bin/env python3
"""Extract complete unlinked Rust functions, their exception records and data.

No target file, target address or earlier comparison input is used here.
"""
from __future__ import annotations

import io
import json
from pathlib import Path
import re
import struct
import sys

from elftools.elf.elffile import ELFFile


def require(condition, what):
    if not condition:
        raise ValueError(what)


def word(b, i):
    return struct.unpack_from('<i', b, i)[0]


def only(items):
    result, = items
    return result


def label(name):
    # Rust crate hashes and ThinLTO unit suffixes vary with the source path.
    return re.sub(r'17h[0-9a-f]{16}E(?:\.\d+\.rel)?$', '', re.sub(r'\.llvm\.\d+$', '', name))


def frame(eh, i):
    size = word(eh, i) + 4
    require(size >= 8 and i + size <= len(eh), 'frame extent')
    return eh[i:i+size]


class Order:
    def __init__(self):
        self.identities = {}

    def name(self, name):
        if name not in self.identities:
            self.identities[name] = len(self.identities)
        return self.identities[name]


class Crate:
    def __init__(self, deps, prefix):
        self.defs = {}
        self.symbols = {}
        self.prefix = prefix
        self.by_section = {}
        for path in sorted(deps.glob(prefix + '-*.rcgu.o')):
            raw = path.read_bytes()
            if not raw.startswith(b'\x7fELF'):
                continue
            elf = ELFFile(io.BytesIO(raw))
            require(elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64', 'object')
            syms = elf.get_section_by_name('.symtab')
            for sym in syms.iter_symbols():
                idx = sym['st_shndx']
                if not sym.name or not isinstance(idx, int):
                    continue
                if sym['st_info']['bind'] != 'STB_LOCAL':
                    self.defs[sym.name] = (elf, idx, sym['st_value'])
                if sym['st_info']['type'] == 'STT_FUNC':
                    self.by_section[(elf, idx)] = (sym.name, sym['st_size'], sym['st_value'])
                if sym['st_info']['type'] == 'STT_FUNC' and self.wanted(sym.name):
                    require(sym.name not in self.symbols, 'duplicate probe: use a clean build')
                    self.symbols[sym.name] = (elf, idx, sym['st_size'], sym['st_value'])

    def wanted(self, name):
        return self.prefix + '5Table' in name or any(t in name for t in (
            'shard_router5route', 'shard_router..Table$GT$17h', 'db_table_delete14Table',
            'db_table_delete15Tables', 'node115_db..db_hub..DbKind$u20$as',
            'slice..Concat$LT$T$GT$$GT$6concat', 'u8$GT$$u3b$$u20$2$u5d$$GT$17h'))

    def edges(self, obj, section):
        rel = obj.get_section_by_name('.rela' + section.name)
        if not rel:
            return {}
        syms = obj.get_section(rel['sh_link'])
        out = {}
        for r in rel.iter_relocations():
            sym = syms.get_symbol(r['r_info_sym'])
            idx = sym['st_shndx']
            name = sym.name or obj.get_section(idx).name
            loc = ((obj, idx, sym['st_value']) if isinstance(idx, int)
                   else self.defs.get(name))
            off = r['r_offset']
            require(off not in out, 'duplicate operand')
            out[off] = (name, r['r_info_type'], r['r_addend'], loc)
        return out

    def record(self, name, unwind=True):
        obj, idx, n, offset = self.symbols[name]
        sec = obj.get_section(idx)
        require(offset == 0 and sec.name in ('.text.' + name, '.text.unlikely.' + name) and n == sec.data_size,
                'expected a whole STT_FUNC in one input section')
        rel = self.edges(obj, sec)
        names = Order()
        rows = []
        for off, (sym, kind, add, _) in sorted(rel.items()):
            require(kind in (2, 4, 9) and sec.data()[off:off+4] == bytes(4), 'ELF RELA field')
            clean = re.sub(r'anon\.[0-9a-f]{32}\.\d+', 'anon', label(sym))
            rows.append([off, kind, add, clean, names.name(sym)])
        out = dict(symbol=label(name), body=sec.data().hex(), fields=rows)
        if unwind:
            eh = obj.get_section_by_name('.eh_frame')
            es = self.edges(obj, eh)
            pos = only(p for p, (s, k, a, _) in es.items() if
                       (s, k, a) == (sec.name, 2, 0)) - 8
            data = eh.data()
            fde = frame(data, pos)
            cie_pos = pos + 4 - word(fde, 4)
            cie = frame(data, cie_pos)
            lsda = obj.get_section_by_name('.gcc_except_table.' + name)
            require(lsda and es[pos + 17][:3] == (lsda.name, 2, 0)
                    and not self.edges(obj, lsda), 'LSDA')
            require(es[cie_pos+19][:3] == ('DW.ref.rust_eh_personality', 2, 0), 'personality')
            require(fde[8:12] == fde[17:21] == cie[19:23] == bytes(4)
                    and word(fde, 12) == n and fde[16] == 4, 'unlinked exception operands')
            out.update(cie=cie.hex(), fde=fde.hex(), lsda=lsda.data().hex())
        return out, rel

    def source(self, edge):
        name, kind, add, loc = edge
        require(loc and ((kind, add) in ((2, -4), (4, -4)) or kind == 1), 'definition ' + name)
        obj, idx, start = loc
        start += add if kind == 1 else 0
        sec = obj.get_section(idx)
        return sec.data()[start:], self.edges(obj, sec)

    def function(self, edge):
        owner, idx, value = edge[3]
        name, size, base = self.by_section[owner, idx]
        require(value == base == 0, 'function entry')
        self.symbols[name] = owner, idx, size, base
        return self.record(name, False)

    def location(self, edge):
        data, refs = self.source(edge)
        require(len(data) == 24 and list(refs) == [0], 'Location')
        filename, _ = self.source(refs[0])
        n = word(data, 8)
        return dict(raw=data.hex(), file=filename[:n].decode())

    def data(self, edges):
        result = {}
        for off in (167, 174, 815, 822, 927):
            data, refs = self.source(edges[off])
            if off in (174, 822, 927):
                result[str(off)] = self.location(edges[off])
            else:
                require(len(data) == 40 and sorted(refs) == [24, 32] and
                        all(r[1:3] == (1, 0) for r in refs.values()), 'FnOnce vtable')
                methods = []
                for k in (24, 32):
                    row, links = self.function(refs[k])
                    row['panic'] = self.location(links[min(links)])
                    methods.append(row)
                result[str(off)] = dict(raw=data.hex(), methods=methods)
        debug, fields = self.function(edges[534])
        lengths, _ = self.source(fields[6])
        offsets, names = self.source(fields[17])
        require(len(lengths) == 232 and offsets == bytes(116), 'Debug table sections')
        values = []
        for i, (n,) in enumerate(struct.iter_unpack('<Q', lengths)):
            _, kind, add, (owner, idx, pos) = names[4*i]
            require((kind, add) == (2, 4*i), 'Debug relative string offset')
            values.append(owner.get_section(idx).data()[pos:pos+n].decode())
        result.update(debug=debug, names=values, drop_table=self.function(edges[995])[0])
        table, entries = self.source(edges[220])
        require(table == bytes(29*8) and sorted(entries) == list(range(0, 29*8, 8)),
                'prefix switch')
        result['prefixes'] = [self.source(entries[k])[0][:2].decode() for k in sorted(entries)]
        for off, n in ((549, 7), (920, 22)):
            data, refs = self.source(edges[off])
            require(not refs and len(data) >= n and (off != 920 or len(data) == n), 'literal')
            result[str(off)] = data[:n].hex()
        return result


def collect(deps):
    out = {}
    for crate, selectors in (
        ('prefix_key', {'10prefix_key17h': 'prefix', '6key_3217h': 'b256',
                        '8full_key17h': 'suffix', '10key_height17h': 'height'}),
        ('db_table_delete', {'6delete17h': 'delete', '3key17h': 'slot'}),
        ('shard_router', {}),
    ):
        c = Crate(deps, crate)
        for pat, key in selectors.items():
            name = only(s for s in c.symbols if crate in s and pat in s)
            out[key] = c.record(name, unwind=True)[0]
        if crate == 'shard_router':
            for name in sorted(c.symbols):
                if 'shard_router5route' not in name:
                    continue
                row, rel = c.record(name)
                data = c.data(rel)
                require(out.setdefault('route_data', data) == data, 'shared data')
                tree, _ = c.source(rel[1038])
                leaf = word(tree, 44)
                count = word(tree, 92)
                require(not (count-10) % 11 and leaf == (count+9) & ~7, 'tree layout')
                width = (count-10)//11
                require(width in (32, 36, 48, 72) and f'route{width}' not in out, 'tree type')
                row['tree'] = [leaf, count, tree[40:48].hex(), tree[88:96].hex()]
                out[f'route{width}'] = row
        else:
            for term, suffix, size in (
                ('slice..Concat$LT$T$GT$$GT$6concat', 'join', 406),
                ('u8$GT$$u3b$$u20$2$u5d$$GT$17h', 'drop_pair', 48),
            ):
                candidates = [s for s, (_, _, n, _) in c.symbols.items() if term in s and n == size]
                row, refs = c.record(only(candidates), False)
                out[crate + '_' + suffix] = row
                if suffix == 'join':
                    row['panic'] = c.location(refs[348])
                    row['reserve'] = c.function(refs[247])[0]
    for key in ('debug', 'drop_table'):
        out[key] = out['route_data'].pop(key)
    return out


if __name__ == '__main__':
    obj = collect(Path(sys.argv[1]))
    # The displacement to the object-local CIE changes when Rust assigns
    # different ordering to the four identical router bodies. CIE identity
    # was checked above. Save every original displacement in the build log.
    for key, row in sorted(obj.items()):
        if 'fde' in row:
            raw = bytes.fromhex(row['fde'])
            print(f'{key} object FDE +4 {raw[4:8].hex()}', file=sys.stderr)
            row['fde'] = (raw[:4] + bytes(4) + raw[8:]).hex()
    print(json.dumps(obj, sort_keys=True, indent=1))
