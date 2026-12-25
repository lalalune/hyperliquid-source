"""Export compiler input from the three probes, without opening a node image."""
from __future__ import annotations

from collections import defaultdict
import hashlib
import io
import json
from pathlib import Path
import struct
import sys


def check(ok, why):
    if not ok:
        raise ValueError(why)


def one(xs, why):
    xs = list(xs)
    check(len(xs) == 1, (why, len(xs), list(map(str, xs[:2]))[:2]))
    return xs[0]


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def word(data, at=0):
    return struct.unpack_from('<i', data, at)[0]


def encoded(obj):
    return (json.dumps(obj, sort_keys=True, indent=1) + '\n').encode()


# Require the unplaced text reported in each of the three earlier builds.
PROBES = {
    'body': ('9any_inner', 5937, '097f2b29768712a37021a76591fc81f1dfdb14cb374f2166b22b77f4a7f48673'),
    'pin': ('10get_pinned', 569, 'ff411afa3167462b7fe57b5e81d49329cca5717d0e271b6f73a209665d74d0ba'),
    'contract': ('6custom', 189, 'fcb1ee6a578080443c96f0bb912c2ef448c086fa97a81ef022861cdce72179cc'),
}


class Inputs:
    def __init__(self, folder):
        from elftools.elf.elffile import ELFFile
        self.index = defaultdict(list)
        self.files = []
        for path in sorted(folder.glob('*.rcgu.o')):
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            self.files.append(elf)
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                idx = s['st_shndx']
                if not isinstance(idx, int):
                    continue
                sec = elf.get_section(idx)
                name = s.name or sec.name
                if not name:
                    continue
                self.index[name].append((elf, sec, s['st_value'], s['st_size'], s['st_info']['type']))

    @staticmethod
    def refs(elf, sec):
        rel = elf.get_section_by_name('.rela' + sec.name)
        if rel is None:
            return []
        syms = elf.get_section(rel['sh_link'])
        out = []
        for r in rel.iter_relocations():
            symbol = syms.get_symbol(r['r_info_sym'])
            name = symbol.name or elf.get_section(symbol['st_shndx']).name
            out.append([r['r_offset'], r['r_info_type'], r['r_addend'], name])
        return sorted(out)

    def definition(self, name, owner=None):
        candidates = self.index[name]
        local = [r for r in candidates if r[0] is owner]
        elf, sec, start, n, kind = one(local or candidates, name)
        if sec.name.startswith('.text.'):
            check(start == 0 and n in (0, sec.data_size), 'partial function')
        end = start+n if n else sec.data_size
        raw = sec.data()[start:end]
        refs = [[off-start, *tail] for off, *tail in self.refs(elf, sec) if start <= off < end]
        return raw, refs, sec

    def unwind(self, symbol, n):
        elf, sec, start, size, kind = one(self.index[symbol], symbol)
        check(kind == 'STT_FUNC' and size == n and start == 0 and sec.data_size == size, 'STT_FUNC')
        eh = elf.get_section_by_name('.eh_frame')
        refs = {p: rest for p, *rest in self.refs(elf, eh)}
        pos = one((p-8 for p, r in refs.items() if r == [2, 0, sec.name]), 'FDE text')
        data = eh.data()
        fde = data[pos:pos+4+word(data, pos)]
        cp = pos+4-word(fde, 4)
        cie = data[cp:cp+4+word(data, cp)]
        table = elf.get_section_by_name('.gcc_except_table.' + symbol)
        check(word(fde, 12) == n and refs[pos+17] == [2, 0, table.name]
              and refs[cp+19] == [2, 0, 'DW.ref.rust_eh_personality']
              and not self.refs(elf, table), 'unwind relocations')
        return dict(fde=fde.hex(), cie=cie.hex(), lsda=table.data().hex())

    def export(self, key):
        tag, size, want = PROBES[key]
        symbol = one((s for s, xs in self.index.items() if tag in s and len(xs) == 1
                      and xs[0][3:] == (size, 'STT_FUNC')), 'root')
        raw, refs, _ = self.definition(symbol)
        check(sha(raw) == want, 'object digest')
        children, values = {}, {}
        output = dict(symbol=symbol, fields=refs, raw=raw.hex(), sha256=sha(raw),
                      children=children, values=values, **self.unwind(symbol, len(raw)))
        for off, k, add, name in refs:
            if name in children or name in values or name not in self.index:
                continue
            payload, edges, section = self.definition(name, self.index[symbol][0][0])
            if section.name.startswith('.text.'):
                children[name] = dict(raw=payload.hex(), refs=edges)
                if '2de7Visitor' in name:
                    # Trace the Expected vtable and its formatter in the Rust objects.
                    _, _, _, table_name = edges[0]
                    table, table_refs, _ = self.definition(table_name)
                    off_, op, delta, fmt = one(table_refs, 'Expected method')
                    check((off_, op, delta) == (24, 1, 0) and 'Expected' in fmt, 'Expected slot')
                    code, ptrs, _ = self.definition(fmt)
                    site, op, delta, lit = one(ptrs, 'Expected literal')
                    text, _, _ = self.definition(lit, self.index[fmt][0][0])
                    check((site, op, delta) == (14, 2, -4) and len(code) == 25
                          and word(code, 19) == len(text), 'Expected formatter')
                    children[name]['expected'] = dict(table=table.hex(), code=code.hex(),
                                                      label=text.decode())
                continue
            check(k == 2, ('data', name))
            if name == '.rodata.' + symbol:
                check(len(payload) == 4*len(edges) and not any(payload), 'switch')
                for i, (at, typ, _, to) in enumerate(edges):
                    check(at == 4*i and typ == 2 and to == '.text.'+symbol, 'switch target')
                values[name] = dict(addends=[r[2] for r in edges])
                continue
            v = dict(raw=payload.hex())
            if edges:
                texts = []
                for i, (at, typ, delta, to) in enumerate(edges):
                    check((at, typ) == (8*i, 1), 'constant reference')
                    text, child_edges, _ = self.definition(to, self.index[name][0][0])
                    check(not child_edges, 'nested reference')
                    text = text[delta:delta+word(payload, 8)] if key == 'body' else text[delta:]
                    if text.endswith(b'/src/decode.rs'):
                        check(text.endswith(b'rmp-serde-1.3.0/src/decode.rs')
                              and len(text) == word(payload, 8), 'location crate')
                        text = b'rmp-serde/src/decode.rs'
                    texts.append(text.decode())
                v['texts'] = texts
            values[name] = v
        print(key, size, want, 'fields', len(refs), 'direct templates', len(children),
              'data', len(values), 'FDE', len(output['fde'])//2, 'LSDA', len(output['lsda'])//2)
        return output


def main():
    src = Path(sys.argv[1])
    data = {key: Inputs(src/key).export(key) for key in PROBES}
    Path(sys.argv[2]).write_bytes(encoded(data))


if __name__ == '__main__':
    main()
