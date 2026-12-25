"""Extract only the Rust definitions and relocations needed by the three decoders.
No node image or disassembly input.
"""
from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from functools import cache
from pathlib import Path
from struct import unpack_from
import sys

from elftools.elf.elffile import ELFFile

# Key by *unplaced* object body digest from each existing registration.
UNITS = {
    'bin': ('EvmArchiveBlock', 1983, 'd84568b285c735d3cf3d2025b20a3e55dd73729519b36b2d3e6e648a95d739fa'),
    'evm': ('EvmArchiveBlock', 12255, '36f4d17c44ca7ddd899333ad12f860a049642d0a60f20715f857f2eec32f8bf5'),
    'misc': ('FileSnapshotRequest', 4576, 'aac4bd700e6fa9bcdd2ee64b66638b725360cbd9120a24554d86dddfe38bc5d3'),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(x):
    return hashlib.sha256(x).hexdigest()


def i32(x, off):
    return unpack_from('<i', x, off)[0]


def record(x, off):
    return x[off:off + 4 + i32(x, off)]


def extract(root, name):
    typename, size, digest = UNITS[name]
    model = name == 'bin'
    folder = root / name / ('model' if model else 'x86_64-unknown-linux-gnu/release/deps')
    paths = sorted(folder.glob('*.rcgu.o' if model else '*.rcgu.o.rcgu.o'))
    by_name = defaultdict(list)
    selected = []

    streams = []

    @cache
    def obj(path):
        stream = path.open('rb')
        streams.append(stream)
        return ELFFile(stream)

    for path in paths:
        with path.open('rb') as f:
            elf = ELFFile(f)
            symtab = elf.get_section_by_name('.symtab')
            for sym in symtab.iter_symbols():
                idx = sym['st_shndx']
                if not isinstance(idx, int) or not sym.name:
                    continue
                if sym['st_info']['type'] not in ('STT_OBJECT', 'STT_FUNC', 'STT_NOTYPE'):
                    continue
                by_name[sym.name].append((path, idx, sym['st_value'], sym['st_size']))
                if typename in sym.name and sym['st_size'] == size:
                    raw = elf.get_section(idx).data()
                    if sha(raw) == digest:
                        require(sym['st_value'] == 0 and sym['st_info']['type'] == 'STT_FUNC',
                                'body must be a complete STT_FUNC section')
                        selected.append((path, idx, sym.name))
    require(len(selected) == 1, f'{name}: {len(selected)} unplaced digest hits')
    main, section, entry = selected[0]

    def fields(path, sec):
        elf = obj(path)
        rels = elf.get_section_by_name('.rela' + sec.name)
        if not rels:
            return []
        syms = elf.get_section(rels['sh_link'])
        out = []
        for r in rels.iter_relocations():
            s = syms.get_symbol(r['r_info_sym'])
            idx = s['st_shndx']
            symbol = s.name
            local = None
            if isinstance(idx, int):
                local = (path, idx, s['st_value'], s['st_size'])
                symbol = symbol or elf.get_section(idx).name
            elif len(by_name[symbol]) == 1:
                local = by_name[symbol][0]
            out.append(([r['r_offset'], r['r_info_type'], r['r_addend'], symbol], local))
        return out

    history, depths = {}, {}

    def load(symbol, where, depth):
        if where is None or depths.get(symbol, -1) >= depth:
            return
        depths[symbol] = depth
        path, idx, lo, size = where
        sec = obj(path).get_section(idx)
        if not size and sec.name.startswith('.rodata.cst'):
            size = sec['sh_entsize']
        hi = lo + size if size else sec.data_size
        raw = sec.data()[lo:hi]
        slots = [([r[0] - lo, *r[1:]], k) for r, k in fields(path, sec) if lo <= r[0] < hi]
        history[symbol] = dict(section=sec.name, raw=raw.hex(), refs=[r for r, _ in slots])
        if depth or not sec.name.startswith('.text.'):
            for r, dest in slots:
                if r[3] == '.text.' + entry:
                    continue
                load(r[3], dest, depth - 1 if sec.name.startswith('.text.') else depth)

    load(entry, (main, section, 0, size), 1)
    elf = obj(main)
    eh = elf.get_section_by_name('.eh_frame')
    refs = {x[0]: x[1:] for x, _ in fields(main, eh)}
    text = elf.get_section(section)
    start, = [i - 8 for i, r in refs.items() if r == [2, 0, text.name]]
    fde = record(eh.data(), start)
    cie_at = start + 4 - i32(fde, 4)
    cie = record(eh.data(), cie_at)
    lsda = elf.get_section_by_name('.gcc_except_table.' + entry)
    require(i32(fde, 12) == size and fde[16] == 4 and refs[start + 17] == [2, 0, lsda.name],
            'FDE extent or LSDA')
    require(refs[cie_at + 19] == [2, 0, 'DW.ref.rust_eh_personality'], 'CIE personality')
    print(name, 'symbol', entry, 'compiled', digest, 'fields', len(history[entry]['refs']),
          'sections', len(history), 'CIE', len(cie), 'FDE', len(fde), 'LSDA', lsda.data_size)
    # Preserve every root RELA name, data referent, and immediate helper template.
    # Helper masks suffice for shape searches. Unrelated debug/literal pool tails
    # and the root's own already deposited object bytes need not be duplicated.
    keep = {}
    for symbol, sec in history.items():
        raw, refs = sec['raw'], sec['refs']
        if symbol == entry:
            keep[symbol] = {'sha256': sha(bytes.fromhex(raw)), 'refs': refs}
        elif sec['section'].startswith('.text.'):
            keep[symbol] = {'raw': raw, 'category': 'code', 'refs': [r[:3] for r in refs]}
        elif sec['section'].startswith('.rodata.') and refs:
            require(all(r[3] == '.text.' + entry for r in refs), 'foreign table target')
            keep[symbol] = {'raw': raw, 'category': 'switch', 'refs': [r[:3] for r in refs]}
        elif sec['section'].startswith('.data.rel.ro'):
            keep[symbol] = {'raw': raw, 'category': 'record', 'refs': refs}
        else:
            require(not refs, 'opaque data with references')
            keep[symbol] = {'raw': raw, 'category': 'literal'}
    for value in keep.values():
        if value.get('category') == 'record':
            (off, kind, addend, dest), = value['refs']
            require(kind == 1 and addend == 0, 'nontrivial record binding')
            if off == 0:
                payload = keep[dest]
                require(payload['category'] == 'literal', 'record target')
                n = i32(bytes.fromhex(value['raw']), 8)
                require(0 < n <= len(payload['raw']) // 2, 'record length')
                payload['raw'] = payload['raw'][:2*n]
    result = dict(symbol=entry, sections=keep, cie=cie.hex(), fde=fde.hex(), lsda=lsda.data().hex())
    for f in streams:
        f.close()
    return result


def main(root, out):
    records = {k: extract(root, k) for k in UNITS}
    out.write_text(json.dumps(records, sort_keys=True, separators=(',', ':')) + '\n')
    print('compiler sections', out.stat().st_size, sha(out.read_bytes()))


if __name__ == '__main__':
    main(Path(sys.argv[1]), Path(sys.argv[2]))
