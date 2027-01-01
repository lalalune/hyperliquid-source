"""Rebuild the #115 reference-oracle tracker BTreeMap removal. Static only."""
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
seq = runpy.run_path('research/work-items/RE-007-risk-clearinghouse-seq-read/verify.py')
tier, require, sha, compare, decode, NODE = (seq[k] for k in
    ('tier', 'require', 'sha', 'compare', 'decode', 'NODE'))
VA, SEARCH, TRACK, LEAF = 0x3902270, 0x35bf930, 0x35bb810, 0x35a0680
FIELDS = [(42, 4, SEARCH), (106, 4, TRACK), (230, 9, 0x64df4a0),
          (333, 2, 0x6468da0), (339, 9, 0x64df830), (346, 2, 0x797dd4),
          (353, 2, 0x64650f8), (364, 9, 0x64df730)]
GOT = {0x64df4a0: 0x635de30, 0x64df830: 0x1680c10, 0x64df730: 0x1680e60}
CARGO = ('cargo +1.95.0 build -j4 --release --offline --locked '
         '--manifest-path src/node115-risk-margin-table/Cargo.toml -p tikv-jemallocator')
CMD = ('rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=256 '
       '-Csave-temps -Clinker=true -Clto=thin')


def build(deps, source, control=False):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        (root/'erase.rs').write_text(source)
        lib, = deps.glob('libtikv_jemallocator-*.rlib')
        subprocess.run(CMD.split()+['--extern', 'tikv_jemallocator='+str(lib),
                                    '-Ldependency='+str(deps), 'erase.rs'], cwd=root, check=True)
        symbols = {}
        for obj in sorted(root.glob('erase.erase*.rcgu.o')):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_size'] and sym.name:
                    require(sym.name not in symbols, 'ambiguous symbol')
                    symbols[sym.name] = elf, sym, obj

        def dest(elf, table, r):
            sym = elf.get_section(table['sh_link']).get_symbol(r['r_info_sym'])
            require(sym['st_value'] == 0, 'interior reference')
            return sym.name or elf.get_section(sym['st_shndx']).name

        def section(name):
            elf, sym, _ = symbols[name]
            return elf, elf.get_section(sym['st_shndx'])

        def function(name):
            elf, sym, obj = symbols[name]
            sec = elf.get_section(sym['st_shndx'])
            require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
                    sym['st_size'] == sec.data_size, 'symbol extent')
            require(elf.get_section_by_name('.gcc_except_table.'+name) is None, 'LSDA')
            rules = seq['object_frames'](elf, obj, sym, sec.data_size)
            tab = elf.get_section_by_name('.rela'+sec.name)
            rows = [] if tab is None else [dict(offset=r['r_offset'], width=4, kind=r['r_info_type'],
                addend=r['r_addend'], symbol=dest(elf, tab, r)) for r in tab.iter_relocations()]
            return name, sec.data(), rows, rules

        name, = (n for n in symbols if 'BTreeMap' in n and '6remove17h' in n)
        main = function(name)
        if control:
            return main[1]
        rows = main[2]
        refs = {}
        for r in rows:
            if r['kind'] != 2:
                continue
            elf, sec = section(r['symbol'])
            value = sec.data()
            nested = elf.get_section_by_name('.rela'+sec.name)
            if nested:
                q, = nested.iter_relocations()
                require((q['r_info_type'], q['r_offset'], q['r_addend']) == (1, 0, 0), 'pointer')
                child = elf.get_section(nested['sh_link']).get_symbol(q['r_info_sym'])
                length, = struct.unpack_from('<Q', value, 8)
                path = elf.get_section(child['st_shndx']).data()[child['st_value']:][:length]
                value = value[8:] + path
            refs[r['offset']] = value
        return main, function(rows[0]['symbol']), function(rows[1]['symbol']), refs


def validate(va, node, body, rows, bindings):
    require(len(node) == len(body), 'extent')
    require(len(rows) == len(bindings), 'count')
    for (pos, kind, dest), r in zip(bindings, rows):
        require((r['offset'], r['width'], r['kind'], r['addend']) == (pos, 4, kind, -4), 'RELA')
        require(body[pos:pos+4] == bytes(4), 'placed')
        require(va+pos+4+struct.unpack_from('<i', node, pos)[0] == dest, 'destination')
    stats = compare(body, node, rows)
    require(not stats['non_relocation_difference_offsets'], 'unmasked')
    return stats


def main():
    data = NODE.read_bytes()
    require(sha(data) == tier['SHA'], 'digest')
    print('RE-007 #3916 risk node #115', tier['SHA'], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print(subprocess.check_output(['readelf', '--version'], text=True).splitlines()[0])
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    fdes = {r['start']: r for r in tier['eh_frame_records'](data)[1]}
    slots = {r['r_offset']: r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}

    def read(addr, n):
        offset, = elf.address_offsets(addr, n)
        return data[offset:offset+n]

    def relative(addr):
        r = slots[addr]
        require((r['r_info_type'], r['r_info_sym']) == (8, 0), 'relative')
        return r['r_addend']

    def extent(addr, size):
        require(fdes[addr]['end'] == addr+size and
                text['sh_addr'] <= addr < addr+size <= text['sh_addr']+text['sh_size'], 'FDE')
        print(fdes[addr], 'file', hex(next(elf.address_offsets(addr))), sha(read(addr, size)))

    for start, length in [(0x366e7a0, 1073), (0x366f900, 740), (0x3ce7650, 747),
                          (LEAF, 2120), (0x635de30, 165), (0x1680c10, 25), (0x1680e60, 18)]:
        extent(start, length)
    for start, site, dest in [(0x366e7a0, 0x366eb77, 0x3ce7650),
                               (0x366f900, 0x366fae6, 0x3ce7650), (0x3ce7650, 0x3ce7677, VA)]:
        ins = {i.address: i for i in decode(read(start, fdes[start]['end']-start), start)}
        i = ins[site]
        require(i.mnemonic == 'call' and i.operands[0].imm == dest, 'xref')
        print(hex(site), i.bytes.hex(), hex(dest))
    for slot, dest in GOT.items():
        require(relative(slot) == dest, 'GOT')
        print('GOT', hex(slot), hex(dest))
    expected = {346: read(0x797dd4, 33)}
    for pos, addr in [(333, 0x6468da0), (353, 0x64650f8)]:
        desc = read(addr+8, 16)
        n, line, col = struct.unpack('<QII', desc)
        expected[pos] = desc+read(relative(addr), n)
        print(hex(addr), hex(relative(addr)), n, line, col, expected[pos][16:].decode())
    print(expected[346])
    source = (HERE/'erase.rs').read_text()
    print(sha(source.encode()), CARGO, '--target-dir <temporary>')
    print(CMD, '--extern tikv_jemallocator=<rlib> -Ldependency=<deps> erase.rs')
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp).resolve()
        subprocess.run(CARGO.split()+['--target-dir', str(out)], check=True, stdout=sys.stderr)
        deps = out/'release/deps'
        built = build(deps, source)
        require(built == build(deps, source), 'repeat')
        control = build(deps, source.replace('[u64; 4]', '[u64; 5]'), control=True)
    remove, search, track, refs = built
    require(refs == expected, 'Location or message')
    require('search_tree' in search[0] and 'remove_kv_tracking' in track[0] and
            all('remove_leaf_kv' in r['symbol'] for r in track[2]), 'direct roles')
    require(remove[2][2]['symbol'] == '_rjem_sdallocx' and
            remove[2][4]['symbol'].endswith('4core6option13unwrap_failed') and
            remove[2][7]['symbol'].endswith('4core9panicking5panic'), 'GOT roles')
    frames = subprocess.check_output(['readelf', '-wF', NODE], text=True)
    records = {}
    reject, flip = tier['reject'], tier['flip']
    for va, size, f, bindings in [(VA, 368, remove, FIELDS), (SEARCH, 338, search, []),
                                  (TRACK, 726, track, [(292, 4, LEAF), (574, 4, LEAF)])]:
        extent(va, size)
        name, body, rows, rules = f
        node = read(va, size)
        require(fdes[va]['lsda'] is None and rules == seq['frames'](frames, va, size), 'CFI')
        stats = validate(va, node, body, rows, bindings)
        print(hex(va), name, 'CFI rows', len(rules)-1)
        print('target', node.hex())
        print('source', body.hex())
        print('bindings', [(p, k, hex(d)) for p, k, d in bindings])
        print(stats)
        records[hex(va)] = dict(target_sha256=tier['SHA'], start=va, end=va+size,
            target_body_sha256=sha(node), source_body_sha256=sha(body), symbol=name,
            relocations=rows, bindings=bindings, comparison=stats, cfi=rules)
        fields = {p+i for p, _, _ in bindings for i in range(4)}
        for pos in range(size):
            reject('destination' if pos in fields else 'unmasked', validate,
                   va, flip(node, pos), body, rows, bindings)
        reject('extent', validate, va, node[:-1], body, rows, bindings)
        reject('extent', validate, va, node, body+b'\0', rows, bindings)
        if rows:
            reject('count', validate, va, node, body, rows[1:], bindings)
            reject('RELA', validate, va, node, body, [dict(rows[0], addend=0), *rows[1:]], bindings)
        print('rejected', size, 'flips, short, long' + (' and two RELA errors' if rows else ''))
    require(len(control) == 685, "40-byte value")
    print('40-byte control', len(control), sha(control), control.hex())
    records[hex(VA)].update(control_sha256=sha(control), got=GOT,
                            data={p: d.hex() for p, d in refs.items()})
    for file, content in [('erase.bin', remove[1]), ('records.json', (json.dumps(records, indent=2, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/file).write_bytes(content)
        require((HERE/file).read_bytes() == content, file)
        print(file, sha(content))


if __name__ == '__main__':
    main()
