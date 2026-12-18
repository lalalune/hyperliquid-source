"""Static node #115 collection drop comparisons. Run from repository root."""
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
import byte_progress as bp
from fde_extents import eh_frame_records
from vaults_registry_i3925 import upsert_windows

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
ABI = P.parent / 'RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Target, size, incoming call, symbol fragment, allocation, layout
CASES = [
    (0x2e4ba50, 257, 0x29ec5c9, 'linked_list..LinkedList', 'rust-alloc',
     'LinkedList<Vec<Item48>>::drop with nested Vec of 152-byte elements'),
    (0x3d00480, 129, 0x3c6dc13, 'layout..Entry', 'rust-core',
     'drop_in_place<Vec<Entry64>> with optional Vec of 16-byte elements'),
]


# Result<Ok, E> drop glue, ordered by target VA. E is a layout stand-in.
RESULTS = [
    (0x30025c0, 86, 0x30edc71, 'result..Raw', 'Raw'),
    (0x3005060, 125, 0x3200f6c, 'result..Two', 'Two'),
    (0x30097e0, 188, 0x2f46477, 'Result$LT$alloc..vec..Vec', 'Vec<(Vec<[u64;4]>,[u64;3])>'),
    (0x30098a0, 180, 0x314ae7d, 'Result$LT$alloc..vec..Vec', 'Vec<(String,[u64;4])>'),
    (0x300fe20, 184, 0x310e8ed, 'result..Many', 'Many'),
    (0x3012f60, 96, 0x30f2c83, 'result..Optional', 'Optional'),
    (0x30160a0, 132, 0x328cd81, 'result..WithSideBig', 'WithSideBig'),
    (0x3018b20, 161, 0x3118e0b, 'result..Four', 'Four'),
    (0x3019310, 243, 0x32de69d, 'result..Big', 'Vec<Big>'),
    (0x3019410, 204, 0x320d53d, 'Result$LT$alloc..vec..Vec', 'Vec<(String,String)>'),
    (0x301e440, 94, 0x32b9082, 'Result$LT$alloc..vec..Vec', 'Vec<[u8;22]>'),
    (0x301e5b0, 188, 0x31834d6, 'result..Five', 'Five'),
    (0x301e980, 77, 0x328b26f, 'result..WithSide$', 'WithSide'),
]
# Hybrid map probes. Keep distinct monomorphizations even for equal row widths.
MAPS = [
    (0x300fee0, 107, 0x32bf6e8, 'u8$u3b$$u20$32', 33, 0x39310d0),
    (0x3017910, 101, 0x30dab28, 'u8$u3b$$u20$20', 32, 0x392cc20),
    (0x30179d0, 101, 0x30cf588, 'u32$u3b$$u20$5', 56, 0x3932310),
    (0x3017de0, 101, 0x32a98c8, 'u64$u3b$$u20$1', 16, 0x3933a30),
    (0x301b260, 105, 0x318b3b8, 'u8$u3b$$u20$20', 40, 0x392e6b0),
    (0x301b3f0, 101, 0x32b7c58, 'u32$u3b$$u20$0', 56, 0x3933d10),
    (0x301f840, 105, 0x316b468, 'u64$u3b$$u20$1', 96, 0x392d320),
]
TREE = {va: callee for va, _, _, _, _, callee in MAPS}
RESULTS.extend((va, n, site, 'maps..Hybrid$LT$$u5b$' + tag, f'Hybrid with {stride}-byte rows')
               for va, n, site, tag, stride, _ in MAPS)
CASES.extend((va, size, site, tag, 'rust-core',
              f'drop_in_place<Result<{ok}, decode error>> (layout probe)')
             for va, size, site, tag, ok in RESULTS)


def digest(data):
    return sha256(data).hexdigest()


def compile_probe(out):
    rust = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
            '-Coverflow-checks=yes', '--out-dir', out]
    subprocess.run(rust + ['--crate-name=jem_abi', '--crate-type=rlib', ABI], check=True)
    for src in ('layout.rs', 'result.rs', 'maps.rs'):
        subprocess.run(rust + ['--extern', f'jem_abi={out}/libjem_abi.rlib', '-Clto=thin',
                           '-Ccodegen-units=16', '--emit=obj', P / src], check=True)
    helpers = {}
    aux = out / 'aux'
    aux.mkdir()
    subprocess.run(rust[:-1] + [aux, '--extern', f'jem_abi={out}/libjem_abi.rlib',
                    '-Clto=thin', '-Ccodegen-units=2', '--emit=obj', P/'maps.rs'], check=True)
    for path in aux.glob('maps.maps*.o'):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if not sym['st_size'] or 'BTreeMap' not in sym.name or '4drop' not in sym.name:
                continue
            sec = elf.get_section(sym['st_shndx'])
            assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
            rel = elf.get_section_by_name('.rela' + sec.name)
            refs = []
            for r in rel.iter_relocations():
                dest = elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
                kind = r['r_info_type']
                assert r['r_addend'] == -4
                if kind == 9:
                    expected = {'_rjem_je_sdallocx': 0x64df4a0,
                                '_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed': 0x64df830}[dest.name]
                else:
                    assert kind == 2
                    expected = 0x646ebc0
                    loc = elf.get_section(dest['st_shndx'])
                    assert struct.unpack('<QQII', loc.data()) == (0, 95, 600, 48)
                    links = elf.get_section_by_name('.rela' + loc.name)
                    link, = links.iter_relocations()
                    assert link['r_offset'] == 0 and link['r_info_type'] == 1
                    string = elf.get_section(links['sh_link']).get_symbol(link['r_info_sym'])
                    start = link['r_addend'] + string['st_value']
                    assert elf.get_section(string['st_shndx']).data()[start:start+95] == NAV
                refs.append(dict(offset=r['r_offset'], type=kind, addend=-4, expected=expected))
            helpers[sym.name] = (sec.data(), refs)
    functions = {}
    for path in out.glob('*.rcgu.o'):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for symbol in elf.get_section_by_name('.symtab').iter_symbols():
            if symbol['st_info']['type'] != 'STT_FUNC' or not symbol['st_size']:
                continue
            if path.name.startswith(('result.', 'maps.')) and 'core..result..Result' not in symbol.name:
                continue
            section = elf.get_section(symbol['st_shndx'])
            if not any(tag in symbol.name and symbol['st_size'] == size
                       for _, size, _, tag, _, _ in CASES):
                continue
            assert symbol['st_value'] == 0 and symbol['st_size'] == section.data_size
            rel = elf.get_section_by_name('.rela' + section.name)
            refs = []
            for r in rel.iter_relocations():
                dest = elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
                name = dest.name or elf.get_section(dest['st_shndx']).name
                kind = r['r_info_type']
                assert r['r_addend'] == -4
                ref = dict(offset=r['r_offset'], type=kind, addend=-4, symbol=name)
                if kind == 9:
                    assert name == '_rjem_je_sdallocx'
                    ref['expected'] = 0x64df4a0
                elif kind == 4 and name in helpers:
                    ref['tree'] = True
                elif kind == 4:
                    assert 'drop_in_place$LT$std..io..error..Error$GT$' in name
                    ref['expected'] = 0x3025e80
                else:
                    assert kind == 2 and name == '.rodata.' + symbol.name
                    table = elf.get_section(dest['st_shndx'])
                    assert table.data_size == 28
                    links = elf.get_section_by_name('.rela' + name)
                    offsets = []
                    for link in links.iter_relocations():
                        text = elf.get_section(links['sh_link']).get_symbol(link['r_info_sym'])
                        assert text['st_shndx'] == symbol['st_shndx'] and link['r_info_type'] == 2
                        assert link['r_offset'] == 4 * len(offsets)
                        offsets.append(link['r_addend'] - link['r_offset'])
                    assert len(offsets) == 7 and all(0 <= o < section.data_size for o in offsets)
                    ref['case_offsets'] = offsets
                refs.append(ref)
            assert symbol.name not in functions
            functions[symbol.name] = (section.data(), refs)
    return functions, helpers


def qualified(va, body, target, refs):
    if len(target) != len(body) or not bp.compare(body, target, refs)['relocation_qualified']:
        return False
    return all(destination(va, target, r) == r['expected'] for r in refs)


def destination(va, body, ref):
    pos = ref['offset']
    return va + pos + 4 + struct.unpack_from('<i', body, pos)[0]


def table_matches(data, table, va, offsets):
    return [table + delta - va for delta in struct.unpack_from('<7i', data)] == offsets


NAV = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs'


def measure():
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    assert text['sh_addr'] - text['sh_offset'] == 4096
    got = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
           if r['r_offset'] == 0x64df4a0]
    assert len(got) == 1 and (got[0]['r_info_type'], got[0]['r_addend']) == (8, 0x635de30)
    relative = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_info_type'] == 8}
    assert relative[0x64df830] == 0x1680c10 and relative[0x646ebc0] == 0x43a956
    assert data[0x43a956:0x43a956+95] == NAV
    loc = elf.get_section_by_name('.data.rel.ro')
    assert struct.unpack_from('<QQII', loc.data(), 0x646ebc0-loc['sh_addr']) == (0, 95, 600, 48)
    fdes = eh_frame_records(data)[1]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        a, b = Path(tmp)/'a', Path(tmp)/'b'
        a.mkdir()
        b.mkdir()
        funcs, helpers = compile_probe(a)
        assert (funcs, helpers) == compile_probe(b)
    records, blob = [], b''
    for va, n, call, tag, owner, label in CASES:
        frame, = [f for f in fdes if f['start'] == va]
        assert frame['end'] == va+n and frame['lsda'] is None
        caller, = [f for f in fdes if f['start'] <= call < f['end']]
        code = data[caller['start']-4096:caller['end']-4096]
        xref, = [i for i in md.disasm(code, caller['start']) if i.address == call]
        assert (xref.mnemonic, xref.op_str) == ('call', hex(va))
        captured = data[va-4096:va-4096+n]
        (symbol, (body, refs)), = [(k, v) for k, v in funcs.items()
                                    if tag in k and len(v[0]) == n]
        if va in {row[0] for row in RESULTS}:
            table_ref, = [r for r in refs if r['type'] == 2]
            assert sum(r['type'] == 4 for r in refs) == 1 + int(va in TREE)
            if va in TREE:
                tree_ref, = [r for r in refs if r.get('tree')]
                dest = TREE[va]
                hbody, hrefs = helpers[tree_ref['symbol']]
                helper, = [f for f in fdes if f['start'] == dest]
                target = data[dest-4096:helper['end']-4096]
                assert qualified(dest, hbody, target, hrefs)
                # A different specialization is not interchangeable, even at equal stride.
                assert sum(qualified(dest, other, target, rels)
                           for other, rels in helpers.values()) == 1
                tree_ref.update(expected=dest, helper_sha256=digest(hbody), helper_fde=helper,
                                helper_relocations=hrefs, helper_comparison=bp.compare(hbody, target, hrefs))
            table = destination(va, captured, table_ref)
            ro = elf.get_section_by_name('.rodata')
            assert ro['sh_addr'] <= table <= ro['sh_addr'] + ro.data_size - 28
            offset = table - ro['sh_addr'] + ro['sh_offset']
            raw = data[offset:offset+28]
            offsets = table_ref['case_offsets']
            assert table_matches(raw, table, va, offsets)
            for index in range(7):
                bad = bytearray(raw)
                bad[4*index] ^= 1
                assert not table_matches(bad, table, va, offsets)
            table_ref.update(expected=table, table_hex=raw.hex())
        assert refs and qualified(va, body, captured, refs)
        assert not qualified(va, body, captured[:-1], refs)
        for pos in [0] + [r['offset'] for r in refs]:
            corrupt = bytearray(captured)
            corrupt[pos] ^= 1
            assert not qualified(va, body, corrupt, refs)
        records.append(dict(start=va, end=va+n, fde=frame, caller=caller, site=hex(call),
                            call_hex=xref.bytes.hex(), dependency=owner, label=label,
                            symbol=symbol, source_offset=len(blob), source_body_sha256=digest(body),
                            target_body_sha256=digest(captured), relocations=refs,
                            comparison=bp.compare(body, captured, refs)))
        blob += body
    return dict(target_sha256=SHA, got='0x64df4a0', relative='0x635de30',
                maps_sha256=digest((P/'maps.rs').read_bytes()),
                result_sha256=digest((P/'result.rs').read_bytes()),
                abi_sha256=digest(ABI.read_bytes()), layout_sha256=digest((P/'layout.rs').read_bytes()),
                records=records, totals=bp.summarize([r['comparison'] for r in records])), blob


def register(doc, files):
    evidence = str(P / 'comparison.json')
    windows = []
    for i, r in enumerate(doc['records']):
        va = r['start']
        windows.append(dict(
            id=f'node115-residual-collection-{va:x}', label=f"{r['label']} ({va:#x})",
            component='foundation', dependency=r['dependency'], target='node115',
            start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot with layout stand-ins',
            boundary_basis='Complete #115 .eh_frame FDE and equal-size ThinLTO STT_FUNC',
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    for old in bp.load_registry(Path.cwd())['windows']:
        for w in windows:
            if old['target'] == 'node115' and old['start'] < w['end'] and w['start'] < old['end']:
                assert old['id'] == w['id']
    for dep in ('rust-alloc', 'rust-core'):
        group = [w for w in windows if w['dependency'] == dep]
        upsert_windows(group, shard=f"research/byte-windows/dep-{dep}-02.json",
                       evidence={str(path): digest(data) for path, data in files.items()})


if __name__ == '__main__':
    assert __debug__ and sys.argv[1:] in ([], ['--register'])
    doc, blob = measure()
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if sys.argv[1:]:
        for path, data in files.items():
            path.write_bytes(data)
        register(doc, files)
    else:
        for path, data in files.items():
            assert path.read_bytes() == data
    print(doc['totals'], 'two builds equal, corruption and short extent rejected')
