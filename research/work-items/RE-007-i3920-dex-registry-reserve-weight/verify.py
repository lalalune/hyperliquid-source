#!/usr/bin/env python3
"""RE-007 #3920. Static reserve-weight comparison. Never run either binary."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress
import fde_extents

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BINARY = 'artifacts/node/115/hl-node'
# State prefix, caller, direct call instruction.
TARGETS = {0x55f5af0: (0x1330, 0x58c23a0, 0x58c23ca),
           0x55f5cc0: (0x7c0, 0x58c2300, 0x58c232a)}
# RELA field offset, type, source symbol fragment, exact linked VA.
HOUSE_DROP = (4, 'drop_in_place$LT$dex_reserve..clearinghouses..Failure', 0x44e0810)
ERROR_DROP = (4, 'drop_in_place$LT$support..Error', 0x5630000)
SITES = {
    0x44: HOUSE_DROP,
    0x72: (4, 'dex_reserve6lookup', 0x4ef4c00),
    0x8f: ERROR_DROP,
    0xb6: ERROR_DROP,
    0xe5: (9, 'support7balance', 0x64e5078),
    0xfb: ERROR_DROP,
    0x123: (9, 'support5debit', 0x64e7170),
    0x13b: (9, 'support6settle', 0x64e7918),
    0x186: (2, 'anon.', 0x7d3212),
    0x18d: (2, 'anon.', 0x648c5f8),
    0x194: (2, 'anon.', 0x648b9a8),
    0x1a4: (9, 'unwrap_failed', 0x64df6a0),
    0x1b3: HOUSE_DROP,
    0x1bb: (4, '_Unwind_Resume', 0x63f0a50),
    0x1c1: (9, 'panic_in_cleanup', 0x64df4c0),
}
GOT = {0x64e5078: 0x446bdd0, 0x64e7170: 0x447db40, 0x64e7918: 0x4479590,
       0x64df6a0: 0x1680c30, 0x64df4c0: 0x1680cab}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(elf, section, va, size):
    sec = elf.get_section_by_name(section)
    off = va - sec['sh_addr']
    assert 0 <= off <= sec['sh_size'] - size
    elf.stream.seek(sec['sh_offset'] + off)
    return elf.stream.read(size)


def destination(data, va, offset):
    return va + offset + 4 + struct.unpack_from('<i', data, offset)[0]


def check_target(elf, fdes):
    relative = {va: val for va, info, val in struct.iter_unpack(
        '<QQq', elf.get_section_by_name('.rela.dyn').data()) if info == 8}
    for slot, function in GOT.items():
        read(elf, '.got', slot, 8)
        assert relative[slot] == function and function in fdes
    for kind, _, addr in SITES.values():
        if kind == 4 and addr != 0x63f0a50:
            assert addr in fdes
    # Follow the external unwind edge to its jump slot and import.
    plt = read(elf, '.plt', 0x63f0a50, 6)
    assert plt[:2] == b'\xff\x25' and destination(plt, 0x63f0a50, 2) == 0x64ee178
    read(elf, '.got.plt', 0x64ee178, 8)
    reloc, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
              if r['r_offset'] == 0x64ee178]
    assert reloc['r_info_type'] == 7
    assert elf.get_section_by_name('.dynsym').get_symbol(reloc['r_info_sym']).name == '_Unwind_Resume'
    assert relative[0x648c5f8] == HOUSE_DROP[2]
    assert relative[0x648c610] == 0x46ef6d0 and 0x46ef6d0 in fdes
    assert relative[0x648b9a8] == 0x434c18
    for start, (_, caller, site) in TARGETS.items():
        assert fdes[start] == start + 453 and fdes[caller] == caller + 153
        call = read(elf, '.text', site, 5)
        assert call[0] == 0xe8 and destination(call, site, 1) == start
    print('GOT to FDE', {hex(k): hex(v) for k, v in GOT.items()})
    print('PLT 0x63f0a50 -> 0x64ee178 _Unwind_Resume, vtable drop 0x44e0810 fmt 0x46ef6d0')


def section_relas(elf, index):
    table = elf.get_section_by_name('.symtab')
    for section in elf.iter_sections():
        if section['sh_type'] != 'SHT_RELA' or section['sh_info'] != index:
            continue
        for row in section.iter_relocations():
            sym = table.get_symbol(row['r_info_sym'])
            name = sym.name or elf.get_section(sym['st_shndx']).name
            yield row['r_offset'], row['r_info_type'], row['r_addend'], name


def check_data(symbols, names, node):
    def data(name):
        obj, sym = symbols[name]
        index = sym['st_shndx']
        start = sym['st_value']
        block = obj.get_section(index).data()[start:start + sym['st_size']]
        return block, list(section_relas(obj, index))

    literal, rels = data(names[0x186])
    assert not rels and literal == read(node, '.rodata', 0x7d3212, 43)
    vtable, rels = data(names[0x18d])
    assert vtable == read(node, '.data.rel.ro', 0x648c5f8, 32) == struct.pack('<4Q', 0, 112, 16, 0)
    assert [r[:3] for r in rels] == [(0, 1, 0), (24, 1, 0)]
    assert rels[0][3] == names[0x44] and 'Failure$u20$as$u20$core..fmt..Debug' in rels[1][3]
    loc, (path_ref,) = data(names[0x194])
    assert loc == read(node, '.data.rel.ro', 0x648b9a8, 24) == struct.pack('<QQII', 0, 37, 17, 33)
    assert path_ref[:3] == (0, 1, 0)
    path, _ = data(path_ref[3])
    assert path[:37] == read(node, '.rodata', 0x434c18, 37) == b'l1/src/dex_registry/clearinghouses.rs'


def build(node):
    with tempfile.TemporaryDirectory() as out:
        cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '-q', '--', '-Csave-temps']
        print(' '.join(cmd))
        env = dict(os.environ, CARGO_TARGET_DIR=out, CARGO_INCREMENTAL='0')
        subprocess.run(cmd, cwd=HERE, env=env, check=True)
        objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in
                   Path(out, 'release/deps').glob('dex_reserve-*.rcgu.o')]
    symbols = {sym.name: (obj, sym) for obj in objects
               for sym in obj.get_section_by_name('.symtab').iter_symbols()
               if sym.name and isinstance(sym['st_shndx'], int)}
    result = {}
    for symbol, (obj, sym) in symbols.items():
        if not symbol.startswith('_ZN11dex_reserve7reserve17h'):
            continue
        index = sym['st_shndx']
        body = obj.get_section(index).data()
        assert sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0
        assert len(body) == sym['st_size'] == 453
        # The state length load distinguishes the two instantiations before comparison.
        prefix = struct.unpack_from('<I', body, 0x19)[0] - 16
        assert prefix not in result
        relas, names = [], {}
        for off, kind, addend, name in section_relas(obj, index):
            expected, fragment, dest = SITES[off]
            assert kind == expected and fragment in name and addend == -4
            assert body[off:off+4] == bytes(4)
            names[off] = name
            relas.append(dict(offset=off, width=4, type=kind, addend=addend,
                              symbol=name, destination=hex(dest)))
        assert len(relas) == len(SITES) and names.keys() == SITES.keys()
        check_data(symbols, names, node)
        result[prefix] = symbol, body, relas
    assert set(result) == {0x7c0, 0x1330}
    return result


def qualifies(start, body, target, relas):
    return (byte_progress.compare(body, target, relas)['relocation_qualified']
            and all(destination(target, start, off) == dest for off, (_, _, dest) in SITES.items()))


def verify():
    if not __debug__:
        raise RuntimeError('Assertions required')
    binary = (ROOT / BINARY).read_bytes()
    assert digest(binary) == SHA
    print(HERE.name, SHA, 'pyelftools', elftools.__version__)
    compiler = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    print(compiler)
    node = ELFFile(io.BytesIO(binary))
    fdes = {r['start']: r['end'] for r in fde_extents.eh_frame_records(binary)[1]}
    check_target(node, fdes)
    built = build(node)
    assert built == build(node)
    print('Two clean builds identical for both STT_FUNC bodies and RELAs')
    records, bodies = [], b''
    for start, (prefix, caller, site) in TARGETS.items():
        symbol, body, relas = built[prefix]
        target = read(node, '.text', start, 453)
        stats = byte_progress.compare(body, target, relas)
        assert qualifies(start, body, target, relas), stats
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            assert not qualifies(start, body, bad, relas)
        assert not qualifies(start, built[0x7c0 if prefix == 0x1330 else 0x1330][1], target, relas)
        print(hex(site), '->', hex(start), digest(body), stats['raw_equal_bytes'],
              'raw equal, 393/393 outside RELA, 15/15 destinations, 453 corruptions + swapped layout rejected')
        records.append(dict(start=start, end=start+453, caller=hex(caller), call=hex(site),
                            state_prefix=hex(prefix), symbol=symbol, source_offset=len(bodies),
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=relas, comparison=stats))
        bodies += body
    report = dict(work_item=HERE.name, target_sha256=SHA, compiler=compiler, records=records)
    outputs = {'records.json': (json.dumps(report, indent=2, sort_keys=True)+'\n').encode(), 'bodies.bin': bodies}
    windows = byte_progress.load_registry(ROOT)['windows']
    for start in TARGETS:
        hits = [w for w in windows if w['target'] == 'node115' and w['start'] < start+453 and w['end'] > start]
        if sys.argv[1:] == ['--write']:
            assert not hits
        else:
            w, = hits
            r, = [r for r in records if r['start'] == start]
            assert (w['start'], w['end'], w['component']) == (start, start+453, 'dex-registry')
            assert w['source']['body_sha256'] == r['source_body_sha256']
            assert w['evidence'] == str((HERE / 'records.json').relative_to(ROOT))
        print(hex(start), len(hits), 'registry hits')
    for name, data in outputs.items():
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_bytes(data)
        else:
            assert (HERE / name).read_bytes() == data, name


if __name__ == '__main__':
    verify()
