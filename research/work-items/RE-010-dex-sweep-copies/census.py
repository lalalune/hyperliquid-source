"""RE-010 #3920: rebuild and compare the second St copies, including cleanup tables."""
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-007-node115-dex-registry-charge'))
from verify import read, relocations, digest, destination, require, BINARY_PATH, EXPECTED_BINARY_SHA256
from fde_extents import eh_frame_records
import byte_progress as bp

WINDOW_PREFIX = 'node115-dex-sweep-copy-'
SPECS = [
    ('-pool', 0x2bf8ae0, 0x54db480, 0x539245e, 644, 'PDI then pool'),
    ('', 0x2bf9660, 0x54dcd30, 0x5391802, 684, 'PDI then item'),
]
# (Original direct destination, second copy destination)
CHANGED = {
    0x2d2ec90: 0x5a10db0, 0x2419810: 0x593a7a0, 0x2d2e980: 0x5a11390,
    0x241a3c0: 0x593cad0, 0x2c8a810: 0x56265a0, 0x2c86c40: 0x56238f0,
    0x23fd480: 0x591ad20,
}
COMMON = {0x64efa28: 0x5cad7b0, 0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df6a0: 0x1680c30,
          0x64df498: 0x141e264, 0x64df4c0: 0x1680cab, 0x6484140: 0x42320d0,
          0x6484158: 0x46ef6d0, 0x6483e20: 0x433bb6}


# Explicit candidate link map. Section-local constants are keyed by their role.
BINDINGS = {
    '_rjem_malloc': 0x64df480, '_rjem_sdallocx': 0x64df4a0,
    'support..L1Error': 0x42320d0, '13unwrap_failed': 0x64df6a0,
    '12handle_error': 0x64df498, '16panic_in_cleanup': 0x64df4c0,
    '_Unwind_Resume': 0x63f0a50, '8fill_sub17h': 0x2d2ec90, '9fill_pool17h': 0x2d2e980,
    '4fill17h': 0x23fd480, '5apply17h': 0x2419810, '6apply217h': 0x241a3c0,
    '..Ev2$GT$': 0x2c8a810, '..Ev$GT$': 0x2c86c40,
}


def data_label(obj, node, ref, addr):
    # LLVM can renumber private constant sections between ThinLTO builds.
    # Identify each by its bytes and absolute edges, independent of its ordinal.
    if addr == 0x7c95fa:
        require(ref.data() == read(node, addr, 43, '.rodata'), 'diagnostic')
        return '.rodata.unwrap'
    if addr == 0x6484140:
        require(ref.data() == read(node, addr, 32, '.data.rel.ro'), 'vtable')
        drop, fmt = relocations(obj, ref)
        require(drop[:3] == (0,1,0) and 'support..L1Error' in drop[3]
                and fmt[:3] == (24,1,0) and 'Debug' in fmt[3], 'slots')
        return '.data.rel.ro.error_vtable'
    require(addr == 0x6483e20, 'unexpected constant')
    path, = relocations(obj, ref)
    require(path[:3] == (0,1,0) and path[4].data().startswith(b'src/perp_dex.rs\0')
            and ref.data() == struct.pack('<QQII', 0, 15, 34, 33), 'probe location')
    require(read(node, addr, 24, '.data.rel.ro') == struct.pack('<QQII', 0, 31, 34, 33)
            and read(node, COMMON[addr], 31, '.rodata') == b'l1/src/dex_registry/perp_dex.rs',
            'target location')
    return '.data.rel.ro.perp_dex_location'


def place(body, rows, va, second):
    result = bytearray(body)
    constants = iter([0x7c95fa, 0x6484140, 0x6483e20])
    for row in rows:
        off, name = row['offset'], row['symbol']
        if row['type'] == 2:
            addr = next(constants)
            require(name.startswith('.rodata.' if addr == 0x7c95fa else '.data.rel.ro.'), name)
        else:
            addr, = [v for key, v in BINDINGS.items() if key in name]
        if second:
            addr = CHANGED.get(addr, addr)
        struct.pack_into('<i', result, off, addr + row['addend'] - (va + off))
    require(next(constants, None) is None, 'missing data')
    return bytes(result)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base + '/bodies.bin', base + '/census.json'
    rows = []
    for i, r in enumerate(records):
        rows.append(dict(id=WINDOW_PREFIX+format(r['start'], 'x'), label=r['label'],
                         component='dex-registry', target='node115', start=r['start'], end=r['end'],
                         target_body_sha256=r['target_body_sha256'], evidence=doc,
                         source=dict(path=body, encoding='binary', offset=r['source_offset'],
                                     length=r['end']-r['start'], body_sha256=r['source_body_sha256']),
                         source_kind='first-party clean-room rebuild',
                         boundary_basis='Complete node #115 FDE and rustc 1.95.0 ThinLTO STT_FUNC with matching CFI program and LSDA',
                         relocations=dict(path=doc, pointer=['records', i, 'relocations'])))
    return dict(evidence_sha256={body: bodies_sha, doc: census_sha}, windows=rows)


def unwind(obj, symbol, node, frame):
    table = obj.get_section_by_name('.eh_frame')
    entries = list(relocations(obj, table))
    pc, = [off for off, kind, add, _, sec in entries
           if kind == 2 and add == 0 and sec.name == '.text.'+symbol]
    lsda = obj.get_section_by_name('.gcc_except_table.'+symbol)
    require(any(off == pc+9 and kind == 2 and add == 0 and sec.name == lsda.name
                for off, kind, add, _, sec in entries), 'LSDA link')
    src = table.data()[pc-8:pc-8+84]
    tgt = read(node, frame['fde'], 84, '.eh_frame')
    require(src[:4] == tgt[:4] == struct.pack('<I', 80) and src[12:17] == tgt[12:17]
            and src[16] == 4 and src[21:] == tgt[21:], 'CFI')
    addr, cie = frame['fde'], frame['cie']
    placed = bytearray(src)
    struct.pack_into('<Ii', placed, 4, addr+4-cie, frame['start']-(addr+8))
    struct.pack_into('<i', placed, 17, frame['lsda']-(addr+17))
    require(placed == tgt, 'placed frame')
    parent = pc-4-struct.unpack_from('<I', src, 4)[0]
    common = bytearray(table.data()[parent:parent+32])
    ptr, = [ref for off, kind, add, name, ref in entries
            if (off,kind,add,name) == (parent+19,2,0,'DW.ref.rust_eh_personality')]
    link, = relocations(obj, ptr)
    require(link[:4] == (0,1,0,'rust_eh_personality') and common[19:23] == bytes(4), 'personality')
    struct.pack_into('<i', common, 19, 0x64efa28-(cie+19))
    require(common == read(node, cie, 32, '.eh_frame'), 'placed CIE')
    print(hex(frame['start']), 'placed FDE', placed.hex(), 'CIE', common.hex())
    raw = lsda.data()
    require(not obj.get_section_by_name('.rela'+lsda.name) and
            read(node, frame['lsda'], len(raw), '.gcc_except_table') == raw, 'LSDA')
    return dict(cfi=src[21:].hex(), lsda_section=raw.hex())


def compile_probe(packet, prior, cache):
    probe = packet/'probe'
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-j5', '--quiet'],
                   cwd=probe, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(cache),
                                                  RUSTFLAGS='-C save-temps'))
    candidates = []
    prefix = 'dexreg_pdi_sweep' + ('_pool' if packet.name.endswith('pool') else '')
    for file in (cache/'release/deps').glob(prefix+'-*.'+prefix+'.*.rcgu.o'):
        blob = file.read_bytes()
        if not blob.startswith(b'\x7fELF'):
            continue
        obj = ELFFile(io.BytesIO(blob))
        for func in obj.get_section_by_name('.symtab').iter_symbols():
            if func.name.startswith(prior['compiled_symbol']) and func['st_info']['type'] == 'STT_FUNC':
                sec = obj.get_section(func['st_shndx'])
                require(func['st_value'] == 0 and func['st_size'] == sec.data_size, 'partial symbol')
                candidates.append((obj, func.name, sec))
    st, = [c for c in candidates if digest(c[2].data()) == prior['source_body_sha256']]
    other, = [c for c in candidates if c != st]
    return st, other[2].data()


def run(cache):
    data = BINARY_PATH.read_bytes()
    require(digest(data) == EXPECTED_BINARY_SHA256, 'target')
    node = ELFFile(io.BytesIO(data))
    fdes = {x['start']: x for x in eh_frame_records(data)[1]}
    relative = {off: add for off, info, add in struct.iter_unpack('<QQq',
                node.get_section_by_name('.rela.dyn').data()) if info == 8 and off in COMMON}
    require(relative == COMMON, 'dynamic destinations')
    records, bodies, seen = [], bytearray(), set()
    for suffix, old, start, call, size, label in SPECS:
        packet = HERE.parent/('RE-007-node115-dex-registry-pdi-sweep'+suffix)
        prior, = [r for r in json.loads((packet/'records.json').read_bytes())['records']
                  if r['start'] == old]
        (obj, symbol, sec), other = compile_probe(packet, prior, cache)
        body = sec.data()
        require(len(body) == len(other) == size and fdes[start]['end'] == start+size
                and fdes[old]['end'] == old+size, 'extent')
        site = read(node, call, 5, '.text')
        require(0x538cd30 <= call < fdes[0x538cd30]['end']-4 and site[0] == 0xe8
                and destination(site, call, 1) == start, 'caller')
        table = unwind(obj, symbol, node, fdes[start])
        require(table == unwind(obj, symbol, node, fdes[old]), 'other unwind')
        target = read(node, start, size, '.text')
        original = read(node, old, size, '.text')
        rows = []
        for off, kind, add, name, ref in relocations(obj, sec):
            a, b = destination(original, old, off), destination(target, start, off)
            require(kind in (2,4,9) and add == -4 and body[off:off+4] == bytes(4), 'RELA')
            require(b == CHANGED.get(a, a), 'destination')
            if kind == 2:
                name = data_label(obj, node, ref, a)
            row = dict(offset=off, width=4, type=kind, addend=add, symbol=name,
                       first=hex(a), second=hex(b))
            if a != b:
                require(kind == 4 and target[off-1] == 0xe8, 'direct call')
                row['callee_sizes'] = [fdes[v]['end']-v for v in (a,b)]
                seen.add(a)
                print(name.split('17h')[0], hex(a), '->', hex(b), row['callee_sizes'])
            else:
                require(a in COMMON or a in (0x42320d0, 0x63f0a50, 0x7c95fa), hex(a))
            rows.append(row)
        require(place(body, rows, start, True) == target and place(body, rows, old, False) == original,
                'placed text')
        require(place(body, rows, start, False) != target, 'wrong helper set accepted')
        print(hex(start), 'placed text', digest(target), 'old bindings rejected')
        result = bp.compare(body, target, rows)
        require(result['relocation_qualified'] and bp.compare(body, original, rows)['relocation_qualified'],
                'unmasked difference')
        require(not bp.compare(other, target, rows)['relocation_qualified'], 'wrong St2 qualified')
        require(not bp.compare(body, target, rows[1:])['relocation_qualified'], 'missing RELA')
        masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
        for i in range(size):
            bad = bytearray(target)
            bad[i] ^= 1
            require(bp.compare(body, bad, rows)['relocation_qualified'] == (i in masked)
                    and all(destination(bad, start, r['offset']) == int(r['second'],16)
                            for r in rows) == (i not in masked), i)
        records.append(dict(start=start, end=start+size, frame=fdes[start], source_offset=len(bodies),
                            target_body_sha256=digest(target), source_body_sha256=digest(body),
                            symbol=symbol, label=f'DEX sweep St copy, {label} ({start:#x})',
                            caller_site=hex(call), call_bytes=site.hex(), previous=hex(old),
                            probe=packet.name, relocations=rows, comparison=result, unwind=table))
        bodies.extend(body)
        print(hex(start), symbol, result, 'LSDA bytes', len(table['lsda_section'])//2)
    require(seen == set(CHANGED), 'helper set')
    doc = dict(node115=digest(data), links={hex(k):hex(v) for k,v in COMMON.items()}, records=records)
    return json.dumps(doc, indent=2, sort_keys=True).encode()+b'\n', bytes(bodies)


if __name__ == '__main__':
    print(EXPECTED_BINARY_SHA256, subprocess.check_output(['rustc','+1.95.0','-V'], text=True).strip())
    for name, raw in zip(('census.json','bodies.bin'), run(Path(sys.argv[1]).resolve())):
        if sys.argv[2:] == ['--write']:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)
        print(name, digest(raw))
    print('PASS two St copies, both St2 negatives, missing RELAs, all 1328 byte mutations')
