"""Check the two REVM Crypto MSM slots and their compiler-generated call edges."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, compare, constant, digest, frames, inspect, read, relocations, slots, text, unwind

HERE = Path(__file__).resolve().parent
VT = 0x64bff60
ROOTS = {120: 0x5c1b980, 136: 0x5c1c5d0}
BUILDS = {
    '36.0.3/1.8.2/15': 'cac959c787f65322',
    '36.0.0/1.8.2/15': '4ed1fbdadefcbb05',
    '36.0.1/1.8.2/15': 'b32c2ba6cfdd9a62',
    '36.0.3/1.8.1/15': '1261603a1a583561',
    '36.0.3/1.9.2/15': '514650a8f2fb264f',
    '36.0.3/1.8.2/default': '9ddbedda2bc31699',
}


def measure(elf, sym, addr):
    _, code, rels = text(elf, sym)
    end = frames[addr]['end']
    target = read(addr, end-addr, '.text')
    row = dict(start=addr, end=end, symbol=sym.name, source_length=len(code),
               source_body_sha256=digest(code), target_body_sha256=digest(target))
    row["relocations"] = rels
    if len(code) == len(target):
        row.update(compare(code, target, rels))
    else:
        row['extent_mismatch'] = True
    return row


def table(objects, funcs):
    candidates = []
    for elf in objects:
        for sec in elf.iter_sections():
            if sec.name.startswith('.rela.data.rel.ro'):
                fields = list(relocations(elf, sec.name[5:]))
                if any('16bls12_381_g1_msm17h' in r['symbol'] for r in fields):
                    candidates.append((elf, elf.get_section_by_name(sec.name[5:]).data(), fields))
    (owner, body, fields), = candidates
    assert len(body) == 168 and read(VT, len(body)) == body
    assert struct.unpack_from('<QQQ', body) == (0, 0, 1)
    assert [r['offset'] for r in fields] == list(range(24, 168, 8))
    for r in fields:
        i = r['offset']
        assert r['kind'] == 1 and r['addend'] == 0
        addr = slots[VT+i]
        r['target'] = hex(addr)
        if i in ROOTS:
            assert addr == ROOTS[i] and [k for k, v in slots.items() if v == addr] == [VT+i]
        key = r['symbol'].removeprefix('.text.')
        if r['symbol'] != key:
            assert funcs[key][0] is owner
        if key in funcs and addr in frames:
            r['comparison'] = measure(*funcs[key], addr)
    for a in (0x5bee2a0, 0x5bee500):
        op = read(a+25, 7, '.text')
        assert frames[a]['end'] >= a+32 and op[:3] == bytes.fromhex('488d0d')
        assert a+32+struct.unpack('<i', op[3:])[0] == VT
    return fields


def edges(elf, row, funcs, imports, children):
    lines = []
    for r in row['relocations']:
        label = r['symbol']
        if label.startswith('.text.'):
            label = label[6:]
            assert funcs[label][0] is elf
        dest = int(r['destination'], 16)
        if r['kind'] == 2:
            obj = constant(elf, label)
            if dest in slots:
                n, line, col = struct.unpack('<QII', read(dest+8, 16))
                path = read(slots[dest], n)
                assert path == b'z_forks/revm-precompile/src/bls12_381/blst.rs'
                assert (line, col) == struct.unpack_from('<II', obj, 16)
                r.update(path=path.decode(), line=line, column=col)
                lines.append((line, col))
            else:
                assert len(obj) == 54 and obj == read(dest, len(obj), '.rodata')
                r['message'] = obj.decode()
            continue
        if r['kind'] == 9:
            if dest not in slots:
                assert imports[dest] == label and label in ('memcpy', 'memset')
                r['import'] = label
                continue
            dest = slots[dest]
        if label in funcs and dest in frames:
            summary = measure(*funcs[label], dest)
            assert children.setdefault(hex(dest), summary) == summary
        elif r['kind'] == 4:
            assert label == '_Unwind_Resume' and dest == 0x63f0a50, label
    assert lines == [(163 if row['start'] == ROOTS[120] else 203, 5)]


def build(copy, mode, imports):
    key = BUILDS[mode]
    root = Path('work/i16'+copy+'/release/deps')
    paths = sorted(root.glob(f'zforks_zf1-{key}.revm_precompile-*.rcgu.o.rcgu.o'))
    assert len(paths) == (16 if mode.endswith('default') else 15)
    with ExitStack() as stack:
        objects = [ELFFile(stack.enter_context(p.open('rb'))) for p in paths]
        funcs = {}
        for elf in objects:
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                    funcs[sym.name] = elf, sym
        rows, bodies, helpers = [], [], {}
        full = mode == next(iter(BUILDS))
        fields = table(objects, funcs)
        for i, a in ROOTS.items():
            name = '16bls12_381_g1_msm17h' if i == 120 else '16bls12_381_g2_msm17h'
            (elf, sym), = [pair for key, pair in funcs.items() if name in key]
            if full:
                assert fields[(i-24)//8]['symbol'] == sym.name
                code, row = inspect(elf, sym, a)
                assert row['relocation_qualified']
                edges(elf, row, funcs, imports, helpers)
            else:
                sec, code, _ = text(elf, sym)
                row = measure(elf, sym, a)
                cfi, lsda = unwind(elf, sec, len(code))
                row.update(object_cfi=cfi.hex(), lsda=lsda.hex())
            row.update(source_offset=sum(map(len, bodies)), vtable_slot=hex(VT+i))
            bodies.append(code)
            rows.append(row)
        return dict(records=rows, helpers=helpers, vtable=fields), bodies


def main():
    with open('artifacts/node/115/hl-node', 'rb') as fp:
        elf = ELFFile(fp)
        syms = elf.get_section_by_name('.dynsym')
        imports = {r['r_offset']: syms.get_symbol(r['r_info_sym']).name
                   for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                   if r['r_info_type'] == 6}
    print('Linux x86-64 node #115', SHA)
    controls, files, tables = {}, {}, {}
    for mode in BUILDS:
        result, bodies = build('a', mode, imports)
        assert (result, bodies) == build('b', mode, imports)
        print(mode, 'two builds identical', [(len(b), digest(b)) for b in bodies])
        gaps = [f['offset'] for f in result['vtable'] if not f['comparison'].get('relocation_qualified')]
        assert gaps == ([136, 144] if mode.endswith('default') else
                        [56, 104, 120, 136] if '1.9.2' in mode else [56])
        print('Unmatched vtable offsets', gaps)
        tables[mode] = [dict(offset=f['offset'], length=f['comparison']['source_length'],
                             sha256=f['comparison']['source_body_sha256'],
                             qualified=f['offset'] not in gaps) for f in result['vtable']]
        if mode == next(iter(BUILDS)):
            main_result, positive = result, bodies
            files['bodies.bin'] = b''.join(bodies)
            for r in result['records']:
                print(hex(r['start']), 'raw', r['raw_equal_bytes'], 'fixed', r['non_relocation_bytes'],
                      'fields', len(r['relocations']), 'LSDA', len(r['lsda'])//2)
            print('Changed first bit, shifted start and omitted first relocation rejected in both')
            assert set(result['helpers']) == {'0x5c38d60', '0x5c38f70', '0x5c37280', '0x5c1ef50',
                                              '0x5c1f4a0', '0x5c1f2e0', '0x5c1f3c0'}
            assert all(h['relocation_qualified'] for h in result['helpers'].values())
            print('Qualified helpers', [a for a, h in result['helpers'].items() if h.get('relocation_qualified')])
            print('Qualified table slots', [r['offset'] for r in result['vtable']
                                            if r.get('comparison', {}).get('relocation_qualified')])
        elif mode.endswith('default'):
            assert bodies[0] == positive[0] and len(bodies[1]) == 2247
            assert result['records'][0]['lsda'] != main_result['records'][0]['lsda']
            controls[mode] = result['records']
            files['default.bin'] = b''.join(bodies)
        elif '1.9.2' in mode:
            assert list(map(len, bodies)) == [2664, 2776]
            controls[mode] = result['records']
            files['newer.bin'] = b''.join(bodies)
        else:
            assert bodies == positive
            for r, good in zip(result['records'], main_result['records']):
                assert r['relocation_qualified'] and r['lsda'] == good['lsda']
                assert r['object_cfi'] == good['object_cfi']
            controls[mode] = result['records']
    doc = dict(target_sha256=SHA, controls=controls, table_controls=tables, **main_result)
    files['records.json'] = (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()
    assert sys.argv[1:] in ([], ['--write'])
    for name, data in files.items():
        if sys.argv[1:]:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data
        print(name, digest(data))


if __name__ == '__main__':
    main()
