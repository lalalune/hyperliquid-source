"""RE-005 #3912. Pretty JSON pairs for liquidator_to_assets."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-liquidator-pairs-5048ea0'
WINDOW_PREFIX = 'node115-aw-liquidator-pairs-5048ea0'
J = runpy.run_path('research/work-items/RE-005-json-fields-506f7b0/census.py')
R, N = J['R'], J['N']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta


VA, END = 0x5048ea0, 0x50495ee
COPY, SUB, ADD = 0x64df508, 0x64df848, 0x64df520
TREE, RAW, SET, RESERVE = 0x5133d90, 0x4e1c140, 0x5035b50, 0x5963a10
SLOTS = {COPY: 'memcpy', SUB: 0x1681e40, ADD: 0x1681da0}
ROLES = {COPY: 'memcpy', SUB: 'panic_const_sub_overflow', ADD: 'panic_const_add_overflow',
         TREE: 'Iterator$GT$4next', RAW: 'alt_action_harness3raw', SET: 'collect_seq',
         RESERVE: 'do_reserve_and_handle'}
FIELDS = {VA: [COPY, TREE, RESERVE, RESERVE, RAW, RESERVE, SET] + [RESERVE]*13 +
              [0x64a1e88, SUB, 0x64a1e58, ADD]}


def driver(root):
    fs = J['extract'](root)
    fn, = [n for n in fs if 'alt_action_harness5pairs17h' in n]
    _, body, refs = fs[fn]
    (m, (k, name)), = refs
    assert body == bytes.fromhex('e900000000') and m == dict(offset=1, width=4, kind=4, addend=-4)
    assert k == 'symbol' and 'Serializer11collect_seq' in name
    return fs, name


def caller(im, va):
    assert va == VA and im.ends[VA] == END
    p, entry = 0x51a70a0, 0x5074800
    assert im.ends[p] == 0x51a71bf and im.ends[entry] == 0x50749c8
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for parent, site, dest in [(p, 0x51a7186, entry), (entry, 0x5074953, VA)]:
        ops = list(md.disasm_lite(im.body(parent), parent))
        assert ops[-1][0]+ops[-1][1] == im.ends[parent]
        assert (site, 5, 'call', hex(dest)) in ops and im.operand(site, 1) == dest
    assert im.operand(0x51a7172, 3) == 0x91e6af and im.at(0x91e6af, 20) == b'liquidator_to_assets'
    assert im.at(0x51a717e, 5) == bytes.fromhex('ba14000000')
    assert im.at(0x507494b, 8) == bytes.fromhex('488d7424084889df')
    ops = list(md.disasm_lite(im.body(VA), VA))
    assert [a-VA for a, _, op, arg in ops if op == 'call' and arg == 'rbx'] == [0x22d, 0x2dd, 0x3bd, 0x46d, 0x648]
    assert (VA+0x318, 5, 'mov', 'esi, 0x2a') in ops and (VA+0x31d, 5, 'mov', 'ecx, 0x14') in ops
    return dict(parent=p, entry=entry, key='liquidator_to_assets', key_va=0x91e6af,
                key_call=im.at(0x51a7172, 25).hex(), pairs_call=im.at(0x507494b, 13).hex())


def location(obj, sym, im, rel, dest):
    sec = obj.get_section(sym['st_shndx'])
    ref, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
    assert sym['st_value'] == 0 and (ref['r_offset'], ref['r_info_type'], ref['r_addend']) == (0, 1, 0)
    path = obj.get_section_by_name('.symtab').get_symbol(ref['r_info_sym'])
    n, y, x = struct.unpack('<QII', sec.data()[8:])
    data = obj.get_section(path['st_shndx']).data()[path['st_value']:][:n]
    length, line, col = struct.unpack('<QII', im.at(dest+8, 16))
    assert data.endswith(b'/src/ser.rs') and im.at(rel[dest], length).endswith(b'/serde_json/src/ser.rs')
    assert (y, x) == (line, col) == (1989 if dest == 0x64a1e88 else 1979, 9)
    return dict(file='ser.rs', line=line, column=col)


def measure(im, rel, fs, va, name, obj):
    _, code, refs = fs[name]
    fields = N['operands'](obj, name)
    masks = [m for m, _ in refs]
    assert masks == [m for m, _ in fields]
    stats = compare(code, im.body(va), masks)
    assert stats['relocation_qualified']
    edges = []
    for (m, (k, v)), (_, sym), dest in zip(refs, fields, FIELDS[va], strict=True):
        off = m['offset']
        kind = 9 if dest in SLOTS else 4 if dest in ROLES else 2
        assert m == dict(offset=off, kind=kind, width=4, addend=-4)
        assert code[off:off+4] == bytes(4) and im.operand(va, off) == dest
        edge = dict(offset=off, destination=dest)
        edges.append(edge)
        if kind == 2:
            assert k == 'data'
            edge['location'] = location(obj, sym, im, rel, dest)
            continue
        assert k == 'symbol' and ROLES[dest] in v
        edge['symbol'] = R.short(v)
        if kind == 9:
            assert rel[dest] == SLOTS[dest]
            if dest == COPY:
                assert code[off-3:off] == bytes.fromhex('488b1d')
            else:
                assert code[off-2:off] == bytes.fromhex('ff15')
            edge['pointee'] = dest = rel[dest]
            if dest == 'memcpy':
                continue
        else:
            assert code[off-1] == 0xe8
        _, child, child_refs = fs[v]
        target = im.body(dest)
        ok = len(child) == len(target) and compare(child, target, [r for r, _ in child_refs])['relocation_qualified']
        edge.update(local_sha256=digest(child), local_size=len(child), target_size=len(target), qualified=ok)

        if dest in (RAW, SET):
            assert (len(child), len(target)) == ((84, 260) if dest == RAW else (1344, 1378))
        else:
            assert ok
    return dict(start=va, end=im.ends[va], symbol=R.short(name), source_body_sha256=digest(code),
                target_body_sha256=digest(im.body(va)), comparison=stats, relocations=masks, edges=edges,
                caller=caller(im, va), source_offset=0)


def mutations(im, row, code):
    va = row['start']
    target = im.body(va)

    def accepted(b):
        return (len(b) == len(code) and compare(code, b, row['relocations'])['relocation_qualified']
                and all(va+off+4+struct.unpack_from('<i', b, off)[0] == dest
                        for off, dest in zip([m['offset'] for m in row['relocations']], FIELDS[va], strict=True)))

    assert accepted(target) and not accepted(target[:-1]) and not accepted(target+b'\0')
    for i in range(len(target)):
        b = bytearray(target)
        b[i] ^= 1
        assert not accepted(b)


def witnesses(im):

    windows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
    for dest in (RAW, SET, TREE, RESERVE, 0x51a70a0, 0x5074800):
        w = windows[dest]
        code = J['witness_body'](im, windows, dest, {SET: 0x45f8db0})
        print('independent witness', w['id'], len(code), digest(code))



def collect(root, im, rel, frames):
    fs, name = driver(root)
    path, code, _ = fs[name]
    with path.open('rb') as stream:
        row = measure(im, rel, fs, VA, name, ELFFile(stream))
    if frames:
        print(row['caller'])
        c = row['comparison']
        print(hex(VA), hex(END), len(code), 'bytes', c['raw_equal_bytes'], 'raw',
              c['non_relocation_bytes'], 'fixed', len(row['edges']), 'fields')
        for edge in row['edges']:
            if 'local_size' in edge and edge['destination'] != RESERVE:
                print(hex(edge['destination']), edge['symbol'], edge['local_size'], edge['target_size'],
                      'qualified', edge['qualified'])
        print('reserve sites', sum(e['destination'] == RESERVE for e in row['edges']))
        mutations(im, row, code)
        J['BASE']['unwind'](im, path, name, VA)
        witnesses(im)
    return row, code


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=3, help='first repeat control')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(__debug__, 'assertions required')
    assert len({p.resolve() for p in args.builds}) == 3
    first, repeat, control = args.builds
    im, rel = R.Image(R.NODE.read_bytes()), N['dynamic']()
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    row, data = collect(first, im, rel, True)
    assert (row, data) == collect(repeat, im, rel, False)
    print('Two builds agree. Per-byte flips in text and both length mutations rejected.')
    fs, name = driver(control)
    _, alt, refs = fs[name]

    assert len(alt) == 3372 and not any('collect_seq' in str(v) for _, (_, v) in refs)
    print('Inlined set control', len(alt), digest(alt))
    doc = dict(target_sha256=R.SHA, records=[row])
    for filename, content in [('bodies.bin', data), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/filename).write_bytes(content)
        assert (HERE/filename).read_bytes() == content
        print(filename, digest(content))
    if args.register:
        register(doc['records'])


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    require([(r['start'], r['end']) for r in records] == [(VA, END)], 'scope')
    windows = []
    for i, row in enumerate(records):
        va = row['start']
        label = 'liquidator_to_assets pretty JSON pair sequence'
        windows.append(dict(id=WINDOW_PREFIX+f'-{va:x}', target='node115', component='action-wire',
                            dependency='vendored-crates', label=label, start=va, end=row['end'],
                            target_body_sha256=row['target_body_sha256'],
                            boundary_basis='Whole FDE, payload call sites with key and complete STT_FUNC',
                            source_kind='serde 1.0.229, serde_json 1.0.154 with borrowed vector writer, independent Rust probe',
                            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                                        length=row['end']-va, body_sha256=row['source_body_sha256']),
                            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


def register(rows):
    # Run the repository registrar once, then route its output to the owning shard.
    require(HERE == ROOT/REL, 'packet path')
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in rows:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        index = scratch/'research/byte-windows.json'
        index.write_text(json.dumps(dict(windows=[], evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(index.read_bytes())
    for component, shard in [('action-wire', 'fp-action-wire')]:
        path = ROOT/'research/byte-windows'/(shard+'.json')
        doc = json.loads(path.read_bytes())
        doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
        doc['windows'].extend(w for w in result['windows'] if w['component'] == component)
        path.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
