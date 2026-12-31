"""RE-005 #3912. Three owned MessagePack OutcomeDeployOperation payloads."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-outcome-owned-50c01d0'
WINDOW_PREFIX = 'node115-aw-owned-50c01d0-'
N = runpy.run_path('research/work-items/RE-005-i3912-named-outcomes/census.py')
R = N['R']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

ARGS, QUESTION, SETTLE = 0x50ca9d0, 0x50cad30, 0x50c01d0
SIDE, END, NAMED = 0x52f13c0, 0x5325140, 0x52f9a30
UINT, STRING, ARRAY, RESERVE = 0x57cfd20, 0x57cf5d0, 0x57cee80, 0x5963a10
PARENT, TABLE = 0x50c7b10, 0x91a1fc
ARMS = {
    ARGS: ('OutcomeArgs', 714, 0x50c7b53, 0x50c7b9a),
    QUESTION: ('RegisterTokensAndQuestion', 842, 0x50c7ef1, 0x50c7f61),
    SETTLE: ('OutcomeSettlement', 934, 0x50c7d83, 0x50c7df9),
}
FIELDS = {
    ARGS: [UINT, 0x91c011, STRING, STRING, 0x91b4c8, STRING, 0x91b3d1, SIDE] + [RESERVE]*6,
    QUESTION: N['FIELDS'][QUESTION],
    SETTLE: [UINT, STRING, STRING, 0x91c011, STRING, ARRAY, STRING, STRING,
             0x91b4c8, STRING, 0x91b3d1, SIDE] + [RESERVE]*7,
    SIDE: [ARRAY, STRING, STRING, END, 0x935e92, RESERVE],
}
STRINGS = {0x91c011: 'nameAndDescription', 0x91b4c8: 'sideNames',
           0x91b3d1: 'SideMap', 0x935e92: 'expected i8 and bytes'}


def dispatch(im):
    assert im.ends[PARENT] == 0x50c88e9 and im.operand(PARENT, 0x36) == TABLE
    assert im.at(0x91b4f8, 59) == b'registerTokensAndStandaloneOutcomeregisterTokensAndQuestion'
    for i, (va, (label, length, entry, site)) in enumerate(ARMS.items()):
        assert im.ends[va] == va+length
        assert TABLE + struct.unpack('<i', im.at(TABLE+4*i, 4))[0] == entry
        assert PARENT < entry < site < im.ends[PARENT]
        assert im.at(site, 1) == b'\xe8' and im.operand(site, 1) == va
        print(i, label, hex(entry), hex(site), im.at(site, 5).hex(), hex(va), hex(im.ends[va]))


def writers(fs):
    found = {}
    for n, (_, _, refs) in fs.items():
        if 'pairs5write' not in n:
            continue
        data = {bytes.fromhex(v) for _, (k, v) in refs if k == 'bytes'}
        if b'namedOutcomes' in data:
            va = QUESTION
        elif b'SideMap' in data:
            va = SETTLE if any('write_array_len' in v for _, (_, v) in refs) else ARGS
        else:
            continue
        assert va not in found
        found[va] = n
    assert found.keys() == ARMS.keys()
    return found


def definition(folder, name):
    values = []
    for obj in folder.glob('pairs.*.o'):
        with obj.open('rb') as stream:
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name('.symtab').get_symbol_by_name(name) or []:
                if isinstance(sym['st_shndx'], int):
                    data = elf.get_section(sym['st_shndx']).data()
                    a = sym['st_value']
                    values.append(data[a:a+sym['st_size']])
    value, = values
    return value


def check(folder, im, dynamic):
    # Revalidate the sibling's graph all the way through the namedOutcomes writer.
    previous, _, fs = N['measure'](folder, im, dynamic)
    names = writers(fs)
    rows = {r['start']: r for r in previous['supporting']+previous['records']}
    for va, row in rows.items():
        assert names.setdefault(va, row['symbol']) == row['symbol']
    for va in (ARGS, SETTLE, SIDE):
        name = names[va]
        path, code, refs = fs[name]
        with path.open('rb') as stream:
            raw = N['operands'](ELFFile(stream), name)
        masks = [m for m, _ in refs]
        assert masks == [m for m, _ in raw]
        stats = compare(code, im.body(va), masks)
        assert stats['relocation_qualified']
        edges = []
        for (m, (kind, v)), dest in zip(refs, FIELDS[va], strict=True):
            off = m['offset']
            assert code[off:off+4] == bytes(4) and im.operand(va, off) == dest
            assert m == dict(offset=off, width=4, kind=2 if dest in STRINGS else 4, addend=-4)
            edge = dict(offset=off, destination=dest)
            if dest in STRINGS:
                data = STRINGS[dest].encode()
                if kind == 'symbol':
                    assert dest == 0x935e92 and definition(folder, v) == data
                else:
                    assert kind == 'bytes' and bytes.fromhex(v) == data
                assert im.at(dest, len(data)) == data
                edge['literal'] = STRINGS[dest]
            else:
                assert code[off-1] == 0xe8 and kind == 'symbol' and names.setdefault(dest, v) == v
                edge['symbol'] = v
            edges.append(edge)
        rows[va] = dict(start=va, end=im.ends[va], symbol=name, source_body_sha256=digest(code),
                        target_body_sha256=digest(im.body(va)), comparison=stats, relocations=masks, edges=edges)
    assert 'serialize_newtype_struct' in names[SIDE] and 'SerializeTuple$GT$3end' in names[END]
    _, end_body, end_refs = fs[names[END]]
    end_masks = [m for m, _ in end_refs]
    end_stats = compare(end_body, im.body(END), end_masks)
    assert end_stats['relocation_qualified']
    rows[END] = dict(start=END, end=im.ends[END], symbol=names[END], comparison=end_stats,
                     relocations=end_masks, source_body_sha256=digest(end_body),
                     target_body_sha256=digest(im.body(END)))
    code = b''
    records = []
    for va, (label, _, entry, site) in ARMS.items():
        row = rows.pop(va)
        row.update(label=label, entry=entry, caller=site, source_offset=len(code))
        code += fs[names[va]][1]
        records.append(row)
    return dict(target_sha256=R.SHA, records=records, supporting=list(rows.values())), code, fs


def controls(root, im):
    for mode, lengths in [('scalar', [726, 854, 934]), ('strings', [714, 842, 987]), ('sides', [714, 842, 934])]:
        fs = N['extract'](root/mode)
        names = writers(fs)
        assert [len(fs[names[a]][1]) for a in ARMS] == lengths
        print(mode, lengths)
        if mode == 'sides':
            symbols = set()
            for a in ARMS:
                _, code, refs = fs[names[a]]
                assert compare(code, im.body(a), [m for m, _ in refs])['relocation_qualified']
                if a != QUESTION:
                    symbols.update(v for m, (_, v) in refs if im.operand(a, m['offset']) == SIDE)
            n, = symbols
            _, code, refs = fs[n]
            assert len(code) == len(im.body(SIDE)) == 330
            offsets = compare(code, im.body(SIDE), [m for m, _ in refs])['non_relocation_difference_offsets']
            assert min(offsets) == 256
            print('tuple control', digest(code), 'fixed differences', offsets)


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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(__debug__, 'assertions required')
    im, dynamic = R.Image(R.NODE.read_bytes()), N['dynamic']()
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    dispatch(im)
    doc, code, fs = check(args.root/'first', im, dynamic)
    assert not (args.root/'first').samefile(args.root/'repeat')
    again, other, _ = check(args.root/'repeat', im, dynamic)
    assert again == doc and code == other
    for row in doc['records'] + doc['supporting']:
        va, stats = row['start'], row['comparison']
        print(hex(va), row['end']-va, stats['raw_equal_bytes'], 'raw',
              stats['non_relocation_bytes'], 'fixed', len(row['relocations']), 'fields')
        if va in FIELDS:
            path, body, _ = fs[row['symbol']]
            mutations(im, row, body)
            N['frame'].unwind(im, path, row['symbol'], va)
    print('Repeat equal. Three payloads and SideMap reject +/-1 lengths and every single-byte mutation.')
    controls(args.root, im)
    for file, data in [('bodies.bin', code), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/file).write_bytes(data)
        assert (HERE/file).read_bytes() == data
        print(file, digest(data))
    if args.register:
        register(doc['records'])


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    windows = []
    for i, (va, row) in enumerate(zip(ARMS, records, strict=True)):
        label, length, _, _ = ARMS[va]
        require(row['start'] == va and row['end'] == va+length, 'scope')
        windows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), component='action-wire', target='node115',
                            start=va, end=va+length, target_body_sha256=row['target_body_sha256'],
                            label=label+' owned MessagePack payload in OutcomeDeployOperation',
                            boundary_basis='Whole FDE and STT_FUNC, equal CFI rows, no LSDA',
                            source_kind='Independent Rust model with serde derive',
                            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                                        body_sha256=row['source_body_sha256']),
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
