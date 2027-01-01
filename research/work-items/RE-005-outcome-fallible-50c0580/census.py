"""RE-005 #3912. Outcome payloads serialized with fallible allocation."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-outcome-fallible-50c0580'
WINDOW_PREFIX = 'node115-aw-fallible-50c0580-'
N = runpy.run_path('research/work-items/RE-005-i3912-named-outcomes/census.py')
R = N['R']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

O = runpy.run_path('research/work-items/RE-005-outcome-owned-50c01d0/census.py')
SETTLE, TEMPLATE, PRICED, QUESTION = 0x50c0580, 0x50c1ef0, 0x50c9870, 0x50cb080
SIDES, HINT, VALUE, NAMED = 0x52f3ba0, 0x52f9560, 0x52f2810, 0x52f46c0
ARRAY, STR, UINT = 0x57ceba0, 0x57cf860, 0x57d00b0
GROW, RESERVE = 0x5963650, 0x5963a10
ARMS = {
    SETTLE: ('OutcomeSettlement', 734, b'outcome', [(0x53007a0, 0x53007f8)]),
    TEMPLATE: ('Template', 1063, b'role', [(0x50c91c0, 0x50c925d), (0x52fed10, 0x52fed68)]),
    PRICED: ('PricedTemplateInstance', 534, b'keywordToValue', [(0x50c88f0, 0x50c8dbb), (0x52ffb70, 0x52ffbc8)]),
    QUESTION: ('RegisterTokensAndQuestion', 724, b'quoteToken', [(0x52ff820, 0x52ff878)]),
}
ROLES = {STR: 'write_str', ARRAY: 'write_array_len', UINT: 'write_uint', GROW: 'finish_grow',
         RESERVE: 'do_reserve_and_handle', 0x52fe250: 'serialize_struct_variant',
         0x5324f50: 'SerializeTuple$GT$3end', 0x52b3650: 'collect_seq', 0x52a13a0: 'collect_seq',
         **{a: 'serialize_newtype_struct' for a in (VALUE, HINT, SIDES, NAMED)}}
FIELDS = {
    SETTLE: [ARRAY, 0x91b465, STR, UINT, 0x91bffc, STR, STR, 0x91c00a, STR, STR, 0x91c011, STR,
             ARRAY, STR, STR, 0x91b4c8, STR, 0x91b3d1, SIDES, GROW, RESERVE],
    TEMPLATE: [ARRAY, 0x91b2d9, STR, STR, 0x459e24, STR, 0x459478, STR, 0x91c0b1, 0x91b672,
               0x52fe250, 0x91b4c8, STR, 0x91b3d1, SIDES, 0x91c011, STR, ARRAY, STR, STR,
               0x91c08e, STR, 0x935e60, HINT, 0x91c0b1, 0x91b683, 0x52fe250, 0x91b4d1, STR, GROW, RESERVE],
    PRICED: [ARRAY, 0x91b2d9, STR, STR, 0x91c142, STR, 0x935e60, VALUE, 0x450850, STR, STR, GROW, RESERVE],
    QUESTION: [ARRAY, 0x91c16c, STR, UINT, 0x91c193, STR, ARRAY, STR, STR, 0x91c1ad, STR,
               ARRAY, STR, STR, 0x91c1c7, STR, 0x935e60, NAMED, GROW, RESERVE],
    SIDES: [ARRAY, STR, STR, 0x5324f50, 0x935e92, GROW, RESERVE],
    HINT: [0x9205d5, 0x52a13a0],
    VALUE: [0x9205d5, 0x52b3650],
}


def writers(fs):
    selected = {}
    for name, (_, _, refs) in fs.items():
        if 'pairs8fallible' in name:
            literals = {bytes.fromhex(v) for _, (kind, v) in refs if kind == 'bytes'}
            for a, (_, _, key, _) in ARMS.items():
                if key in literals:
                    assert a not in selected
                    selected[a] = name
    assert selected.keys() == ARMS.keys()
    return selected


def row(folder, im, fs, names, va):
    name = names[va]
    path, code, refs = fs[name]
    target = im.body(va)
    assert len(code) == len(target)
    masks = [m for m, _ in refs]
    with path.open('rb') as stream:
        assert masks == [m for m, _ in N['operands'](ELFFile(stream), name)]
    stats = compare(code, target, masks)
    assert stats['relocation_qualified']
    edges = []
    for (m, (kind, value)), dest in zip(refs, FIELDS[va], strict=True):
        off = m['offset']
        assert code[off:off+4] == bytes(4) and im.operand(va, off) == dest
        assert m == dict(offset=off, width=4, kind=4 if dest in ROLES else 2, addend=-4)
        edge = dict(offset=off, destination=dest)
        if dest in ROLES:
            assert code[off-1] == 0xe8 and kind == 'symbol' and ROLES[dest] in value
            assert names.setdefault(dest, value) == value
            _, helper, fields = fs[value]
            actual = im.body(dest)
            qualified = (len(helper) == len(actual) and
                         compare(helper, actual, [r for r, _ in fields])['relocation_qualified'])
            edge.update(symbol=value, local_size=len(helper), target_size=len(actual),
                        local_sha256=digest(helper), target_sha256=digest(actual), qualified=qualified)
        else:
            if kind == 'symbol':
                assert dest == 0x935e92
                literal = O['definition'](folder, value)
                assert literal == b'expected i8 and bytes'
            else:
                assert kind == 'bytes'
                literal = bytes.fromhex(value)
            assert literal and literal == im.at(dest, len(literal))
            edge['literal'] = literal.decode()
        edges.append(edge)
    return dict(start=va, end=im.ends[va], symbol=name, source_body_sha256=digest(code),
                target_body_sha256=digest(target), comparison=stats, relocations=masks, edges=edges)


def measure(folder, im, children=False):
    fs = N['extract'](folder)
    names = writers(fs)
    vas = list(ARMS)
    if children:
        vas = [SIDES, HINT, VALUE]
        for a in vas:
            names[a], = [n for n, (_, b, _) in fs.items()
                         if ROLES[a] in n and len(b) == len(im.body(a))]
    records, bodies = [], b''
    for a in vas:
        r = row(folder, im, fs, names, a)
        if not children:
            label, size, _, sites = ARMS[a]
            assert im.ends[a] == a + size
            for parent, site in sites:
                assert parent <= site < im.ends[parent] - 4
                assert im.at(site, 1) == b'\xe8' and im.operand(site, 1) == a
            r.update(label=label, callers=sites, source_offset=len(bodies))
        records.append(r)
        bodies += fs[names[a]][1]
    return records, bodies, fs


def controls(root, im):
    for mode, sizes in [('tree', [734, 1057, 534, 724]), ('vec', [625, 939, 431, 618]),
                        ('marker', [734, 1063, 534, 724])]:
        fs = N['extract'](root/mode)
        names = writers(fs)
        assert [len(fs[names[a]][1]) for a in ARMS] == sizes
        print(mode, sizes)
        for a in ARMS:
            _, code, refs = fs[names[a]]
            if len(code) == len(im.body(a)):
                stats = compare(code, im.body(a), [m for m, _ in refs])
                offsets = stats['non_relocation_difference_offsets']
                assert offsets == ([84] if mode == 'marker' and a == PRICED else [])
                if offsets:
                    print(hex(a), digest(code), 'fixed differences', offsets)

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
    im = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    root = args.root
    records, code, fs = measure(root/'first', im)
    assert not (root/'first').samefile(root/'repeat')
    again, other, _ = measure(root/'repeat', im)
    assert again == records and code == other
    children, _, aux = measure(root/'children', im, True)
    doc = dict(target_sha256=R.SHA, records=records, separate_build=children)
    for item in records + children:
        a, stats = item['start'], item['comparison']
        print(hex(a), hex(im.ends[a]), stats['raw_equal_bytes'], 'raw',
              stats['non_relocation_bytes'], 'fixed', len(item['relocations']), 'fields')
        for parent, site in item.get('callers', []):
            print(hex(parent), hex(site), im.at(site, 5).hex())
        path, body, _ = (fs if a in ARMS else aux)[item['symbol']]
        mutations(im, item, body)
        N['frame'].unwind(im, path, item['symbol'], a)
    for group in [records, children]:
        print('helper destination, local and target lengths, qualified')
        for dest, x, y, ok in sorted({(e['destination'], e['local_size'], e['target_size'], e['qualified'])
                                     for item in group for e in item['edges'] if 'symbol' in e}):
            print(hex(dest), x, y, ok)
    print('Two payload builds agree. All seven bodies reject +/-1 lengths and every single-byte mutation.')
    controls(root, im)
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
                            label=label+' fallible MessagePack payload in OutcomeDeployOperation',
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
