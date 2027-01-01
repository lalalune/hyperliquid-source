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
REL = 'research/work-items/RE-005-grouping-outcomes-50d8800'
WINDOW_PREFIX = 'node115-aw-grouping-50d8800-'
N = runpy.run_path('research/work-items/RE-005-i3912-named-outcomes/census.py')
R = N['R']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

ARGS, SET, GROUP = 0x50ca770, 0x50c0c20, 0x50d8800
ARRAY, STR, UINT = 0x57ceba0, 0x57cf860, 0x57d00b0
GROW, RESERVE = 0x5963650, 0x5963a10
OWNED, TABLE = 0x50d8490, 0x91a370
ARMS = {
    ARGS: ('OutcomeArgs', 605, b'quoteToken', [(0x5300b00, 0x5300b58)]),
    SET: ('SettleQuestion2', 594, b'outcomeSettlements', [(0x5305450, 0x53054a8)]),
    GROUP: ('Grouping', 235, b'na', [(0x5934090, 0x5934159)]),
}
ALL = {**ARMS, OWNED: ('Grouping', 866, None, [(0x59343e0, 0x59344f5)])}
ROLES = {0x57cfd20: 'write_uint', STR: 'write_str', ARRAY: 'write_array_len', UINT: 'write_uint', GROW: 'finish_grow',
         RESERVE: 'do_reserve_and_handle', 0x53021f0: 'serialize_newtype_variant',
         0x52f3ba0: 'serialize_newtype_struct', 0x52fc050: 'serialize_newtype_struct'}
FIELDS = {
    OWNED: [0x91a360, 0x57cfd20] + [RESERVE]*9,
    ARGS: [ARRAY, 0x91c16c, STR, UINT, 0x91c011, STR, ARRAY, STR, STR, 0x91b4c8, STR,
           0x91b3d1, 0x52f3ba0, GROW, RESERVE],
    SET: [ARRAY, 0x459478, STR, UINT, 0x91c035, STR, 0x935e60, 0x52fc050,
          0x91c011, STR, ARRAY, STR, STR, GROW, RESERVE],
    GROUP: [TABLE, 0x91b3df, STR, 0x91b3eb, STR, 0x91c238, 0x91b3f7,
            0x53021f0, 0x91b3e1, STR],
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
            if dest in (TABLE, 0x91a360):
                assert kind == 'table' and value == {GROUP: [28, 177, 70, 112], OWNED: [30, 308, 103, 192]}[va]
                assert R.refers(im, va, off, (kind, value))
                for i, delta in enumerate(value):
                    assert dest + struct.unpack('<i', im.at(dest+4*i, 4))[0] == va + delta
                edge['relative_entries'] = value
            else:
                assert kind == 'bytes'
                literal = bytes.fromhex(value)
                assert literal and literal == im.at(dest, len(literal))
                edge['literal'] = literal.decode()
        edges.append(edge)
    return dict(start=va, end=im.ends[va], symbol=name, source_body_sha256=digest(code),
                target_body_sha256=digest(target), comparison=stats, relocations=masks, edges=edges)


def measure(folder, im):
    fs = N['extract'](folder)
    names = writers(fs)
    records, bodies = [], b''
    for a in ARMS:
        r = row(folder, im, fs, names, a)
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
    for mode, sizes in [('vec', [493, 494, 364]), ('copy', [605, 594, 228])]:
        fs = N['extract'](root/mode)
        names = writers(fs)
        assert [len(fs[names[a]][1]) for a in ARMS] == sizes
        print(mode, sizes)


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
    root = args.root/"build"
    records, code, fs = measure(root/'first', im)
    assert not (root/'first').samefile(root/'repeat')
    again, other, _ = measure(root/'repeat', im)
    assert again == records and code == other
    def owned(folder):
        funcs = N['extract'](folder)
        name, = [n for n, (_, _, refs) in funcs.items() if 'pairs8fallible' in n and
                 any(k == 'table' for _, (k, _) in refs)]
        result = row(folder, im, funcs, {OWNED: name}, OWNED)
        return result, funcs[name]
    result, (path, body, refs) = owned(root/'owned')
    check, (_, repeated, _) = owned(root/'again')
    assert result == check and repeated == body
    label, size, _, callers = ALL[OWNED]
    for parent, site in callers:
        assert parent <= site < im.ends[parent] - 4
        assert im.at(site, 1) == b'\xe8' and im.operand(site, 1) == OWNED
    result.update(label=label, callers=callers, source_offset=len(code))
    records.append(result)
    fs[result['symbol']] = path, body, refs
    code += body
    doc = dict(target_sha256=R.SHA, records=records)
    for item in records:
        a, stats = item['start'], item['comparison']
        print(hex(a), hex(im.ends[a]), stats['raw_equal_bytes'], 'raw',
              stats['non_relocation_bytes'], 'fixed', len(item['relocations']), 'fields')
        for parent, site in item.get('callers', []):
            print(hex(parent), hex(site), im.at(site, 5).hex())
        path, body, _ = fs[item['symbol']]
        mutations(im, item, body)
        N['frame'].unwind(im, path, item['symbol'], a)
    for group in [records]:
        print('helper destination, local and target lengths, qualified')
        for dest, x, y, ok in sorted({(e['destination'], e['local_size'], e['target_size'], e['qualified'])
                                     for item in group for e in item['edges'] if 'symbol' in e}):
            print(hex(dest), x, y, ok)
    print('Two payload builds agree. All four bodies reject +/-1 lengths and every single-byte mutation.')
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
    for i, (va, row) in enumerate(zip(ALL, records, strict=True)):
        label, length, _, _ = ALL[va]
        require(row['start'] == va and row['end'] == va+length, 'scope')
        windows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), component='action-wire', target='node115',
                            start=va, end=va+length, target_body_sha256=row['target_body_sha256'],
                            label=label+(' owned' if va == OWNED else ' fallible')+' MessagePack payload',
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
