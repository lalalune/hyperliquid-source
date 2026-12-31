"""RE-005 #3912. The two Trigger writers below the OrderTypeWire field."""
import argparse
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items')
N = runpy.run_path(str(BASE / 'RE-005-i3912-named-outcomes/census.py'))
R, frame = N['R'], N['frame']
from byte_progress import compare, digest, require
from vaults_registry_i3925 import load, upsert_windows

OWN, FALL, TAG = 0x518da80, 0x518e0e0, 0x5a23020
DEC, RES, MARK, STR, FREE, UNWIND = 0x41c57f0, 0x5963a10, 0x57d0b20, 0x57cf5d0, 0x64df4a0, 0x63f0a50
ROLES = {DEC: '7decimal', RES: 'do_reserve_and_handle', MARK: '5to_u8',
         STR: '9write_str', TAG: 'triggers..Tpsl', FREE: '_rjem_sdallocx', UNWIND: '_Unwind_Resume'}
TARGETS = [DEC, RES, MARK, STR, TAG, FREE] + [RES]*8 + [FREE, UNWIND]


MAP, ARRAY, TEXT, GROW = 0x57ce100, 0x57ceba0, 0x57cf860, 0x5963650
ROLES.update({MAP: 'write_map_len', ARRAY: 'write_array_len', TEXT: '9write_str', GROW: 'finish_grow'})
LITERALS = {0x459100: 'isMarket', 0x91f39c: 'triggerPx', 0x45a054: 'tpsl', 0x93a3ae: 'sl', 0x93a3ac: 'tp'}
FALL_FIELDS = [DEC, MAP, ARRAY, 0x459100, TEXT, MARK, 0x91f39c, TEXT, TEXT,
               0x45a054, TEXT, 0x93a3ae, TEXT, 0x93a3ac, TEXT, GROW, FREE, RES, FREE, UNWIND]


def parents(im):
    ref = BASE / 'RE-010-alt-action-serializers'
    doc = json.loads((ref/'comparison.json').read_bytes())
    assert doc['target_sha256'] == R.SHA
    blob = (ref/'bodies.bin').read_bytes()
    links = []
    for va, site, dest in [(0x520c170, 0x520c318, OWN), (0x520c810, 0x520c908, FALL)]:
        row, = [r for r in doc['records'] if r['start'] == va]
        off = row['source_offset']
        body = blob[off:off+row['end']-va]
        assert row['end'] == im.ends[va] and digest(body) == row['source_body_sha256']
        assert compare(body, im.body(va), row['relocations'])['relocation_qualified']
        field, = [m for m, (kind, name) in zip(row['relocations'], row['refers'], strict=True)
                  if kind == 'symbol' and '..Trigger$GT$9serialize' in name]
        assert field == dict(offset=site-va+1, width=4, kind=4, addend=-4)
        assert im.at(site, 1) == bytes([0xe9]) and im.operand(site, 1) == dest
        links.append(dict(parent=va, site=site, bytes=im.at(site, 5).hex(), destination=dest))
    return links


def writers(root):
    fs = {n: (p, b, refs) for p in sorted(root.glob('triggers.*.rcgu.o'))
          for n, b, refs in R.read_object(p)[0]}
    names = [n for n in fs if '..Trigger$GT$9serialize' in n]
    # Only the borrowed fallible serializer calls write_map_len out of line.
    assert len(names) == 2
    borrowed, = [n for n in names if any('write_map_len' in (s or '') for _, (_, s) in fs[n][2])]
    owned, = [n for n in names if n != borrowed]
    return fs, owned, borrowed


def inspect(im, fs, name, addr, expected, dynamic):
    obj, code, refs = fs[name]
    with obj.open('rb') as f:
        masks = [m for m, _ in N['operands'](ELFFile(f), name)]
    assert masks == [m for m, _ in refs]
    target = im.body(addr)
    assert len(code) == len(target)
    stats = compare(code, target, masks)
    assert stats['relocation_qualified']
    edges, symbols = [], {}
    for (m, (kind, sym)), dest in zip(refs, expected, strict=True):
        off = m['offset']
        if dest in LITERALS:
            literal = LITERALS[dest]
            assert m == dict(offset=off, width=4, kind=2, addend=-4)
            assert code[off-3:off+4] == bytes.fromhex('488d35') + bytes(4)
            assert kind == 'bytes' and im.operand(addr, off) == dest
            assert bytes.fromhex(sym) == literal.encode() == im.at(dest, len(literal))
            edges.append(dict(offset=off, destination=dest, literal=literal))
            continue
        assert m == dict(offset=off, width=4, kind=9 if dest == FREE else 4, addend=-4)
        assert kind == 'symbol' and ROLES[dest] in sym and symbols.setdefault(dest, sym) == sym
        assert im.operand(addr, off) == dest and code[off:off+4] == bytes(4)
        edge = dict(offset=off, destination=dest, symbol=R.short(sym))
        edges.append(edge)
        if dest == FREE:
            assert code[off-2:off] == b'\xff\x15' and dynamic[dest] == 0x635de30
            edge['pointee'] = dynamic[dest]
            continue
        assert code[off-1] == 0xe8
        if dest == UNWIND:
            continue
        _, local, fields = fs[sym]
        other = im.body(dest)
        ok = len(local) == len(other) and compare(local, other, [r for r, _ in fields])['relocation_qualified']
        edge.update(local_size=len(local), target_size=len(other), local_sha256=digest(local),
                    target_sha256=digest(other), qualified=ok)
        if dest in (TAG, RES, MARK, GROW):
            assert ok
    return dict(start=addr, end=im.ends[addr], symbol=R.short(name), source_body_sha256=digest(code),
                target_body_sha256=digest(target), comparison=stats, relocations=masks, edges=edges), symbols


def linked_helpers(im):
    packet = BASE/'RE-002-node115-rmp-encode-link'
    doc = json.loads((packet/'linked-comparison.json').read_bytes())
    assert doc['target_sha256'] == R.SHA
    blob = (packet/'linked-code.bin').read_bytes()
    result = []
    for dest in (MAP, ARRAY, TEXT, STR):
        row, = [r for r in doc['records'] if r['id'].endswith(f'-{dest:x}')]
        off = row['offset']
        code = blob[off:off+row['length']]
        assert ROLES[dest] in row['symbol'] and digest(code) == row['sha256'] and code == im.body(dest)
        for field in row['fields']:
            assert im.operand(dest, field['offset']) == field['destination']
        result.append(dict(start=dest, id=row['id'], linked_sha256=digest(code),
                           length=len(code), fields=len(row['fields'])))
    return result


def measure(root, im, rel):
    before, x, y = writers(root/'control')
    fs, own, fall = writers(root/'outlined')
    sizes = [len(before[x][1]), len(before[y][1]), len(fs[own][1]), len(fs[fall][1])]
    assert sizes == [976, 656, 889, 671] and len(im.body(FALL)) == 644
    row, symbols = inspect(im, fs, own, OWN, TARGETS, rel)
    tag, calls = inspect(im, fs, symbols[TAG], TAG, [RES]*4, rel)
    assert calls[RES] == symbols[RES]
    frame.unwind(im, fs[own][0], own, OWN)
    close, _, near = writers(root/'propagated')
    final, _, matched = writers(root/'explicit')
    borrowed, _ = inspect(im, final, matched, FALL, FALL_FIELDS, rel)
    path, data, _ = final[matched]
    frame.unwind(im, path, matched, FALL)
    _, previous, fields = close[near]
    assert len(previous) == len(data) and [m for m, _ in fields] == borrowed['relocations']
    assert [i for i, (x, y) in enumerate(zip(previous, data)) if x != y] == [282, 283]
    assert previous[278:285].hex() == '41807e0b00741e' and data[278:285].hex() == '41807e0b01751e'
    negative = dict(sha256=digest(previous), comparison=compare(previous, im.body(FALL), borrowed['relocations']))
    assert negative['comparison']['non_relocation_difference_offsets'] == [282, 283]
    row['source_offset'] = 0
    borrowed['source_offset'] = len(fs[own][1])
    return dict(target_sha256=R.SHA, parents=parents(im), control_sizes=sizes[:2], outlined_sizes=sizes[2:],
                propagated=negative, records=[row, borrowed], separate_tpsl=tag,
                linked_helpers=linked_helpers(im)), fs[own][1]+data


def mutations(row, code, target):
    def accept(data):
        return (len(data) == len(code) and compare(code, data, row['relocations'])['relocation_qualified']
                and all(row['start'] + e['offset'] + 4 + struct.unpack_from('<i', data, e['offset'])[0]
                        == e['destination'] for e in row['edges']))
    assert accept(target) and not accept(target[:-1]) and not accept(target+b'\0')
    for i in range(len(target)):
        altered = bytearray(target)
        altered[i] ^= 1
        assert not accept(altered)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('builds', type=Path, nargs=2)
    ap.add_argument('--record', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    require(__debug__ and not args.builds[0].samefile(args.builds[1]), 'need two builds with assertions')
    im, rel = R.Image(R.NODE.read_bytes()), N['dynamic']()
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    doc, code = measure(args.builds[0], im, rel)
    assert (doc, code) == measure(args.builds[1], im, rel)
    print('Two builds agree. Control and outlined sizes (owned, borrowed)', doc['control_sizes'], doc['outlined_sizes'])
    for r in doc['parents']:
        print(hex(r['site']), r['bytes'], hex(r['destination']), len(im.body(r['destination'])))
    print('Propagated control', doc['propagated']['sha256'], 'fixed differences [282, 283]')
    for record in [*doc['records'], doc['separate_tpsl']]:
        c = record['comparison']
        print(hex(record['start']), hex(record['end']), c['raw_equal_bytes'], 'raw',
              c['non_relocation_bytes'], 'fixed', len(record['edges']), 'fields')
        for e in record['edges']:
            print(e['offset'], hex(e['destination']), (ROLES | LITERALS)[e['destination']], e.get('local_size', ''),
                  e.get('target_size', ''), e.get('qualified', 'checked'))
    for helper in doc['linked_helpers']:
        print('Separate linked comparison', helper['id'], helper['length'], 'equal', helper['fields'], 'fields')
    for row in doc['records']:
        offset = row['source_offset']
        target = im.body(row['start'])
        mutations(row, code[offset:offset+len(target)], target)
    print('Rejected both extent changes and all', len(code), 'single-byte XOR-1 changes.')
    body, proof = HERE/'bodies.bin', HERE/'census.json'
    pins = {}
    for path, data in [(body, code), (proof, (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.record:
            path.write_bytes(data)
        assert path.read_bytes() == data
        print(path.name, digest(data))
        pins[str(path.relative_to(Path.cwd()))] = digest(data)
    if args.record:
        return
    evidence = str(proof.relative_to(Path.cwd()))
    reg = load()
    windows = []
    for i, row in enumerate(doc['records']):
        a, b = row['start'], row['end']
        mode = ('owned', 'fallible')[i]
        w = dict(id=f'node115-aw-trigger-{mode}-{a:x}', component='action-wire', target='node115',
                 start=a, end=b, label=f'Trigger::serialize for {mode} MessagePack OrderTypeWire',
                 target_body_sha256=row['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO, rmp-serde 1.3.0 and rmp 0.8.14',
                 boundary_basis='Complete FDE and STT_FUNC, CFI and LSDA check', evidence=evidence,
                 source=dict(path=str(body.relative_to(Path.cwd())), encoding='binary',
                             offset=row['source_offset'], body_sha256=row['source_body_sha256']),
                 relocations=dict(path=evidence, pointer=['records', i, 'relocations']))
        hits = [r for r in reg['windows'] if r['target'] == 'node115' and r['start'] < b and r['end'] > a]
        assert hits == [w] or (args.register and not hits)
        windows.append(w)
    if args.register:
        upsert_windows(windows, shard='research/byte-windows/fp-action-wire.json', evidence=pins)
    else:
        assert pins.items() <= reg['evidence_sha256'].items()


if __name__ == '__main__':
    main()
