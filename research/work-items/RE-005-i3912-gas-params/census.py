"""RE-005 #3912. Verify both gas-auction Content paths and register the 818-byte writer."""
import argparse
import tempfile
import struct
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-i3912-gas-params'
WINDOW_PREFIX = 'node115-aw-gas-params-'
BASE = ROOT/'research/work-items'
sys.path.insert(0, str(BASE/'RE-005-i3912-settlement-iterator'))
sys.path.insert(0, str(ROOT/'tools'))
from byte_windows_io import replace_windows
import register_census_delta
from census import R, frame, operands
from byte_progress import require, compare, digest, load_registry

PARAM, SIBLING = 0x53a8470, 0x53a7cd0
PARENTS = {PARAM: 0x53afd90, SIBLING: 0x53afea0}
KEYS = {0x925050: 'GasAuctionChangeParams', 0x9247d0: 'd', 0x92466c: 's',
        0x92468f: 'i', 0x9247d1: 'm'}
SLOTS = {0x64df480: (0x6355830, '_rjem_malloc'), 0x64df4a0: (0x635de30, '_rjem_sdallocx'),
         0x64df498: (0x141e264, 'handle_error'), 0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
         0x64e5f98: (0x43bc0c0, 'grow_one')}
COUNT = 0x50a3140
HELPERS = {PARAM: [COUNT, 0x4fece90, COUNT, 0x4ff0d60],
           SIBLING: [COUNT, 0x4ff0110, COUNT, 0x4feffe0]}
FIELDS = {PARAM: [0x64df480, 0x925050, COUNT, 0x9247d0, 0x64e5f98, 0x92466c,
                  0x4fece90, 0x5b20290, 0x64df4a0, COUNT, 0x92468f, 0x64e5f98,
                  0x9247d1, 0x4ff0d60, 0x64df498, 0x50f0be0, 0x64df4c0, 0x50f0be0,
                  0x64df4c0, 0x53dd1b0, 0x64df4c0, 0x5b20290, 0x64df4a0, 0x63f0a50, 0x64df4c0]}


def extract(folder):
    return {n: (p, b, f) for p in sorted(folder.glob('*.o')) for n, b, f in R.read_object(p)[0]}


def stats(im, va, fn):
    _, code, refs = fn
    return compare(code, im.body(va), [m for m, _ in refs])


def companion(im, folder):
    # In this build d and i use Option directly. Follow the exact symbols
    # out of the two unequal-extent writers, without aligning those writers.
    fs = extract(folder)
    evidence = {}
    for size, va in [(779, PARAM), (987, SIBLING)]:
        refs, = [f for n, (_, b, f) in fs.items() if 'GasAuctionChangeParams' in n and len(b) == size]
        calls = [v for m, (k, v) in refs if k == 'symbol' and ('5field' in v or 'option..Option' in v)]
        for name, dest in zip(calls, HELPERS[va], strict=True):
            result = stats(im, dest, fs[name])
            require(result['relocation_qualified'], 'separate field')
            info = dict(symbol=R.short(name), body_sha256=digest(fs[name][1]), comparison=result)
            require(evidence.setdefault(dest, info) == info, 'nonzero sharing')
    return evidence


def parent(im, fs, name, va):
    caller, = [n for n, (_, _, refs) in fs.items() if 'GasAuctionChange$GT$9serialize' in n
               and any(m['offset'] == 74 and m['kind'] == 4 and ref == ('symbol', name)
                       for m, ref in refs)]
    start = PARENTS[va]
    require(stats(im, start, fs[caller])['relocation_qualified'] and
            im.at(start+73, 1) == b'\xe8' and im.operand(start, 74) == va, 'caller')
    labels = [bytes.fromhex(v) for m, (k, v) in fs[caller][2] if k == 'bytes']
    require(labels == [b'GasAuctionChange', b'D', b'GasAuctionChange', b'E'], 'variants')
    for m, ref in fs[caller][2]:
        if ref[0] == 'bytes':
            require(R.refers(im, start, m['offset'], ref), 'parent literal')
    return dict(symbol=R.short(caller), call=start+73, target=va)


def measure(im, rel, folder):
    fs = extract(folder/'3')
    separate = companion(im, folder/'2')
    names = {len(b): n for n, (_, b, _) in fs.items() if 'GasAuctionChangeParams' in n}
    require(set(names) == {818, 979}, 'parameter sizes')
    neg = fs[names[979]]
    diff = stats(im, SIBLING, neg)
    require(diff['non_relocation_difference_offsets'] == [*range(440, 454), 455], 'store order')
    negative = dict(parent=parent(im, fs, names[979], SIBLING), comparison=diff,
                    compiled=neg[1][440:456].hex(), captured=im.at(SIBLING+440, 16).hex(),
                    source_sha256=digest(neg[1]), target_sha256=digest(im.body(SIBLING)))
    name = names[818]
    path, code, refs = fs[name]
    masks = [m for m, _ in refs]
    with path.open('rb') as fh:
        require([m for m, _ in operands(ELFFile(fh), name)] == masks, 'STT_FUNC')
    result = stats(im, PARAM, fs[name])
    require(result['relocation_qualified'] and len(code) == im.ends[PARAM]-PARAM, 'complete FDE')
    edges, seen = [], {}
    for (m, (kind, value)), dest in zip(refs, FIELDS[PARAM], strict=True):
        off = m['offset']
        rk = 2 if dest in KEYS else 9 if dest in SLOTS else 4
        require(m == dict(offset=off, width=4, addend=-4, kind=rk) and code[off:off+4] == bytes(4)
                and im.operand(PARAM, off) == dest, 'operand')
        edge = dict(offset=off, destination=dest)
        edges.append(edge)
        if rk == 2:
            text = KEYS[dest].encode()
            require(kind == 'bytes' and bytes.fromhex(value) == text == im.at(dest, len(text)), 'label')
            edge['literal'] = text.decode()
            continue
        opcode = b'\xff\x15' if rk == 9 else b'\xe8'
        require(kind == 'symbol' and code[off-len(opcode):off] == opcode and
                seen.setdefault(dest, value) == value, 'shared destination')
        edge['symbol'] = R.short(value)
        if rk == 9:
            target, role = SLOTS[dest]
            require(rel[dest] == target and role in value, 'relative slot')
            edge['pointee'] = target
            if role != 'grow_one':
                continue
        elif dest == 0x63f0a50:
            require(value == '_Unwind_Resume', 'resume')
            continue
        else:
            target = dest
        helper = fs[value]
        size = len(helper[1])
        edge.update(compiled=size, captured=len(im.body(target)), body_sha256=digest(helper[1]),
                    target_sha256=digest(im.body(target)))
        equal = size == edge['captured'] and stats(im, target, helper)['relocation_qualified']
        edge['same_build_qualified'] = equal
        if target in HELPERS[PARAM]:
            require(('5count' if target == COUNT else '5field') in value and
                    target in separate and not equal, 'separate specialization')
        else:
            require(equal, 'growth or drop')
    row = dict(source_offset=0, start=PARAM, end=im.ends[PARAM], symbol=R.short(name), parent=parent(im, fs, name, PARAM),
               source_body_sha256=digest(code), target_body_sha256=digest(im.body(PARAM)),
               relocations=masks, comparison=result, edges=edges)
    return dict(target_sha256=R.SHA, records=[row], separate=separate, negative=negative), code, path, name


def mutate(im, row, code):
    a = row['start']
    fields = row['relocations']

    def accepted(b):
        return len(b) == len(code) and compare(code, b, fields)['relocation_qualified'] and all(
            a+f['offset']+4+struct.unpack_from('<i', b, f['offset'])[0] == dest
            for f, dest in zip(fields, FIELDS[a], strict=True))

    b = im.body(a)
    require(accepted(b) and not accepted(b[:-1]) and not accepted(b+b'\0'), 'extent control')
    for i in range(len(b)):
        changed = bytearray(b)
        changed[i] ^= 1
        require(not accepted(changed), 'mutation')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    first, second = args.builds
    require(first.resolve() != second.resolve() and __debug__, 'two builds and assertions')
    im = R.Image(R.NODE.read_bytes())
    sec, = [s for s in im.sections if s['name'] == '.rela.dyn']
    rel = {a: v for a, k, v in R.rows(im.at(sec['address'], sec['size'])) if k == 8}
    print('Linux x86-64 node #115', R.SHA)
    doc, code, obj, name = measure(im, rel, first)
    require(measure(im, rel, second)[:2] == (doc, code), 'repeat')
    row, = doc['records']
    mutate(im, row, code)
    print('Two builds. Rejected both extent changes and all 818 single-byte XOR-1 mutations.')
    print('0x53afdd9 -> 0x53a8470..0x53a87a2', row['comparison']['raw_equal_bytes'],
          'raw', row['comparison']['non_relocation_bytes'], 'fixed')
    for edge in row['edges']:
        print(edge['offset'], hex(edge['destination']), edge.get('literal') or R.short(edge['symbol']),
              *([edge['compiled'], edge['captured'], edge['same_build_qualified']] if 'compiled' in edge else []))
    for a, r in doc['separate'].items():
        print('separate', hex(a), r['comparison']['raw_equal_bytes'], 'raw',
              r['comparison']['non_relocation_bytes'], 'fixed')
    print('0x53afee9 -> 0x53a7cd0 unmatched', doc['negative']['comparison']['non_relocation_difference_offsets'])
    frame.unwind(im, obj, name, PARAM)
    for file, data in [('bodies.bin', code), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
        print(file, digest(data))
    if args.register:
        register(doc['records'])


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    row, = records
    require(row['start'] == PARAM and row['end'] == PARAM+818, 'scope')
    window = dict(id=WINDOW_PREFIX+'53a8470', component='action-wire', target='node115',
                  start=PARAM, end=row['end'], target_body_sha256=row['target_body_sha256'],
                  label='GasAuctionChangeParams Content writer reached from 0x53afd90',
                  boundary_basis='Whole FDE and STT_FUNC, equal CFI rows and raw LSDA',
                  source_kind='independent Rust reconstruction',
                  source=dict(path=source, encoding='binary', offset=0, body_sha256=row['source_body_sha256']),
                  evidence=proof, relocations=dict(path=proof, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={source: bodies_sha, proof: census_sha})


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
