"""RE-005 #3912. Owned CValidatorProfile and signer field, static only."""
import argparse
import tempfile
import struct
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-i3912-registration-profile'
WINDOW_PREFIX = 'node115-aw-registration-profile-'
BASE = ROOT/'research/work-items'
sys.path.insert(0, str(BASE/'RE-005-i3912-settlement-iterator'))
sys.path.insert(0, str(ROOT/'tools'))
from byte_windows_io import replace_windows
import register_census_delta
from census import R, frame, operands
from byte_progress import require, compare, digest, load_registry

PROFILE, FIELD = 0x51a9130, 0x520b770
SIZES = {PROFILE: 940, FIELD: 197}
TEXT, RESERVE = 0x57cf5d0, 0x5963a10
FIELDS = {PROFILE: [0x5a2fe40, TEXT, TEXT, 0x91f912, TEXT, 0x52f0010, 0x91f926,
                    TEXT, 0x57cfd20, FIELD] + [RESERVE]*7,
          FIELD: [0x935ee7, 0x52f15d0, RESERVE, RESERVE]}
KEYS = {0x91f912: b'delegations_disabled', 0x91f926: b'commission_bps', 0x935ee7: b'Address'}
ROLES = {0x5a2fe40: 'validator..NodeIp', TEXT: 'write_str', 0x52f0010: 'serialize_bool',
         0x57cfd20: 'write_uint', FIELD: 'SerializeStruct$GT$15serialize_field',
         RESERVE: 'do_reserve_and_handle', 0x52f15d0: 'serialize_newtype_struct'}


def witness(im, a):
    if a == RESERVE:
        folder = BASE/'RE-002-node115-sort-reverse-link'
        doc = json.loads((folder/'linked-comparison.json').read_bytes())
        row, = [r for r in doc['records'] if r['id'] == 'node115-coll-w12-5963a10']
        code = (folder/'linked-code.bin').read_bytes()[row['offset']:][:row['length']]
        require(doc['target_sha256'] == R.SHA and ROLES[a] in row['source_symbol']
                and code == im.body(a) and digest(code) == row['sha256'], 'reserve')
        return row['id']
    parent = a == 0x5384ee0
    folder = BASE/('RE-010-i3912-direct-action-serializers' if parent else 'RE-010-alt-action-serializers')
    doc = json.loads((folder/('records.json' if parent else 'comparison.json')).read_bytes())
    row, = [r for r in doc['records'] if r['start'] == a]
    src = doc['sources'][row['source']] if parent else row
    name = 'CValidatorAction$GT$9serialize' if parent else ROLES[a]
    b = (folder/'bodies.bin').read_bytes()[row['source_offset']:][:row['end']-a]
    require(doc['target_sha256'] == R.SHA and name in row['symbol'] and im.ends[a] == row['end']
            and digest(b) == row['source_body_sha256'] and
            compare(b, im.body(a), src['relocations'])['relocation_qualified'], 'separate witness')
    if parent:
        site = 0x53851a2
        sym, = [ref[1] for m, ref in zip(src['relocations'], src['refers'], strict=True)
                if m['offset']+a == site+1 and m['kind'] == 4 and ref[0] == 'symbol']
        require('CValidatorProfile$GT$9serialize' in sym and im.at(site, 1) == b'\xe8'
                and im.operand(site, 1) == PROFILE, 'profile call')
        print(hex(a), hex(row['end']), 'CValidatorAction', hex(site), im.at(site, 5).hex(), '->', hex(PROFILE))
    return folder.name+'/'+row['symbol']


def extract(d):
    return {n: (p, b, f) for p in sorted(d.glob('vprofile.*.o')) for n, b, f in R.read_object(p)[0]}


def select(fs):
    main, = [n for n, (_, b, _) in fs.items() if 'CValidatorProfile$GT$9serialize' in n and len(b) > 100]
    field, = [v for m, (k, v) in fs[main][2] if k == 'symbol' and ROLES[FIELD] in v]
    return {PROFILE: main, FIELD: field}


def measure(im, fs, *, address=False, boolean=False):
    rows, bodies = [], bytearray()
    names = select(fs)
    symbols = {}
    for a, name in names.items():
        path, code, fields = fs[name]
        masks = [m for m, _ in fields]
        require(len(code) == SIZES[a] and a+len(code) == im.ends[a], 'bounds')
        stats = compare(code, im.body(a), masks)
        require(stats['relocation_qualified'], 'fixed bytes')
        with path.open('rb') as f:
            require([m for m, _ in operands(ELFFile(f), name)] == masks, 'STT_FUNC')
        edges = []
        for (m, (kind, sym)), dest in zip(fields, FIELDS[a], strict=True):
            o = m['offset']
            require(m == dict(offset=o, kind=2 if dest in KEYS else 4, width=4, addend=-4)
                    and code[o:o+4] == bytes(4) and im.operand(a, o) == dest, 'operand')
            edge = dict(offset=o, destination=dest)
            edges.append(edge)
            if dest in KEYS:
                key = KEYS[dest]
                require(kind == 'bytes' and bytes.fromhex(sym) == key == im.at(dest, len(key)), 'literal')
                edge['text'] = key.decode()
                continue
            require(kind == 'symbol' and ROLES[dest] in sym and symbols.setdefault(dest, sym) == sym
                    and code[o-1] == (0xe9 if dest == 0x52f15d0 else 0xe8), 'call role')
            _, helper, rels = fs[sym]
            target = im.body(dest)
            edge.update(symbol=sym, compiled=len(helper), target=len(target),
                        compiled_sha256=digest(helper), target_sha256=digest(target))
            if (dest == 0x52f0010 and not boolean) or (dest == 0x52f15d0 and not address):
                require(len(helper) != len(target), 'revisit separate witness')
                edge['separate'] = witness(im, dest)
            else:
                cmp = compare(helper, target, [m for m, _ in rels])
                require(cmp['relocation_qualified'], 'callee')
                edge['fixed_equal'] = cmp['equal_non_relocation_bytes']
        rows.append(dict(start=a, end=im.ends[a], symbol=name, source_offset=len(bodies),
                         source_body_sha256=digest(code), target_body_sha256=digest(im.body(a)),
                         object_sha256=digest(path.read_bytes()), relocations=masks,
                         comparison=stats, edges=edges))
        bodies.extend(code)
    return rows, bytes(bodies)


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
    parser.add_argument('builds', type=Path, nargs=6)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(len({p.resolve() for p in args.builds}) == 6 and __debug__, 'distinct builds and assertions')
    first, second, *controls, narrow = args.builds
    im = R.Image(R.NODE.read_bytes())
    print('Linux x86-64 node #115', R.SHA)
    witness(im, 0x5384ee0)
    fs = extract(first)
    rows, bodies = measure(im, fs)
    require(measure(im, extract(second)) == (rows, bodies), 'repeat')
    for folder, label, expected in zip(controls, ['wrapped', 'six', 'stock'],
                                       [[880, 197], [931, 194], [922, 254]], strict=True):
        other = extract(folder)
        names = select(other)
        sizes = [len(other[n][1]) for n in names.values()]
        require(sizes == expected, label)
        if label == 'wrapped':
            _, b, f = other[names[FIELD]]
            require(compare(b, im.body(FIELD), [m for m, _ in f])['relocation_qualified'], label)
        print(label, sizes)
    other = extract(narrow)
    names = select(other)
    helpers = set()
    for a, n in names.items():
        _, code, fields = other[n]
        require(compare(code, im.body(a), [m for m, _ in fields])['relocation_qualified'], 'narrow')
        helpers.update(x for m, (k, x) in fields if k == 'symbol' and 'do_reserve_and_handle' in x)
    reserve, = helpers
    require(len(other[reserve][1]) == 127, 'narrow reserve')
    print('Narrow reserve 127 vs 142, main bodies still qualify.', witness(im, RESERVE))
    for row in rows:
        a = row['start']
        path, code, _ = fs[row['symbol']]
        print(hex(a), hex(row['end']), 'raw', row['comparison']['raw_equal_bytes'], 'fixed',
              row['comparison']['non_relocation_bytes'])
        for edge in row['edges']:
            print(edge['offset'], hex(edge['destination']), edge.get('text') or
                  f"{edge['compiled']}/{edge['target']} "+('separate' if 'separate' in edge else 'fixed match'))
        mutate(im, row, code)
        frame.unwind(im, path, row['symbol'], a)
    print('Two builds agree. Rejected +/-1 extents and', len(bodies), 'single-byte XOR-1 changes.')
    doc = dict(target_sha256=R.SHA, records=rows)
    for file, data in [('bodies.bin', bodies), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
        print(file, digest(data))
    if args.register:
        register(rows)


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    windows = []
    for i, (row, a) in enumerate(zip(records, SIZES, strict=True)):
        require(row['start'] == a and row['end'] == a+SIZES[a], 'scope')
        window = dict(
            id=WINDOW_PREFIX+format(a, 'x'), component='foundation' if a == FIELD else 'action-wire',
            target='node115', start=a, end=row['end'], target_body_sha256=row['target_body_sha256'],
            label=('rmp-serde signer field for CValidatorProfile' if a == FIELD else
                   'CValidatorProfile::serialize owned MessagePack'),
            boundary_basis='Whole .text FDE and STT_FUNC, equal CFI rows, no LSDA',
            source_kind=('rmp-serde 1.3.0 generic with two outlined serializer methods' if a == FIELD else 'independent Rust reconstruction'),
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations']))
        if a == FIELD:
            window['dependency'] = 'vendored-crates'
        windows.append(window)
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


def register(rows):
    # Run the repository registrar once, then route its output to the two owning shards.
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
    for component, shard in [('foundation', 'dep-vendored-crates-06'), ('action-wire', 'fp-action-wire')]:
        path = ROOT/'research/byte-windows'/(shard+'.json')
        doc = json.loads(path.read_bytes())
        doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
        doc['windows'].extend(w for w in result['windows'] if w['component'] == component)
        path.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
