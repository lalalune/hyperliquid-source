"""RE-005 #3912. Compare SetBole limit fields and the optional b payload, offline."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
REL = 'research/work-items/RE-005-i3912-bole-limit-fields'
sys.path.insert(0, str(ROOT/'research/work-items/RE-005-i3912-settlement-iterator'))
from census import R, frame, operands
from byte_progress import require, compare, digest, load_registry
from byte_windows_io import replace_windows
import register_census_delta

WINDOW_PREFIX = 'node115-aw-bole-limit-'
KEYS = [b'pmbm', b'ubglm', b'ubulm']
# Start, extent, parent FDE, call sites, four-byte operands and expected destinations.
CASES = [
    (0x526f480, 197, (0x53adbb0, 0x53aed86), [0x53ae3e4, 0x53ae438, 0x53ae48f],
     [47, 74, 187], [0x57cf5d0, 0x57cfd20, 0x5963a10]),
    (0x5270eb0, 308, (0x53aafb0, 0x53abbe4), [0x53ab705, 0x53ab759, 0x53ab7b0],
     [47, 72, 213, 295], [0x57cf860, 0x57d00b0, 0x5963650, 0x5963a10]),
    (0x52ff960, 519, (0x53aafb0, 0x53abbe4), [0x53ab216],
     [82, 173, 262, 361, 421, 506],
     [0x57cf860, 0x57cf860, 0x5963650, 0x5963a10, 0x5963650, 0x5963a10]),
]
ROLES = {0x57cf5d0: '9write_str', 0x57cf860: '9write_str', 0x57cfd20: '10write_uint',
         0x57d00b0: '10write_uint', 0x5963650: '11finish_grow', 0x5963a10: 'do_reserve_and_handle'}


def witness(im, dest):
    folder = ROOT/'research/work-items/RE-002-node115-rmp-encode-link'
    proof = json.loads((folder/'linked-comparison.json').read_bytes())
    require(proof['target_sha256'] == R.SHA, 'RMP target')
    row, = [r for r in proof['records'] if r['id'].endswith(f'-{dest:x}')]
    code = (folder/'linked-code.bin').read_bytes()[row['offset']:][:row['length']]
    require(code == im.body(dest) and digest(code) == row['sha256'] and
            ROLES[dest] in row['symbol'], 'RMP witness')
    for f in row['fields']:
        require(f['kind'] in (4, 9) and f['addend'] == -4 and
                im.operand(dest, f['offset']) == f['destination'], 'RMP operand')
    return dict(id=row['id'], symbol=row['symbol'], fields=len(row['fields']))


def extract(folder):
    return {n: (p, b, f) for p in sorted(folder.glob('limits.*.o'))
            for n, b, f in R.read_object(p)[0]}


def find_field(funcs, parent):
    token = '6limits5write17h' if parent == 0x53adbb0 else 'SetBole$GT$9serialize'
    caller, = [n for n in funcs if token in n]
    _, body, fields = funcs[caller]
    found = []
    for j, (field, (kind, sym)) in enumerate(fields):
        if kind != 'symbol' or 'SerializeStructVariant$GT$15serialize_field' not in sym:
            continue
        prev, ref = fields[j-1]
        if ref[0] == 'bytes' and bytes.fromhex(ref[1]) in KEYS:
            require(field['kind'] == 4 and prev['kind'] == 2, 'caller operands')
            found.append((bytes.fromhex(ref[1]), sym, field['offset']))
    require([key for key, _, _ in found] == KEYS, 'three compiler field calls')
    name, = {sym for _, sym, _ in found}
    return name, dict(symbol=caller, size=len(body), offsets=[x[2] for x in found])


def variant(funcs):
    name, = [n for n in funcs if '25serialize_newtype_variant17h' in n]
    caller, = [n for n in funcs if 'rmp_serde6encode11write_named17h' in n]
    _, body, fields = funcs[caller]
    offsets = [f['offset'] for f, ref in fields if f['kind'] == 4 and ref == ('symbol', name)]
    require(len(offsets) == 1, 'Variant compiler call')
    return name, dict(symbol=caller, size=len(body), offsets=offsets)


def xrefs(im, parent, sites, start):
    a, end = parent
    require(im.ends[a] == end, 'caller FDE')
    source = ROOT/'research/work-items/RE-010-alt-action-serializers'
    doc = json.loads((source/'comparison.json').read_bytes())
    prior, = [row for row in doc['records'] if row['start'] == a]
    code = (source/'bodies.bin').read_bytes()[prior['source_offset']:][:end-a]
    require(doc['target_sha256'] == R.SHA and prior['end'] == end and
            'SetBole$GT$9serialize' in prior['symbol'] and digest(code) == prior['source_body_sha256']
            and compare(code, im.body(a), prior['relocations'])['relocation_qualified'], 'SetBole')
    refs = {a+f['offset']: ref for f, ref in zip(prior['relocations'], prior['refers'], strict=True)}
    if start == 0x52ff960:
        site, = sites
        require(a < site and site+5 < end and im.operand(site, 1) == start and
                im.at(0x53ab1ef, 7).hex() == '4983c608488d15' and
                im.at(0x53ab1fa, 3).hex() == '4c8d0d' and
                im.at(0x53ab201, 22).hex() == 'b9070000004889df4c89fe41b80200000041566a01e8',
                'newtype variant arguments')
        for address, text in [(0x53ab1f3, b'SetBole'), (0x53ab1fa, b'b')]:
            require(refs[address+3] == ['bytes', text.hex()] and
                    im.at(im.operand(address, 3), len(text)) == text, 'variant literal')
        require(refs[site+1][0] == 'symbol' and '25serialize_newtype_variant' in refs[site+1][1],
                'parent variant relocation')
        return [dict(call=site, key='b', address=im.operand(0x53ab1fa, 3), offset=8,
                     instructions=im.at(0x53ab1ef, 44).hex())]
    rows = []
    for i, (site, key) in enumerate(zip(sites, KEYS, strict=True)):
        address = site - (25 if i == 2 else 22)
        field = im.at(address-4, 4)
        require(field == [b'\x4d\x8d\x46H', b'\x4d\x8d\x46P', b'\x49\x83\xc6X'][i], 'offset')
        require(a <= address-4 and site+5 <= end and im.at(site, 1) == b'\xe8'
                and im.operand(site, 1) == start, 'direct call')
        require(im.at(address, 3) == b'\x48\x8d\x15' and
                im.at(address+17, 5) == b'\xb9'+struct.pack('<I', len(key)), 'key arguments')
        if i == 2:
            require(im.at(site-3, 3) == b'\x4d\x89\xf0', 'last field pointer')
        require(refs[address+3] == ['bytes', key.hex()] and refs[site+1][0] == 'symbol' and
                'SerializeStructVariant$GT$15serialize_field' in refs[site+1][1], 'parent relocation')
        dest = im.operand(address, 3)
        require(im.at(dest, len(key)) == key, 'literal')
        rows.append(dict(call=site, key=key.decode(), address=dest, offset=field[-1],
                         instructions=im.at(address-4, site+9-address).hex()))
    return rows


def measure(im, limits, text, controls):
    control, string, integer = controls
    records, bodies = [], bytearray()
    for a, size, parent, sites, offsets, destinations in CASES:
        is_variant = a == 0x52ff960
        funcs = text if is_variant else limits
        name, edge = variant(funcs) if is_variant else find_field(funcs, parent[0])
        obj, body, fields = funcs[name]
        target = im.body(a)
        masks = [f for f, _ in fields]
        require(len(body) == len(target) == size, 'extent')
        with obj.open('rb') as stream:
            require([m for m, _ in operands(ELFFile(stream), name)] == masks, 'STT_FUNC')
        require(masks == [dict(offset=o, width=4, kind=4, addend=-4) for o in offsets], 'mask')
        stats = compare(body, target, masks)
        require(stats['relocation_qualified'], 'fixed bytes')
        helpers = []
        for (f, (kind, sym)), dest in zip(fields, destinations, strict=True):
            o = f['offset']
            require(body[o-1:o+4] == b'\xe8'+bytes(4) and kind == 'symbol'
                    and ROLES[dest] in sym and im.operand(a, o) == dest, 'operand')
            _, code, rels = funcs[sym]
            called = im.body(dest)
            h = dict(symbol=sym, destination=dest, compiled=len(code), target=len(called),
                     compiled_sha256=digest(code), target_sha256=digest(called))
            if dest in (0x5963650, 0x5963a10):
                h['comparison'] = compare(code, called, [x for x, _ in rels])
                require(h['comparison']['relocation_qualified'], 'allocation helper')
            else:
                require(len(code) != len(called), 'reassess mismatched helper')
                h['separate_link'] = witness(im, dest)
            helpers.append(h)
        if is_variant:
            require(fields[0][1] == fields[1][1], 'same string writer')
            negatives = {}
            for label, objects, length, role in [('String', string, 520, '9write_str'),
                                                  ('u64', integer, 574, '10write_uint')]:
                _, other, rels = objects[variant(objects)[0]]
                require(len(other) == length and role in rels[1][1][1], 'variant control')
                negatives[label] = dict(length=length, sha256=digest(other))
        else:
            negative, _ = find_field(control, parent[0])
            other = control[negative][1]
            require(len(other) == size+2, 'u32 control')
            negatives = dict(u32=dict(length=len(other), sha256=digest(other)))

        def accepted(b):
            return len(b) == size and compare(body, b, masks)['relocation_qualified'] and all(
                a+o+4+struct.unpack_from('<i', b, o)[0] == dest
                for o, dest in zip(offsets, destinations, strict=True))
        require(accepted(target) and not accepted(target[:-1]) and not accepted(target+b'\0'), 'bounds')
        for i in range(size):
            bad = bytearray(target)
            bad[i] ^= 1
            require(not accepted(bad), 'mutation')
        records.append(dict(start=a, end=a+size, symbol=name, source_offset=len(bodies),
                            target_body_sha256=digest(target), source_body_sha256=digest(body),
                            object_sha256=digest(obj.read_bytes()), comparison=stats,
                            relocations=masks, helpers=helpers, caller=parent, compiler_caller=edge,
                            xrefs=xrefs(im, parent, sites, a), controls=negatives))
        bodies.extend(body)
    return records, bytes(bodies)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=7)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    first, second, negative, text_a, text_b, string, integer = args.builds
    require(len({p.resolve() for p in args.builds}) == 7, 'distinct builds')
    im = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    controls = [extract(d) for d in (negative, string, integer)]
    funcs, text = extract(first), extract(text_a)
    rows, bodies = measure(im, funcs, text, controls)
    require((rows, bodies) == measure(im, extract(second), extract(text_b), controls), 'repeat')
    for row in rows:
        a = row['start']
        stats = row['comparison']
        print(hex(a), hex(row['end']), 'raw', stats['raw_equal_bytes'], 'fixed',
              stats['non_relocation_bytes'], {k: v['length'] for k, v in row['controls'].items()})
        for x in row['xrefs']:
            print(hex(x['call']), x['key'], hex(x['address']), hex(x['offset']), x['instructions'])
        for h in row['helpers']:
            print(hex(h['destination']), h['compiled'], h['target'],
                  h.get('separate_link', {}).get('id', 'fixed match'))
        objects = text if a == 0x52ff960 else funcs
        frame.unwind(im, objects[row['symbol']][0], row['symbol'], a)
    doc = dict(target_sha256=R.SHA, records=rows)
    print('Equal builds. Rejected +/-1 bounds and 1024 individual XOR-1 mutations including all operands.')
    for file, data in [('bodies.bin', bodies), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
        print(file, digest(data))
    if args.register:
        register()


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    windows = []
    for i, (row, case) in enumerate(zip(records, CASES, strict=True)):
        start, size = case[:2]
        require(row['start'] == start and row['end'] == start+size, 'scope')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='foundation', dependency='vendored-crates',
            target='node115', start=start, end=start+size, target_body_sha256=row['target_body_sha256'],
            label=('rmp-serde serialize_newtype_variant for SetBole b (optional string model)'
                   if start == 0x52ff960 else
                   'rmp-serde SerializeStructVariant::serialize_field for SetBole limits (nonzero word model)'),
            boundary_basis='Complete .text FDE, whole STT_FUNC, equal CFI rows and no LSDA',
            source_kind='Rust rmp-serde 1.3.0 generic from locked offline dependencies',
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


# Shard adapter from RE-005-outcome-eq-4e0a200.
def register():
    require(HERE == ROOT/REL, 'packet path')
    records = json.loads((HERE/'census.json').read_bytes())['records']
    shard_path = ROOT/'research/byte-windows/dep-vendored-crates-06.json'
    index = ROOT/'research/byte-windows.json'
    # Use the existing registrar with the owning shard as its inline list.
    # First check overlaps against the complete live index.
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in records:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    shard = json.loads(shard_path.read_bytes())
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        path = scratch/'research/byte-windows.json'
        path.write_text(json.dumps(dict(shard, evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(path.read_bytes())
    shard['windows'] = result['windows']
    shard_path.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads(index.read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
