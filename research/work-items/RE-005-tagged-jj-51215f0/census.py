"""RE-005 #3912. Pretty JSON tagged u8 variant jj on node 115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import tempfile

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-tagged-jj-51215f0'
spec = importlib.util.spec_from_file_location(
    'tagged', ROOT/'research/work-items/RE-005-tagged-json-5118ff0/census.py')
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

C, R = T.C, T.R
WINDOW_PREFIX = 'node115-aw-tagged-jj-'
START, SIZE, SITE = 0x51215f0, 1037, 0x53c086f
SITES = {SITE: (START, SIZE, 'jj', None)}
TABLE = 0x91b2fc


def candidates(im, funcs):
    return sorted((len(funcs[m[SITE]][1]), caller, m[SITE]) for caller, m in
                  C.edges(im, funcs, 0x53bf840, 'VoteGlobalAction', SITES))


def digit_pairs(im, exe, address, refs):
    require([f['offset'] for f, w in refs] == [371, 413], 'pair offsets')
    names = {w[1] for f, w in refs}
    symbol, = names
    elf = ELFFile(io.BytesIO(exe))
    obj, = elf.get_section_by_name('.symtab').get_symbol_by_name(symbol)
    require(obj['st_size'] == 200, 'pair symbol extent')
    pairs = b''.join(f'{n:02}'.encode() for n in range(100))
    offset, = elf.address_offsets(obj['st_value'], 200)
    require(exe[offset:offset+200] == im.at(TABLE, 200) == pairs, 'pair table')
    linked, = elf.address_offsets(address, SIZE)
    for f, w in refs:
        off = f['offset']
        require(f['kind'] == 2 and f['width'] == 4 and f['addend'] == -4 and w[0] == 'symbol'
                and im.operand(START, off) == TABLE, 'table field')
        require(address + off + 4 + struct.unpack_from('<i', exe, linked+off)[0] == obj['st_value'],
                'linked table')
    for n in range(256):
        if n < 10:
            digits = bytes([48 | n])
        elif n < 100:
            digits = pairs[2*n:2*n+2]
        else:
            h = (n * 41) >> 12
            r = n - h*100
            digits = bytes([48 | h]) + pairs[2*r:2*r+2]
        require(digits == str(n).encode(), 'decimal model')
    print('Two loads of', hex(TABLE), '00 through 99', digest(pairs), '256 decimal cases')
    return [dict(offset=f['offset'], destination=TABLE, table_sha256=digest(pairs)) for f, w in refs]


def measure(im, fdes, relative, folder):
    exe, linked, funcs = C.load(folder)
    options = candidates(im, funcs)
    sizes = [n for n, _, _ in options]
    require(sizes == [725, SIZE], 'sibling')
    _, caller, name = options[1]
    obj, code, fields = funcs[name]
    address, n = linked[name]
    require(n == SIZE and C.qualified(funcs[name], im.body(START)), 'writer')
    frame = C.link.frame(exe, C.frames(exe)[address], SIZE)
    require(frame == C.link.frame(im.data, fdes[START], SIZE), 'CIE and CFI')
    table = [(f, w) for f, w in fields if im.operand(START, f['offset']) == TABLE]
    other = [row for row in fields if row not in table]
    ops = digit_pairs(im, exe, address, table)
    helpers = dict(funcs)
    helpers[name] = obj, code, other
    ops.extend(T.bindings(im, relative, helpers, name, START, None))
    ops.sort(key=lambda op: op['offset'])
    masks = [f for f, _ in fields]
    target = im.body(START)
    raw = compare(code, target, masks)
    require(len(masks) == len(ops) == 23 and raw['non_relocation_bytes'] == SIZE-4*len(masks), 'mask')
    placed = bytearray(code)
    for i, (f, op) in enumerate(zip(masks, ops, strict=True)):
        off = f['offset']
        require(off == op['offset'] and code[off:off+4] == bytes(4), 'field')
        struct.pack_into('<i', placed, off, op['destination']-START-off-4)
        require(not compare(code, target, masks[:i]+masks[i+1:])['relocation_qualified'], 'omission')
    fixed = set(range(SIZE)) - {f['offset']+j for f in masks for j in range(4)}

    def valid(data):
        return (len(data) == SIZE and all(data[i] == code[i] for i in fixed)
                and all(START+op['offset']+4+struct.unpack_from('<i', data, op['offset'])[0]
                        == op['destination'] for op in ops))

    require(placed == target and valid(target), 'placement')
    for i in range(SIZE):
        changed = bytearray(target)
        changed[i] ^= 1
        require(not valid(changed), 'mutation')
    require(not valid(target[:-1]) and not valid(target+b'\0'), 'bounds')
    print('jj at', hex(SITE), sizes, hex(START), hex(im.ends[START]), 'raw', raw['raw_equal_bytes'],
          'fixed', raw['non_relocation_bytes'], 'placed', len(placed))
    row = dict(start=START, end=im.ends[START], caller_site=SITE, key='jj', symbol=R.short(name),
               source_offset=0, source_body_sha256=digest(code), target_sha256=digest(target),
               frame=frame, comparison=raw, relocations=masks, operands=ops)
    return dict(target_sha256=R.SHA, caller=R.short(caller), records=[row]), code


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=3)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(len({p.resolve() for p in args.builds}) == 3, 'distinct builds')
    im = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    fdes, relative = C.frames(im.data), C.dynamics(im)
    _, _, control = C.load(args.builds[2])
    sizes = [n for n, _, _ in candidates(im, control)]
    require(sizes == [281, 821], 'bare u8 control')
    print('bare u8 lengths', sizes)
    doc, data = measure(im, fdes, relative, args.builds[0])
    require((doc, data) == measure(im, fdes, relative, args.builds[1]), 'independent builds')
    rows = doc['records']
    print('bytes', len(data), 'raw', sum(r['comparison']['raw_equal_bytes'] for r in rows),
          'fixed', sum(r['comparison']['non_relocation_bytes'] for r in rows))
    print('Equal CIE/CFI, no LSDA. Rejected all single-byte XOR-1 mutations, omitted fields and +/-1 lengths.')
    for file, blob in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', data)]:
        if args.write:
            (HERE/file).write_bytes(blob)
        require((HERE/file).read_bytes() == blob, file)
        print(file, digest(blob))
    if args.register:
        register()



def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    windows = []
    for i, (row, site) in enumerate(zip(records, SITES, strict=True)):
        start, size, key, _ = SITES[site]
        require(row['start'] == start and row['end'] == start+size and row['key'] == key, 'scope')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='foundation', dependency='vendored-crates',
            target='node115', start=start, end=start+size, target_body_sha256=row['target_sha256'],
            label=f'serde TaggedSerializer::serialize_newtype_variant (JSON key {key})',
            boundary_basis='Whole .text FDE with matching linked symbol extent, CIE/CFI, no LSDA',
            source_kind='Rust serde/serde_json generic from RE-010 serializer harness',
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
