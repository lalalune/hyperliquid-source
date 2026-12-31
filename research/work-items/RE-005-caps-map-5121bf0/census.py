"""RE-005 #3912. Compact JSON setOpenInterestCaps map on node 115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-caps-map-5121bf0'
spec = importlib.util.spec_from_file_location(
    'tagged', ROOT/'research/work-items/RE-005-tagged-json-5118ff0/census.py')
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

C, R = T.C, T.R
WINDOW_PREFIX = 'node115-aw-caps-map-'
START, SIZE, SITE = 0x5121bf0, 757, 0x519cf88
SITES = {SITE: (START, SIZE, 'setOpenInterestCaps', 0x50548f0)}


def candidates(im, funcs):
    return sorted((len(funcs[m[SITE]][1]), caller, m[SITE]) for caller, m in
                  C.edges(im, funcs, 0x519c740, 'Hip3DeployAction', SITES))


def payload(im, funcs, fn):
    start = 0x50548f0
    target = im.body(start)
    decoder = C.Cs(C.CS_ARCH_X86, C.CS_MODE_64)
    insns = list(decoder.disasm(target, start))
    require(insns[-1].address + insns[-1].size == im.ends[start], 'collector end')
    require(len(fn[1]) == 1886 and len(target) == 1874, 'collector negative control')
    sites = [i for i in insns if i.mnemonic == 'call']
    calls = [(f, w) for f, w in fn[2] if w[0] == 'symbol']
    require(len(calls) == len(sites) == 27, 'collector calls')
    labels = {0x5139c70: 'Iterator$GT$4next', 0x50a3510: 'format_escaped_str_contents',
              0x5963a10: 'do_reserve_and_handle', 0x50fc010: 'u64$GT$5write'}
    result = []
    for i, (f, (_, symbol)) in zip(sites, calls, strict=True):
        dest = im.operand(i.address, i.size - 4)
        require(f['width'] == 4 and f['addend'] == -4, 'collector field')
        row = dict(site=i.address, source_offset=f['offset'], destination=dest, symbol=R.short(symbol))
        if f['kind'] == 9:
            require(symbol == 'memcpy' and dest == C.SLOTS['memcpy']
                    and i.bytes[:2] == b'\xff\x15', 'collector slot')
        else:
            require(f['kind'] == 4 and i.bytes[0] == 0xe8 and labels[dest] in symbol, 'collector direct')
            child = funcs[symbol]
            row.update(source_sha256=digest(child[1]), target_sha256=digest(im.body(dest)),
                       qualified=C.qualified(child, im.body(dest)))
            require(row['qualified'], 'nested callee')
        result.append(row)
    for a in (0x5054b51, 0x5054da4):
        require(im.at(a, 7)[-4:] == b'null', 'null branch')
    print('Collector 1886 vs 1874. 27 calls in order, 25 matching local callees and 2 memcpy imports.')
    return result


def measure(im, fdes, relative, folder):
    exe, linked, funcs = C.load(folder)
    options = candidates(im, funcs)
    sizes = [n for n, _, _ in options]
    require(sizes == [SIZE, 1071], 'sibling')
    _, caller, name = options[0]
    obj, code, fields = funcs[name]
    address, n = linked[name]
    require(n == SIZE and C.qualified(funcs[name], im.body(START)), 'writer')
    frame = C.link.frame(exe, C.frames(exe)[address], SIZE)
    require(frame == C.link.frame(im.data, fdes[START], SIZE), 'CIE and CFI')
    (field, (kind, child)), = [(f, w) for f, w in fields if f['offset'] == 465]
    require(field['kind'] == 4 and field['width'] == 4 and field['addend'] == -4
            and code[464] == 0xe8 and im.operand(START, 465) == 0x50548f0
            and kind == 'symbol' and 'collect_seq' in child, 'collection call')
    helpers = dict(funcs)
    helpers[name] = obj, code, [(f, w) for f, w in fields if f != field]
    ops = C.bindings(im, relative, helpers, name, START, None)
    ops.append(dict(offset=465, destination=0x50548f0, symbol=R.short(child),
                    object_bytes=len(funcs[child][1]), target_bytes=len(im.body(0x50548f0)),
                    object_sha256=digest(funcs[child][1]), target_sha256=digest(im.body(0x50548f0)),
                    qualified=False, calls=payload(im, funcs, funcs[child])))
    ops.sort(key=lambda op: op['offset'])
    masks = [f for f, _ in fields]
    target = im.body(START)
    raw = compare(code, target, masks)
    require(len(masks) == len(ops) == 12 and raw['non_relocation_bytes'] == SIZE-4*len(masks), 'mask')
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
    print('setOpenInterestCaps at', hex(SITE), sizes, hex(START), hex(im.ends[START]), 'raw', raw['raw_equal_bytes'],
          'fixed', raw['non_relocation_bytes'], 'placed', len(placed))
    row = dict(start=START, end=im.ends[START], caller_site=SITE, key='setOpenInterestCaps', symbol=R.short(name),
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
    require(sizes == [752, 1071], 'bare u64 control')
    print('bare u64 lengths', sizes)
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
