"""RE-005 #3912. Compact keyword-to-value and keyword-to-hint pairs and direct call destinations."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = HERE.relative_to(ROOT).as_posix()
spec = importlib.util.spec_from_file_location(
    'compact_template', HERE.parent/'RE-005-compact-template-50c2320/census.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
R, require, one = C.R, C.require, C.next_one
from byte_progress import load_registry
from byte_windows_io import replace_windows
import register_census_delta

WINDOW_PREFIX = 'node115-aw-keyword-values-'
SHARD = ROOT/'research/byte-windows/dep-vendored-crates-06.json'
VALUES, HINTS, KIND = 0x5045cf0, 0x5050fe0, 0x547bb00
SCOPE = {
    VALUES: (1716, 25, 'keywordToValue collect_seq', [0x50c967b, 0x50cbb8c]),
    HINTS: (1569, 21, 'keywordToHint collect_seq', [0x50c292d]),
}
TREE, ESCAPE, RESERVE = 0x5137a30, 0x50a3510, 0x5963a10
SEQ = '_ZN10serde_core3ser10Serializer11collect_seq'


def frame(data, frames, va, size):
    row = one(r for r in frames if r['start'] == va)
    if row['lsda'] is None:
        return C.frame(data, frames, va, size)
    require(row['end'] == va + size and size == 535, 'tree FDE')

    def read(name, addr, n):
        sec = one(s for s in R.sections(data) if s['name'] == name)
        delta = addr - sec['address']
        require(0 <= delta <= sec['size']-n, name)
        i = sec['offset'] + delta
        return data[i:i+n]

    cie = read('.eh_frame', row['cie'], 32)
    length, = struct.unpack('<I', read('.eh_frame', row['fde'], 4))
    require(length in (36, 40), 'tree FDE length')
    fde = read('.eh_frame', row['fde'], length+4)
    lsda = read('.gcc_except_table', row['lsda'], 15)
    require(cie[:4] == struct.pack('<I', 28) and cie[9:14] == b'zPLR\0'
            and cie[18] == 0x9b and cie[23:25] == b'\x1b\x1b', 'tree CIE')
    require(fde[16] == 4
            and lsda[:4] == b'\xff\xff\x01\x0b', 'tree LSDA')
    # Skip only the personality pointer in this CIE. Store all call-site bytes.
    return dict(cie_before_personality=cie[:19].hex(), cie_after_personality=cie[23:].hex(),
                instructions=fde[21:].hex(), lsda=lsda.hex())


def functions(folder):
    for path in sorted((folder/R.TRIPLE/'release/deps').glob('indented-*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            yield from R.read_object(path)[0]


def extract(folder):
    funcs = list(functions(folder))
    binary = folder/R.TRIPLE/'release/indented'
    data = binary.read_bytes()
    frames = R.eh_frame_records(data)[1]
    nm = subprocess.check_output(['nm', '-S', binary], text=True).splitlines()
    sec = one(s for s in R.sections(data) if s['name'] == '.text')

    def read(name):
        _, body, refs = one(row for row in funcs if row[0] == name)
        row = one(line.split() for line in nm if line.endswith(' '+name))
        va, size = map(lambda s: int(s, 16), row[:2])
        require(size == len(body) and sec['address'] <= va <= sec['address']+sec['size']-size,
                'STT_FUNC extent')
        fields = [dict(f, referent=[k, R.short(v) if k == 'symbol' else v])
                  for f, (k, v) in refs]
        i = va-sec['address']+sec['offset']
        linked = data[i:i+size]
        require(fixed(body, linked, fields), 'linked object')
        if R.short(name) == SEQ:
            for f, (kind, symbol) in refs:
                site = va + f['offset']
                addr = site + 4 + struct.unpack_from('<i', linked, f['offset'])[0]
                callee = one(line.split() for line in nm if line.endswith(' '+symbol))
                require(kind == 'symbol' and addr == int(callee[0], 16), 'linked destination')
        return dict(symbol=R.short(name), fields=fields, code=body.hex(),
                    frame=frame(data, frames, va, size)), refs

    name = one(n for n, _, _ in funcs if R.short(n) == SEQ)
    obj, fields = read(name)
    helpers = {}
    for f, (kind, callee) in fields:
        require(kind == 'symbol' and f['kind'] == 4, 'expected PLT32 call')
        short = R.short(callee)
        if short in helpers:
            continue
        helpers[short] = read(callee)[0]
    obj['helpers'] = helpers
    return obj


def fixed(source, target, fields):
    mask = {i for f in fields for i in range(f['offset'], f['offset']+f['width'])}
    return len(source) == len(target) and all(
        a == b or i in mask for i, (a, b) in enumerate(zip(source, target)))


def verify_kind(t, fields):
    # Candidate from the existing dex-registry record. Validate the switch
    # targets, names, and every nested call independently of the sequence.
    labels = ('dateTime', 'date', 'string', 'shortString', 'hlPerp', 'uInt', 'uDecimal')
    require(len(fields) == 17 and fields[0]['referent'][0] == 'table', 'HintKind fields')
    table = t.operand(KIND, fields[0]['offset'])
    require(table == 0x926550, 'jump table')
    for disp, label in zip(struct.unpack('<7i', t.at(table, 28)), labels, strict=True):
        pc = table + disp
        require(KIND <= pc < KIND+637-38 and t.at(pc+31, 3) == b'\x48\x8d\x35', 'hint arm')
        literal = t.operand(pc+31, 3)
        mov = 0x547bc4f if len(label) == 8 else pc+38
        require(t.at(literal, len(label)) == label.encode() and
                t.at(mov, 5) == b'\xba'+struct.pack('<I', len(label)), 'hint label')
    for f in fields:
        k, v = f['referent']
        if k == 'symbol':
            addr = ESCAPE if v.endswith('13escape_string') else RESERVE
            require((addr == ESCAPE or v.endswith('21do_reserve_and_handle'))
                    and t.operand(KIND, f['offset']) == addr, 'HintKind call')
        else:
            require(R.refers(t, KIND, f['offset'], (k, v)), 'HintKind table or data')


def resolve(t, start, obj, frames):
    _, count, _, callers = SCOPE[start]
    hint = start == HINTS
    # Incoming calls and three independently reached helpers. No sequence bytes.
    require(all(t.at(pc, 1) == b'\xe8' and t.operand(pc, 1) == start for pc in callers),
            'caller mismatch')
    sites = [0x503c2c1 if hint else 0x5040d3b, 0x50bfe32, 0x50cbbd3]
    require(all(t.at(pc, 1) == b'\xe8' for pc in sites), 'sibling calls')
    tree, escape, reserve = [t.operand(pc, 1) for pc in sites]
    require((tree, escape, reserve) == (0x5134c20 if hint else TREE, ESCAPE, RESERVE), 'destinations')
    for addr, slug, offset in [(tree, 'wave20-mono', 247021 if hint else 252376),
                               (escape, 'json-string-writers', 3360),
                               (reserve, 'sort-reverse', 252537)]:
        witness = HERE.parent/f'RE-002-node115-{slug}-link/linked-code.bin'
        body = t.body(addr)
        require(body and witness.read_bytes()[offset:offset+len(body)] == body, slug)
    by_name = {}
    checks = {}
    for name, h in obj['helpers'].items():
        if 'btree..map..Iter' in name and name.endswith('4next'):
            addr = tree
        elif hint and name.endswith('HintKind$GT$9serialize'):
            addr = KIND
            verify_kind(t, h['fields'])
        elif name.endswith('13escape_string'):
            addr = escape
        else:
            require(name.endswith('21do_reserve_and_handle'), 'unexpected function')
            addr = reserve
        by_name[name] = addr
        b = bytes.fromhex(h['code'])
        actual = t.body(addr)
        require(len(b) == len(actual), 'helper extent')
        refs = h['fields']
        source_frame = h['frame']
        target_frame = frame(t.data, frames, addr, len(b))
        padding = 0 if hint and addr in (tree, KIND) else 4
        require(source_frame == dict(target_frame, instructions=target_frame['instructions']+'00'*padding),
                'unexpected helper unwind difference')
        require(fixed(b, actual, refs), 'same-build helper')
        checks[hex(addr)] = dict(size=len(b), fields=len(refs),
                                 raw=sum(a == c for a, c in zip(b, actual)),
                                 qualified=fixed(b, actual, refs),
                                 extra_cfi_nops=padding, target_frame=target_frame)
    dest = []
    for f in obj['fields']:
        k, name = f['referent']
        require(k == 'symbol' and f['kind'] == 4 and obj['code'][2*f['offset']-2:2*f['offset']] == 'e8',
                'direct call')
        dest.append(by_name[name])
    require(len(set(f['offset'] for f in obj['fields'])) == count, 'distinct calls')
    expected = ([tree, escape, KIND]*2 + [reserve]*6 + [tree] + [reserve]*8 if hint else
                [tree, tree, escape, escape, tree, escape, escape] + [reserve]*18)
    require(dest == expected and set(checks) == set(map(hex, expected)), 'direct calls')
    return dest, checks, callers


def control(folder):
    _, b, refs = one(row for row in functions(folder) if R.short(row[0]) == SEQ)
    offsets = [f['offset'] for f, (kind, name) in refs
               if kind == 'symbol' and 'format_escaped_str_contents' in name]
    require(len(b) == 3078 and offsets == [1401, 1500, 2205, 2299], 'control')
    print('Rejected generic escape', len(b), R.digest(b), 'escape operands', offsets)


def place(start, obj, destinations):
    size = SCOPE[start][0]
    b = bytearray.fromhex(obj['code'])
    require(len(b) == size, 'extent')
    for f, addr in zip(obj['fields'], destinations, strict=True):
        i = f['offset']
        require(f['width'] == 4 and f['addend'] == -4 and b[i:i+4] == bytes(4), 'object field')
        struct.pack_into('<i', b, i, addr-start-i-4)
    return bytes(b)


def compare(t, frames, start, obj, base):
    size = SCOPE[start][0]
    data = t.data
    require(frame(data, frames, start, size) == obj['frame'], 'unwind')
    text = one(s for s in t.sections if s['name'] == '.text')
    trials = []
    try:
        for pad in (0, 255):
            t.data = bytearray(data)
            for va, (n, *_) in SCOPE.items():
                delta = va - text['address']
                require(0 <= delta <= text['size']-n, 'text')
                offset = text['offset'] + delta
                t.data[offset:offset+n] = bytes([pad])*n
            params = resolve(t, start, obj, frames)
            trials.append((*params, place(start, obj, params[0])))
    finally:
        t.data = data
    require(trials[0] == trials[1], 'withholding')
    dest, children, callers, body = trials[0]
    for a, values in children.items():
        print('Helper', a, {k: v for k, v in values.items() if k != 'target_frame'})
    target = t.body(start)
    require(target == body, 'placed bytes')
    require(obj['symbol'] == SEQ, 'writer symbol')
    require(len(target) == size and len(obj['fields']) == SCOPE[start][1], 'size and relocation count')
    for i in range(len(dest)):
        wrong = dest.copy()
        wrong[i] += 1
        require(place(start, obj, wrong) != target, 'wrong destination')
    for i in (0, size-1):
        bad = bytearray(body)
        bad[i] ^= 1
        require(bad != target, 'endpoint')
    require(body[:-1] != target and body+b'\0' != target, 'extent changes')
    raw = sum(x == y for x, y in zip(bytes.fromhex(obj['code']), target, strict=True))
    print(hex(start), hex(start+size), 'object', raw, 'placed', size, 'fields', len(dest))
    print('Fixed bytes', size-4*len(dest), 'destinations', *map(hex, dest))
    print('Inbound calls', *map(hex, callers))
    print('Stable 00/ff. CIE and CFI agree, no LSDA. Rejected all wrong destinations, endpoints and +/-1 lengths.')
    source = bytes.fromhex(obj['code'])
    refs = [{k: f[k] for k in ('offset', 'kind', 'width', 'addend')} for f in obj['fields']]
    require(C.qualified(t, start, source, refs), 'compiler comparison')
    for i in (0, size-1):
        bad = bytearray(source)
        bad[i] ^= 1
        require(not C.qualified(t, start, bad, refs), 'fixed-byte corruption')
    for index in range(len(refs)):
        require(not C.qualified(t, start, source, refs[:index]+refs[index+1:]), 'omitted field')
    print('Rejected fixed-byte corruption at both ends and all single-field omissions.')
    row = dict(start=start, end=start+size, source_offset=base, raw=raw,
               source_body_sha256=R.digest(source), sha256=R.digest(target), relocations=refs)
    return dict(destinations=dest, helper_checks=children, calls=callers), row, source


def build_delta(records, bodies_sha, census_sha):
    pins = {REL+'/bodies.bin': bodies_sha, REL+'/census.json': census_sha}
    windows = []
    require(tuple(r['start'] for r in records) == tuple(SCOPE), 'scope')
    for index, r in enumerate(records):
        a = r['start']
        size, _, name, _ = SCOPE[a]
        require(r['end'] == a+size, 'bounds')
        source = dict(path=REL+'/bodies.bin', encoding='binary', offset=r['source_offset'],
                      length=size, body_sha256=r['source_body_sha256'])
        windows.append(dict(id=WINDOW_PREFIX+format(a, 'x'), component='action-wire', target='node115',
                            dependency='vendored-crates', dependency_identity='vendored-crates:serde_core',
                            label=f'{name} compact JSON writer ({a:#x})',
                            start=a, end=r['end'], target_body_sha256=r['sha256'], source=source,
                            source_kind='rustc 1.95.0 serde 1.0.229 + serde_json 1.0.154 ThinLTO, Vec specialization, outlined escape, writer withheld',
                            boundary_basis='Complete .text FDE, matching STT_FUNC, CIE and CFI, no LSDA',
                            relocations=dict(path=REL+'/census.json', pointer=['records', index, 'relocations']),
                            evidence=REL+'/census.json'))
    return dict(windows=windows, evidence_sha256=pins)


def register(records):
    # Use the existing registrar with the owning shard as its inline list.
    # First check overlaps against the complete live index.
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in records:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    shard = json.loads(SHARD.read_bytes())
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
    SHARD.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads((ROOT/"research/byte-windows.json").read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--builds', type=Path, nargs=6)
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    args = p.parse_args()
    print('Node 115', R.SHA)
    t = R.Image(R.NODE.read_bytes())
    if args.builds:
        a, b, negative, ha, hb, order = args.builds
        control(negative)
        objects = [extract(a), extract(ha)]
        other = [extract(b), extract(hb)]
        require(len(set(p.resolve() for p in args.builds)) == 6, 'distinct builds')
        require(objects == other, 'compiler records')
        print('Two clean builds per writer agree on code, fields and frame.')
        changed = extract(order)
        raw = bytes.fromhex(changed['code'])
        require(changed['fields'] == objects[1]['fields'] and len(raw) == SCOPE[HINTS][0],
                'hint control fields and size')
        diff = [i for i, (x, y) in enumerate(zip(raw, bytes.fromhex(objects[1]['code']), strict=True))
                if x != y]
        require(diff == [397, *range(399, 408), 746, *range(748, 757)]
                and not fixed(raw, t.body(HINTS), changed['fields']), 'hint control')
        print('Rejected ordinary newtype inlining', len(raw), R.digest(raw), 'fixed offsets', diff)
    else:
        require(not args.write and not args.register, 'need two builds')
        objects = json.loads((HERE/'census.json').read_bytes())['compiler']
    frames = R.eh_frame_records(t.data)[1]
    output = b''
    details, records = [], []
    for start, obj in zip(SCOPE, objects, strict=True):
        detail, row, source = compare(t, frames, start, obj, len(output))
        details.append(detail)
        records.append(row)
        output += source
    doc = dict(target_sha256=R.SHA, compiler=objects, details=details, records=records)
    for name, data in [('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()), ('bodies.bin', output)]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
    if args.register:
        register(doc['records'])


if __name__ == '__main__':
    main()
