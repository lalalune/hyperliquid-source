"""RE-005 #3912. Resolve the pretty Outcome inputs without its target code."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = HERE.relative_to(ROOT).as_posix()
BASE = ROOT / 'research/work-items/RE-010-alt-action-serializers'
sys.path.insert(0, str(BASE))
import rebuild as R
from byte_progress import load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

WINDOW_PREFIX = 'node115-aw-outcome-inputs-'
SHARD = ROOT / 'research/byte-windows/fp-action-wire.json'
SCOPE = {
    0x50c9a90: (1343, '6priced17h', 'PricedTemplateInstance', [0x50c3e9e, 0x50c40c6]),
    0x50ca430: (828, '9arguments17h', 'OutcomeArgs', [0x50c4706, 0x5131196]),
}


def frame(data, rows, start, size):
    row, = [r for r in rows if r['start'] == start]
    require(row['end'] == start+size and row['lsda'] is None, 'FDE or LSDA')
    sec, = [s for s in R.sections(data) if s['name'] == '.eh_frame']
    def record(va):
        i = va-sec['address']+sec['offset']
        return data[i:i+4+struct.unpack_from('<I', data, i)[0]]
    cie, fde = record(row['cie']), record(row['fde'])
    require(cie[9:12] == b'zR\0' and fde[16] == 0, 'CIE encoding')
    return dict(cie=cie.hex(), instructions=fde[17:].hex())


def extract(folder, start):
    size, pattern, _, _ = SCOPE[start]
    release = folder / R.TRIPLE / 'release'
    functions = []
    for path in sorted((release/'deps').glob('indented-*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            functions.extend(R.read_object(path)[0])
    name, body, fields = next_one((n, b, f) for n, b, f in functions if pattern in n)
    require(len(body) == size, 'object length')
    binary = release/'indented'
    row = next_one(line.split() for line in subprocess.check_output(['nm', '-S', binary], text=True).splitlines()
                   if line.endswith(' '+name))
    require(int(row[1], 16) == size, 'symbol extent')
    data = binary.read_bytes()
    cfi = frame(data, R.eh_frame_records(data)[1], int(row[0], 16), size)
    sec = next_one(s for s in R.sections(data) if s['name'] == '.text')
    def linked(va, length):
        i = va - sec['address'] + sec['offset']
        return data[i:i+length]

    helpers = {}
    for f, (kind, value) in fields:
        if f['kind'] == 4:
            # ThinLTO leaves multiple private definitions with the same name.
            # Resolve each call in the linked probe, then require a unique object match.
            site = int(row[0], 16) + f['offset']
            addr = site + 4 + struct.unpack('<i', linked(site, 4))[0]
            def matches(code, rel):
                candidate = bytearray(linked(addr, len(code)))
                for r, _ in rel:
                    i = r['offset']
                    candidate[i:i+4] = code[i:i+4]
                return candidate == code
            code, refs = next_one((b, rel) for n, b, rel in functions
                                  if n == value and matches(b, rel))
            helpers[R.short(value)] = dict(code=code.hex(), fields=[r for r, _ in refs])
    locations = []
    for f, (kind, _) in fields:
        if kind != 'data':
            continue
        site = int(row[0], 16) + f['offset']
        addr = site + 4 + struct.unpack('<i', linked(site, 4))[0]
        section = next_one(s for s in R.sections(data) if s['name'] == '.data.rel.ro')
        delta = addr - section['address']
        require(0 <= delta <= section['size']-24, 'linked Location bounds')
        _, _, line, column = struct.unpack_from('<QQII', data, section['offset'] + delta)
        locations.append([line, column])
    require(locations == [[664, 42], [2022, 9], [2032, 47]], 'probe locations')
    return dict(symbol=R.short(name), locations=locations, code=body.hex(), frame=cfi, helpers=helpers,
                fields=[dict(f, referent=[k, R.short(v) if k == 'symbol' else v]) for f, (k, v) in fields])


def next_one(items):
    value, = items
    return value


def qualified(image, address, code, fields):
    target = image.body(address)
    require(len(target) == len(code), 'helper extent')
    patched = bytearray(code)
    for field in fields:
        i = field['offset']
        patched[i:i+4] = target[i:i+4]
    return bytes(patched) == target


# Independent linked code witnesses, offsets within RE-002 linked-code.bin.
LINKS = {
    0x510d230: ('json-compound-writers', 3123),
    0x50a3510: ('json-string-writers', 3360),
    0x5963a10: ('sort-reverse', 252537),
    0x51318d0: ('json-variant-ends', 4000),
    0x5115a20: ('json-serializer-ends', 5610),
    0x1680e60: ('sysroot-call', 3304),
    0x1681da0: ('p256-keccak-sha2', 0),
}


def resolve(t, start, obj):
    for address, (slug, offset) in LINKS.items():
        source = BASE.parent / f'RE-002-node115-{slug}-link/linked-code.bin'
        body = t.body(address)
        require(body and source.read_bytes()[offset:offset+len(body)] == body, slug)

    callers = SCOPE[start][3]
    require(all(t.at(pc, 1) == bytes([232]) and t.operand(pc, 1) == start for pc in callers),
            'call sites')
    # Neither of the two parents is consulted for these bindings.
    keys = [t.operand(pc, 3) for pc in
            (0x50c2374, 0x50c9561, 0x50c9689, 0x50c4885, 0x50c27b3, 0x50c44ee)]
    names = ('id', 'keywordToValue', 'deployerFeeScale', 'quoteToken', 'nameAndDescription', '\n')
    require(all(t.at(a, len(n)) == n.encode() for a, n in zip(keys, names)), 'keys')
    require(keys[1:4] == [t.operand(pc, 3) for pc in (0x50c9929, 0x50c9973, 0x50ca35a)], 'siblings')
    key, number, copy, escape, pair, side, msg, loc, panic, reserve, add, plus = [
        t.operand(0x50bf960, i) for i in (102, 181, 227, 365, 644, 671, 709, 716, 727, 757, 1116, 1122)]
    extend = t.operand(0x50c44fd, 1)
    sub, minus = t.operand(0x50c5a74, 3), t.operand(0x50c5a7b, 2)
    require([number, key, escape, side, pair, extend, reserve] ==
            [0x4dfe400, 0x510d230, 0x50a3510, 0x5115180, 0x50bc7c0, 0x5b2c010, 0x5963a10],
            'helpers')
    require(t.at(msg, 40) == b'internal error: entered unreachable code', 'panic text')
    seq = 0x502e380
    folder = BASE.parent/'RE-002-i3929-pair-store-json-seq'
    row = next_one(r for r in json.loads((folder/'census.json').read_bytes())['records']
                   if r['start'] == seq)
    code = (folder/'bodies.bin').read_bytes()[row['source_offset']:][:2080]
    require(R.digest(code) == row['source_body_sha256'] and qualified(t, seq, code, row['relocations']),
            'pair-store witness')
    dyn = next_one(s for s in t.sections if s['name'] == '.rela.dyn')
    entries = {a: (info, val) for a, info, val in R.rows(t.at(dyn['address'], dyn['size']))
               if a in (loc, add, sub, panic, plus, minus, copy)}
    require(entries[copy] == (7 << 32 | 6, 0) and entries[panic] == (8, 0x1680e60)
            and entries[plus] == (8, 0x1681da0) and entries[minus] == (8, 0x1681e40), 'slots')
    syms, strings = [next_one(s for s in t.sections if s['name'] == name)['address']
                     for name in ('.dynsym', '.dynstr')]
    name = struct.unpack('<I', t.at(syms + 7*24, 4))[0]
    require(t.at(strings + name, 7) == b'memcpy\0', 'memcpy')
    for addr, line, col in ((loc, 664, 42), (add, 2022, 9), (sub, 2032, 9)):
        info, path = entries[addr]
        _, size, l, c = struct.unpack('<QQII', t.at(addr, 24))
        require(info == 8 and (l, c) == (line, col) and
                t.at(path, size).endswith(b'/serde_json/src/ser.rs'), 'Location')

    symbols = {'13serialize_key': key, '27format_escaped_str_contents': escape,
               '21do_reserve_and_handle': reserve, 'memcpy': copy, '5panic': panic,
               'add_overflow': plus, 'sub_overflow': minus, 'u64$GT$5write': number,
               '15serialize_field': side, '11collect_seq': seq,
               'T1$RP$$GT$9serialize': pair, '17extend_from_slice': extend}
    fields = obj['fields']
    require(len(fields) == (28 if start == 0x50c9a90 else 24), 'fields')
    dest, children = [], {}
    for j, f in enumerate(fields):
        k, v = f['referent']
        if k == 'bytes':
            addr = next_one(a for a in (*keys, msg) if t.at(a, len(v)//2) == bytes.fromhex(v))
        elif k == 'data':
            following = fields[j+1]['referent'][1]
            addr = next_one(a for name, a in [('5panic', loc), ('add_overflow', add),
                                               ('sub_overflow', sub)] if following.endswith(name))
        else:
            require(k == 'symbol', 'unexpected field')
            addr = next_one(a for name, a in symbols.items() if v.endswith(name))
            if f['kind'] == 4:
                h = obj['helpers'][v]
                code = bytes.fromhex(h['code'])
                length = len(t.body(addr))
                children[addr] = [len(code), length, len(code) == length and qualified(t, addr, code, h['fields'])]
        require(f['kind'] == (2 if k != 'symbol' else 9 if addr in (panic, plus, minus, copy) else 4),
                'type')
        dest.append(addr)
    return dest, children, entries, callers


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
    text = next_one(s for s in t.sections if s['name'] == '.text')
    trials = []
    try:
        for pad in (0, 255):
            t.data = bytearray(data)
            for va, (n, *_) in SCOPE.items():
                delta = va - text['address']
                require(0 <= delta <= text['size']-n, 'text')
                offset = text['offset'] + delta
                t.data[offset:offset+n] = bytes([pad])*n
            params = resolve(t, start, obj)
            trials.append((*params, place(start, obj, params[0])))
    finally:
        t.data = data
    require(trials[0] == trials[1], 'withholding')
    dest, children, entries, callers, body = trials[0]
    for a, values in children.items():
        print(hex(a), 'same-build size, target size, qualified', *values)
    target = t.body(start)
    require(target == body, 'placed bytes')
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
    print('Probe locations', obj['locations'], 'node', [[664, 42], [2022, 9], [2032, 9]])
    print('Inbound calls', *map(hex, callers))
    print('Stable 00/ff. CIE and CFI agree, no LSDA. Rejected all wrong destinations, endpoints and +/-1 lengths.')
    source = bytes.fromhex(obj['code'])
    refs = [{k: f[k] for k in ('offset', 'kind', 'width', 'addend')} for f in obj['fields']]
    require(qualified(t, start, source, refs), 'compiler comparison')
    row = dict(start=start, end=start+size, source_offset=base, raw=raw,
               source_body_sha256=R.digest(source), sha256=R.digest(target), relocations=refs)
    return dict(destinations=dest, helper_checks=children, dynamic=entries, calls=callers), row, source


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
                            label=f'{name} pretty JSON writer ({a:#x})',
                            start=a, end=r['end'], target_body_sha256=r['sha256'], source=source,
                            source_kind='rustc 1.95.0 serde 1.0.229 + serde_json 1.0.154 ThinLTO, outlined key, inline formatter end, both writers withheld',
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
    p.add_argument('--builds', type=Path, nargs=2)
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    args = p.parse_args()
    print('Node 115', R.SHA)
    t = R.Image(R.NODE.read_bytes())
    if args.builds:
        a, b = args.builds
        objects = [extract(a, va) for va in SCOPE]
        require(a.resolve() != b.resolve() and objects == [extract(b, va) for va in SCOPE],
                'compiler records')
        print('Two clean builds agree on code, fields, children and frame.')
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
