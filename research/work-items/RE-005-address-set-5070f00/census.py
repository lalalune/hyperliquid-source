"""RE-005 #3912. Compare pretty JSON entries and field with all three bodies withheld."""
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

WINDOW_PREFIX = 'node115-aw-address-set-'
SHARD = ROOT / 'research/byte-windows/dep-vendored-crates-06.json'
TARGETS = (0x5070f00, 0x5092280)
SIZE = 1234
FIELD = 0x50a1ba0
LENGTH = 1085
SITES = ((0x4d746a0, 0x4d747a9, FIELD, 'current'),
         (0x5611d80, 0x5611eb0, 0x5070f00, 'broadcasters'),
         (0x5611d80, 0x5611e54, 0x5092280, 'allowed_validators'),
         (0x5611d80, 0x56120cc, 0x5092280, 'disabled_validators'),
         (0x593e940, 0x593e9ff, 0x5092280, 'hv'),
         (0x53ce030, 0x53ce0e7, 0x5015930, 'childVaultAddresses'))


def frame(data, rows, start, size=SIZE):
    row, = [r for r in rows if r['start'] == start]
    require(row['end'] == start+size and row['lsda'] is None, 'FDE or LSDA')
    sec, = [s for s in R.sections(data) if s['name'] == '.eh_frame']
    def record(va):
        i = va-sec['address']+sec['offset']
        return data[i:i+4+struct.unpack_from('<I', data, i)[0]]
    cie, fde = record(row['cie']), record(row['fde'])
    require(cie[9:12] == b'zR\0' and fde[16] == 0, 'CIE encoding')
    return dict(cie=cie.hex(), instructions=fde[17:].hex())


def extract(folder, field=False):
    release = folder / R.TRIPLE / 'release'
    functions = []
    for path in sorted((release/'deps').glob('indented-*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            functions.extend(R.read_object(path)[0])
    size = LENGTH if field else SIZE
    marker = '8as_field' if field else '15serialize_entry'
    name, body, fields = next_one((n, b, f) for n, b, f in functions if marker in n and len(b) == size)
    caller = None
    if not field:
        caller, = {n for n, _, refs in functions for _, w in refs if w == ('symbol', name)}
        require('NetChildVaultPositionsAction' in caller, 'probe caller')
    binary = release/'indented'
    row = next_one(line.split() for line in subprocess.check_output(['nm', '-S', binary], text=True).splitlines()
                   if line.endswith(' '+name))
    require(int(row[1], 16) == size, 'symbol extent')
    data = binary.read_bytes()
    cfi = frame(data, R.eh_frame_records(data)[1], int(row[0], 16), size)
    helpers = {}
    for f, (kind, value) in fields:
        if f['kind'] == 4:
            code, refs = next_one((b, rel) for n, b, rel in functions if n == value)
            helpers[R.short(value)] = dict(code=code.hex(), fields=[r for r, _ in refs])
    return dict(symbol=R.short(name), caller=R.short(caller) if caller else None, code=body.hex(), frame=cfi, helpers=helpers,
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


def witnesses(image, obj):
    # Use the retained collect_seq build twice and check all 18 destinations.
    rows = json.loads((BASE/'comparison.json').read_bytes())['records']
    data = (BASE/'bodies.bin').read_bytes()
    vectors = []
    for a in (0x5015930, 0x5062510):
        r = next_one(r for r in rows if r['start'] == a)
        s = r['source_offset']
        code = data[s:s+1085]
        require(R.digest(code) == '2f8dbcbf98972f8fdab6d863479587e87c6da95be05787fe029ac48288b03672'
                and qualified(image, a, code, r['relocations']), 'collect_seq')
        vectors.append([image.operand(a, f['offset']) for f in r['relocations']])
    require(vectors[0] == vectors[1] and len(vectors[0]) == 18, 'sequence peers')
    v = vectors[0]
    # The newtype entry independently supplies key, message, location and panic.
    key, msg, loc, panic = [image.operand(0x506b0f0, i) for i in (18, 156, 163, 174)]
    require(key == image.operand(0x53ce030, 0x75), 'action key')
    require(v[2] == image.operand(0x506b0f0, 122) and
            v[3] == image.operand(0x506b0f0, 198), 'memcpy and reserve')
    require(image.at(msg, 40) == b'internal error: entered unreachable code', 'message')
    expected = {loc: (664, 42), v[14]: (1979, 9), v[16]: (1989, 9)}
    dyn, = [s for s in image.sections if s['name'] == '.rela.dyn']
    entries = {a: (info, add) for a, info, add in R.rows(image.at(dyn['address'], dyn['size']))
               if a in (*expected, v[2], panic, v[15], v[17])}
    for a, pair in expected.items():
        kind, path = entries[a]
        _, size, line, col = struct.unpack('<QQII', image.at(a, 24))
        require(kind == 8 and (line, col) == pair and image.at(path, size).endswith(b'/serde_json/src/ser.rs'),
                'Location')
    require(entries[v[2]] == (7 << 32 | 6, 0) and entries[panic] == (8, 0x1680e60) and
            entries[v[15]] == (8, 0x1681da0) and entries[v[17]] == (8, 0x1681e40), 'slots')
    # Field order follows the two compiled serializers. The entry has one extra reserve.
    dest = [key, *v[:11], msg, loc, panic, *v[11:14], v[3], *v[14:]]
    require(len(dest) == len(obj['fields']) == 23, 'field count')
    checks = {}
    for f, address in zip(obj['fields'], dest):
        kind, value = f['referent']
        if f['kind'] == 4:
            child = obj['helpers'][value]
            body = bytes.fromhex(child['code'])
            checks[address] = [len(body), len(image.body(address)),
                               len(body) == len(image.body(address)) and qualified(image, address, body, child['fields'])]
        elif kind == 'bytes':
            require(bytes.fromhex(value) == image.at(address, len(value)//2), 'literal')
        elif kind == 'data':
            require(address in expected, 'unidentified data')
        else:
            require(value.endswith({v[2]: 'memcpy', panic: '5panic', v[15]: 'add_overflow',
                                    v[17]: 'sub_overflow'}[address]), 'slot symbol')
    require(checks == {0x510d230: [520, 520, True], 0x5138730: [502, 534, False],
                       0x5963a10: [127, 142, False], 0x4e1c140: [260, 260, True]}, 'helper comparison')
    field = obj['field']
    require(len(field['fields']) == 18 and R.digest(bytes.fromhex(obj['code'])) ==
            'cfa6e575d50a74ccd6c69471b06ccf16500820c41381ae2a7b654e91dddda8c2', 'entry or field')
    for f, prior, addr in zip(field['fields'], r['relocations'], v, strict=True):
        require(all(f[k] == prior[k] for k in ('offset', 'width', 'kind', 'addend')), 'field layout')
        match = next_one({tuple(e['referent']) for e, d in zip(obj['fields'], dest) if d == addr})
        require(tuple(f['referent']) == match, 'field symbol')
        if f['kind'] == 4:
            child = field['helpers'][match[1]]
            require(qualified(image, addr, bytes.fromhex(child['code']), child['fields']), 'field helper')
    changed = [i for i, (x, y) in enumerate(zip(code, bytes.fromhex(field['code']), strict=True)) if x != y]
    require(changed == [19, 22, 39, 96, 110, 117, 121, 125],
            'argument order control')
    return dest, checks, entries, v, changed


def place(a, obj, dest):
    code = bytearray.fromhex(obj['code'])
    require(len(code) == (LENGTH if a == FIELD else SIZE), 'STT_FUNC extent')
    for f, addr in zip(obj['fields'], dest, strict=True):
        i = f['offset']
        require(f['width'] == 4 and f['kind'] in (2, 4, 9) and f['addend'] == -4
                and code[i:i+4] == bytes(4), 'object field')
        struct.pack_into('<i', code, i, addr-a-i-4)
    return bytes(code)


def compare(image, obj):
    original = image.data
    frames = R.eh_frame_records(original)[1]
    text, = [s for s in image.sections if s['name'] == '.text']
    trials = []
    try:
        for pad in (0, 255):
            image.data = bytearray(original)
            for a in (*TARGETS, FIELD):
                size = image.ends[a]-a
                offset = a-text['address']
                require(0 <= offset <= text['size']-size, '.text')
                i = offset+text['offset']
                image.data[i:i+size] = bytes([pad])*size
            dest, checks, entries, v, changed = witnesses(image, obj)
            trials.append((dest, checks, entries, v, changed, place(FIELD, obj["field"], v), [place(a, obj, dest) for a in TARGETS]))
    finally:
        image.data = original
    require(trials[0] == trials[1], 'unstable placement')
    dest, checks, entries, v, changed, result, bodies = trials[0]
    print('helper VA, compiled length, target length, qualified')
    for a, values in checks.items():
        print(hex(a), *values)
    calls = []
    for caller, site, callee, key in SITES:
        require(caller <= site <= image.ends[caller]-5 and image.at(site, 1) == b'\xe8'
                and image.operand(site, 1) == callee, 'caller')
        lea = next_one(i for i in range(site-100, site-6)
                       if image.at(i, 3) == b'\x48\x8d\x35' and image.at(image.operand(i, 3), len(key)) == key.encode())
        require(b'\xba'+struct.pack('<I', len(key)) in image.at(lea+7, site-lea-7), 'key length')
        calls.append(dict(caller=caller, site=site, callee=callee, key=key, lea=lea, literal=image.operand(lea, 3)))
        print(hex(site), key, hex(callee))
    doc = dict(target_sha256=R.SHA, compiler=obj, destinations=dest, helper_checks=checks,
               dynamic=entries, calls=calls, records=[])
    doc['entries'] = []
    doc['field_destinations'] = v
    doc['argument_differences'] = changed
    output = bytearray()
    for a, placed in zip(TARGETS, bodies):
        t = image.body(a)
        require(t == placed and len(t) == SIZE, 'placement')
        require(frame(original, frames, a) == obj['frame'], 'CFI')
        for i in range(len(dest)):
            altered = dest.copy()
            altered[i] += 1
            require(place(a, obj, altered) != t, 'wrong destination')
        for i in (0, SIZE-1):
            bad = bytearray(placed)
            bad[i] ^= 1
            require(bytes(bad) != t, 'endpoint corruption')
        require(placed[:-1] != t and placed+bytes(1) != t and bodies[0] != bodies[1], 'extent or twin')
        raw = sum(x == y for x, y in zip(bytes.fromhex(obj['code']), t, strict=True))
        print(hex(a), hex(a+SIZE), 'object', raw, 'placed', SIZE, 'fields', len(dest))
        doc['entries'].append(dict(start=a, end=a+SIZE, sha256=R.digest(placed), raw=raw, offset=len(output)))
        output.extend(placed)
    field = obj['field']
    require(result == image.body(FIELD) and frame(original, frames, FIELD, LENGTH) == field['frame'], 'field or CFI')
    for symbol, helper in field['helpers'].items():
        print('field helper', symbol[-31:], len(helper['code'])//2, 'qualified, fields', len(helper['fields']))
    for i in range(len(v)):
        bad = v.copy()
        bad[i] += 1
        require(place(FIELD, field, bad) != result, 'wrong field destination')
    for i in [0, LENGTH-1, *changed]:
        bad = bytearray(result)
        bad[i] ^= 1
        require(bad != image.body(FIELD), 'field mutation')
    require(result[:-1] != image.body(FIELD) and result+bytes(1) != image.body(FIELD), 'field boundary')
    require(image.at(0x501d0ad, 1) == b'\xe8' and image.operand(0x501d0ad, 1) == FIELD
            and 0x501d0ad+5 <= image.ends[0x501ccc0], 'second field caller')
    raw = sum(x == y for x, y in zip(bytes.fromhex(field['code']), result, strict=True))
    doc['records'].append(dict(start=FIELD, end=FIELD+LENGTH, offset=len(output), raw=raw, sha256=R.digest(result)))
    output.extend(result)
    print(hex(FIELD), hex(FIELD+LENGTH), 'object', raw, 'placed', LENGTH, 'fields', len(v))
    print('collector control differs at offsets', changed)
    print('00/ff withholding stable. CIE and CFI equal. Rejected 64 wrong destinations, endpoints, lengths +/-1 and swapped entries.')
    return doc, output


def build_delta(records, bodies_sha, census_sha):
    pins = {REL+'/bodies.bin': bodies_sha, REL+'/census.json': census_sha}
    windows = []
    require(tuple(r['start'] for r in records) == (FIELD,), 'scope')
    for r in records:
        a = r['start']
        require(r['end'] == a+LENGTH, 'bounds')
        source = dict(path=REL+'/bodies.bin', encoding='binary', offset=r['offset'],
                      length=LENGTH, body_sha256=r['sha256'])
        windows.append(dict(id=WINDOW_PREFIX+format(a, 'x'), component='foundation', dependency='vendored-crates', target='node115',
                            label=f'serde_json pretty field writer for a tree of addresses ({a:#x})',
                            start=a, end=r['end'], target_body_sha256=r['sha256'], source=source,
                            source_kind='rustc 1.95.0 serde 1.0.229 + serde_json 1.0.154 ThinLTO, inlined collect_seq, three ranges withheld',
                            boundary_basis='Complete .text FDE, matching STT_FUNC, CIE and CFI, no LSDA',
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
    p.add_argument('--builds', type=Path, nargs=4)
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    args = p.parse_args()
    print('Node 115', R.SHA)
    t = R.Image(R.NODE.read_bytes())
    if args.builds:
        a, b, c, d = args.builds
        obj = extract(a)
        require(a.resolve() != b.resolve() and obj == extract(b), 'compiler records')
        obj['field'] = extract(c, True)
        require(len({x.resolve() for x in args.builds}) == 4 and obj['field'] == extract(d, True), 'field builds')
        print('Both pairs of builds agree including direct helper records.')
    else:
        require(not args.write and not args.register, 'need two builds')
        obj = json.loads((HERE/'census.json').read_bytes())['compiler']
    doc, output = compare(t, obj)
    for name, data in [('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()), ('bodies.bin', output)]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
    if args.register:
        register(doc['records'])


if __name__ == '__main__':
    main()
