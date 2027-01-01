"""RE-005 #3912. Withhold the compact Template writer and check its compiler object."""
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

WINDOW_PREFIX = 'node115-aw-compact-template-'
SHARD = ROOT / 'research/byte-windows/fp-action-wire.json'
SCOPE = {
    0x50c2320: (2851, "8template17h", "Template", [0x5008771, 0x50087c6, 0x50c63b7, 0x50c6c0c]),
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
            helpers[str(f['offset'])] = dict(code=code.hex(), fields=[r for r, _ in refs])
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
    require(locations == [[2384, 38]], 'panic Location')
    return dict(locations=locations, symbol=R.short(name), code=body.hex(), frame=cfi, helpers=helpers,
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
    0x1680e60: ('sysroot-call', 3304),
    0x50a3510: ('json-string-writers', 3360),
    0x5963a10: ('sort-reverse', 252537),
}


def resolve(t, start, obj):
    for address, (slug, offset) in LINKS.items():
        source = BASE.parent / f'RE-002-node115-{slug}-link/linked-code.bin'
        body = t.body(address)
        require(body and source.read_bytes()[offset:offset+len(body)] == body, slug)

    callers = SCOPE[start][3]
    require(all(t.at(pc, 1) == bytes([232]) and t.operand(pc, 1) == start for pc in callers),
            'call sites')
    # Use the pretty companion's operands, never the compact writer's.
    keys = [t.operand(pc, 3) for pc in (0x50c1858, 0x50c18f7, 0x50c1994, 0x50c19c9,
                                        0x50c1a37, 0x50c1a8f, 0x50c1b43, 0x50c1bac)]
    names = ('id', 'role', 'question', 'standaloneOutcome', 'questionOutcome', 'parent',
             'nameAndDescription', 'keywordToHint')
    require(all(t.at(a, len(n)) == n.encode() for a, n in zip(keys, names, strict=True)), 'keys')
    calls = (0x50bfe32, 0x50bffe1, 0x50bfff5, 0x50cbbd3)
    require(all(t.at(pc, 1) == b'\xe8' for pc in calls), 'sibling calls')
    escape, pair, side, reserve = [t.operand(pc, 1) for pc in calls]
    require([escape, pair, side, reserve] ==
            [0x50a3510, 0x51156a0, 0x5114e20, 0x5963a10], 'callees')

    # The sequence writer calls one HintKind serializer from each loop path.
    seq = 0x5050fe0
    hint = 0x547bb00
    require(len(t.body(seq)) == 1569 and len(t.body(hint)) == 637, 'child extents')
    for pc, callee in [(0x50511dd, hint), (0x5051346, hint),
                       (0x5051197, escape), (0x50512f8, escape)]:
        require(t.at(pc, 1) == b'\xe8' and t.operand(pc, 1) == callee, 'sequence calls')
    table = t.operand(hint+4, 3)
    require(table == 0x926550, 'hint table')
    labels = ('dateTime', 'date', 'string', 'shortString', 'hlPerp', 'uInt', 'uDecimal')
    for displacement, label in zip(struct.unpack('<7i', t.at(table, 28)), labels, strict=True):
        arm = table + displacement
        require(hint <= arm < hint+637-38 and t.at(arm+31, 3) == b'\x48\x8d\x35', 'hint arm')
        addr = t.operand(arm+31, 3)
        length = 0x547bc4f if len(label) == 8 else arm+38
        require(t.at(length, 5) == b'\xba'+struct.pack('<I', len(label))
                and t.at(addr, len(label)) == label.encode(), 'hint key')

    msg, loc = [t.operand(pc, 3) for pc in (0x5131ab5, 0x5131abc)]
    require(t.at(msg, 40) == b'internal error: entered unreachable code', 'panic text')
    syntax, panic = [t.operand(pc, 2) for pc in (0x50c003d, 0x5131ac8)]
    dyn = next_one(s for s in t.sections if s['name'] == '.rela.dyn')
    slots = {a: (info, val) for a, info, val in R.rows(t.at(dyn['address'], dyn['size']))
             if a in (syntax, panic, loc)}
    require(slots[syntax] == (8, 0x5c54800) and slots[panic] == (8, 0x1680e60)
            and len(t.body(0x5c54800)) == 121, 'dynamic slots')
    info, path = slots[loc]
    _, n, line, col = struct.unpack('<QQII', t.at(loc, 24))
    require(info == 8 and (line, col) == (768, 42)
            and t.at(path, n).endswith(b'/serde_json/src/ser.rs'), 'variant panic location')

    symbols = {'10escape_vec': escape, '21do_reserve_and_handle': reserve,
               '10side_names': side, '11named_field': pair, '11collect_seq': seq,
               'Error6syntax': syntax, '5panic': panic}
    fields = obj['fields']
    require(len(fields) == 59, 'fields')
    dest, children = [], {}
    for f in fields:
        k, v = f['referent']
        if k == 'bytes':
            addr = next_one(a for a, n in zip([*keys, msg], [*names, "internal error: entered unreachable code"])
                            if n.encode().hex() == v)
        elif k == 'data':
            addr = loc
        else:
            require(k == 'symbol', 'unexpected field')
            addr = next_one(a for name, a in symbols.items() if v.endswith(name))
            if f['kind'] == 4:
                h = obj['helpers'][str(f['offset'])]
                code = bytes.fromhex(h['code'])
                length = len(t.body(addr))
                children[addr] = [len(code), length, len(code) == length and qualified(t, addr, code, h['fields'])]
        require(f['kind'] == (2 if k != 'symbol' else 9 if addr in (panic, syntax) else 4), 'type')
        dest.append(addr)
    require(dest == [keys[0], escape, escape, keys[1], escape, keys[2], escape, keys[3], escape,
                     side, keys[4], escape, keys[5], escape, escape, keys[6], pair,
                     keys[7], escape, seq, syntax] + [reserve]*33 + [msg, loc, panic, reserve, reserve],
            'operand order')
    other = obj['other_pair']
    for helper in (obj['helpers']['1187'], other):
        require(len(bytes.fromhex(helper['code'])) != len(t.body(pair)), 'pair helper gap')
    return dest, children, callers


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
    dest, children, callers, body = trials[0]
    for a, values in children.items():
        print(hex(a), 'same-build size, target size, qualified', *values)
    print('Second pair helper size', len(bytes.fromhex(obj['other_pair']['code'])))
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
    print('Fixed bytes', size-4*len(dest), 'destinations', *map(hex, dest))
    print("Probe panic location", obj["locations"], "node", [768, 42])
    print('Inbound calls', *map(hex, callers))
    print('Stable 00/ff. CIE and CFI agree, no LSDA. Rejected all wrong destinations, endpoints and +/-1 lengths.')
    source = bytes.fromhex(obj['code'])
    refs = [{k: f[k] for k in ('offset', 'kind', 'width', 'addend')} for f in obj['fields']]
    require(qualified(t, start, source, refs), 'compiler comparison')
    for i in (0, size-1):
        bad = bytearray(source)
        bad[i] ^= 1
        require(not qualified(t, start, bad, refs), 'fixed-byte corruption')
    require(not qualified(t, start, source, refs[1:]), 'omitted field')
    print('Rejected fixed-byte corruption at both ends and omitted first relocation.')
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
    p.add_argument('--builds', type=Path, nargs=2)
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    args = p.parse_args()
    print('Node 115', R.SHA)
    t = R.Image(R.NODE.read_bytes())
    if args.builds:
        a, b = args.builds
        objects = [extract(a, va) for va in SCOPE]
        other = [extract(b, va) for va in SCOPE]
        require(a.resolve() != b.resolve(), 'distinct builds')
        for first, second in zip(objects, other, strict=True):
            # ThinLTO can partition the pair field helper differently. Retain both.
            x = first['helpers'].pop('1187')
            y = second['helpers'].pop('1187')
            require(first == second, 'compiler records')
            first['helpers']['1187'] = x
            first['other_pair'] = y
        print('Two clean builds agree on writer code, fields and frame.')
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
