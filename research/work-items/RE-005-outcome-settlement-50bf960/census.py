"""RE-005 #3912. Resolve the pretty OutcomeSettlement writer without its target code."""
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

WINDOW_PREFIX = 'node115-aw-outcome-settlement-'
SHARD = ROOT / 'research/byte-windows/fp-action-wire.json'
FIELD = 0x50bf960
LENGTH = 1126


def frame(data, rows, start, size=LENGTH):
    row, = [r for r in rows if r['start'] == start]
    require(row['end'] == start+size and row['lsda'] is None, 'FDE or LSDA')
    sec, = [s for s in R.sections(data) if s['name'] == '.eh_frame']
    def record(va):
        i = va-sec['address']+sec['offset']
        return data[i:i+4+struct.unpack_from('<I', data, i)[0]]
    cie, fde = record(row['cie']), record(row['fde'])
    require(cie[9:12] == b'zR\0' and fde[16] == 0, 'CIE encoding')
    return dict(cie=cie.hex(), instructions=fde[17:].hex())


def extract(folder):
    release = folder / R.TRIPLE / 'release'
    functions = []
    for path in sorted((release/'deps').glob('indented-*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            functions.extend(R.read_object(path)[0])
    size = LENGTH
    name, body, fields = next_one((n, b, f) for n, b, f in functions if '10settlement' in n)
    require(len(body) == LENGTH, 'object length')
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
    return dict(symbol=R.short(name), code=body.hex(), frame=cfi, helpers=helpers,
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
    0x5115a20: ('json-serializer-ends', 5610),
    0x1680e60: ('sysroot-call', 3304),
    0x1681da0: ('p256-keccak-sha2', 0),
}


def resolve(t, obj):
    for address, (slug, offset) in LINKS.items():
        source = BASE.parent / f'RE-002-node115-{slug}-link/linked-code.bin'
        body = t.body(address)
        require(body and source.read_bytes()[offset:offset+len(body)] == body, slug)

    # The sequence collector calls this function with its tree element.
    collector = 0x50379a0
    records = json.loads((BASE/'comparison.json').read_bytes())['records']
    r = next_one(row for row in records if row['start'] == collector)
    caller = (BASE/'bodies.bin').read_bytes()[r['source_offset']:][:1050]
    require(R.digest(caller) == '15d3410fdc230c20fa5907eadbb0c3860348a4e77e07bac2044e01e85c210207'
            and qualified(t, collector, caller, r['relocations']), 'collector')
    require(r['relocations'][4]['offset'] == 546 and 'OutcomeSettlement' in r['refers'][4][1]
            and t.at(collector+545, 1) == b'\xe8' and t.operand(collector, 546) == FIELD, 'caller')
    # Corroborate all four literals using both neighboring writers.
    keys = [t.operand(a, 3) for a in (0x50bfe23, 0x50bfebb, 0x50bff34, 0x50bffd2)]
    require(keys == [t.operand(a, 3) for a in (0x50c05fa, 0x50c063f, 0x50c067e, 0x50c06bd)], 'keys')
    names = ('outcome', 'settleFraction', 'details', 'nameAndDescription')
    require(all(t.at(a, len(n)) == n.encode() for a, n in zip(keys, names)), 'key bytes')
    number = t.operand(0x50bfe81, 1)
    key, copy, msg, loc, panic = [t.operand(0x506b0f0, i) for i in (18, 122, 156, 163, 174)]
    escape, side, pair, end, reserve, add, plus = [
        t.operand(0x50c1800, i) for i in (0xd2, 0x220, 0x39a, 0x4ca, 0x515, 0x6db, 0x6e1)]
    require([number, key, escape, side, pair, end, reserve] ==
            [0x4dfe400, 0x510d230, 0x50a3510, 0x5115180, 0x50bc7c0, 0x5115a20, 0x5963a10], 'helpers')
    require(t.at(msg, 40) == b'internal error: entered unreachable code', 'panic text')
    side_dir = BASE.parent/'RE-005-side-names-5115180'
    require(t.body(side) == (side_dir/'bodies.bin').read_bytes(), 'sideNames placement')
    dyn = next_one(s for s in t.sections if s['name'] == '.rela.dyn')
    entries = {a: (info, val) for a, info, val in R.rows(t.at(dyn['address'], dyn['size']))
               if a in (loc, add, panic, plus, copy)}
    require(entries[copy] == (7 << 32 | 6, 0) and entries[panic] == (8, 0x1680e60)
            and entries[plus] == (8, 0x1681da0), 'dynamic slots')
    for addr, line, col in ((loc, 664, 42), (add, 2022, 9)):
        info, path = entries[addr]
        _, size, l, c = struct.unpack('<QQII', t.at(addr, 24))
        require(info == 8 and (l, c) == (line, col) and
                t.at(path, size).endswith(b'/serde_json/src/ser.rs'), 'Location')

    symbols = {'13serialize_key': key, '27format_escaped_str_contents': escape,
               '21do_reserve_and_handle': reserve, 'memcpy': copy, '5panic': panic,
               'add_overflow': plus, '10side_names': side, 'u64$GT$5write': number,
               'T1$RP$$GT$9serialize': pair, 'SerializeStruct$GT$3end': end}
    fields = obj['fields']
    require(len(fields) == 30, 'field count')
    dest, children = [], {}
    for j, f in enumerate(fields):
        k, v = f['referent']
        if k == 'bytes':
            addr = next_one(a for a in (*keys, msg) if t.at(a, len(v)//2) == bytes.fromhex(v))
        elif k == 'data':
            following = fields[j+1]['referent'][1]
            addr = next_one(a for name, a in [('5panic', loc), ('add_overflow', add)] if following.endswith(name))
        else:
            require(k == 'symbol', 'unexpected field')
            addr = next_one(a for name, a in symbols.items() if v.endswith(name))
            if f['kind'] == 4:
                h = obj['helpers'][v]
                code = bytes.fromhex(h['code'])
                length = len(t.body(addr))
                children[addr] = [len(code), length, len(code) == length and qualified(t, addr, code, h['fields'])]
                if addr == side:
                    placed = json.loads((side_dir/'census.json').read_bytes())['compiler']
                    require(h['code'] == placed['code'] and h['fields'] ==
                            [{k: v for k, v in r.items() if k != 'referent'} for r in placed['fields']], 'side build')
        require(f['kind'] == (2 if k != 'symbol' else 9 if addr in (panic, plus, copy) else 4), 'type')
        dest.append(addr)
    return dest, children, entries, [collector+545]


def place(obj, destinations):
    b = bytearray.fromhex(obj['code'])
    require(len(b) == LENGTH, 'extent')
    for f, addr in zip(obj['fields'], destinations, strict=True):
        i = f['offset']
        require(f['width'] == 4 and f['addend'] == -4 and b[i:i+4] == bytes(4), 'object field')
        struct.pack_into('<i', b, i, addr-FIELD-i-4)
    return bytes(b)


def compare(t, obj):
    data = t.data
    require(frame(data, R.eh_frame_records(data)[1], FIELD) == obj['frame'], 'unwind')
    text = next_one(s for s in t.sections if s['name'] == '.text')
    delta = FIELD-text['address']
    require(0 <= delta <= text['size']-LENGTH, 'text')
    offset = text['offset']+delta
    trials = []
    try:
        for pad in (0, 255):
            t.data = bytearray(data)
            t.data[offset:offset+LENGTH] = bytes([pad])*LENGTH
            params = resolve(t, obj)
            trials.append((*params, place(obj, params[0])))
    finally:
        t.data = data
    require(trials[0] == trials[1], 'withholding')
    dest, children, entries, callers, body = trials[0]
    for a, values in children.items():
        print(hex(a), 'same-build size, target size, qualified', *values)
    target = t.body(FIELD)
    require(target == body, 'placed bytes')
    for i in range(len(dest)):
        wrong = dest.copy()
        wrong[i] += 1
        require(place(obj, wrong) != target, 'wrong destination')
    for i in (0, LENGTH-1):
        bad = bytearray(body)
        bad[i] ^= 1
        require(bad != target, 'endpoint')
    require(body[:-1] != target and body+b'\0' != target, 'extent changes')
    raw = sum(x == y for x, y in zip(bytes.fromhex(obj['code']), target, strict=True))
    print(hex(FIELD), hex(FIELD+LENGTH), 'object', raw, 'placed', LENGTH, 'fields', len(dest))
    print('Inbound calls', *map(hex, callers))
    print('Stable 00/ff. CIE and CFI agree, no LSDA. Rejected 30 wrong destinations, endpoints and +/-1 lengths.')
    source = bytes.fromhex(obj['code'])
    refs = [{k: f[k] for k in ('offset', 'kind', 'width', 'addend')} for f in obj['fields']]
    require(qualified(t, FIELD, source, refs), 'compiler comparison')
    row = dict(start=FIELD, end=FIELD+LENGTH, source_offset=0, raw=raw,
               source_body_sha256=R.digest(source), sha256=R.digest(target), relocations=refs)
    return dict(target_sha256=R.SHA, compiler=obj, destinations=dest, helper_checks=children,
                dynamic=entries, calls=callers, records=[row]), source


def build_delta(records, bodies_sha, census_sha):
    pins = {REL+'/bodies.bin': bodies_sha, REL+'/census.json': census_sha}
    windows = []
    require(tuple(r['start'] for r in records) == (FIELD,), 'scope')
    for r in records:
        a = r['start']
        require(r['end'] == a+LENGTH, 'bounds')
        source = dict(path=REL+'/bodies.bin', encoding='binary', offset=r['source_offset'],
                      length=LENGTH, body_sha256=r['source_body_sha256'])
        windows.append(dict(id=WINDOW_PREFIX+format(a, 'x'), component='action-wire', target='node115',
                            label=f'OutcomeSettlement pretty JSON writer ({a:#x})',
                            start=a, end=r['end'], target_body_sha256=r['sha256'], source=source,
                            source_kind='rustc 1.95.0 serde 1.0.229 + serde_json 1.0.154 ThinLTO, outlined key, sideNames and struct end, parent withheld',
                            boundary_basis='Complete .text FDE, matching STT_FUNC, CIE and CFI, no LSDA',
                            relocations=dict(path=REL+'/census.json', pointer=['records', 0, 'relocations']),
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
        obj = extract(a)
        require(a.resolve() != b.resolve() and obj == extract(b), 'compiler records')
        print('Two clean builds agree on code, fields, children and frame.')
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
