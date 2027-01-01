"""RE-005 #3912. MessagePack ValidatorL1VoteAction dispatch."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = HERE.relative_to(ROOT).as_posix()
spec = importlib.util.spec_from_file_location(
    'keywords', ROOT/'research/work-items/RE-005-keyword-values-5045cf0/census.py')
K = importlib.util.module_from_spec(spec)
spec.loader.exec_module(K)
R, require, one = K.R, K.require, K.one
from byte_progress import load_registry
from byte_windows_io import replace_windows
import register_census_delta

WINDOW_PREFIX = 'node115-aw-rmp-validator-vote-'
SHARD = K.C.SHARD
START, SIZE = 0x50cbfe0, 1191
SCOPE = {START: (SIZE, 41, 'ValidatorL1VoteAction', [0x528ac14, 0x5302ece, 0x530c029])}
TABLE, SLOT, HEX = 0x91a264, 0x64e4d08, 0x2eabb50
LITERALS = (
    0x91b6aa, 0x91b6ab, 0x91b6ac, 0x91b6ad, 0x91b6ae, 0x91b6af, 0x91b6b0,
    0x91b62a, 0x91b62f, 0x91b63e, 0x91b64c, 0x91b65e, 0x91c1d4,
)
# Linked specialization, measured probe extent, target destination.
HELPERS = {
    ('25serialize_newtype_variant', 168): 0x53001a0,
    ('23serialize_tuple_variant', 164): 0x52f07e0,
    ('9write_str', 1115): 0x57cf860,
    ('10to_hex_raw', 558): HEX,
    ('5to_u8', 78): 0x57d0b20,
    ('25serialize_newtype_variant', 143): 0x52ff1a0,
    ('24serialize_struct_variant', 195): 0x52fe250,
    ('10write_uint', 1763): 0x57d00b0,
    ('10write_uint', 750): 0x57d00b0,
    ('15serialize_field:technicalStaker', 161): 0x526efb0,
    ('15serialize_field:treasuryEvmAddress', 161): 0x526f1d0,
    ('11finish_grow', 233): 0x5963650,
    ('21do_reserve_and_handle', 127): 0x5963a10,
}


def functions(folder):
    for path in sorted((folder/R.TRIPLE/'release/deps').glob('*.o')):
        if path.name.startswith('named-') or 'trading_action_serialize' in path.name:
            if path.read_bytes()[:4] == b'\x7fELF':
                yield from R.read_object(path)[0]


def writer(funcs):
    # Select by the borrowed-writer growth path, independent of byte similarity.
    return one(row for row in funcs if 'ValidatorL1VoteAction$GT$9serialize17h' in row[0]
               and any(k == 'symbol' and '11finish_grow' in v for _, (k, v) in row[2]))


def extract(folder):
    funcs = list(functions(folder))
    name, code, refs = writer(funcs)
    binary = folder/R.TRIPLE/'release/named'
    data = binary.read_bytes()
    nm = [line.split() for line in subprocess.check_output(['nm', '-S', binary], text=True).splitlines()]
    sec = R.sections(data)

    def read(va, n):
        s = one(s for s in sec if s['address'] and s['type'] != 8 and
                s['address'] <= va <= s['address']+s['size']-n)
        i = va - s['address'] + s['offset']
        return data[i:i+n]

    base, size = map(lambda x: int(x, 16), one(l for l in nm if l[-1] == name)[:2])
    require(size == SIZE and K.fixed(code, read(base, size), [f for f, _ in refs]), 'linked writer')
    obj = dict(code=code.hex(), symbol=R.short(name), fields=[], helpers={},
               frame=K.frame(data, R.eh_frame_records(data)[1], base, size))
    linked = {}
    rela = one(s for s in sec if s['name'] == '.rela.dyn')
    rels = {p: (k, val) for p, k, val in R.rows(read(rela['address'], rela['size']))}
    for f, (kind, v) in refs:
        site = base + f['offset']
        dest = site + 4 + struct.unpack('<i', read(site, 4))[0]
        if kind == 'bytes':
            require(read(dest, len(v)//2) == bytes.fromhex(v), 'linked literal')
        elif kind == 'table':
            require([dest+x-base for x in struct.unpack('<7i', read(dest, 28))] == v, 'linked table')
        else:
            require(kind == 'symbol', 'reference kind')
            if f['kind'] == 9:
                require(read(site-2, 2) == b'\xff\x15' and '10to_hex_raw' in v, 'hex call')
                k, dest = rels[dest]
                require(k == 8, 'hex RELATIVE')
            if v not in linked:
                n = int(one(l for l in nm if l[-1] == v and int(l[0], 16) == dest)[1], 16)
                b, fields = one((b, [g for g, _ in r]) for sym, b, r in funcs if sym == v
                                and len(b) == n and K.fixed(b, read(dest, n), [g for g, _ in r]))
                label = R.short(v)
                if label.endswith('15serialize_field'):
                    # Two identically sized specializations. Name by first literal user.
                    kind_before, raw = obj['fields'][-1]['referent']
                    require(kind_before == 'bytes', 'field key')
                    label += ':'+bytes.fromhex(raw).decode('ascii')
                key = label+'/'+str(n)
                require(key not in obj['helpers'], 'duplicate definition')
                obj['helpers'][key] = dict(code=b.hex(), fields=fields)
                linked[v] = (dest, key)
            require(linked[v][0] == dest, 'inconsistent call')
            v = linked[v][1]
        obj['fields'].append(dict(f, referent=[kind, v]))
    return obj


def resolve(t, by_name, start, obj):
    dest = []
    remaining = set(LITERALS)
    literals = {}
    for raw in sorted({bytes.fromhex(v) for f in obj['fields']
                       for k, v in [f['referent']] if k == 'bytes'}, key=lambda x: (-len(x), x)):
        addr = one(a for a in remaining if t.at(a, len(raw)) == raw)
        literals[raw] = addr
        remaining.remove(addr)
    require(not remaining, 'literal pool')
    for pc in SCOPE[start][3]:
        require(t.at(pc, 1) == b'\xe8' and t.operand(pc, 1) == start, 'inbound call')
    last_literal = None
    for f in obj['fields']:
        kind, v = f['referent']
        if kind == 'bytes':
            raw = bytes.fromhex(v)
            require(raw and f['kind'] == 2, 'PC32')
            addr = literals[raw]
            last_literal = raw
        elif kind == 'table':
            require(f['offset'] == 60 and f['kind'] == 2 and len(set(v)) == 7, 'table')
            require([TABLE+x-start for x in struct.unpack('<7i', t.at(TABLE, 28))] == v, 'arm offsets')
            addr = TABLE
        else:
            require(kind == 'symbol', 'reference kind')
            addr = by_name[v]
            uses = {
                0x53001a0: (b'D',), 0x52ff1a0: (b'O',),
                0x526efb0: (b'technicalStaker', b'treasuryStaker'),
                0x526f1d0: (b'treasuryEvmAddress', b'evmRebalanceContract'),
            }
            if addr in uses:
                require(last_literal in uses[addr], 'specialization')
            require(f['kind'] == (9 if addr == HEX else 4), 'call kind')
            if addr == HEX:
                addr = SLOT
        dest.append(addr)
    expected = set(LITERALS) | {TABLE, SLOT} | (set(HELPERS.values())-{HEX})
    require(set(dest) == expected and dest.count(SLOT) == 2, 'coverage')
    return dest


def verify_helpers(t, helpers):
    rela = one(s for s in t.sections if s['name'] == '.rela.dyn')
    slot = one((k, val) for p, k, val in R.rows(t.at(rela['address'], rela['size'])) if p == SLOT)
    require(slot == (8, HEX), 'hex slot')
    by_name = {}
    matched = set()
    for key, h in helpers.items():
        name, n = key.rsplit('/', 1)
        b = bytes.fromhex(h['code'])
        suffix, length = one(pair for pair in HELPERS if name.endswith(pair[0]) and int(n) == pair[1])
        a = HELPERS[suffix, length]
        target = t.body(a)
        require(len(b) == length, 'helper length')
        same = K.fixed(b, target, h['fields'])
        print(hex(a), suffix, length, 'vs', len(target), 'equal outside helper fields', same)
        if same:
            matched.add(a)
        by_name[key] = a
    require(matched == {0x57d0b20, 0x526efb0, 0x526f1d0, 0x5963650}, 'helper results')
    require(len(helpers) == len(set(HELPERS.values())), 'helpers')
    return by_name


def control(t, folder):
    _, b, refs = writer(list(functions(folder)))
    require(len(b) == 1180 and len(refs) == 41 and len(t.body(START)) == 1191, 'control extent')
    require(b[-29:-21] == bytes.fromhex('ba010000004c89f7'), 'constant-folded reserve')
    require(t.at(0x50cc45f, 16) == bytes.fromhex('ba01000000b90100000041b801000000'), 'reserve args')
    print('Rejected', len(b), 'byte control', R.digest(b), 'missing reserve arguments ecx and r8d')


def place(start, obj, destinations):
    size = SCOPE[start][0]
    b = bytearray.fromhex(obj['code'])
    require(len(b) == size, 'extent')
    for f, addr in zip(obj['fields'], destinations, strict=True):
        i = f['offset']
        require(f['width'] == 4 and f['addend'] == -4 and b[i:i+4] == bytes(4), 'object field')
        struct.pack_into('<i', b, i, addr-start-i-4)
    return bytes(b)


def compare(t, frames, start, obj, base, by_name):
    size = SCOPE[start][0]
    data = t.data
    require(K.frame(data, frames, start, size) == obj['frame'], 'unwind')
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
            dest = resolve(t, by_name, start, obj)
            trials.append((dest, place(start, obj, dest)))
    finally:
        t.data = data
    require(trials[0] == trials[1], 'withholding')
    dest, body = trials[0]
    callers = SCOPE[start][3]
    target = t.body(start)
    require(target == body, 'placed bytes')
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
    require(K.C.qualified(t, start, source, refs), 'compiler comparison')
    require(sum(f['kind'] == 2 for f in refs) == 20 and
            sum(f['kind'] == 4 for f in refs) == 19 and
            sum(f['kind'] == 9 for f in refs) == 2, 'relocation classes')
    require(refs[-1]["offset"] == size-15, "reserve call operand")
    for i in (0, size-1):
        bad = bytearray(source)
        bad[i] ^= 1
        require(not K.C.qualified(t, start, bad, refs), 'fixed-byte corruption')
    for index in range(len(refs)):
        require(not K.C.qualified(t, start, source, refs[:index]+refs[index+1:]), 'omitted field')
    print('Rejected corruption of first and last fixed bytes and all single-field omissions.')
    row = dict(start=start, end=start+size, source_offset=base, raw=raw,
               source_body_sha256=R.digest(source), sha256=R.digest(target), relocations=refs)
    return dict(destinations=dest, calls=callers), row, source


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
                            label=f'{name} borrowed MessagePack writer ({a:#x})',
                            start=a, end=r['end'], target_body_sha256=r['sha256'], source=source,
                            source_kind='rustc 1.95.0 serde 1.0.229 + rmp-serde 1.3.0 ThinLTO, borrowed Vec, outlined variant openings, writer withheld',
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


def uint_key(obj):
    f = one(f for f in obj['fields'] if f['offset'] == 810)
    kind, name = f['referent']
    require(kind == 'symbol' and name.startswith('_ZN3rmp6encode4uint10write_uint/'), 'uint symbol')
    return name


def second_build(first, helper):
    # Retain the complete second helper. The primary object and its fields
    # (including the symbol at +810) must be identical across both builds.
    obj = json.loads(json.dumps(first, sort_keys=True))
    name = uint_key(obj)
    require(name.endswith('/1763') and len(helper['code']) == 2*750, 'uint extents')
    del obj['helpers'][name]
    new = name.rsplit('/', 1)[0]+'/750'
    obj['helpers'][new] = helper
    one(f for f in obj['fields'] if f['offset'] == 810)['referent'][1] = new
    return obj


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--builds', type=Path, nargs=3)
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    args = p.parse_args()
    print('Node 115', R.SHA)
    t = R.Image(R.NODE.read_bytes())
    if args.builds:
        a, b, negative = args.builds
        require(len(set(path.resolve() for path in args.builds)) == 3, 'distinct builds')
        objects, repeat = extract(a), extract(b)
        print('Two clean builds. Check the writer and all helpers except write_uint for agreement.')
        control(t, negative)
    else:
        require(not args.write and not args.register, 'need two builds')
        saved = json.loads((HERE/'census.json').read_bytes())
        objects = saved['compiler']
        repeat = second_build(objects, saved['second_uint'])
    frames = R.eh_frame_records(t.data)[1]
    first = uint_key(objects)
    second = uint_key(repeat)
    other = repeat['helpers'][second]
    require(repeat == second_build(objects, other), 'unexpected build difference')
    by_name = verify_helpers(t, objects['helpers'])
    require(not K.fixed(bytes.fromhex(other['code']), t.body(0x57d00b0), other['fields']), 'uint gap')
    require(by_name[first] == 0x57d00b0 and second.endswith('/750'), 'write_uint sizes')
    print('Repeat write_uint', len(other['code'])//2, 'vs', len(t.body(0x57d00b0)),
          'at writer offset 810. Same object fields and writer. Neither uint helper qualifies.')
    output = b''
    details, records = [], []
    for start, obj in zip(SCOPE, [objects], strict=True):
        detail, row, source = compare(t, frames, start, obj, len(output), by_name)
        details.append(detail)
        records.append(row)
        output += source
    doc = dict(target_sha256=R.SHA, compiler=objects, second_uint=other, details=details, records=records)
    for name, data in [('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()), ('bodies.bin', output)]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
    if args.register:
        register(records)


if __name__ == '__main__':
    main()
