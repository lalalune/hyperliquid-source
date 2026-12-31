"""RE-005 #3912. Pretty JSON tagged tuple variant opening."""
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


WINDOW_PREFIX = 'node115-aw-tagged-pretty-tuple-'
SHARD = K.SHARD
START, SIZE = 0x5117a00, 606
CALLS = [0x50cf05e, 0x50cf119, 0x50cf309, 0x50cf3c9, 0x53c00aa, 0x53c04d7,
         0x53c07d0, 0x53c09b8, 0x53c0c3f, 0x53c1393, 0x53c1801, 0x53c1994, 0x53c1c38]
SCOPE = {START: (SIZE, 15, 'serde TaggedSerializer::serialize_tuple_variant', CALLS)}
SLOTS = {0x1680e60: 0x64df730, 0x1681da0: 0x64df520,
         0x141e264: 0x64df498, 0x6355830: 0x64df480}
LOCATIONS = {
    (664, 42): (0x64a1eb8, 664, 42),
    (2033, 9): (0x64a1e70, 2022, 9),
}
HELPERS = {
    '13serialize_key': 0x510d230,
    '13escape_string': 0x50a3510,
    '21do_reserve_and_handle': 0x5963a10,
    '12handle_error': 0x141e264,
    '_rjem_malloc': 0x6355830,
    '5panic': 0x1680e60,
    '24panic_const_add_overflow': 0x1681da0,
}


def writer(funcs):
    return one(row for row in funcs if 'TaggedSerializer' in row[0]
               and '23serialize_tuple_variant17h' in row[0])


def extract(folder):
    funcs = list(K.functions(folder))
    name, code, refs = writer(funcs)
    binary = folder/R.TRIPLE/'release/indented'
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
    # Identify the two generic callers by their symbol references and variant tags.
    callers = {}
    for parent, _, entries in funcs:
        for j, (f, (kind, sym)) in enumerate(entries):
            if kind != 'symbol' or sym != name:
                continue
            key, (typ, raw) = entries[j-1]
            require(f['kind'] == 4 and typ == 'bytes' and key['kind'] == 2, 'caller fields')
            short = one(n for n in ('ValidatorL1VoteAction', 'VoteGlobalAction')
                        if '..vote_global..'+n+'$GT$9serialize' in parent)
            callers.setdefault(short, []).append([f['offset'], bytes.fromhex(raw).decode('ascii')])
    obj['callers'] = callers
    linked = {}
    rela = one(s for s in sec if s['name'] == '.rela.dyn')
    rels = {p: (k, val) for p, k, val in R.rows(read(rela['address'], rela['size']))}
    for f, (kind, v) in refs:
        site = base + f['offset']
        dest = site + 4 + struct.unpack('<i', read(site, 4))[0]
        if kind == 'bytes':
            require(read(dest, len(v)//2) == bytes.fromhex(v), 'linked literal')
        elif kind == 'data':
            _, n, line, col = struct.unpack('<QQII', read(dest, 24))
            typ, file = rels[dest]
            require(typ == 8 and read(file, n).endswith(b'/json/src/ser.rs'), 'linked location')
            v = [line, col]
        else:
            require(kind == 'symbol', 'reference kind')
            if f['kind'] == 9:
                require(read(site-2, 2) == b'\xff\x15', 'indirect call')
                k, dest = rels[dest]
                require(k == 8, 'linked RELATIVE')
            else:
                require(f['kind'] == 4 and read(site-1, 1) == b'\xe8', 'direct call')
            if v not in linked:
                n = int(one(l for l in nm if l[-1] == v and int(l[0], 16) == dest)[1], 16)
                key = R.short(v)
                require(key not in obj['helpers'], 'duplicate helper')
                if v == '_rjem_malloc':
                    # Native archive. Retain the linked bytes without guessing its fields.
                    obj['helpers'][key] = dict(native=read(dest, n).hex())
                else:
                    b, fields = one((b, [g for g, _ in r]) for sym, b, r in funcs if sym == v
                                    and len(b) == n and K.fixed(b, read(dest, n), [g for g, _ in r]))
                    obj['helpers'][key] = dict(code=b.hex(), fields=fields)
                linked[v] = (dest, key)
            require(linked[v][0] == dest, 'inconsistent call')
            v = linked[v][1]
        obj['fields'].append(dict(f, referent=[kind, v]))
    return obj


def resolve(t, by_name, start, obj):
    pairs = obj['callers']['ValidatorL1VoteAction'] + obj['callers']['VoteGlobalAction']
    require(len(pairs) == 13 and len(obj['callers']['ValidatorL1VoteAction']) == 4, 'caller count')
    for i, pc in enumerate(CALLS):
        owner = 0x50cee10 if i < 4 else 0x53bf840
        require(owner <= pc < t.ends[owner]-4 and t.at(pc, 1) == b'\xe8'
                and t.operand(pc, 1) == start, 'caller')
        offset, tag = pairs[i]
        if i < 4:
            require(t.at(pc-14, 3) == b'\x4c\x8d\x0d' and t.at(pc-4, 4) == b'\x6a\x02\x6a\x01'
                    and t.at(t.operand(pc-14, 3), 1) == tag.encode() == b'GCPQ'[i:i+1], 'vote tag and arity')
        else:
            require(pc+1 == owner+offset and t.at(pc-23, 3) == b'\x4c\x8d\x0d'
                    and t.at(t.operand(pc-23, 3), len(tag)) == tag.encode()
                    and t.at(pc-38, 8) == b'\x48\xc7\x04\x24'+struct.pack('<I', len(tag))
                    and t.at(t.operand(pc-30, 3), 16) == b'VoteGlobalAction', 'global vote reference')
    dest = []
    for f in obj['fields']:
        kind, v = f['referent']
        if kind == 'bytes':
            addr = 0x91c251
            require(f['kind'] == 2 and t.at(addr, 40) == bytes.fromhex(v), 'panic message')
        elif kind == 'data':
            addr, line, col = LOCATIONS[tuple(v)]
            require(f['kind'] == 2 and struct.unpack('<QII', t.at(addr+8, 16)) == (59, line, col),
                    'diagnostic record')
        else:
            require(kind == 'symbol', 'call')
            target = by_name[v]
            require(f['kind'] == (9 if target in SLOTS else 4), 'call kind')
            addr = SLOTS.get(target, target)
        dest.append(addr)
    expected = {0x91c251, 0x64a1eb8, 0x64a1e70} | {SLOTS.get(a, a) for a in HELPERS.values()}
    require(set(dest) == expected, 'coverage')
    return dest


def verify_helpers(t, helpers):
    rela = one(s for s in t.sections if s['name'] == '.rela.dyn')
    expected = {slot: (8, va) for va, slot in SLOTS.items()}
    for addr, _, _ in LOCATIONS.values():
        expected[addr] = (8, 0x449ad3)
    slots = {p: (k, val) for p, k, val in R.rows(t.at(rela['address'], rela['size'])) if p in expected}
    require(slots == expected and t.at(0x449ad3, 59).endswith(b'/serde_json/src/ser.rs'), 'target slots')
    # Previously registered linked witnesses, including the three local mismatches.
    links = {
        0x510d230: ('json-compound-writers', 3123),
        0x50a3510: ('json-string-writers', 3360),
        0x5963a10: ('sort-reverse', 252537),
        0x6355830: ('jemalloc-source', 50066),
        0x1680e60: ('sysroot-call', 3304),
        0x1681da0: ('p256-keccak-sha2', 0),
    }
    linked = {a: (HERE.parent/f'RE-002-node115-{slug}-link/linked-code.bin', off)
              for a, (slug, off) in links.items()}
    linked[0x141e264] = (HERE.parent/'RE-001-node115-reserve-growth/linked.bin', 67)
    require(set(linked) == set(HELPERS.values()), 'witness coverage')
    for va, (path, offset) in linked.items():
        body = t.body(va)
        require(body and path.read_bytes()[offset:offset+len(body)] == body, path.name)
    print('Seven independent linked witnesses agree with complete helper extents.')
    by_name = {}
    for key, h in helpers.items():
        suffix = one(s for s in HELPERS if key.endswith(s))
        va = HELPERS[suffix]
        target = t.body(va)
        if suffix == '_rjem_malloc':
            b = bytes.fromhex(h['native'])
            require(len(b) == 178 and len(target) == 194, 'native extent')
            print(hex(va), suffix, len(b), 'linked vs', len(target), 'native mismatch')
        else:
            b = bytes.fromhex(h['code'])
            same = K.fixed(b, target, h['fields'])
            require(same == (va not in (0x510d230, 0x5963a10)), 'helper comparison')
            print(hex(va), suffix, len(b), 'vs', len(target), 'equal outside helper fields', same)
        by_name[key] = va
    require(sorted(by_name.values()) == sorted(HELPERS.values()), 'helpers')
    return by_name


def control(t, folder):
    _, b, refs = writer(list(K.functions(folder)))
    require(len(b) == 601 and len(refs) == 13 and len(t.body(START)) == 606, 'compact extent')
    require(b'\x3a\x20' in t.body(START) and b'\x3a\x20' not in b, 'separator')
    print('Rejected', len(b), 'byte control', R.digest(b), 'fields', len(refs))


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
    for parent, pairs in obj['callers'].items():
        print('Compiler caller', parent, 'relocation offsets and tags', pairs)
    print('Stable 00/ff. CIE and CFI agree, no LSDA. Rejected all wrong destinations, endpoints and +/-1 lengths.')
    source = bytes.fromhex(obj['code'])
    refs = [{k: f[k] for k in ('offset', 'kind', 'width', 'addend')} for f in obj['fields']]
    require(K.C.qualified(t, start, source, refs), 'compiler comparison')
    require(sum(f['kind'] == 2 for f in refs) == 3 and
            sum(f['kind'] == 4 for f in refs) == 7 and
            sum(f['kind'] == 9 for f in refs) == 5, 'relocation classes')
    require(refs[-1]["offset"] == size-4, "final call operand")
    for i in (0, size-5):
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
                            dependency='vendored-crates', dependency_identity='vendored-crates:serde',
                            label=f'{name} pretty JSON writer ({a:#x})',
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
    p.add_argument('--builds', type=Path, nargs=4)
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    args = p.parse_args()
    print('Node 115', R.SHA)
    t = R.Image(R.NODE.read_bytes())
    if args.builds:
        a, b, byte_only, negative = args.builds
        require(len(set(path.resolve() for path in args.builds)) == 4, 'distinct builds')
        objects = extract(a)
        require(objects == extract(b), 'build disagreement')
        print('Two clean builds agree on writer, fields, linked helpers and unwind.')
        _, alt, refs = writer(list(K.functions(byte_only)))
        require(alt.hex() == objects['code'] and [f for f, _ in refs] == [
            {k: v for k, v in f.items() if k != 'referent'} for f in objects['fields']
        ], 'wider Vec sensitivity')
        print('Removing the extra reserve root preserves the writer and relocation layout.')
        control(t, negative)
    else:
        require(not args.write and not args.register, 'need two builds')
        objects = json.loads((HERE/'census.json').read_bytes())['compiler']
    frames = R.eh_frame_records(t.data)[1]
    by_name = verify_helpers(t, objects['helpers'])
    output = b''
    details, records = [], []
    for start, obj in zip(SCOPE, [objects], strict=True):
        detail, row, source = compare(t, frames, start, obj, len(output), by_name)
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
        register(records)


if __name__ == '__main__':
    main()
