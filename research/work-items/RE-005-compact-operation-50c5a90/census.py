"""RE-005 #3912. Compact OutcomeDeployOperation dispatch."""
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

WINDOW_PREFIX = 'node115-aw-compact-operation-'
SHARD = K.C.SHARD
START = 0x50c5a90
SIZE = 8315
SCOPE = {START: (SIZE, 213, 'OutcomeDeployOperation', [0x506f58a, 0x512a75b])}
TABLE, COPY, ERROR, SYNTAX = 0x91a1c8, 0x64df508, 0x64e0b08, 0x5c54800
# Reviewed candidate pool. Require full literal contents and jump offsets.
LITERALS = (
    0x91b4f8, 0x91b5d6, 0x459478, 0x91b4ac, 0x91b54f, 0x91b465, 0x91b602,
    0x91b595, 0x91b533, 0x91b540, 0x91c035, 0x91c011, 0x91b3c6, 0x450f90,
    0x91b51a, 0x91c16c, 0x91c193, 0x91c1ad, 0x91b3ce, 0x91b3c7, 0x91c1c7,
    0x91b3cf, 0x458020, 0x459e68, 0x91b567, 0x91b5ba, 0x91b477, 0x91b48f,
    0x91b580, 0x455370, 0x91c0f9)
# Distinguish the generic specializations by the linked object body, not nm order.
HELPERS = {
    ('13escape_string', 552): 0x50a3510,
    ('OutcomeArgs$GT$9serialize', 262): 0x50ca320,
    ('u64$GT$5write', 322): 0x4dfe400,
    ('..TemplateInstance$GT$9serialize', 970): 0x50cb970,
    ('14finish_variant', 169): 0x5131820,
    ('8ordinary', 506): 0x5131210,
    ('11collect_seq', 315): 0x5039b70,
    ('PricedTemplateInstance$GT$9serialize', 1406): 0x50c9430,
    ('OutcomeSettlement$GT$9serialize', 1161): 0x50bfdd0,
    ('11collect_seq', 1119): 0x5006df0,
    ('8ordinary', 881): 0x51156a0,
    ('17extend_from_slice', 106): 0x5b2c010,
    ('12probe_extend', 106): 0x5b2c010,
    ('..Template$GT$9serialize', 2642): 0x50c2320,
    ('8ordinary', 561): 0x5079ee0,
    ('11collect_seq', 1181): 0x505d560,
    ('11collect_seq', 285): 0x502fb60,
    ('11collect_seq', 307): 0x5008730,
    ('21do_reserve_and_handle', 142): 0x5963a10,
    ('Error6syntax', 121): SYNTAX,
}


def writer(funcs):
    return one(row for row in funcs if 'OutcomeDeployOperation$GT$9serialize' in row[0])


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
    linked = {}
    for f, (kind, v) in refs:
        site = base + f['offset']
        dest = site + 4 + struct.unpack('<i', read(site, 4))[0]
        if kind == 'bytes':
            require(read(dest, len(v)//2) == bytes.fromhex(v), 'linked literal')
        elif kind == 'table':
            require([dest+x-base for x in struct.unpack('<13i', read(dest, 52))] == v, 'linked table')
        else:
            require(kind == 'symbol', 'reference kind')
            if f['kind'] == 9 and read(site-2, 2) == b'\xff\x15':
                rela = one(s for s in sec if s['name'] == '.rela.dyn')
                k, add = one((k, val) for p, k, val in R.rows(read(rela['address'], rela['size'])) if p == dest)
                if v == 'memcpy':
                    require(k & 0xffffffff == 6, 'memcpy GLOB_DAT')
                else:
                    require(k == 8, 'syntax RELATIVE')
                    dest = add
            elif f['kind'] == 9:
                require(read(site-2, 2) == b'\x67\xe8', 'linker relaxation')
            if v != 'memcpy':
                if v not in linked:
                    n = int(one(l for l in nm if l[-1] == v and int(l[0], 16) == dest)[1], 16)
                    b, fields = one((b, [g for g, _ in r]) for sym, b, r in funcs if sym == v
                                    and len(b) == n and K.fixed(b, read(dest, n), [g for g, _ in r]))
                    key = R.short(v)+'/'+str(n)
                    require(key not in obj['helpers'], 'duplicate definition')
                    obj['helpers'][key] = dict(code=b.hex(), fields=fields)
                    linked[v] = (dest, key)
                require(linked[v][0] == dest, 'inconsistent call')
                v = linked[v][1]
        obj['fields'].append(dict(f, referent=[kind, v]))
    return obj


def resolve(t, by_name, start, obj):
    dest = []
    # Several variant names are prefixes of longer ones. Resolve longest first. The final s
    # of the plural also follows the singular in rodata (start of sideNames).
    remaining = set(LITERALS)
    literals = {}
    for raw in sorted({bytes.fromhex(v) for f in obj['fields']
                       for k, v in [f['referent']] if k == 'bytes'}, key=lambda x: (-len(x), x)):
        addr = one(a for a in remaining if t.at(a, len(raw)) == raw and
                   {0x91b48f: 29, 0x91b4ac: 28}.get(a, len(raw)) == len(raw))
        literals[raw] = addr
        remaining.remove(addr)
    require(not remaining, 'literal pool')
    for pc, opcode in [(0x506f58a, 233), (0x512a75b, 232)]:
        require(t.at(pc, 1) == bytes([opcode]) and t.operand(pc, 1) == start, 'inbound')
    for f in obj['fields']:
        kind, v = f['referent']
        if kind == 'bytes':
            raw = bytes.fromhex(v)
            require(raw and f['kind'] == 2, 'PC32')
            addr = literals[raw]
        elif kind == 'table':
            require(f['offset'] == 53 and f['kind'] == 2 and len(set(v)) == 13, 'table')
            require([TABLE+x-start for x in struct.unpack('<13i', t.at(TABLE, 52))] == v, 'arm offsets')
            addr = TABLE
        else:
            require(kind == 'symbol', 'kind')
            addr = COPY if v == 'memcpy' else by_name[v]
            addr = ERROR if addr == SYNTAX else addr
            require(f['kind'] == (9 if addr in (COPY, ERROR) else 4), 'call kind')
        dest.append(addr)
    require(set(dest) == set(LITERALS) | {TABLE, COPY, ERROR} | (set(HELPERS.values())-{SYNTAX}), 'coverage')
    return dest


def verify_helpers(t, helpers):
    rela = one(s for s in t.sections if s['name'] == '.rela.dyn')
    slots = {p: (k, val) for p, k, val in R.rows(t.at(rela['address'], rela['size'])) if p in (COPY, ERROR)}
    require(slots == {COPY: (7 << 32 | 6, 0), ERROR: (8, SYNTAX)}, 'target slots')
    sym = one(s for s in t.sections if s['name'] == '.dynsym')
    strings = one(s for s in t.sections if s['name'] == '.dynstr')
    offset, = struct.unpack('<I', t.at(sym['address'] + 7*24, 4))
    require(t.at(strings['address']+offset, 7) == b'memcpy\0', 'import')
    by_name = {}
    for key, h in helpers.items():
        name, n = key.rsplit('/', 1)
        b = bytes.fromhex(h['code'])
        suffix, length = one(pair for pair in HELPERS if name.endswith(pair[0]) and int(n) == pair[1])
        a = HELPERS[suffix, length]
        target = t.body(a)
        require(len(b) == length, 'helper length')
        same = K.fixed(b, target, h['fields'])
        print(hex(a), suffix, length, 'vs', len(target), 'equal outside helper fields', same)
        by_name[key] = a
    require(len(helpers) == len(HELPERS), 'helpers')
    return by_name


def control(t, folder):
    _, b, refs = writer(list(K.functions(folder)))
    mask = {i for f, _ in refs for i in range(f['offset'], f['offset']+4)}
    diff = [i for i, (x, y) in enumerate(zip(t.body(START), b, strict=True)) if i not in mask and x != y]
    require(len(refs) == 213 and len(diff) == 1 and b[diff[0]] == 0x8b and
            t.body(START)[diff[0]] == 0x8d, 'pointer promotion control')
    print('Rejected', len(b), 'byte control', R.digest(b), 'mov instead of lea at', hex(START+diff[0]))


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
    for i in (0, size-1):
        bad = bytearray(source)
        bad[i] ^= 1
        require(not K.C.qualified(t, start, bad, refs), 'fixed-byte corruption')
    for index in range(len(refs)):
        require(not K.C.qualified(t, start, source, refs[:index]+refs[index+1:]), 'omitted field')
    print('Rejected fixed-byte corruption at both ends and all single-field omissions.')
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
    p.add_argument('--builds', type=Path, nargs=3)
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    args = p.parse_args()
    print('Node 115', R.SHA)
    t = R.Image(R.NODE.read_bytes())
    if args.builds:
        a, b, negative = args.builds
        require(len(set(path.resolve() for path in args.builds)) == 3, 'distinct builds')
        objects = extract(a)
        require(objects == extract(b), 'build disagreement')
        print('Two clean builds agree on writer, fields, linked helpers and unwind.')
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
