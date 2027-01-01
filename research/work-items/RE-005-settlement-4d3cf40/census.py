"""RE-005 #3912. Rebuild the outlined settlement comparison and both callers."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = str(HERE.relative_to(ROOT))
sys.path.insert(0, str(HERE.parent/'RE-005-vote-compare-4d3ae00'))
import link as L
from byte_progress import load_registry, require
import register_census_delta

V = L.V
WINDOW_PREFIX = 'node115-aw-settlement-cmp-'
SETTLE, OUTCOME, VOTE = 0x4d3cb30, 0x4d3cf40, 0x4d3d990
TARGETS = {SETTLE: ('17OutcomeSettlement', 381), OUTCOME: ('22OutcomeDeployOperation', 1720),
           VOTE: ('21ValidatorL1VoteAction', 558)}


def extract(folder):
    V.rows.MINIMUM = 94
    objects = V.functions(folder.resolve())
    selected = {}
    for addr, (typ, size) in TARGETS.items():
        name, = [n for n in objects if typ+'NtNt' in n and n.endswith('3Ord3cmp')]
        selected[addr] = name
    builds = L.rebuild(folder, selected.values())
    result = {}
    for addr, name in selected.items():
        body, fields, frame = builds[name]
        require(len(body) == TARGETS[addr][1], 'compiled size')
        result[name] = dict(start=addr, code=body.hex(), fields=fields, frame=frame)
    children = {r['symbol'] for v in result.values() for r in v['fields'] if r['kind'] == 4}
    for name in sorted(children - result.keys()):
        code, fields, lsda = V.describe(objects[name])
        result[name] = dict(code=code.hex(), fields=fields, lsda=lsda.hex())
    eq, = [n for n in objects if '22OutcomeDeployOperationNtNt' in n and n.endswith('9PartialEq2eq')]
    return result, len(V.describe(objects[eq])[0])


def disjoint(image, objects):
    matches = {}
    chosen = {}
    for name, entry in objects.items():
        if 'start' in entry:
            chosen[name] = entry['start']
            continue
        code = bytes.fromhex(entry['code'])
        choices = []
        for va, fde in image.fdes.items():
            if not 0x471fa30 <= va < 0x5122670 or fde['end'] - va != len(code) or va in TARGETS:
                continue
            try:
                V.compare(image, va, code, entry['fields'], bytes.fromhex(entry['lsda']))
            except ValueError:
                continue
            choices.append(va)
        matches[name] = sorted(choices)
    # Two other ordering bodies independently pin the map and iterator.
    old = json.loads((L.BASE/'records.json').read_bytes())
    fixed = {}
    for addr in (0x4ed3fb0, 0x4fb6730):
        record, = [r for r in old['records'] if r['start'] == addr]
        f = old['functions'][record['function']]
        data = (L.BASE/'bodies.bin').read_bytes()[f['source_offset']:][:f['length']]
        _, operands = V.compare(image, addr, data, f['relocations'], bytes.fromhex(f['exception_table']))
        for r, operand in zip(f['relocations'], operands, strict=True):
            name = r['symbol']
            if '5L1Map' in name or '5btree' in name:
                fixed.setdefault(name, []).append([addr, r['offset'], int(operand['destination'], 16)])
    require(len(fixed) == 2, 'peer symbols')
    for name, proof in fixed.items():
        require({p[0] for p in proof} == {0x4ed3fb0, 0x4fb6730} and len({p[2] for p in proof}) == 1, 'peer disagreement')
        dest = proof[0][2]
        if '5btree' in name:
            require(not matches[name] and len(bytes.fromhex(objects[name]['code'])) == 1850 and len(image.body(dest)) == 1914, 'iterator residual')
        else:
            require(dest in matches[name], 'map body')
        chosen[name] = dest
    chain, = [n for n in matches if 'chaining_impl' in n]
    chosen[chain] = min(matches[chain], key=lambda a: abs(a-OUTCOME))
    for name in matches.keys() - chosen.keys():
        near = chosen[chain] if '16TemplateInstance' in name else OUTCOME
        chosen[name] = min(matches[name], key=lambda a: abs(a-near))
    got, slots = L.section(image.data, '.got')
    memcmp, = [a for a, n in image.imports.items() if n == 'memcmp' and got <= a < got+len(slots)]
    chosen['memcmp'] = memcmp
    base, rodata = L.section(image.data, '.rodata')
    rows, output = [], bytearray()
    for name, obj in objects.items():
        if 'start' not in obj:
            continue
        start = obj['start']
        placed = bytearray.fromhex(obj['code'])
        sites = []
        for r in obj['fields']:
            off = r['offset']
            require(r['addend'] == -4 and placed[off:off+4] == bytes(4), 'object field')
            if r['kind'] == 2:
                dest, = L.locate_switch(rodata, base, start, r['constant']['switch'])
            else:
                require(r['kind'] == (9 if r['symbol'] == 'memcmp' else 4), 'field kind')
                dest = chosen[r['symbol']]
            struct.pack_into('<i', placed, off, dest-start-off-4)
            sites.append(dict(offset=off, destination=dest))
        rows.append(dict(start=start, end=start+len(placed), offset=len(output), symbol=name,
                         sha256=L.digest(placed), sites=sites))
        output.extend(placed)
    return dict(target_sha256=V.insert.SHA, compiler=objects, matches=matches, peers=fixed,
                records=rows), bytes(output)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--builds', type=Path, nargs=2)
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    args = p.parse_args()
    image = V.insert.Target()
    if args.builds:
        a, b = args.builds
        objects, eq_size = extract(a)
        require(a.resolve() != b.resolve() and (objects, eq_size) == extract(b), 'build pair')
        print('Clean builds agree in compiler records, helper bodies and frame programs.')
    else:
        require(not args.write and not args.register, 'need fresh builds')
        saved = json.loads((HERE/'census.json').read_bytes())
        objects, eq_size = saved['compiler'], saved['eq_size']
    original = image.data
    trials = []
    try:
        for pad in (0, 255):
            image.data = bytearray(original)
            for start, (_, size) in TARGETS.items():
                at = image.offset(start)
                image.data[at:at+size] = bytes([pad])*size
            trials.append(disjoint(image, objects))
    finally:
        image.data = original
    require(trials[0] == trials[1], 'measured text affected proposal')
    doc, output = trials[0]
    doc['eq_size'] = eq_size
    require(eq_size == 1192 and len(image.body(0x4e0a200)) == 1093, 'eq residual')
    print(V.insert.SHA, 'eq negative', eq_size, 'vs 1093, iterator negative 1850 vs 1914')
    for row in doc['records']:
        start, off = row['start'], row['offset']
        obj = objects[row['symbol']]
        code = bytes.fromhex(obj['code'])
        target = image.body(start)
        placed = output[off:off+len(code)]
        require(target == placed, f'placement at {start:#x}')
        require(L.frame(original, image.fdes[start], len(code)) == obj['frame'], 'unwind')
        V.compare(image, start, code, obj['fields'], b'')
        for site, field in zip(row['sites'], obj['fields'], strict=True):
            for alt in doc['matches'].get(field['symbol'], []):
                if site['destination'] != alt:
                    wrong = bytearray(placed)
                    at = site['offset']
                    struct.pack_into('<i', wrong, at, alt-start-at-4)
                    require(wrong != target, 'alternative destination')
        for idx in [0, len(code)-1] + [s['offset'] for s in row['sites']]:
            wrong = bytearray(placed)
            wrong[idx] ^= 1
            require(wrong != target, 'bit mutation')
        require(placed[:-1] != target and placed + bytes(1) != target, 'extent')
        row['raw_before'] = sum(a == b for a,b in zip(code, target, strict=True))
        print(hex(start), hex(row['end']), 'raw', row['raw_before'], 'placed', len(placed),
              'relocations', len(row['sites']), 'CIE/CFI equal, LSDA absent')
    print('Stable 00/ff. Rejected field and endpoint flips and +/-1 lengths.')
    for name, data in [('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()), ('bodies.bin', output)]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
    if args.register:
        register(doc['records'])


def source(row):
    return dict(path=REL+'/bodies.bin', encoding='binary', offset=row['offset'],
                length=row['end']-row['start'], body_sha256=row['sha256'])


def build_delta(records, bodies_sha, census_sha):
    pins = {REL+'/bodies.bin': bodies_sha, REL+'/census.json': census_sha}
    windows = []
    for r in records:
        start = r['start']
        if start == VOTE:
            continue
        typ, length = TARGETS[start]
        require(r['end']-start == length, 'extent')
        windows.append(dict(id=WINDOW_PREFIX+format(start, 'x'), component='action-wire', target='node115',
                            label=f'{typ[2:]}::cmp with outlined settlement ({start:#x})',
                            start=start, end=r['end'], target_body_sha256=r['sha256'], source=source(r),
                            source_kind='independent Rust vote ordering rebuild with disjoint operand placement',
                            boundary_basis='Complete .text FDE, matching STT_FUNC, CIE and CFI, no LSDA',
                            evidence=REL+'/census.json'))
    return dict(windows=windows, evidence_sha256=pins)


def register(records):
    # Use the existing registrar with the owning shard as its inline list.
    # First check overlaps against the complete live index.
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in records:
                if row['start'] != VOTE:
                    require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    shard = json.loads(L.SHARD.read_bytes())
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
    vote, = [w for w in shard['windows'] if w['start'] == VOTE]
    if vote['evidence'] == REL+'/census.json':
        vote = vote['prior_candidate']
    row, = [r for r in records if r['start'] == VOTE]
    require(vote['id'] == 'node115-alt-vote-ordering-4d3d990' and
            vote['target_body_sha256'] == row['sha256'] and
            vote['evidence'] == str(L.BASE.relative_to(ROOT) / 'records.json'), 'changed vote')
    updated = dict(vote, source=source(row), prior_candidate=vote, evidence=REL+'/census.json',
                   relocations=None, boundary_basis=vote['boundary_basis']+'; outlined outcome call and all fields placed')
    shard['windows'] = result['windows']
    L.SHARD.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads(L.INDEX.read_bytes())['evidence_sha256']
    L.replace_windows(ROOT, {vote['id']: updated}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
