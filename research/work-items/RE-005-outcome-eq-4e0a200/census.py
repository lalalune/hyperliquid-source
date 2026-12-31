"""RE-005 #3912. Rebuild the two outcome equality instances."""
import argparse
import importlib.util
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
ORDER = HERE.parent/'RE-005-settlement-4d3cf40'
spec = importlib.util.spec_from_file_location('settlement_order', ORDER/'census.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
WINDOW_PREFIX = 'node115-aw-outcome-eq-'
TARGETS = {0x4e0a200: ('22OutcomeDeployOperation', 1093),
           0x4ef64c0: ('22OutcomeDeployOperation', 1093)}


def extract(folder):
    V.rows.MINIMUM = 74
    objects = V.functions(folder.resolve())
    symbol, = [n for n in objects if '22OutcomeDeployOperationNtNt' in n and n.endswith('9PartialEq2eq')]
    code, fields, frame = L.rebuild(folder, [symbol])[symbol]
    require(len(code) == 1093 and len(fields) == 27, 'compiled scope')
    helpers = {}
    for name in sorted({r['symbol'] for r in fields if r['kind'] == 4}):
        body, reloc, lsda = V.describe(objects[name])
        helpers[name] = dict(code=body.hex(), fields=reloc, lsda=lsda.hex())
    ordering, size = S.extract(folder)
    require(size == len(code), 'same build')
    return dict(symbol=symbol, code=code.hex(), fields=fields, frame=frame, helpers=helpers,
                ordering=ordering)


def joint(image, ordering):
    # Re-run the existing ordering placement with the new object symbols.
    original = image.data
    trials = []
    try:
        for pad in (0, 255):
            image.data = bytearray(original)
            for start, (_, size) in {**S.TARGETS, **TARGETS}.items():
                at = image.offset(start)
                image.data[at:at+size] = bytes([pad])*size
            trials.append(S.disjoint(image, ordering))
    finally:
        image.data = original
    require(trials[0] == trials[1], 'unstable ordering')
    doc, output = trials[0]
    require(output == (ORDER/'bodies.bin').read_bytes(), 'ordering regression')
    for row in doc['records']:
        addr, off = row['start'], row['offset']
        target = image.body(addr)
        require(target == output[off:off+len(target)], 'joint placement')
        entry = ordering[row['symbol']]
        require(entry['frame'] == L.frame(original, image.fdes[addr], len(target)), 'joint CFI')
        V.compare(image, addr, bytes.fromhex(entry['code']), entry['fields'], b'')
    require({r['start'] for r in doc['records']} == set(S.TARGETS), 'ordering scope')
    print('Same build reproduces the three ordering bodies and unwind programs, 2659 bytes.')
    return doc['records']


def predict(image, obj, start):
    peer, = set(TARGETS) - {start}
    code = bytearray.fromhex(obj['code'])
    fields = obj['fields']
    _, observed = V.compare(image, peer, bytes(code), fields, b'')
    base, data = L.section(image.data, '.rodata')
    got, slots = L.section(image.data, '.got')
    bcmp, = [a for a, n in image.imports.items() if n == 'bcmp' and got <= a < got+len(slots)]
    matches = {}
    for name, h in obj['helpers'].items():
        # Search only inside the lane for paired helper instances.
        body = bytes.fromhex(h['code'])
        hits = []
        for va, fde in image.fdes.items():
            if not 0x471fa30 <= va < 0x5122670 or fde['end'] - va != len(body) or va in TARGETS:
                continue
            try:
                V.compare(image, va, body, h['fields'], bytes.fromhex(h['lsda']))
            except ValueError:
                continue
            hits.append(va)
        matches[name] = sorted(hits)
    sites = []
    destinations = {}
    for r, seen in zip(fields, observed, strict=True):
        off, name = r['offset'], r['symbol']
        require(r['addend'] == -4 and code[off:off+4] == bytes(4), 'object field')
        if r['kind'] == 2:
            dest, = L.locate_switch(data, base, start, r['constant']['switch'])
            method = 'switch'
        elif r['kind'] == 9:
            require(name == 'bcmp', 'import')
            dest, method = bcmp, 'GOT'
        else:
            require(r['kind'] == 4, 'direct')
            other = int(seen['destination'], 16)
            options = matches[name]
            if len(options) == 2:
                require(options[sorted(TARGETS).index(peer)] == other, 'peer rank')
                dest, method = options[sorted(TARGETS).index(start)], 'rank'
            else:
                require(options in ([], [other]), 'ambiguous helper')
                dest = other
                h = obj['helpers'][name]
                body = bytes.fromhex(h['code'])
                pair = (len(body), len(image.body(dest)))
                if pair in ((863, 425), (1344, 1419)):
                    method = 'shared destination only'
                else:
                    V.compare(image, dest, body, h['fields'], bytes.fromhex(h['lsda']))
                    method = 'shared helper'
            require(destinations.setdefault(name, dest) == dest, 'inconsistent destination')
        struct.pack_into('<i', code, off, dest-start-off-4)
        sites.append(dict(offset=off, destination=dest, method=method))
    require(len(destinations) == 11 and sum(s['method'] == 'rank' for s in sites) == 5, 'callee set')
    return bytes(code), sites, matches


def inspect(image, obj, start):
    original = image.data
    probes = []
    target = image.body(start)
    try:
        for pad in (0, 255):
            image.data = bytearray(original)
            at = image.offset(start)
            image.data[at:at+len(target)] = bytes([pad])*len(target)
            probes.append(predict(image, obj, start))
    finally:
        image.data = original
    require(probes[0] == probes[1], 'held out text affected prediction')
    placed, sites, matches = probes[0]
    require(placed == target, 'placement')
    require(L.frame(original, image.fdes[start], len(target)) == obj['frame'], 'unwind')
    code = bytes.fromhex(obj['code'])
    V.compare(image, start, code, obj['fields'], b'')
    for site, r in zip(sites, obj['fields'], strict=True):
        for alt in matches.get(r['symbol'], []):
            if alt != site['destination']:
                wrong = bytearray(placed)
                struct.pack_into('<i', wrong, site['offset'], alt-start-site['offset']-4)
                require(wrong != target, 'alternate destination')
    for i in [0, len(code)-1] + [s['offset'] for s in sites]:
        wrong = bytearray(placed)
        wrong[i] ^= 1
        require(wrong != target, 'mutation')
    require(placed[:-1] != target and placed + bytes(1) != target, 'extent')
    raw = sum(a == b for a, b in zip(code, target, strict=True))
    print(hex(start), hex(start+len(code)), 'raw', raw, 'placed', len(placed),
          'fields', len(sites), 'CIE/CFI equal, no LSDA')
    return placed, dict(start=start, end=start+len(code), sha256=L.digest(placed),
                        raw_before=raw, sites=sites), matches


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--builds', type=Path, nargs=2)
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    args = p.parse_args()
    image = V.insert.Target()
    if args.builds:
        a, b = args.builds
        objects = extract(a)
        require(a.resolve() != b.resolve() and objects == extract(b), 'build pair')
        print('Clean builds agree in compiler records, helper bodies and frame programs.')
    else:
        require(not args.write and not args.register, 'need fresh builds')
        saved = json.loads((HERE/'census.json').read_bytes())
        objects = saved['compiler']

    print(V.insert.SHA, 'one equality symbol, two distinct FDEs')
    doc = dict(target_sha256=V.insert.SHA, compiler=objects, records=[],
               ordering=joint(image, objects['ordering']))
    output = bytearray()
    for start in TARGETS:
        placed, row, matches = inspect(image, objects, start)
        require(doc.setdefault('matches', matches) == matches, 'helper consistency')
        row['offset'] = len(output)
        output.extend(placed)
        doc['records'].append(row)
    require(len(set(r['sha256'] for r in doc['records'])) == 2, 'distinct instances')
    print('Stable 00/ff per instance. Rejected sibling placements, field and endpoint flips and +/-1 lengths.')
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
        typ, length = TARGETS[start]
        require(r['end']-start == length, 'extent')
        windows.append(dict(id=WINDOW_PREFIX+format(start, 'x'), component='action-wire', target='node115',
                            label=f'{typ[2:]}::eq with outlined template ({start:#x})',
                            start=start, end=r['end'], target_body_sha256=r['sha256'], source=source(r),
                            source_kind='independent Rust equality rebuild with peer-assisted relocation placement',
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
    shard['windows'] = result['windows']
    L.SHARD.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads(L.INDEX.read_bytes())['evidence_sha256']
    L.replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
