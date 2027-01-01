"""RE-005 #3912. TemplateInstance serialized with fallible allocation (0x50cb360)."""
import argparse
import json
from pathlib import Path
import runpy
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-outcome-fallible-template-instance-50cb360'
WINDOW_PREFIX = 'node115-aw-fallible-ti-'
C = runpy.run_path('research/work-items/RE-005-outcome-fallible-50c0580/census.py')
N, R = C['N'], C['R']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

TI = 0x50cb360
PARENT = 0x52f3d70
SITES = [(PARENT, 0x52f3e58), (PARENT, 0x52f3e89), (PARENT, 0x52f3f8d)]
ARMS = {TI: ('TemplateInstance', 470, {b'id', b'keywordToValue'}, SITES)}
C['FIELDS'][TI] = [C['ARRAY'], 0x91b2d9, C['STR'], C['STR'], 0x91c142, C['STR'], 0x935e60, C['VALUE'],
                   C['GROW'], C['RESERVE']]
SIBLINGS = {0x50c1ef0: 1063, 0x50c9870: 534, 0x50c0580: 734, 0x50cb080: 724}


def payloads(fs):
    found = {}
    for name, (_, code, refs) in fs.items():
        if 'pairs8fallible' in name:
            literals = {bytes.fromhex(v) for _, (kind, v) in refs if kind == 'bytes'}
            found[name] = (len(code), literals)
    return found


def writer(fs):
    names = [n for n, (_, lits) in payloads(fs).items() if ARMS[TI][2] <= lits and b'deployerFeeScale' not in lits]
    require(len(names) == 1, 'one TemplateInstance payload')
    return names[0]


def measure(folder, im):
    fs = N['extract'](folder)
    name = writer(fs)
    names = {TI: name}
    r = C['row'](folder, im, fs, names, TI)
    label, size, _, sites = ARMS[TI]
    require(im.ends[TI] == TI + size, 'extent')
    for parent, site in sites:
        require(parent <= site < im.ends[parent] - 4, 'caller extent')
        require(im.at(site, 1) == b'\xe8' and im.operand(site, 1) == TI, 'call site')
    r.update(label=label, callers=sites, source_offset=0)
    return [r], fs[name][1], fs, name


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(__debug__, 'assertions required')
    im = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    root = args.root
    records, code, fs, name = measure(root/'first', im)
    again, other, _, _ = measure(root/'repeat', im)
    require(again == records and code == other, 'repeat build differs')
    sizes = sorted(n for n, _ in payloads(fs).values())
    print('payload sizes in this build', sizes)
    for va, size in SIBLINGS.items():
        require(size in sizes, 'sibling size kept')
    item = records[0]
    stats = item['comparison']
    print(hex(TI), hex(im.ends[TI]), stats['raw_equal_bytes'], 'raw',
          stats['non_relocation_bytes'], 'fixed', len(item['relocations']), 'fields')
    for parent, site in item['callers']:
        print(hex(parent), hex(site), im.at(site, 5).hex())
    C['mutations'](im, item, code)
    N['frame'].unwind(im, fs[name][0], name, TI)
    print('helper destination, local and target lengths, qualified')
    for e in item['edges']:
        if 'symbol' in e:
            print(hex(e['destination']), e['local_size'], e['target_size'], e['qualified'])
    print('Two builds agree. The body rejects +/-1 lengths and every single-bit mutation.')
    for mode in ('vec', 'tree', 'marker'):
        f2 = N['extract'](root/mode)
        n2 = writer(f2)
        c2, refs2 = f2[n2][1], f2[n2][2]
        line = [mode, len(c2)]
        if len(c2) == len(im.body(TI)):
            line.append(compare(c2, im.body(TI), [m for m, _ in refs2])['non_relocation_difference_offsets'])
        print(*line)
    doc = dict(target_sha256=R.SHA, records=records)
    for file, data in [('bodies.bin', code), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
        print(file, digest(data))
    if args.register:
        register(records)


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    windows = []
    for i, (va, row) in enumerate(zip(ARMS, records, strict=True)):
        label, length, _, _ = ARMS[va]
        require(row['start'] == va and row['end'] == va+length, 'scope')
        windows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), component='action-wire', target='node115',
                            start=va, end=va+length, target_body_sha256=row['target_body_sha256'],
                            label=label+' fallible MessagePack payload (0x50cb360)',
                            boundary_basis='Whole FDE and STT_FUNC, equal CFI rows, no LSDA',
                            source_kind='Independent Rust model with serde derive',
                            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                                        body_sha256=row['source_body_sha256']),
                            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


def register(rows):
    require(HERE == ROOT/REL, 'packet path')
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in rows:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        index = scratch/'research/byte-windows.json'
        index.write_text(json.dumps(dict(windows=[], evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(index.read_bytes())
    path = ROOT/'research/byte-windows/fp-action-wire.json'
    doc = json.loads(path.read_bytes())
    doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
    doc['windows'].extend(w for w in result['windows'] if w['component'] == 'action-wire')
    path.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
