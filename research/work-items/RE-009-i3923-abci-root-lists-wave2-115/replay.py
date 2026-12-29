"""RE-009 3923. Match list and index visitors that the constructor-based population of RE-002 left out."""
from pathlib import Path
import argparse
import importlib.util
import json

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-002-node115-elf-root-lists'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lists = load('root_lists', BASE / 'replay.py')
wave = load('root_maps_wave2', HERE.parent / 'RE-009-i3923-abci-root-maps-wave2-115/replay.py')
require, digest = lists.require, lists.digest


def compiled(directory):
    """Large-payload visitors. The small-payload build only satisfies the shared extractor."""
    return [m for m in lists.extract(directory) if m['payload'] == 'large']


def replay(models):
    image, groups = lists.visitors.Image(), lists.helpers()
    lengths = {len(m['body']) // 2 for m in models}
    candidates = {a for a, b in image.fdes.items() if b - a in lengths}
    earlier = {r['start'] for r in json.loads((BASE / 'records.json').read_bytes())['records']}
    rows = []
    for start in sorted(candidates - earlier):
        end = image.fdes[start]
        code = image.read(start, end - start, '.text')
        hits = []
        for i, model in enumerate(models):
            edges = lists.match(model, code, start, image, groups)
            if edges:
                hits.append((i, edges))
        require(len(hits) < 2, 'ambiguous layout')
        if hits:
            (i, edges), = hits
            body = bytes.fromhex(models[i]['body'])
            rows.append(dict(start=start, end=end, model=i, sha256=digest(code),
                             raw_equal=sum(a == b for a, b in zip(body, code)), edges=edges))
    named = set(image.relative.values())
    sites = wave.direct_sites(image, [r['start'] for r in rows])
    for r in rows:
        r['in_descriptor'], r['sites'] = r['start'] in named, sites[r['start']]
        require(r['in_descriptor'] or r['sites'], 'unreferenced visitor')
    used = {r['model'] for r in rows}
    return dict(target_sha256=lists.SHA, candidates=len(candidates), earlier=len(earlier & candidates),
                unused_models=sorted(set(range(len(models))) - used), models=models, records=rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', nargs='*', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    records, bodies = HERE / 'records.json', HERE / 'bodies.bin'
    if args.builds:
        models = compiled(args.builds[0])
        for build in args.builds[1:]:
            require(compiled(build) == models, 'object drift')
    else:
        models = json.loads(records.read_bytes())['models']
    proof = replay(models)
    if args.write:
        require(len(args.builds) == 2 and args.builds[0].resolve() != args.builds[1].resolve(),
                'two builds required')
        records.write_text(json.dumps(proof, separators=(',', ':')) + '\n', encoding="utf-8")
        bodies.write_bytes(lists.image_of(models))
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == lists.image_of(models),
            'packet drift')
    rows = proof['records']
    print(HERE.name, lists.SHA, 'builds', len(args.builds))
    print('FDEs of a model length', proof['candidates'], 'matched earlier', proof['earlier'],
          'models', len(models), 'unused', proof['unused_models'], 'matches', len(rows))
    print('bytes', sum(r['end'] - r['start'] for r in rows), 'relocation',
          sum(4 * len(models[r['model']]['fields']) for r in rows),
          'raw equal', sum(r['raw_equal'] for r in rows))
    for r in rows:
        leaves = [f['leaf'][1:] for f in models[r['model']]['fields'] if 'leaf' in f]
        print(hex(r['start']), r['end'] - r['start'], 'model', r['model'], 'leaves', leaves,
              'descriptor' if r['in_descriptor'] else 'direct', [hex(x) for x in r['sites']])
