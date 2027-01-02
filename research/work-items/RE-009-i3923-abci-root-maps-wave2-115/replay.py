"""RE-009 3923. Match map visitors that the constructor-based population of RE-002 left out."""
from collections import Counter
from pathlib import Path
import argparse
import importlib.util
import json
import re

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-002-node115-elf-root-maps'
spec = importlib.util.spec_from_file_location('root_maps', BASE / 'replay.py')
maps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(maps)
require, digest = maps.require, maps.digest


def direct_sites(image, targets):
    """Every E8 or E9 rel32 in .text whose destination is one of the targets."""
    text, = [x for x in image.sections if x['name'] == '.text']
    data = image.data[text['offset']:text['offset'] + text['size']]
    out = {t: [] for t in targets}
    for m in re.finditer(rb'(?=[\xe8\xe9](.{3}[\x00-\x03\xfc-\xff]))', data, re.S):
        site = text['address'] + m.start()
        dest = site + 5 + int.from_bytes(m[1], 'little', signed=True)
        if dest in out:
            out[dest].append(site)
    return out


def replay(models):
    image = maps.visitors.Image()
    lengths = {len(m['body']) // 2 for m in models}
    candidates = {a for a, b in image.fdes.items() if b - a in lengths}
    earlier = {r['start'] for r in json.loads((BASE / 'records.json').read_bytes())['records']}
    rows = []
    for start in sorted(candidates - earlier):
        end = image.fdes[start]
        code = image.read(start, end - start, '.text')
        hits = []
        for i, model in enumerate(models):
            edges = maps.match(model, code, start, image)
            if edges:
                hits.append((i, edges))
        require(len(hits) < 2, 'ambiguous layout')
        if hits:
            (i, edges), = hits
            body = bytes.fromhex(models[i]['body'])
            rows.append(dict(start=start, end=end, model=i, sha256=digest(code),
                             raw_equal=sum(a == b for a, b in zip(body, code)), edges=edges))
    named = set(image.relative.values())
    sites = direct_sites(image, [r['start'] for r in rows])
    for r in rows:
        r['in_descriptor'], r['sites'] = r['start'] in named, sites[r['start']]
        require(r['in_descriptor'] or r['sites'], 'unreferenced visitor')
    require({r['model'] for r in rows} == set(range(len(models))), 'unused model')
    return dict(target_sha256=maps.SHA, candidates=len(candidates),
                earlier=len(earlier & candidates), models=models, records=rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('builds', nargs='*', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    records, bodies = HERE / 'records.json', HERE / 'bodies.bin'
    if args.builds:
        models = maps.extract(args.builds[0])
        for build in args.builds[1:]:
            require(maps.extract(build) == models, 'object drift')
    else:
        models = json.loads(records.read_bytes())['models']
    proof = replay(models)
    if args.write:
        require(len(args.builds) == 2 and args.builds[0].resolve() != args.builds[1].resolve(),
                'two builds required')
        records.write_text(json.dumps(proof, separators=(',', ':')) + '\n')
        bodies.write_bytes(maps.image_of(models))
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == maps.image_of(models),
            'packet drift')
    rows = proof['records']
    print(HERE.name, maps.SHA, 'builds', len(args.builds))
    print('FDEs of a model length', proof['candidates'], 'matched earlier', proof['earlier'],
          'models', len(models), 'matches', len(rows))
    print('bytes', sum(r['end'] - r['start'] for r in rows), 'relocation',
          sum(4 * len(models[r['model']]['fields']) for r in rows),
          'raw equal', sum(r['raw_equal'] for r in rows))
    print('lengths', sorted(Counter(r['end'] - r['start'] for r in rows).items()))
    for r in rows:
        leaves = [f['leaf'][1:] for f in models[r['model']]['fields'] if 'leaf' in f]
        print(hex(r['start']), r['end'] - r['start'], 'model', r['model'], 'leaves', leaves,
              'descriptor' if r['in_descriptor'] else 'direct', [hex(x) for x in r['sites']])
