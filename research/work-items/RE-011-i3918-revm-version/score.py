"""Score node #115 panic Locations under z_vendor/revm-* against the revm 40.0.3 and 41.0.0 dependency sets.

--extract SRC  reads unpacked crates.io sources from SRC and writes excerpts.tsv (the source line at every position, per release).
Without arguments it rescores from excerpts.tsv and the target binary only (no network, no cargo cache).
"""
import collections, csv, importlib.util, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DATA = ROOT / 'research/work-items/RE-002-node115-data-objects'
sys.path.insert(0, str(DATA))
spec = importlib.util.spec_from_file_location('versions115', DATA / 'versions.py')
versions = importlib.util.module_from_spec(spec); spec.loader.exec_module(versions)
import scan

SETS = json.loads((HERE / 'sets.json').read_text())


def node_positions():
    pos = versions.positions(scan.Node())
    return {d: sorted(pos[d]) for d in sorted(pos) if d.startswith('revm-')}


def extract(src):
    pos = node_positions()
    with (HERE / 'excerpts.tsv').open('w', newline='') as h:
        w = csv.writer(h, delimiter='\t', lineterminator='\n')
        w.writerow(['directory', 'file', 'line', 'column', 'release', 'present', 'text'])
        for d, rows in pos.items():
            rels = sorted({s[d] for s in SETS.values() if d in s})
            for rel in rels:
                root = Path(src) / f'{d}-{rel}'
                for f, line, col in rows:
                    p = root / f
                    lines = p.read_text(encoding='utf8').split('\n') if p.is_file() else []
                    ok = line <= len(lines)
                    w.writerow([d, f, line, col, rel, int(ok), lines[line - 1] if ok else ''])


def rescore():
    pos = node_positions()
    ex = collections.defaultdict(dict)
    with (HERE / 'excerpts.tsv').open() as h:
        for r in csv.DictReader(h, delimiter='\t'):
            ex[(r['directory'], r['release'])][(r['file'], int(r['line']), int(r['column']))] = r
    result = {}
    for name, s in SETS.items():
        per = {}
        for d, rows in pos.items():
            if d not in s:
                continue
            e = ex[(d, s[d])]
            good = [k for k in rows if k in e and e[k]['present'] == '1' and versions.token_starts(e[k]['text'], k[2])]
            bad = [k for k in rows if k not in good]
            per[d] = dict(release=s[d], positions=len(rows), agree=len(good), disagree=['%s:%d:%d' % k for k in bad])
        result[name] = per
    return pos, result


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--extract':
        extract(sys.argv[2])
    pos, result = rescore()
    print('target', scan.SHA256)
    print('revm-* directories with panic Locations:', len(pos), 'positions:', sum(map(len, pos.values())))
    for name, per in result.items():
        tot = sum(v['positions'] for v in per.values()); ok = sum(v['agree'] for v in per.values())
        print('== %s: %d of %d positions agree' % (name, ok, tot))
        for d, v in per.items():
            print('  %-26s %-8s %3d/%-3d %s' % (d, v['release'], v['agree'], v['positions'], ' '.join(v['disagree'][:6])))
    return 0


if __name__ == '__main__':
    sys.exit(main())
