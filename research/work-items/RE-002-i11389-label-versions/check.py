#!/usr/bin/env python3
"""Cross-check crate versions named in vendored-crates window labels against the
release that #115's z_vendor panic locations fit (RE-002-node115-data-objects/versions.tsv).

Static: reads only repository JSON/TSV files. Run from the repository root:
    python3 -B research/work-items/RE-002-i11389-label-versions/check.py
Writes conflicts.tsv and summary.tsv next to this script and prints the summary.
"""
import collections, glob, hashlib, json, os, re, sys

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = os.path.dirname(os.path.abspath(__file__))
VERSIONS = 'research/work-items/RE-002-node115-data-objects/versions.tsv'
LABEL_RE = re.compile(r'(?<![A-Za-z0-9_-])([a-z][a-z0-9_-]*[a-z0-9]) \(?v?(\d+\.\d+\.\d+)\)?')


def node_versions():
    """crate -> (releases that some vendor directory fits, plain directory resolved?)."""
    out = {}
    plain = set()
    for n, line in enumerate(open(VERSIONS)):
        f = line.rstrip('\n').split('\t')
        if n == 0 or len(f) < 3:
            continue
        d = f[0]
        m = re.match(r'(.+)-(\d+\.\d+\.\d+)$', d)
        if m:  # a versioned vendor directory names its release exactly
            out.setdefault(m.group(1), set()).add(m.group(2))
            continue
        if f[2] != '-':
            out.setdefault(d, set()).update(f[2].split())
            plain.add(d)
    return out, plain


def windows():
    files = sorted(glob.glob('research/byte-windows/*.json')) + ['research/byte-windows.json']
    seen = set()
    for path in files:
        data = json.load(open(path), object_pairs_hook=_strict_object_pairs_264_2334)
        for w in data.get('windows', []) if isinstance(data, dict) else data:
            if w.get('target', 'node115') != 'node115' or w.get('dependency') != 'vendored-crates':
                continue
            key = (w.get('id'), w.get('start'), w.get('end'))
            if key in seen:
                continue
            seen.add(key)
            yield path, w


def main():
    nv, plain = node_versions()
    rows = []
    agg = collections.defaultdict(lambda: [0, 0, 0, 0, set(), 0, 0])
    for path, w in windows():
        label = str(w.get('label', ''))
        for m in LABEL_RE.finditer(label):
            crate, ver = m.group(1), m.group(2)
            if crate not in nv:
                continue
            a = agg[crate]
            size = w['end'] - w['start']
            if ver in nv[crate]:
                a[0] += 1; a[1] += size
            elif crate not in plain:
                a[5] += 1; a[6] += size
            else:
                a[2] += 1; a[3] += size; a[4].add(ver)
                rows.append((hex(w['start']), size, crate, ver, ' '.join(sorted(nv[crate])), w.get('id'), os.path.basename(path)))
    rows.sort(key=lambda r: (r[2], int(r[0], 16)))
    with open(os.path.join(HERE, 'conflicts.tsv'), 'w') as f:
        f.write('start\tbytes\tcrate\tlabel_version\tnode_versions\tid\tshard\n')
        for r in rows:
            f.write('\t'.join(map(str, r)) + '\n')
    summ = ['crate\tnode_versions\tagree_rows\tagree_bytes\tconflict_rows\tconflict_bytes\tconflicting_label_versions\topen_rows\topen_bytes']
    for c in sorted(agg, key=lambda c: -agg[c][3]):
        a = agg[c]
        summ.append('\t'.join([c, ' '.join(sorted(nv[c])), str(a[0]), str(a[1]), str(a[2]), str(a[3]), ' '.join(sorted(a[4])) or '-', str(a[5]), str(a[6])]))
    open(os.path.join(HERE, 'summary.tsv'), 'w').write('\n'.join(summ) + '\n')
    print('\n'.join(summ))
    print('conflict rows', len(rows), 'bytes', sum(r[1] for r in rows))
    print('open rows (plain vendor directory of the crate has no panic location)', sum(a[5] for a in agg.values()),
          'bytes', sum(a[6] for a in agg.values()))
    print('versions.tsv sha256', hashlib.sha256(open(VERSIONS, 'rb').read()).hexdigest())


if __name__ == '__main__':
    sys.exit(main())
