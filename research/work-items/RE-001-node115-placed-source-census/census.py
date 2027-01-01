#!/usr/bin/env python3
# Read-only census: registry windows whose source body is a node-placed or
# linked artifact, and what an unplaced fallback (prior_candidate chain) would keep.
# Usage: python3 research/work-items/RE-001-node115-placed-source-census/census.py [out.json]
import collections
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402

PLACED_FILES = re.compile(r'(^|[-_])(placed|linked)([-_.].*)?\.(bin|hex)$')


def method(src):
    name = src['path'].rsplit('/', 1)[-1]
    m = PLACED_FILES.search(name)
    if not m:
        return 'unplaced'
    return 'placed' if m.group(2) == 'placed' else 'linked'


def load_body(src, size, cache):
    path = src['path']
    if path not in cache:
        p = ROOT / path
        if not p.is_file():
            cache[path] = None
        else:
            data = p.read_bytes()
            if src.get('encoding') == 'hex':
                data = bytes.fromhex(data.decode('ascii'))
            cache[path] = data
    data = cache[path]
    if data is None:
        return None
    off = src.get('offset', 0)
    body = data[off:off + src.get('length', size)]
    return body if bp.digest(body) == src.get('body_sha256') else None


_JSON = {}


def resolve(pc):
    seen = 0
    while isinstance(pc, dict) and 'source' not in pc and 'pointer' in pc and seen < 16:
        path = pc['path']
        if path not in _JSON:
            f = ROOT / path
            _JSON[path] = json.loads(f.read_text()) if f.is_file() else None
        cur = _JSON[path]
        try:
            for k in pc['pointer']:
                cur = cur[k]
        except (KeyError, IndexError, TypeError):
            return None
        pc = cur
        seen += 1
    return pc if isinstance(pc, dict) and 'source' in pc else None


def fallback(rec):
    cur = resolve(rec.get('prior_candidate'))
    seen = set()
    while cur and id(cur) not in seen:
        seen.add(id(cur))
        if method(cur['source']) == 'unplaced':
            return cur
        cur = resolve(cur.get('prior_candidate'))
    return None


def main(out):
    reg = bp.load_registry(ROOT)
    tgt = reg['targets']['node115']
    image = (ROOT / tgt['path']).read_bytes()
    text = [s for s in bp.sections(image) if s['name'] == '.text'][0]
    cov = {w['id']: w for w in json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text())['windows']}
    cache = {}
    kind_flag = collections.Counter()
    agg = collections.defaultdict(lambda: collections.Counter())
    for rec in reg['windows']:
        if rec['target'] != 'node115':
            continue
        size = rec['end'] - rec['start']
        m = method(rec['source'])
        party = 'dependency' if rec.get('dependency') else 'first-party'
        cw = cov.get(rec['id'])
        raw = cw['raw_equal_bytes'] if cw else 0
        keys = [('total', m), (party, m), ('component:' + rec['component'], m)]
        for k in keys:
            a = agg[k]
            a['windows'] += 1
            a['bytes'] += size
            a['raw_equal_bytes'] += raw
            a['not_in_catalogue'] += 0 if cw else 1
        if m == 'unplaced':
            if re.search(r'plac|link', rec['source_kind'], re.I):
                kind_flag[rec['source_kind']] += 1
            continue
        fb = fallback(rec)
        o = text['offset'] + rec['start'] - text['address']
        tb = image[o:o + size]
        if fb is None:
            fk = 'no_unplaced_fallback'
            fraw = 0
        else:
            body = load_body(fb['source'], size, cache)
            if body is None or len(body) != size or fb.get('start', rec['start']) != rec['start'] or fb.get('end', rec['end']) != rec['end']:
                fk = 'fallback_unverifiable'
                fraw = 0
            else:
                fk = 'fallback_verified'
                fraw = sum(1 for a, b in zip(body, tb) if a == b)
        for k in keys:
            a = agg[k]
            a[fk + '_windows'] += 1
            a[fk + '_bytes'] += size
            a['fallback_raw_equal_bytes'] += fraw
            a[fk + '_current_raw_equal_bytes'] += raw
    result = {
        'registry_windows': len(reg['windows']),
        'catalogue_windows': len(cov),
        'unplaced_filename_but_kind_mentions_placement_or_link': dict(sorted(kind_flag.items())),
        'rows': {f'{k[0]}|{k[1]}': dict(sorted(v.items())) for k, v in sorted(agg.items())},
    }
    Path(out).write_text(json.dumps(result, indent=1, sort_keys=True) + '\n')
    print('unplaced filename, source_kind mentions plac/link:', sum(kind_flag.values()), 'windows;', len(kind_flag), 'kinds')
    for k in sorted(result['rows']):
        if k.startswith(('total|', 'first-party|', 'dependency|')):
            print(k, json.dumps(result['rows'][k], sort_keys=True))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).with_name('census.json')))
