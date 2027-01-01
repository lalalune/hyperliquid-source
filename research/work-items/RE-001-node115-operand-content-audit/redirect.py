"""The packet that compiled a body which a collecting packet only took over: read from the collecting packet's own record of the window."""
import json, lib
from pathlib import Path
R = lib.ROOT / 'research/work-items'
KEYS = (('harness', None), ('source_packet', None), ('object_path', 2))
FILES = {'RE-005-i3912-branch-port': 'records.json'}
_c = {}


def name(p):
    p = p.split('/')
    return next((x for x in p if x.startswith('RE-')), None)


def table(packet):
    if packet not in _c:
        _c[packet] = {}; f = R / packet / FILES.get(packet, 'census.json')
        if f.exists() and f.stat().st_size < 60e6:
            d = json.loads(f.read_bytes()); d = d.get('records') if isinstance(d, dict) else None
            for r in d if isinstance(d, list) else ():
                if not isinstance(r, dict): continue
                s = r.get('start', r.get('start_hex', r.get('address'))); s = int(s, 16) if isinstance(s, str) and s.startswith('0x') else s
                v = next((r[k] for k, _ in KEYS if isinstance(r.get(k), str) and name(r[k]) and name(r[k]) != packet), None)
                if s is not None and v: _c[packet][s] = name(v), (r.get('units') if 'harness' in r else None)
        f = R / packet / 'historical.json'
        for r in json.loads(f.read_bytes()) if f.exists() else ():
            v = r['source']['path']
            if name(v) != packet: _c[packet].setdefault(r['start'], (name(v), None))
    return _c[packet]


def follow(packet, start):
    """[(packet, units)] from the collecting packet down to the one with the source."""
    out = []
    while (n := table(packet).get(start)) and n not in out: out.append(n); packet = n[0]
    return out


if __name__ == '__main__':
    import collections
    T = json.loads(Path('tags.json').read_text()); have = {p for v in T.values() for p in v}
    c = collections.Counter(); byk = collections.defaultdict(set)
    fs = [l.split('\t') for l in Path('../literal-audit/findings.tsv').read_text().splitlines()[1:]]
    for x in fs:
        if not x[4].startswith('not recorded'): continue
        f = follow(x[8], int(x[0], 16))
        if f or 'consolidation' in x[8] or 'rematch' in x[8] or 'branch-port' in x[8]: c[(x[8], *(f[-1] if f else ('-', '')))] += 1
    for k, n in c.most_common(): print(n, *k, 'STEP' if k[1] in have else 'none', sep='\t')
