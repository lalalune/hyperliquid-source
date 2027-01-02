"""Roll forward the seven proposed sets by exact registry entries only."""
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import subprocess
import sys


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-node115-seven-component-closure')
import closure as old

REV = 'e10c6b58c6dd2e6afb0a58b97f3aef6fe1d9c407'


def main():
    graph = old.Graph(old.rpc.TARGET.read_bytes(), '--cache' in sys.argv)
    raw = subprocess.check_output(['git','show',REV+':research/catalogue/byte-coverage.json'])
    coverage = json.loads(raw)
    assert coverage['targets']['node115']['sha256'] == old.SHA
    prior = {}
    with (old.HERE/'members.tsv').open() as stream:
        for row in csv.DictReader(stream,delimiter='\t'):
            c = row['registry'] if row['registry'] in old.LANE else row['proposed']
            if c in old.LANE:
                a = int(row['start'],16)
                assert a not in prior and graph.end[a]==int(row['end'],16)
                prior[a] = (c,row['comparison'])
    assert len(prior)==3537
    current = dict(prior)
    seen = set()
    changes = []
    extra = defaultdict(set)
    for w in coverage['windows'] + coverage.get('extent_mismatches',[]):
        if w['target']!='node115':
            continue
        a,c = w['start'],w['component']
        if c not in old.LANE or 'dependency' in w:
            assert a not in prior
            continue
        assert a not in seen and graph.end[a]==w['end']
        assert w['raw_equal'] or w['relocation_qualified']
        seen.add(a)
        current[a] = (c,'raw' if w['raw_equal'] else 'reloc')
        if a not in prior:
            extra[c].add(a)
        else:
            assert prior[a][0] == c
        if prior.get(a)!=current[a]:
            changes.append(dict(start=hex(a),end=hex(w['end']),owner=c,window=w['id'],
                                before=prior.get(a,('','absent'))[1],after=current[a][1],
                                referrers=sorted(map(hex,graph.referrers(a)))))
    assert _strict_all(a in seen or status=='open' for a,(c,status) in prior.items())
    def split():
        return {c:dict(Counter(s for owner,s in current.values() if owner==c)) for c in old.LANE}
    before = split()
    assert current[0x2bc3310]==('dex-registry','open') and 0x17bf880 not in current
    assert 0x17bf880 not in {w['start'] for w in coverage['windows']}
    import hip3
    hip3.base.HERE = HERE
    pair = hip3.base.verify()['windows']
    assert [(w['start'],w['dependency']) for w in pair]==[
        (0x17bf880,'vendored-crates'),(0x2bc3310,None)]
    current[0x2bc3310] = ('dex-registry','reloc')
    assert len(current)==3543 and len(changes)==10
    doc = dict(target=old.SHA,revision=REV,coverage_sha256=old.digest(raw),
               changes=sorted(changes,key=lambda r:int(r['start'],16)),
               before_registration=before,with_pair=split())
    write = '--write' in sys.argv
    old.HERE = HERE
    old.xrefs(graph,extra,write)
    old.save('update.json',json.dumps(doc,indent=2,sort_keys=True)+'\n',write)
    print(doc['with_pair'])


if __name__ == '__main__':
    main()
