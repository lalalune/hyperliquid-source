"""Roll forward the seven proposed sets by exact registry entries only."""
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-node115-seven-component-closure')
import closure as old

REV = 'e10c6b58c6dd2e6afb0a58b97f3aef6fe1d9c407'


def main():
    graph = old.Graph(old.rpc.TARGET.read_bytes(), '--cache' in sys.argv)
    raw = subprocess.check_output(['git','show',REV+':research/catalogue/byte-coverage.json'])
    coverage = json.loads(raw)
    if not (coverage['targets']['node115']['sha256'] == old.SHA):
        raise AssertionError()
    prior = {}
    with (old.HERE/'members.tsv').open() as stream:
        for row in csv.DictReader(stream,delimiter='\t'):
            c = row['registry'] if row['registry'] in old.LANE else row['proposed']
            if c in old.LANE:
                a = int(row['start'],16)
                if not (a not in prior and graph.end[a]==int(row['end'],16)):
                    raise AssertionError()
                prior[a] = (c,row['comparison'])
    if not (len(prior)==3537):
        raise AssertionError()
    current = dict(prior)
    seen = set()
    changes = []
    extra = defaultdict(set)
    for w in coverage['windows'] + coverage.get('extent_mismatches',[]):
        if w['target']!='node115':
            continue
        a,c = w['start'],w['component']
        if c not in old.LANE or 'dependency' in w:
            if not (a not in prior):
                raise AssertionError()
            continue
        if not (a not in seen and graph.end[a]==w['end']):
            raise AssertionError()
        if not (w['raw_equal'] or w['relocation_qualified']):
            raise AssertionError()
        seen.add(a)
        current[a] = (c,'raw' if w['raw_equal'] else 'reloc')
        if a not in prior:
            extra[c].add(a)
        else:
            if not (prior[a][0] == c):
                raise AssertionError()
        if prior.get(a)!=current[a]:
            changes.append(dict(start=hex(a),end=hex(w['end']),owner=c,window=w['id'],
                                before=prior.get(a,('','absent'))[1],after=current[a][1],
                                referrers=sorted(map(hex,graph.referrers(a)))))
    if not (all(a in seen or status=='open' for a,(c,status) in prior.items())):
        raise AssertionError()
    def split():
        return {c:dict(Counter(s for owner,s in current.values() if owner==c)) for c in old.LANE}
    before = split()
    if not (current[0x2bc3310]==('dex-registry','open') and 0x17bf880 not in current):
        raise AssertionError()
    if not (0x17bf880 not in {w['start'] for w in coverage['windows']}):
        raise AssertionError()
    import hip3
    hip3.base.HERE = HERE
    pair = hip3.base.verify()['windows']
    if not ([(w['start'],w['dependency']) for w in pair]==[
        (0x17bf880,'vendored-crates'),(0x2bc3310,None)]):
        raise AssertionError()
    current[0x2bc3310] = ('dex-registry','reloc')
    if not (len(current)==3543 and len(changes)==10):
        raise AssertionError()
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
