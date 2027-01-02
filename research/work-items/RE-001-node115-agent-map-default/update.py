"""Apply exact first-party additions to the seven disjoint proposals at a frozen revision."""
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
ITEMS = Path('research/work-items')
PAIR = ITEMS / 'RE-001-node115-deployer-pair'
sys.path.insert(0,str(ITEMS / 'RE-001-node115-seven-component-closure'))
import closure
from hip3 import base

REV = 'e8398345f8ca27a2cc60595f7031bc1f887f523a'


def main():
    g = closure.Graph(closure.rpc.TARGET.read_bytes(), '--cache' in sys.argv)
    data = subprocess.check_output(['git','show',REV+':research/catalogue/byte-coverage.json'])
    catalogue = json.loads(data)
    assert catalogue['targets']['node115']['sha256']==closure.SHA
    old = {}
    with (closure.HERE/'members.tsv').open() as stream:
        for row in csv.DictReader(stream,delimiter='\t'):
            c = row['registry'] if row['registry'] in closure.LANE else row['proposed']
            if c in closure.LANE:
                a = int(row['start'],16)
                assert a not in old and g.end[a]==int(row['end'],16)
                old[a] = c,row['comparison']
    for row in json.loads((PAIR/'update.json').read_text())['changes']:
        a = int(row['start'],16)
        assert g.end[a]==int(row['end'],16)
        old[a] = row['owner'],row['after']
    assert old[0x2bc3310]==('dex-registry','open')
    old[0x2bc3310]='dex-registry','reloc'
    assert len(old)==3543
    now = old.copy()
    seen, added, changes = set(),defaultdict(set),[]
    def apply(w,status):
        a,c = w['start'],w['component']
        assert a not in seen
        seen.add(a)
        if 'dependency' in w and w['dependency']:
            assert a not in old
            return
        if c not in closure.LANE:
            assert a not in old
            return
        assert g.end[a]==w['end']
        if a in old:
            assert old[a][0]==c
        else:
            added[c].add(a)
        now[a]=c,status
        if old.get(a)!=now[a]:
            changes.append(dict(start=hex(a),end=hex(g.end[a]),component=c,window=w['id'],
                before=old.get(a,('', 'absent'))[1],after=status,
                referrers=sorted(map(hex,g.referrers(a)))))
    for w in catalogue['windows']+catalogue.get('extent_mismatches',[]):
        if w['target']=='node115':
            if w['component'] in closure.LANE and 'dependency' not in w:
                assert w['raw_equal'] or w['relocation_qualified']
            apply(w,'raw' if w.get('raw_equal') else 'reloc')
    for packet in (PAIR,HERE):
        base.HERE=packet
        prefix=json.loads((packet/'plan.json').read_text())['prefix']
        for w in base.verify()['windows']:
            apply(dict(w,id=prefix+format(w['start'],'x')),'reloc')
    assert _strict_all(a in seen or s=='open' for a,(c,s) in old.items())
    assert len(now)==3564 and now[0x4a92560]==('l1-shared','open')
    assert now[0x315a860]==now[0x2f94e10]==('l1-shared','reloc')
    assert 0x2b6c660 not in now
    split={c:dict(Counter(s for comp,s in now.values() if c==comp)) for c in closure.LANE}
    doc=dict(revision=REV,target_sha256=closure.SHA,coverage_sha256=closure.digest(data),
        proposals=split,changes=sorted(changes,key=lambda r:int(r['start'],16)))
    write='--write' in sys.argv
    closure.HERE=HERE
    closure.xrefs(g,added,write)
    closure.save('update.json',json.dumps(doc,indent=2,sort_keys=True)+'\n',write)
    print(split,Counter(x[1] for x in now.values()))


if __name__=='__main__':
    main()
