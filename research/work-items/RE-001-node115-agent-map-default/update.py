"""Apply exact first-party additions to the seven disjoint proposals at a frozen revision."""
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import subprocess
import sys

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
    if not (catalogue['targets']['node115']['sha256']==closure.SHA):
        raise AssertionError()
    old = {}
    with (closure.HERE/'members.tsv').open() as stream:
        for row in csv.DictReader(stream,delimiter='\t'):
            c = row['registry'] if row['registry'] in closure.LANE else row['proposed']
            if c in closure.LANE:
                a = int(row['start'],16)
                if not (a not in old and g.end[a]==int(row['end'],16)):
                    raise AssertionError()
                old[a] = c,row['comparison']
    for row in json.loads((PAIR/'update.json').read_text())['changes']:
        a = int(row['start'],16)
        if not (g.end[a]==int(row['end'],16)):
            raise AssertionError()
        old[a] = row['owner'],row['after']
    if not (old[0x2bc3310]==('dex-registry','open')):
        raise AssertionError()
    old[0x2bc3310]='dex-registry','reloc'
    if not (len(old)==3543):
        raise AssertionError()
    now = old.copy()
    seen, added, changes = set(),defaultdict(set),[]
    def apply(w,status):
        a,c = w['start'],w['component']
        if not (a not in seen):
            raise AssertionError()
        seen.add(a)
        if 'dependency' in w and w['dependency']:
            if not (a not in old):
                raise AssertionError()
            return
        if c not in closure.LANE:
            if not (a not in old):
                raise AssertionError()
            return
        if not (g.end[a]==w['end']):
            raise AssertionError()
        if a in old:
            if not (old[a][0]==c):
                raise AssertionError()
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
                if not (w['raw_equal'] or w['relocation_qualified']):
                    raise AssertionError()
            apply(w,'raw' if w.get('raw_equal') else 'reloc')
    for packet in (PAIR,HERE):
        base.HERE=packet
        prefix=json.loads((packet/'plan.json').read_text())['prefix']
        for w in base.verify()['windows']:
            apply(dict(w,id=prefix+format(w['start'],'x')),'reloc')
    if not (all(a in seen or s=='open' for a,(c,s) in old.items())):
        raise AssertionError()
    if not (len(now)==3564 and now[0x4a92560]==('l1-shared','open')):
        raise AssertionError()
    if not (now[0x315a860]==now[0x2f94e10]==('l1-shared','reloc')):
        raise AssertionError()
    if not (0x2b6c660 not in now):
        raise AssertionError()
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
