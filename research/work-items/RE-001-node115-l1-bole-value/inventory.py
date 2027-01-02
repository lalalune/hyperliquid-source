"""Recompute the eight walks on the guard baseline with the position and value packets."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
GUARD = HERE.with_name('RE-001-node115-l1-bole-delta')
CHANGE = HERE.with_name('RE-001-node115-l1-bole-update')
sys.path.insert(0,str(GUARD))
import owners as guard
from owners import walk,compare

extra = {}


def overlay(im,ends):
    reg,digest,skipped = guard.overlay(im,ends)
    doc = json.loads((HERE/'windows.json').read_bytes())
    updates = json.loads((CHANGE/'comparison.json').read_bytes())
    if not (doc['target']['sha256']==updates['sha256']==walk.own.SHA):
        raise AssertionError()

    def add(a,b,h,kind,note):
        if not (a not in reg and a not in walk.HELD and ends[a]==b):
            raise AssertionError()
        off = im.offset(a)
        if not (walk.sha(im.data[off:off+b-a])==h):
            raise AssertionError()
        reg[a] = 'exchange',kind,False
        extra[a] = note

    for r in updates['records']:
        if not (len(bytes.fromhex(r['object_body']))!=r['end']-r['start']):
            raise AssertionError()
        add(r['start'],r['end'],r['target_sha256'],'extent','position update')
    records = {r['start']:r for r in doc['records']}
    for r in doc['members']:
        a,b = r['start'],r['end']
        if a in records:
            rec = records[a]
            raw = (HERE/'bodies.bin').read_bytes()
            off = im.offset(a)
            if not (raw.hex()==rec['body'] and rec['target_body_sha256']==r['sha256']):
                raise AssertionError()
            metrics = compare(raw,im.data[off:off+b-a],rec['relocations'])
            if not (metrics['relocation_qualified'] and not metrics['raw_equal']):
                raise AssertionError()
            add(a,b,r['sha256'],'reloc','account class')
        elif a in doc['valuation']['starts']:
            if not (len(bytes.fromhex(doc['valuation']['source']))!=b-a):
                raise AssertionError()
            add(a,b,r['sha256'],'extent','account valuation')
        else:
            add(a,b,r['sha256'],'open',f"valuation family {r['family']:#x}")
    if not (len(extra)==15):
        raise AssertionError()
    return reg,digest,skipped


def save(name,rows):
    if name=='members.tsv':
        delta = [rows[0]]
        for i,line in enumerate(rows[1:],1):
            r = line.split('\t')
            a = int(r[1],16)
            if a in guard.callers:
                r[4] = 'paired equity and guard'
            elif a in extra:
                r[4] = extra[a]
                delta.append('\t'.join(r))
            rows[i] = '\t'.join(r)
        if not (len(delta)==16 and len(rows)==9536):
            raise AssertionError()
        raw = ('\n'.join(delta)+'\n').encode()
        path = HERE/'additions.tsv'
        if '--write' in sys.argv:
            path.write_bytes(raw)
        if not (path.read_bytes()==raw):
            raise AssertionError()
        print(path.name,len(delta)-1,walk.sha(raw))
    raw = ('\n'.join(rows)+'\n').encode()
    print(name,len(rows)-1,walk.sha(raw))
    if '--export' in sys.argv:
        out = Path(sys.argv[sys.argv.index('--export')+1])
        out.mkdir(exist_ok=True,parents=True)
        (out/name).write_bytes(raw)


if __name__=='__main__':
    walk.SNAPSHOT = guard.SNAPSHOT
    walk.inv.catalogue = overlay
    walk.save = save
    walk.replay(*walk.own.graph(2))
