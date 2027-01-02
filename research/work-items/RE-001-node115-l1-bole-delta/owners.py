"""Add the nine paired BOLE callers and rerun all eight ownership walks."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items')
sys.path.insert(0,str(BASE/'RE-001-node115-l1-size-readers'))
import walk
from byte_progress import compare

SNAPSHOT = '5b75fa47b95c32c2886c75532a326a384631fcd3'
ROW = BASE/'RE-001-node115-l1-ust-row'
catalogue = walk.inv.catalogue
callers = set()


def overlay(im,ends):
    reg,digest,skipped = catalogue(im,ends)
    if not (digest=='0dc35f9bbe4030deb5269770f20036c881d221d21f0c3478b4ddb0323d9bd5d2'):
        raise AssertionError()
    if not (not set(walk.TARGETS).intersection(reg)):
        raise AssertionError()
    print('snapshot registered',len(reg))
    for path in (ROW,HERE):
        doc = json.loads((path/'windows.json').read_bytes())
        if not (doc['target']['sha256']==walk.own.SHA):
            raise AssertionError()
        buf = (path/'bodies.bin').read_bytes()
        for w,r in zip(doc['windows'],doc['records'][:len(doc['windows'])],strict=True):
            a,b = w['start'],w['end']
            if not (a==r['start'] and b==r['end']==ends[a] and a not in reg):
                raise AssertionError()
            off = w['source']['offset']
            body = buf[off:off+b-a]
            dest = im.offset(a)
            target = im.data[dest:dest+b-a]
            if not (walk.sha(body)==w['source']['body_sha256']):
                raise AssertionError()
            if not (walk.sha(target)==w['target_body_sha256']):
                raise AssertionError()
            result = compare(body,target,r['relocations'])
            kind = 'raw' if result['raw_equal'] else 'reloc' if result['relocation_qualified'] else 'different'
            reg[a] = w.get('dependency',w['component']),kind,'dependency' in w
    for r in doc['callers']:
        a,b = r['start'],r['end']
        if not (ends[a]==b and a not in reg and a not in walk.HELD):
            raise AssertionError()
        off = im.offset(a)
        if not (walk.sha(im.data[off:off+b-a])==r['sha256']):
            raise AssertionError()
        callers.add(a)
        # Insert provisional roots before the walk. Relabel the evidence
        # column on output so they cannot be mistaken for registrations.
        reg[a] = 'exchange','open',False
    if not (len(callers)==9):
        raise AssertionError()
    print('overlay compared',4,'provisional open',len(callers))
    return reg,digest,skipped


def record(name,rows):
    if name=='members.tsv':
        before = {}
        for path in [walk.HERE/name, ROW/'delta.tsv']:
            for line in path.read_text().splitlines()[1:]:
                r = line.split('\t')
                before[r[1]] = r
        if not (len(before)==9500):
            raise AssertionError()
        delta = [rows[0]]
        seen = set()
        for i,line in enumerate(rows[1:],1):
            r = line.split('\t')
            a = r[1]
            if not (a not in seen):
                raise AssertionError()
            seen.add(a)
            if int(a,16) in callers:
                if not (r[3]=='open' and a not in before):
                    raise AssertionError()
                r[4] = 'paired equity and guard'
                rows[i] = '\t'.join(r)
            if a not in before or before[a][:4]!=r[:4]:
                r[5] = '/'.join([before[a][0],before[a][3]]) if a in before else '-'
                delta.append('\t'.join(r))
        for a in sorted(before.keys()-seen):
            r = before[a]
            r[5] = '/'.join([r[0],r[3]])
            r[0],r[3],r[4] = '-','removed','outside lane'
            delta.append('\t'.join(r))
        data = ('\n'.join(delta)+'\n').encode()
        output = HERE/'delta.tsv'
        if '--write' in sys.argv:
            output.write_bytes(data)
        if not (output.read_bytes()==data):
            raise AssertionError()
        print('delta.tsv',len(delta)-1,walk.sha(data),'removed since row',len(before.keys()-seen))
    raw = ('\n'.join(rows)+'\n').encode()
    print(name,len(rows)-1,walk.sha(raw))
    if '--export' in sys.argv:
        (Path(sys.argv[sys.argv.index('--export')+1])/name).write_bytes(raw)


if __name__=='__main__':
    walk.SNAPSHOT = SNAPSHOT
    walk.inv.catalogue = overlay
    walk.save = record
    walk.replay(*walk.own.graph(2))
