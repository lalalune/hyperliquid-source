"""Replay the eight-component walk with the four Locus comparisons included once."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path('research/work-items')
sys.path.insert(0,str(ROOT/'RE-001-node115-l1-size-readers'))
sys.path.insert(0,'tools')
import walk
from byte_progress import compare

SNAPSHOT = 'aa193c41c46870da0a887dcfba57c7c8d91f579e'
catalogue = walk.inv.catalogue


def overlay(im, ends):
    registered,digest,skipped = catalogue(im,ends)
    assert digest=='9f047fb382cddcff23cc33cc9e767c746468b0697552e632fa173c9c1473e094'
    for path in (ROOT/'RE-001-node115-l1-ust-key',HERE):
        doc = json.loads((path/'windows.json').read_bytes())
        assert doc['target']['sha256']==walk.own.SHA
        buf = (path/'bodies.bin').read_bytes()
        for w,r in zip(doc['windows'],doc['records'],strict=True):
            a,b = w['start'],w['end']
            assert a==r['start'] and b==r['end']==ends[a] and a not in registered
            p = im.offset(a)
            target = im.data[p:p+b-a]
            assert walk.sha(target)==w['target_body_sha256']
            off = w['source']['offset']
            body = buf[off:off+b-a]
            assert walk.sha(body)==r['source_body_sha256']==w['source']['body_sha256']
            result = compare(body,target,r['relocations'])
            kind = 'raw' if result['raw_equal'] else 'reloc' if result['relocation_qualified'] else 'different'
            owner = w.get('dependency',w['component'])
            registered[a] = owner,kind,'dependency' in w
            print('addition',hex(a),hex(b),owner,kind)
    return registered,digest,skipped


def record(name, rows):
    raw = ('\n'.join(rows)+'\n').encode()
    print(name,len(rows)-1,walk.sha(raw))
    if name!='members.tsv':
        return
    old = (walk.HERE/name).read_text(encoding="utf-8").splitlines()
    assert old[0]==rows[0]
    def index(lines):
        return {row.split('\t')[1]:row.split('\t') for row in lines[1:]}
    before,after = index(old),index(rows)
    assert before.keys()<=after.keys() and len(after)==len(rows)-1==9500
    delta = [rows[0]]
    for a,r in after.items():
        if a in before and before[a][:4]==r[:4]:
            continue
        r[5] = '/'.join([before[a][0],before[a][3]]) if a in before else '-'
        delta.append('\t'.join(r))
    assert len(delta)==52
    data = ('\n'.join(delta)+'\n').encode()
    path = HERE/'delta.tsv'
    if '--write' in sys.argv:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print('delta.tsv',len(delta)-1,walk.sha(data))


if __name__=='__main__':
    walk.SNAPSHOT = SNAPSHOT
    walk.inv.catalogue = overlay
    walk.save = record
    walk.replay(*walk.own.graph(2))
