"""Refresh the eight ownership walks and separate annotation code from generic iterators."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
VALUE = HERE.with_name('RE-001-node115-l1-bole-value')
# Load this packet by path. The older ownership walk also imports an inventory module.
import importlib.util
spec = importlib.util.spec_from_file_location('valuation',VALUE/'inventory.py')
value = importlib.util.module_from_spec(spec)
spec.loader.exec_module(value)
walk = value.walk
guard = value.guard
SNAPSHOT = '16a103c42a17a63135d410c59c1542822e8992d4'
DISPATCH = {0x2c47660,0x55aca20,0x55b2720}
ROOT = 0x3be2390


def overlay(im,ends):
    current,digest,skipped = guard.catalogue(im,ends)
    print('current registrations',len(current),digest)
    walk.inv.BASE = guard.SNAPSHOT
    prior,_,_ = guard.catalogue(im,ends)
    combined,_,_ = value.overlay(im,ends)
    walk.inv.BASE = SNAPSHOT
    assert prior.items()<=combined.items()
    for a in combined.keys()-prior.keys():
        assert a not in current,hex(a)
        current[a] = combined[a]
    doc = json.loads((HERE/'windows.json').read_bytes())
    assert doc['target']['sha256']==walk.own.SHA

    def target(r,h):
        a,b = r['start'],r['end']
        i = im.offset(a)
        data = im.data[i:i+b-a]
        assert b==ends[a] and walk.sha(data)==r[h] and a not in walk.HELD
        return data

    for r in doc['calls']:
        if 'table' not in r:
            continue
        a = r['start']
        target(r,'sha256')
        assert a in DISPATCH and a not in current and r['reach']==[0]*15+[58,0,0]
        current[a] = 'exchange','open',False
    assert DISPATCH<=current.keys()
    for r in doc['records']:
        a = r['start']
        data = target(r,'target_body_sha256')
        raw = bytes.fromhex(r['body'])
        assert data.hex()==r['target'] and walk.sha(raw)==r['source_body_sha256']
        if a in (0x3d57ac0,0x3d5bad0):
            assert current[a][0]==r['owner'] and current[a][2]
            continue
        assert a not in current
        if len(raw)!=len(data):
            assert r['comparison']=='extent'
            kind = 'extent'
        else:
            assert a==0x3d5c180 and raw==(HERE/'bodies.bin').read_bytes()
            assert value.compare(raw,data,r['relocations'])['relocation_qualified']
            kind = 'reloc'
        current[a] = r['owner'],kind,a!=ROOT
    return current,digest,skipped


def save(name,rows):
    if name=='members.tsv':
        seen = set()
        for i,line in enumerate(rows[1:],1):
            r = line.split('\t')
            a = int(r[1],16)
            assert a not in seen
            seen.add(a)
            if a in DISPATCH:
                r[4] = 'deploy arm 15'
            elif a==ROOT:
                r[4] = 'validator via 0x64e7c70'
            elif a in value.extra:
                r[4] = value.extra[a]
            elif a in guard.callers:
                r[4] = 'paired equity and guard'
            rows[i] = '\t'.join(r)
        assert DISPATCH|{ROOT}<=seen
        assert not seen.intersection({0x3d57ac0,0x3d5bad0,0x3d5c180,0x3d5ccf0,0x3d3ae00})
    data = ('\n'.join(rows)+'\n').encode()
    print(name,len(rows)-1,walk.sha(data))
    if '--write' in sys.argv:
        (HERE/name).write_bytes(data)
    assert (HERE/name).read_bytes()==data


if __name__=='__main__':
    walk.SNAPSHOT = SNAPSHOT
    walk.inv.catalogue = overlay
    walk.save = save
    walk.replay(*walk.own.graph(2))
