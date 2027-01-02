"""RE-001 #3929. Project only the two new foundation reader intervals. MIT."""
import hashlib
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
WINDOW_PREFIX='node115-foundation-config-read-'
LABELS={0x50dc740:'20-byte sequence',0x50db530:'cached indexed upload'}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build_delta(records,bodies_sha,census_sha):
    directory=Path('research/work-items')/HERE.name
    src,ev=[str(directory/p) for p in ('bodies.bin','census.json')]
    windows=[]
    for i,(a,r) in enumerate(zip(LABELS,records,strict=True)):
        if not (a==r['start']):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX+f'{a:x}',component='foundation',target='node115',
            label=f'base read_from_file, {LABELS[a]} layout probe ({a:#x})',start=a,end=r['end'],
            target_body_sha256=r['target_body_sha256'],source_kind='first-party clean-room rebuild',
            evidence=ev,boundary_basis='Complete #115 FDE and LSDA, read error closure xrefs, rustc 1.95.0 ThinLTO symbol',
            source=dict(path=src,encoding='binary',offset=r['source_offset'],length=r['end']-a,
                        body_sha256=r['source_body_sha256']),
            relocations=dict(path=ev,pointer=['records',i,'relocations'])))
    return dict(windows=windows,evidence_sha256={src:bodies_sha,ev:census_sha})


if __name__=='__main__':
    if not (__debug__):
        raise AssertionError()
    doc=json.loads((HERE/'records.json').read_text())
    rows=[]
    bodies=b''
    for a in LABELS:
        r,=[v for v in doc['records'] if v['start']==a]
        b=bytes.fromhex(r['source'])
        t=bytes.fromhex(r['target'])
        if not (len(b)==len(t)==r['end']-a and r['fixed']==len(b)-96):
            raise AssertionError()
        rel=[dict(offset=f['offset'],type=f['kind'],size=4,addend=f['addend']) for f in r['fields']]
        if not (len(rel)==24 and all(f['addend']==-4 for f in rel)):
            raise AssertionError()
        rows.append(dict(start=a,end=r['end'],source_offset=len(bodies),source_body_sha256=sha(b),
                         target_body_sha256=sha(t),symbol=r['symbol'],relocations=rel,
                         bindings=r['fields'],raw_equal=r['raw'],fixed=r['fixed']))
        bodies+=b
    output=json.dumps(dict(sha256=doc['sha256'],records=rows),indent=2,sort_keys=True)+'\n'
    for name,raw in [('census.json',output.encode()),('bodies.bin',bodies)]:
        if sys.argv[1:]==['--write']:
            (HERE/name).write_bytes(raw)
        else:
            if not ((HERE/name).read_bytes()==raw):
                raise AssertionError()
