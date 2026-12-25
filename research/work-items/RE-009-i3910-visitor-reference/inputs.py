#!/usr/bin/env python3
"""Collect compiler shapes and external anchors without scanner or delete operands."""
import hashlib
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
WORK=Path('research/work-items')
PACK='RE-009-i3910-'
LANES=('slot','account','contract')


def content():
    sources={}
    def data(packet,name):
        f=WORK/(PACK+packet)/name
        b=f.read_bytes()
        sources[str(f)]=hashlib.sha256(b).hexdigest()
        return json.loads(b)
    cp=data('checkpoint-placement','object.json')
    witnesses=data('checkpoint-placement','witnesses.json')
    link=data('rayon-link','compiler.json')['rows']
    delete=data('shard-placement','compiler.json')
    calls=data('shard-placement','records.json')['evidence']['call_sources']
    natives={k:{'start':v['start'],'sha256':v['sha256']} for k,v in witnesses.items()
             if k.startswith(('_','rocksdb_','growth')) or k=='arc_release'}
    for k,(a,_,origin,pin) in calls.items():
        if k.startswith('rocksdb_writebatch_'):
            natives[k]={'start':hex(a),'sha256':pin,'source':origin}
    write,=[v for v in data('account-batch','census.json')['records'] if v['sibling']==0x2a0e680]
    driver={}
    for key,row in link.items():
        driver[key]={}
        for role in ('bridge','consume','extend'):
            sub=row[role]
            driver[key][role]=dict(raw=sub['raw'],fields=[[f['offset'],f['role']] for f in sub['fields']])
    functions={k:{a:v[a] for a in ('symbol','raw','fields')} for k,v in cp['functions'].items()}
    return dict(sources=sources,functions=functions,driver=driver,native=natives,
                vendor=cp['location'],write=dict(raw=write['object_hex'],
                fields=[[f['offset'],f['symbol']] for f in write['bindings']],
                sha256=write['placed_sha256']),
                visitor={k:dict(raw=delete[k]['body'],fields=[[f[0],f[3],f[1],f[2]]
                         for f in delete[k]['fields']]) for k in
                         ('delete','slot','db_table_delete_join','db_table_delete_drop_pair')})


if __name__=='__main__':
    result=(json.dumps(content(),indent=2,sort_keys=True)+'\n').encode()
    if sys.argv[1:]==['--save']:
        (HERE/'inputs.json').write_bytes(result)
    if result!=(HERE/'inputs.json').read_bytes():
        raise ValueError('supporting evidence changed')
    print('compiler and disjoint support',hashlib.sha256(result).hexdigest())
