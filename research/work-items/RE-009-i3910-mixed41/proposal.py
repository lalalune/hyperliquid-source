"""Print code and data candidates. The prior registration is preserved recursively."""
from redact import HERE,HOME,NODE,ROOTS,CLONE,SER,STAGE,json,sha,check
import sys

FILES=['compiler.json','compiler-objects.json','moved-objects.json','comparison.json','previous.json',
       'prediction.json','hints.json','controls.json','placed.bin','data.bin']


def rows(part='all'):
    check(part in ('all','code','data'),'usage: proposal.py [all|code|data]')
    prev=json.loads((HERE/'previous.json').read_bytes())
    result=json.loads((HERE/'comparison.json').read_bytes())
    check(result['target_sha256']==NODE and [r['start']for r in prev]==list(ROOTS),'scope')
    old={r['start']:r for r in prev}
    evidence=str(HOME/'comparison.json')
    def source(name,r,n):
        pos=r['source_offset']
        data=(HERE/name).read_bytes()[pos:pos+n]
        check(len(data)==n and sha(data)==r['target_body_sha256'],'source hash')
        return dict(path=str(HOME/name),encoding='binary',offset=pos,length=n,body_sha256=sha(data))
    code=[]
    data=[]
    for w,r in zip(prev,result['records'],strict=True):
        for key in ('id','start','end','component','dependency','target_body_sha256'):
            check(w.get(key)==r.get(key),'identity '+key)
        n=w['end']-w['start']
        s=source('placed.bin',r,n)
        check(n==r['source_length'] and r['after']['raw_equal'] and not r['after']['relocation_bytes']
              and s['body_sha256']==r['source_body_sha256'],'raw equality')
        item=dict(w,source=s,evidence=evidence,prior_candidate=w,
                  source_kind='Earlier Rust compiler body with independently placed PC-relative references',
                  boundary_basis=f"Full Linux #115 FDE and previous Rust extent. Placed {len(r['fields'])} "
                                 "fields using disjoint evidence with the caller and FDE hidden. "
                                 "No claim about every transitive callee.")
        del item['relocations']
        if w['start']==SER:
            item['label']='Serde SerializeMap::serialize_entry from the account journal serializer (0x4661d50)'
        code.append(item)
    for j,r in enumerate(result['data_records']):
        owner=old[r['caller']]
        addr=r['address']
        s=source('data.bin',r,r['size'])
        check(r['comparison']['raw_equal'] and s['body_sha256']==r['sha256'],'data match')
        loc=bool(r['relocations'])
        rel=dict(path=evidence,pointer=['data_records',j,'relocations'])if loc else None
        desc='Rust Location, path addend checked against the unique full source path.' if loc else (
            'Six u64 lengths from two Debug users in the enum harness.' if r['caller']==STAGE else
            'Both compiler split arms supply the same complete 9-byte message.')
        item=dict(id=f'node115-mixed41-data-{addr:x}',component=owner['component'],target='node115',
                  address=addr,size=r['size'],section=r['section'],source=s,
                  source_kind='Rust 1.95.0 compiler data from the registered caller harness',
                  label=r['label']+f' ({addr:#x})',boundary_basis=desc,
                  evidence=evidence,target_body_sha256=s['body_sha256'],relocations=rel)
        if owner.get('dependency'):
            item['dependency']=owner['dependency']
        data.append(item)
    check(len(code)==13 and len(data)==4 and sum(r['size']for r in data)==105,'record counts')
    return dict(windows=code if part!='data'else [],data_windows=data if part!='code'else [],
                evidence_sha256={str(HOME/k):sha((HERE/k).read_bytes())for k in FILES})


if __name__=='__main__':
    json.dump(rows(*sys.argv[1:]),sys.stdout,indent=2)
    print()
