from pathlib import Path
import runpy,json,sys
for k in ('frame-poll','listener-frame-poll'):
    p=Path('research/work-items/RE-006-i3911-transport-dec24-'+k)
    m=runpy.run_path(str(p/'verify.py'))
    if 'base' in m: m=vars(m['base'])
    rec,=json.loads((p/'records.json').read_text(encoding="utf-8"))['records']
    for n in range(2):
        (body,refs,_,uw),=m['polls'](m['build']())
        assert body==bytes.fromhex((p/'rebuilt.hex').read_text(encoding="utf-8"))
        assert refs==[{k:v for k,v in r.items() if k not in ('width','destination')} for r in rec['relocations']]
        print(k,n,m['sha'](body),uw['fde_hex'],flush=True)
        if n: assert uw==prev
        prev=uw
        (Path('work/polls3911')/(k+'.json')).write_text(json.dumps(uw), encoding="utf-8")
