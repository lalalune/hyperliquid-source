"""Static transfer output and movement comparison. Run from repository root."""
from collections import Counter
from pathlib import Path
from unittest.mock import patch
import hashlib, random, runpy
import vault_move_115 as m

here=Path(__file__).resolve().parent
r=runpy.run_path(str(here.parent/'reserve-index/target.py'))
b,base=r['b'],r['base']
source=r['Indexed']()
moves=runpy.run_path(str(here.parent/'base-movements/replay.py'))
image=m.Image(base['data'])
lay,vm=m.Layout(image),m.machine(image)
base['window'](0x44ae810,0x44af2e1,0x44ae810,0x44af2e1)
if not (base['rel'][0x64e7170][:2]==(8,0x447db40)):
    raise AssertionError()
print('scale',lay.k['scale'])
if not (lay.k['scale']==1e6):
    raise AssertionError()
leader,user=bytes([7])*20,bytes([8])*20
inputs,expected,counts=[],[],Counter()
rng=random.Random(392501)
hi=b.INT_MAX
for i in range(1024):
    mode,pol,flags,equity=[(1,0,1,0),(0,0,1,0),(0,1,1,-1),(0,1,0,0),
                           (2,1,0,100),(0,1,1,hi),(0,1,1,0),(0,1,1,100)][i%8]
    vault=rng.randbytes(20)
    delta=[-1,0,1,99,100,101,2**53+1,hi][i//8%8]
    start=[100,hi][i//64%2]
    withheld=[0,1,hi,b.U64][i//128%4]
    balance=rng.choice([b.INT_MIN,0,hi])
    fill=rng.randrange(256)
    entries={k:m.dbits(.5).to_bytes(8,'little')+bytes([x])*40 for k,x in [(leader,42),(user,255)]}
    case=m.gen_case(0,lay)
    case.update(mode=mode,addr=vault,key=user,leader=leader,pol=pol,r9=flags,amount=delta,
                bal=balance,children=[],set_count=0,set_root0=False,entries=entries,
                kind=('ring','tree')[i//512],map_h=0,ring_cap=5,ring_head=4,aux=bytes([9])*12)
    source.table=([user],[withheld],[0,0],[255]*32,[0]*32)
    fold=b.Case('source','deque',[],[1],start=start,cap=1,head=0,mode=4,flag=0,capb=1)
    case['avail']=int(source.read(fold,user,None).split()[0])
    with patch.object(m,'FILL',fill),patch.object(m,'value_of',lambda c,k: {vault:equity}[k]):
        got,_,where=m.run_case(vm,lay,case)
    if not (got['regs_ok']):
        raise AssertionError()
    out=got['regions']['out']
    calls=got['calls']
    panic=int(bool(got['panic']))
    if panic:
        if not (got['panic'].startswith('panic:'+hex(lay.panic['negative-amount']))):
            raise AssertionError()
    logged=int(('log',0x34) in calls)
    movements=[c for c in calls if c[0] in ('debit','credit')]
    debit,credit=start,equity
    if movements:
        if not (movements==[('debit','ctx',user,delta),('credit','ctx',vault,delta)]):
            raise AssertionError()
        debit=moves['evaluate'](False,start,delta)[0]
        credit=moves['evaluate'](True,equity,delta)[0]
    tail=b''.join(vm.load(where[user]+j,8).to_bytes(8,'little') for j in range(8,48,8))
    bal=m.i64(vm.load(m.CTX_AT+0x4a8,8))
    line=f'{panic} {logged} {bal} {debit} {credit} {len(movements)} '+(out+tail).hex()
    fields=[mode,pol,flags,delta,start,equity,withheld,balance,fill,*vault]
    inputs.append(' '.join(str(x&b.U64) for x in fields)+'\n')
    expected.append(line)
    kind='panic' if panic else 'ok' if movements else hex(m.u(out,16,2))
    if not counts[kind]:
        print(i,kind,inputs[-1].strip(),'=>',line)
    counts[kind]+=1
print(counts,hashlib.sha256(('\n'.join(expected)+'\n').encode()).hexdigest())
if not (len(counts)==7):
    raise AssertionError()
build=moves['build']
for level in (0,3):
    build(here/'probe.rs',inputs,expected,level)
for mutation in [('output[16..18]', 'output[8..16].fill(0); output[16..18]'),
                 ('output[16..].copy_from_slice(&vault)', 'output[16..32].copy_from_slice(&vault[..16])'),
                 ('0x8000_0000_0000_0004u64','0x8000_0000_0000_0019u64'),
                 ('row.start.saturating_add(change)','row.start.wrapping_add(change)')]:
    build(here/'probe.rs',inputs,expected,3,mutation)
