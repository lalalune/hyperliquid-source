"""Join static transfer traces with the amount and redistribution oracles."""
import runpy, random
from pathlib import Path
from collections import Counter
from unittest.mock import patch
import vault_move_115 as m

here = Path(__file__).resolve().parent
child = runpy.run_path(str(here.parent/'child-parameters/replay.py'))
base = child['base']
rows = base['window'](0x44ae810,0x44af2e1,0x44aed88,0x44aee51)
base['window'](0x44ae810,0x44af2e1,0x44af13c,0x44af19c)
if not (base['rel'][0x64e7170][:2]==(8,0x447db40)):
    raise AssertionError()
if not (rows[0x44aeddd]==('call','0x4472ea0')):
    raise AssertionError()
if not (rows[0x44aee44]==('mov','rcx, r12')):
    raise AssertionError()
groups = child['groups']
stops = ('bounds3','division','unwrap')
for k,g in groups.items():
    print(k,Counter(x[1][0] for x in g))

image = m.Image(base['data'])
lay,machine = m.Layout(image),m.machine(image)
install = m.install_stubs
pos = m.CTX_AT+0x4a8
keys = child['keys']
leader,user = bytes([7])*20,bytes([8])*20
hi,mask = 2**63-1,2**64-1
half = child['half']
add = child['pre']['add']
rng = random.Random(39250)
inputs,expected,counts = [],[],Counter()

class Stopped(Exception):
    pass

def indexed(record,j):
    amount,log = record[1]
    events.extend(str(j)+c for c in log[1:])
    if amount in stops:
        raise Stopped(amount)
    return int(amount)

def value(c,key):
    return indexed(before[keys.index(key)],key[0])

def attach(vm,layout,c,calls):
    install(vm,layout,c,calls)
    def movement(slot,label,replacement):
        original = vm.stubs[slot]
        def apply(cpu):
            events.append(label+str(m.i64(cpu.load(pos,8)))+':')
            original(cpu)
            if not (calls[-1][2:] == (user if label=='D' else keys[0],delta)):
                raise AssertionError()
            cpu.store(pos,8,replacement&mask)
        vm.stubs[slot]=apply
    movement(lay.targets['debit'],'D',debit)
    movement(m.CALLEES['credit'],'K',credit)
    def overflow(cpu):
        site = cpu.regs[6]
        if not any(e.startswith('D') for e in events):
            if not (site==lay.ovf['vault-sum']):
                raise AssertionError()
            events.append('C')
        else:
            events.append({lay.ovf[k]:v for k,v in [('balance-sub','B'),('balance-add','A'),
                           ('entry-u64','U'),('entry-i64','S')]}[site])
    vm.stubs[lay.targets['ovf']]=overflow
    original = vm.stubs[m.CALLEES['settle']]
    def settle(cpu):
        original(cpu)
        if not (calls[-1][1:4]==('vault',user,delta)):
            raise AssertionError()
        initial = m.i64(calls[-1][4])
        if add(initial,delta)[1]:
            events.append('W')
        if delta:
            acc = indexed(after[0],1)
            if mode&0xffffffff==2:
                for j in range(1,n+1):
                    acc,of = add(acc,indexed(after[j],j+1))
                    if of:
                        events.append('C')
        for key in (leader,user):
            cpu.store(where[key],8,child['ref'](initial,delta,half,key==user))
    vm.stubs[m.CALLEES['settle']]=settle

valid = [(g,[x for x in g if x[1][0] not in stops and int(x[1][0])>=0]) for g in groups.values()]
valid = [(g,v) for g,v in valid if v]
for i in range(1024):
    g,v = rng.choice(valid)
    before = rng.choices(g if i%5==0 else v,k=4)
    if any(x[1][0].startswith('-') for x in before):
        before = rng.choices(v,k=4)
    after = rng.choices(g,k=4)
    delta = [0,1,10**6,hi,42,hi-1][i%6]
    mode = [2,2,2**32+2,258][i//6%4]
    n = rng.randrange(4)
    bal,debit,credit = rng.choices([-hi-1,-1,0,1,hi],k=3)
    fields = [delta,mode,n,bal&mask,debit&mask,credit&mask]
    for view in (before,after):
        fields.extend(child['tables'])
        for row,_ in view:
            fields.extend(row)
    inputs.append(' '.join(map(str,fields))+'\n')
    entries = {k:half.to_bytes(8,'little')+bytes([b])*40 for k,b in [(leader,42),(user,255)]}
    c = m.gen_case(0,lay)
    c.update(mode=mode,addr=keys[0],key=user,leader=leader,pol=1,r9=1,amount=delta,
             avail=delta,bal=bal,children=keys[1:n+1],set_h=0,set_count=n,set_root0=False,
             entries=entries,kind=('ring','tree')[i%2],map_h=0,ring_cap=5,ring_head=4,aux=bytes([9])*12)
    _,where = m.fixture(c)
    events = ['-']
    with patch.object(m,'value_of',value),patch.object(m,'install_stubs',attach):
        try:
            got,_,_ = m.run_case(machine,lay,c)
            if not (got['regs_ok'] and not got['panic'] and got['calls'][-1][0]=='settle'):
                raise AssertionError()
            out = str(m.u(got['regions']['out'],8,8))
            stage = 'return'
        except Stopped as e:
            out = str(e)
            stage = 'post' if any(e.startswith('D') for e in events) else 'pre'
    result = [out,''.join(events),str(m.i64(machine.load(pos,8)))]
    for key in (leader,user):
        data = b''.join(machine.load(where[key]+off,8).to_bytes(8,'little') for off in range(0,48,8))
        if stage!='return':
            if not (data==entries[key]):
                raise AssertionError()
        result.append(data.hex())
    expected.append(' '.join(result))
    group = stage, out if stage!='return' else 'ok'
    if not counts[group]:
        print(i,group,expected[-1])
    counts[group]+=1
print(sorted(counts.items()))
if not (len(counts)==7):
    raise AssertionError()
build = child['build']
for level in (0,3):
    build(here/'probe.rs',inputs,expected,level)
for mutation in [('self.initial,','0,'),
                 ('balance.checked_sub(t.delta)','Some(balance.wrapping_sub(t.delta))'),
                 ('balance.checked_add(t.delta)','Some(balance.wrapping_add(t.delta))'),
                 ('children: Some(t.children)','children: None'),
                 ('settle_transfer(map, t.source','settle_transfer(map, t.vault')]:
    build(here/'probe.rs',inputs,expected,3,mutation)
