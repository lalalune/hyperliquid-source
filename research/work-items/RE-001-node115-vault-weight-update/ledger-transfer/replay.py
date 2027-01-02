"""Join static transfer traces with the amount and redistribution oracles."""
import runpy, random
from pathlib import Path
from collections import Counter
from unittest.mock import patch
import vault_move_115 as m

here = Path(__file__).resolve().parent
move = runpy.run_path(str(here.parent/'base-movements/replay.py'))['evaluate']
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
    def movement(slot,label,index):
        original = vm.stubs[slot]
        def apply(cpu):
            touched.add(index)
            original(cpu)
            if not (calls[-1][2:] == (user if label=='D' else keys[0],delta)):
                raise AssertionError()
            x,of,member = move(label=='K',starts[index],delta,True,2)
            if not (member==1):
                raise AssertionError()
            starts[index]=x
            if of:
                events.append(label.lower())
        vm.stubs[slot]=apply
    movement(lay.targets['debit'],'D',source-1)
    movement(m.CALLEES['credit'],'K',0)
    def overflow(cpu):
        site = cpu.regs[6]
        if not touched:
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
            after = [convert(row[0],x) if j in touched and (j==0 or (mode&0xffffffff==2 and j<=n)) else row for j,(row,x) in enumerate(zip(before,starts))]
            acc = indexed(after[0],1)
            if mode&0xffffffff==2:
                for j in range(1,n+1):
                    acc,of = add(acc,indexed(after[j],j+1))
                    if of:
                        events.append('C')
        for key in (leader,user):
            cpu.store(where[key],8,child['ref'](initial,delta,half,key==user))
    vm.stubs[m.CALLEES['settle']]=settle

# Re-evaluate touched cells with their new start and original position data.
raw = child['raw']
h,b,v = raw['h'],raw['b'],raw['v']
from functools import lru_cache
@lru_cache(None)
def converted(fields,start):
    _,held,x,y,h.value,tag,div,off,mult,h.k = fields
    h.row = b.row_value(tag,div,m.i64(off),m.i64(mult))
    h.params = 2,2,0,x,y
    ring = v.Store("deque",[(0,held)],1,0)
    case = v.Case("nonempty",bytes([17])*20,start&mask,0,3,ring,v.Store("deque",[],0,0),3,
                  v.Store("tree"),0,0,0,(1,0),(1,0))
    h.machine.seen.clear()
    out,log = h.run(case)
    if not (out[0]=='ret'):
        raise AssertionError()
    return str(v.signed(out[1])), '-' + ''.join(raw['labels'][e[1]] for e in log if e[0]=='overflow')

def convert(fields,start):
    return fields,converted(tuple(fields),start)

valid = [(g,[x for x in g if x[1][0] not in stops and int(x[1][0])>=0]) for g in groups.values()]
valid = [(g,v) for g,v in valid if v]
for i in range(1024):
    g,valid_rows = rng.choice(valid)
    before = rng.choices(g if i%5==0 else valid_rows,k=4)
    if any(x[1][0].startswith('-') for x in before):
        before = rng.choices(valid_rows,k=4)
    source = 1 if i%5==1 else 2
    user = keys[source-1]
    starts = [m.i64(r[0][0]) for r in before]
    touched=set()
    delta = [0,1,10**6,hi,42,hi-1][i%6]
    mode = [2,2,2**32+2,258][i//6%4]
    n = rng.randrange(4)
    bal = rng.choice([-hi-1,-1,0,1,hi])
    fields = [delta,mode,n,bal&mask,source,*child['tables']]
    for row,_ in before:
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
            stage = 'post' if touched else 'pre'
    result = [out,''.join(events),str(m.i64(machine.load(pos,8))),*map(str,starts),str(len(touched))]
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
if not (len(counts)==4):
    raise AssertionError()
print(converted.cache_info())
build = child['build']
for level in (0,3):
    build(here/'probe.rs',inputs,expected,level)
for mutation in [('self.initial,','0,'),
                 ('row.start.saturating_add(change)','row.start.wrapping_add(change)'),
                 ('ledger.amount(key, inputs, emit)','ledger.amount(key, inputs, |_| {})'),
                 ('children: Some(t.children)','children: None')]:
    build(here/'probe.rs',inputs,expected,3,mutation)

# Keep the actual final writes, but temporarily rewind the starts during
# the second lookup. Only observable consequences of stale reads can differ.
src = base['src'].read_text()
begin = src.index('        self.move_balances(',src.index('pub fn settle_ledger'))
end = src.index('\n    }',begin)
block = src[begin:end]
rewind = '''
    let mut old: Vec<_> = ledger.rows.values().map(|r| r.start).collect();
''' + block.replace('self.finish(','''
    for (r, x) in ledger.rows.values_mut().zip(&mut old) {
        std::mem::swap(&mut r.start, x);
    }
    let result = self.finish(''') + ''';
    for (r, x) in ledger.rows.values_mut().zip(old) {r.start = x;}
    result'''
build(here/'probe.rs',inputs,expected,3,(block,rewind))
