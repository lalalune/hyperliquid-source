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
base['window'](0x44ae810,0x44af2e1,0x44aec00,0x44aec2f)
base['window'](0x446bdd0,0x446bf59,0x446bdd0,0x446bf59)
for slot,target in [(0x64e5078,0x446bdd0),(0x64e6d20,0x3beb980),(0x64e5ae8,0x421a520)]:
    print(hex(slot),base['rel'][slot])
    if not (base['rel'][slot][:2]==(8,target)):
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
    # Let the transfer evaluator descend into 0x446bdd0 on the same stack.
    del vm.stubs[0x446bdd0]
    vm.add_region(0x64fdaf8,4)
    vm.store(m.CTX_AT+0x509,1,cap)
    account = m.CTX_AT+0x300
    def lookup(cpu):
        if not (cpu.regs[7]==m.CTX_AT+0x60 and m.addr_at(cpu,cpu.regs[6])==user):
            raise AssertionError()
        cpu.regs[0]=0 if missing else account
    def fold(cpu):
        out = cpu.regs[7]
        if not ([cpu.regs[j] for j in (6,2,1,8,9)]==[0x64fda80 if missing else account,0,4,cap,m.CTX_AT+0x148]):
            raise AssertionError()
        if not (cpu.load(cpu.regs[4],8)==m.CTX_AT):
            raise AssertionError()
        _,_,_,_,value,tag,div,off,mult,k = before[source-1][0]
        case=b.Case('source','deque',[(1,b.row_value(1,3,7,2)),
                    (k,b.row_value(tag,div,m.i64(off),m.i64(mult)))],[0,5,value],
                    flag=0,mode=4,capb=cap,start=starts[source-1],cap=3,head=2)
        try:
            result,log=(fallback if missing else source_fold).run(case)
            if missing:
                if not (result==('ok',0,0,0,0) and not log):
                    raise AssertionError()
        except b.Halt as exc:
            if not ('division by zero' in str(exc)):
                raise AssertionError()
            raise Stopped('division')
        for kind,site in (item for item in log if item[0]=='overflow'):
            events.append({b.LOC_SIGNED:'s',b.LOC_UNSIGNED:'u'}[site])
        if result[0]=='panic':
            raise Stopped({'unwrap':'unwrap','bounds':'bounds3'}[result[1]])
        for j,x in enumerate(result[1:]):
            cpu.store(out+8*j,8,x)
    def reserved(cpu):
        if not (cpu.regs[7]==m.CTX_AT+0xa8 and m.addr_at(cpu,cpu.regs[6])==user):
            raise AssertionError()
        events.append('L')
        cpu.regs[0]=0 if reserve==mask else account+0xa0
        cpu.store(account+0xa0+0x48,8,reserve)
    vm.stubs.update({0x4716be0:lookup,0x3beb980:fold,0x47171f0:reserved})
    vm.stops[0x446bf34]='range'
    def movement(slot,label,index):
        original = vm.stubs[slot]
        def apply(cpu):
            touched.add(index)
            original(cpu)
            if not (calls[-1][2:] == (user if label=='D' else keys[0],delta)):
                raise AssertionError()
            vacant = missing and label=='D'
            x,of,member = move(label=='K',starts[index],delta,not vacant,0 if vacant else 2)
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
        if site==0x64765a0:
            events.append('D')
        elif not touched:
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

source_fold=b.Harness(raw['image'])
base['window'](0x44e9f40,0x44e9f8d,0x44e9f40,0x44e9f8d)
base['window'](0x421a520,0x421a67b,0x421a520,0x421a67b)
if not (base['rel'][0x64fda80][:2]==(8,0x44e9f40)):
    raise AssertionError()
class Initialized(b.Harness):
    def fresh(self,case):
        super().fresh(case)
        mem=self.machine.memory
        mem.put_bytes(b.SELF,bytes([0xa5])*120)
        if not (self.machine.run(0x44e9f40,{b.RDI:b.SELF})==b.SELF):
            raise AssertionError()
        return bytes(mem.heap[:b.USED])
fallback=Initialized(raw['image'])
step=machine.step
coverage=Counter()
def capture(pc):
    if pc==0x421a520:
        if not (m.addr_at(machine,machine.regs[7])==user):
            raise AssertionError()
    if pc in (0x446be63,0x446bf0a):
        if not (machine.regs[0]&255==int(user in lay.prot_b)):
            raise AssertionError()
        coverage['protected' if user in lay.prot_b else 'ordinary']+=1
    if pc==0x44aec06 and missing:
        if not (machine.regs[0]==0):
            raise AssertionError()
    return step(pc)
machine.step=capture
valid = [(g,[x for x in g if x[1][0] not in stops and int(x[1][0])>=0]) for g in groups.values()]
valid = [(g,v) for g,v in valid if v]
for i in range(2304):
    g,valid_rows = rng.choice(valid)
    before = rng.choices(g if i%5==0 else valid_rows,k=4)
    if any(x[1][0].startswith('-') for x in before):
        before = rng.choices(valid_rows,k=4)
    source = 1 if i%5==1 else 2
    cap=rng.choice([0,1,2,7,255])
    reserve=rng.choice([mask,1,18,hi,hi+1])
    missing=i>=1536 and i%3!=0
    if i%3==0:
        # Isolate the source from both amount passes. Include requirement
        # sign failures, invalid rows, and returning signed underflow.
        source=2
        row=before[1][0].copy()
        row[0]=rng.choice([hi+1,hi,19,0])
        row[5:]=[0,rng.choice([1,3,333]),0,rng.choice([hi+1,1,mask,2]),10002]
        before[1]=(row,('0','-'))
    user = keys[source-1]
    starts = [m.i64(r[0][0]) for r in before]
    touched=set()
    delta = [0,1,10**6,hi,42,hi-1][i%6]
    mode = [2,2,2**32+2,258][i//6%4]
    n = rng.randrange(4)
    bal = rng.choice([-hi-1,-1,0,1,hi])
    if i%3==0:
        n=0
    if i>=768:
        source,n=2,0
        user=lay.prot_b[(i//4)%8]
        if i%4==1:
            user=user[:19]+bytes([user[19]^1])
        elif i%4==2:
            user=lay.prot_a[(i//4)%8]
        elif i%4==3:
            user=keys[1]
        if missing:
            starts[1]=0
            delta=(i//4)%2
    fields = [delta,mode,n,bal&mask,source,cap,int(missing),reserve,*user,*child['tables']]
    for row,_ in before:
        fields.extend(row)
    inputs.append(' '.join(map(str,fields))+'\n')
    entries = {k:half.to_bytes(8,'little')+bytes([b])*40 for k,b in [(leader,42),(user,255)]}
    c = m.gen_case(0,lay)
    c.update(mode=mode,addr=keys[0],key=user,leader=leader,pol=1,r9=1,amount=delta,
             bal=bal,children=keys[1:n+1],set_h=0,set_count=n,set_root0=False,
             entries=entries,kind=('ring','tree')[i%2],map_h=0,ring_cap=5,ring_head=4,aux=bytes([9])*12)
    _,where = m.fixture(c)
    events = ['-']
    with patch.object(m,'value_of',value),patch.object(m,'install_stubs',attach):
        try:
            got,_,_ = m.run_case(machine,lay,c)
            if not (got['regs_ok'] and not got['panic']):
                raise AssertionError()
            if got['calls'][-1]==('log',0x34):
                if not (m.u(got['regions']['out'],16,2)==0x2d and not touched):
                    raise AssertionError()
                events.append('X')
                out=stage='reject'
            else:
                if not (got['calls'][-1][0]=='settle'):
                    raise AssertionError()
                out = str(m.u(got['regions']['out'],8,8))
                stage = 'return'
        except m.Boundary as e:
            if not (e.kind=='range' and not touched):
                raise AssertionError()
            out,stage='range','pre'
        except Stopped as e:
            out = str(e)
            stage = 'post' if touched else 'pre'
    if missing:
        coverage['vacant',stage,out if stage!='return' else 'ok']+=1
        if not touched:
            starts[1]='absent'
    if missing and stage in ("return","reject") and coverage["sample",stage]==0:
        print("vacant",stage,user.hex(),delta,starts,events,sorted(touched))
        coverage["sample",stage]+=1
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
print(coverage)
if not (coverage["ordinary"]==sum("L" in line.split()[1] for line in expected)):
    raise AssertionError()
if not (coverage["ordinary"]+coverage["protected"]==counts["return","ok"]+counts["reject","reject"]):
    raise AssertionError()
if not (coverage['vacant','return','ok'] and coverage['vacant','reject','reject']):
    raise AssertionError()
print('events',[(c,sum(c in line.split()[1] for line in expected)) for c in 'LDsX'])
if not (counts['pre','range'] and counts['reject','reject'] and counts['return','ok']):
    raise AssertionError()
print(converted.cache_info())
build = child['build']
for level in (0,3):
    build(here/'probe.rs',inputs,expected,level)
for mutation in [('|key| reserve_exempt(&key)','|_| false'),
                 ('|key| reserve_exempt(&key)','|_| true'),
                 ('None => 0,\n            Some(row) => {\n                let sums','None => 1,\n            Some(row) => {\n                let sums'),
                 ('self.members.insert(key);','if units != 0 { self.members.insert(key); }')]:
    build(here/'probe.rs',inputs,expected,3,mutation)
