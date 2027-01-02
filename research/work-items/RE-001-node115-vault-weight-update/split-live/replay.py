"""Compare a single mutable logical map across split, capacity, amount and writers."""
from collections import Counter
from itertools import product
from pathlib import Path
import runpy
import struct
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'split-availability'))
from target import Source, b, base, instructions, special
from replay import compare

prior = runpy.run_path(str(here.parent/'split-stops/replay.py'))
s, weight, image, Joined = (prior[k] for k in ('s','weight','image','JoinedSplit'))
shared = weight['shared']
helpers = runpy.run_path(str(here.parent/'base-movements/replay.py'))
for r in instructions(s.ENTRY):
    if r.mnemonic=='call':
        print(hex(r.address),r.bytes.hex(),r.op_str)
for addr in (s.AMT,s.APPLY,helpers['debit'],s.CREDIT):
    print('FDE',*map(hex,image.exact_fde(addr)))
if not (s.KEYS[0] not in special):
    raise AssertionError()
if not (base['rel'][s.SLOT_DEBIT][:2]==(8,helpers['debit'])):
    raise AssertionError()


class Amount(shared['Shared']):
    def fresh(self,case):
        super().fresh(case)
        mem = self.machine.memory
        # Fourth position, ring head 3 with capacity 5 or tree slot 3.
        p = shared['data']+(3*64 if self.shape else 72+8)
        if not (mem.read(p+16,8)==2):
            raise AssertionError()
        mem.write(p+16,8,self.mult & s.M64)
        return bytes(mem.heap[:shared['v'].USED])


source = Source()
amount = Amount(weight['image'])


class Split(Joined):
    control = None
    def on_amount(self,m):
        s.Harness.on_amount(self,m)
        i = s.KEYS.index(self.log[-1][2])
        if i:
            m.regs[s.RAX] = self.rows.get(i,0) & s.M64
            return
        amount.mult = self.mult
        result = amount.outcome(amount.setup(self.rows[0]&s.M64,702,self.shape,self.fault,1))
        trace,_,value = result.split(' ',2)
        if not (trace=='-'):
            raise AssertionError(result)
        if value=='InvalidProduct':
            raise StopIteration('product')
        m.regs[s.RAX] = int(value)&s.M64

    def on_balance(self,m):
        super().on_balance(m)
        if not (self.log[-1]==('balance',s.LEDGER,s.KEYS[0])):
            raise AssertionError()
        if self.control=='fixed':
            m.regs[s.RAX] = 1000000
            return
        if self.control=='cache' and self.calls_seen==2:
            m.regs[s.RAX] = self.cached
            return
        items = [(0,b.row_value()),(10000,b.row_value(1,1,17)),(20000,b.row_value()),
                 (30001,b.row_value(0,3,0,self.mult))]
        c = b.Case('balance','tree' if self.shape else 'deque',items,[1,5],start=self.rows[0],
                   cap=5,head=3,height=0,chunks=[],mode=4,flag=0,capb=self.cap,junk=0)
        value,events = source.read(c,s.KEYS[0],0 if self.control=='ignore reserve' else self.reserve).split()
        self.events.extend(events[1:])
        if value=='division':
            raise StopIteration(value)
        m.regs[s.RAX] = self.cached = int(value)

    def on_event(self,m):
        super().on_event(m)
        self.events.append({0x44b02cd:'Debit',0x44b0468:'Leader',0x44b0369:'Depositor'}[m.cur.va])

    def on_debit(self,m):
        super().on_debit(m)
        self.change(False)

    def on_credit(self,m):
        super().on_credit(m)
        self.change(True)

    def change(self,credit):
        _,ctx,key,n = self.log[-1]
        if not (ctx==s.LEDGER):
            raise AssertionError()
        i = s.KEYS.index(key)
        value,overflow,member = helpers['evaluate'](credit,self.rows.get(i,0),n,i in self.rows)
        self.rows[i] = value
        if not (member==1):
            raise AssertionError()
        self.members.add(i)
        if overflow:
            self.events.append(('C' if credit else 'D')+str(i))

    def sample(self,row):
        start,self.shape,child,self.cap,self.reserve,tag,self.mult,mode,rate,self.fault = row
        self.rows = {0:start,1:child}
        if mode:
            self.rows.update({3:s.MAX64-1,7:s.MAX64-1})
        self.members,self.events = set(),[]
        self.live = self.debited = False
        case = s.named_cases()[0]
        case.tag,case.rate = tag,rate
        case.other = prior['temp']+2048
        case.items[s.KEYS[5]] = (s.to_bits(0.125),7000,-90)
        if mode==2:
            case.counter = s.MAX64
        try:
            result,_,state = self.run(case)
            status = result[0]
            if status=='ok':
                data = dict(result[1])
                status += ' '+' '.join(map(str,struct.unpack('<5Q',data[8]+data[24]+data[40])))
        except StopIteration as e:
            status = str(e)
            state = self.final_memory(case)
            if not (not self.members):
                raise AssertionError()
        if not (not self.live):
            raise AssertionError()
        counter,values = state
        rows = [f'{self.machine.memory.read(self.vaddr[k],8)} {basis} {net}'
                for k,(basis,net) in zip(sorted(case.items),values,strict=True)]
        out = f'{status} {counter} '+' '.join(rows)
        for i in (0,7,3):
            out += f" {self.rows.get(i,'-')}:{int(i in self.members)}"
        return out+' ['+','.join(self.events)+']'


cases = [(start,shape,child,cap,reserve,tag,mult,mode,s.to_bits(rate),fault)
         for (start,child,mult),shape,(cap,reserve,fault),tag,(mode,rate) in product(
         [(4000000,3000000,2),(0,3000000,2),(-8000000,0,2),(s.MIN64+8,s.MAX64,-2)],
         [0,1],[(0,0,0),(1,0,0),(2,0,0),(3,2,0),(3,3000001,0),(255,2**63-1,0),(0,0,2)],
         [2,258],[(0,0.),(1,0.1),(2,2.)])]
h = Split()
counts,expected = Counter(),[]
for row in cases:
    out = h.sample(row)
    expected.append(out)
    group = out.split()[0],h.calls_seen,out.split()[-1]
    if not counts[group]:
        print(row,out)
    counts[group]+=1
print(counts)
compare(here,[' '.join(map(str,row))+'\n' for row in cases],expected)

for control in ('fixed','cache','ignore reserve'):
    h.control = control
    changed = sum(h.sample(row)!=out for row,out in zip(cases,expected,strict=True))
    print(control,changed)
    if not (changed):
        raise AssertionError()
