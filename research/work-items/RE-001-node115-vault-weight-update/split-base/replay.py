"""Static split and row helper composition using independent synthetic memory."""
from collections import Counter
from itertools import product
from pathlib import Path
import runpy

here = Path(__file__).resolve().parent
prior = runpy.run_path(str(here.parent/'split-stops/replay.py'))
s, weight, image, builds, Base = (prior[k] for k in ('s','weight','image','builds','JoinedSplit'))
builds.__globals__['here'] = here
print('credit FDE', *map(hex,image.exact_fde(s.CREDIT)))
table = {}
Base.on_amount.__globals__['table'] = table
inner = weight['shared']['Shared'](weight['image'])
for start,fault in product([-8000000,4000000,0],range(2)):
    table[start,0,fault] = inner.outcome(inner.setup(start & s.M64,702,0,fault,1)).split(' ',2)[2]


helpers = runpy.run_path(str(here.parent/'base-movements/replay.py'))
for name in ('debit','credit','entry'):
    print(name,*map(hex,image.exact_fde(helpers[name])))


class Rows(Base):
    def fresh(self,case):
        case.rate = self.rate
        if self.mode == 2:
            case.counter = 2**63-1
        super().fresh(case)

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
        if not (ctx == s.LEDGER):
            raise AssertionError()
        i = s.KEYS.index(key)
        value,overflow,member = helpers['evaluate'](credit,self.rows.get(i,0),n,i in self.rows)
        self.rows[i] = value
        if not (member == 1):
            raise AssertionError()
        self.members.add(i)
        if overflow:
            self.events.append(('C' if credit else 'D')+str(i))

    def sample(self,row,omit=None):
        *args,self.mode,self.rate = row
        self.rows = {0:row[0]} if row[2]==0 else {}
        if self.mode:
            self.rows.update({3:2**63-2,7:2**63-2})
        self.members,self.events = set(),[]
        out = self.one(*args)
        for i in (0,7,3):
            out += f" {self.rows.get(i,'-')}:{int(i in self.members and i!=omit)}"
        return out+' ['+','.join(self.events)+']'


rows = [(start,0,key,left,right,2,balance,mode,s.to_bits(rate))
        for start,key,(left,right),balance,mode,rate in
        product([-8000000,4000000,0],[0,5],[(0,0),(1,0),(0,1)],
                [0,1000000],range(3),[0.,0.1,2.,float('inf')])]
good = Rows()
expected = [good.sample(row) for row in rows]
print(Counter(x.split()[0] for x in expected))
for token in ['second ', 'error ', 'C7,', 'C3,', '0:1', 'C3]']:
    found = [i for i,line in enumerate(expected) if token in line]
    if found:
        i = found[0]
        print(token,len(found),rows[i],expected[i])
builds([' '.join(map(str,row))+'\n' for row in rows], expected)
for i in (0,7,3):
    changed = sum(good.sample(row,i)!=out for row,out in zip(rows,expected,strict=True))
    if not (changed):
        raise AssertionError()
    print('omit membership',i,changed)
