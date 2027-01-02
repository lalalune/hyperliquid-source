"""#115 split with externally changed ledger+0x4a8 between calls."""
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


class Ledger(Base):
    def fresh(self,case):
        case.rate = self.rate
        super().fresh(case)

    def on_balance(self,m):
        super().on_balance(m)
        self.trace.append(f'B{s.KEYS.index(self.log[-1][2])}={m.regs[s.RAX]}')

    def on_event(self,m):
        super().on_event(m)
        sites = {0x44b02cd:'Debit',0x44b0468:'Leader',0x44b0369:'Depositor'}
        self.trace.append(sites[m.cur.va])

    def on_debit(self,m):
        super().on_debit(m)
        self.change(m,'D')

    def on_credit(self,m):
        super().on_credit(m)
        self.change(m,'C')

    def change(self,m,op):
        _,ledger,key,amount = self.log[-1]
        if not (ledger == s.LEDGER):
            raise AssertionError()
        addr = ledger+s.COUNTER
        old = self.signed(m.memory.read(addr,8))
        self.trace.append(f'{op}{s.KEYS.index(key)}={amount}@{old}')
        if self.mode == 1:
            m.memory.write(addr,8,(old*3+17)&s.M64)
        if self.mode == 2:
            m.memory.write(addr,8,2**63-(op=='C'))

    def sample(self,row):
        *args,self.mode,self.rate = row
        self.trace = []
        out = self.one(*args)
        return out+' ['+','.join(self.trace)+']'


rows = [(start,0,key,left,right,2,balance,mode,s.to_bits(rate))
        for start,key,(left,right),balance,mode,rate in
        product([-8000000,4000000,0],[0,5],[(0,0),(1,0),(0,1)],
                [0,1000000],range(3),[0.,0.1,2.,float('inf')])]
good = Ledger()
expected = [good.sample(row) for row in rows]
print(Counter(x.split()[0] for x in expected))
for token in ['B0=', 'D0=', 'C7=', 'C3=', 'Debit', 'Leader', 'Depositor']:
    print(token, sum(token in line for line in expected))
for token in ['second ', 'error ', 'Debit', 'Leader', 'Depositor', 'C3=0@', '@3000000017']:
    i = next(i for i,line in enumerate(expected) if token in line)
    print(rows[i], expected[i])
builds([' '.join(map(str,row))+'\n' for row in rows], expected)
for pc,old,new in [(0x44afbce,0x29,0x01),(0x44aff06,0x01,0x29),(0x44aff7d,0x01,0x29)]:
    if not (image.blob[image.offset(pc)]==old):
        raise AssertionError()
    bad = Ledger({pc:new})
    changed = sum(bad.sample(row)!=out for row,out in zip(rows,expected,strict=True))
    if not (changed):
        raise AssertionError()
    print(hex(pc),old,new,changed,'changed')
