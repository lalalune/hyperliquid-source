"""Evaluate split and nested weight update in one synthetic address space."""
from collections import Counter
from itertools import product
from pathlib import Path
import runpy
import vault_split_body115 as s

here = Path(__file__).resolve().parent
weight = runpy.run_path(str(here.parent/'packed-writeback/replay.py'))
builds = weight['builds']
builds.__globals__['here'] = here
image = s.F.load_image()
if not (s.SHA256 == weight['v'].SHA256):
    raise AssertionError()
if not (image.exact_fde(s.ENTRY) == (s.ENTRY,s.ENTRY_END)):
    raise AssertionError()
print('split', *map(hex,image.exact_fde(s.ENTRY)))
temp = s.HEAP_BASE+0x52000


class JoinedSplit(s.Harness):
    def __init__(self, patches=None):
        super().__init__(image,patches)
        m = self.machine
        m.real |= weight['helpers'] | {s.APPLY,0x436e0a0}
        del m.calls[s.APPLY]
        for slot,hook in [(0x64df480,self.allocate),(0x64df588,self.resize),
                          (0x64df4a0,self.free),(0x64df568,self.copy)]:
            m.memory.statics[slot] = slot
            m.slots[slot] = hook

    def allocate(self,m):
        if not (not self.live and 0 < m.regs[s.RDI] <= 1024):
            raise AssertionError()
        self.live = True
        m.regs[s.RAX] = temp

    def resize(self,m):
        if not (self.live and m.regs[s.RDI] == temp and m.regs[s.RSI] <= 1024):
            raise AssertionError()
        m.regs[s.RAX] = temp

    def free(self,m):
        if not (self.live and m.regs[s.RDI] == temp):
            raise AssertionError()
        self.live = False

    def copy(self,m):
        m.memory.put_bytes(m.regs[s.RDI],m.memory.bytes_at(m.regs[s.RSI],m.regs[s.RDX]))
        m.regs[s.RAX] = m.regs[s.RDI]

    def on_debit(self,m):
        super().on_debit(m)
        self.debited = True

    def on_amount(self,m):
        super().on_amount(m)
        index = s.KEYS.index(self.log[-1][2])
        m.regs[s.RAX] = 0
        if index != self.index:
            return
        phase = 'second' if self.debited else 'first'
        result = table[self.start,self.shape,self.faults[self.debited]]
        try:
            m.regs[s.RAX] = int(result) & s.M64
        except ValueError:
            raise StopIteration(f'{phase} {index} {result}')

    def one(self,start,shape,index,left,right,tag,balance):
        self.start,self.shape,self.index = start,shape,index
        self.faults = left,right
        self.live = self.debited = False
        case = s.named_cases()[0]
        case.tag = tag
        case.other = temp+2048
        case.balances = (1000000,balance)
        case.items[s.KEYS[5]] = (s.to_bits(0.125),7000,-90)
        try:
            result,_,state = self.run(case)
            status = result[0]
        except StopIteration as e:
            status = str(e)
            state = self.final_memory(case)
            if not (not any(x[0]=='credit' for x in self.log)):
                raise AssertionError()
        if not (not self.live):
            raise AssertionError()
        counter,values = state
        rows = [f'{self.machine.memory.read(self.vaddr[k],8)} {basis} {net}'
                for k,(basis,net) in zip(sorted(case.items),values,strict=True)]
        return f'{status} {counter} ' + ' '.join(rows)


if __name__ == '__main__':
    inner = weight['shared']['Shared'](weight['image'])
    table = {}
    starts = [-8000000,4000000,0]
    for start,shape,fault in product(starts,range(2),range(4)):
        raw = inner.outcome(inner.setup(start & s.M64,702,shape,fault,1))
        print(start,shape,fault,raw)
        table[start,shape,fault] = raw.split(' ',2)[2]
    cases = list(product(starts,range(2),[0,1,5],
                         [(0,0),(1,0),(2,0),(3,0),(0,1),(0,2),(0,3)],
                         [2,258],[1000000,0]))
    args = [(a,b,c,*d,e,f) for a,b,c,d,e,f in cases]
    u = JoinedSplit()
    expected = []
    counts = Counter()
    for row in args:
        out = u.one(*row)
        expected.append(out)
        debit = [x[-1] for x in u.log if x[0]=='debit']
        counts[out.split()[0],tuple(debit)] += 1
    print(counts)
    for i in (4,16,20,24,72,168):
        print(args[i],expected[i])
    builds([' '.join(map(str,row))+'\n' for row in args],expected)
    for pc,old,new in [(0x44ada2a,0x8e,0x8f),(0x44afc86,0xd8,0xd0)]:
        if not (image.blob[image.offset(pc)] == old):
            raise AssertionError()
        bad = JoinedSplit({pc:new})
        changes = sum(bad.one(*row)!=want for row,want in zip(args,expected,strict=True))
        print(hex(pc),old,new,changes,'changed')
        if not (changes):
            raise AssertionError()
