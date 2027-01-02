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


class Split(s.Harness):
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

    def one(self, amount, ratio, share, balance, second, n, tag):
        case = s.named_cases()[0]
        case.tag = tag
        case.other = temp+2048
        case.amounts[case.vault] = amount
        case.ratio = s.to_bits(ratio)
        case.balances = (balance,second)
        case.items = {case.key:(s.to_bits(share),5000,4000)}
        if n == 2:
            case.items[s.KEYS[5]] = (s.to_bits(0.125),7000,-90)
        self.live = False
        result,log,(counter,values) = self.run(case)
        if not (not self.live):
            raise AssertionError()
        if not (self.machine.memory.read(s.STATE,8) == (0x45423f3c << 32) | tag):
            raise AssertionError()
        keys = ''.join(str(s.KEYS.index(x[2])) for x in log if x[0]=='amount')
        rows = [f'{self.machine.memory.read(self.vaddr[k],8)} {basis} {net}'
                for k,(basis,net) in zip(sorted(case.items),values,strict=True)]
        return f'{result[0]} {keys} {counter} ' + ' '.join(rows)


u = Split()
cases = list(product([4000000,-4000000,-8000000,1,2**53],
                     [0.0,0.125,0.25,0.875], [0.25,0.9,1e-16],
                     [(1000000,1000000),(3000000,3000000),(1000000,999999),(0,0)],
                     [1,2],[2,258]))
inputs,expected = [],[]
counts = Counter()
for amount,ratio,share,(first,second),n,tag in cases:
    inputs.append(f'{amount} {s.to_bits(ratio)} {s.to_bits(share)} {first} {second} {n} {(0x45423f3c << 32) | tag}\n')
    out = u.one(amount,ratio,share,first,second,n,tag)
    counts[tuple(out.split()[:2])] += 1
    expected.append(out)
print(counts)
for pc in [0x44afcdd,s.APPLY,0x44ae2a4,0x44afdae,0x44afe28,0x44affa7,0x436e0a0]:
    print(hex(pc),u.machine.counts.get(pc,0))
for i in (48,50,51,58,434,435):
    print(inputs[i].strip(),expected[i])
builds(inputs,expected)
for pc,old,new in [(0x44afc86,0xd8,0xd0),(0x44afe2c,8,16)]:
    if not (image.blob[image.offset(pc)]==old):
        raise AssertionError()
    bad = Split({pc:new})
    changed = sum(bad.one(a,r,h,x,y,n,t)!=out
                  for (a,r,h,(x,y),n,t),out in zip(cases,expected,strict=True))
    print(hex(pc),old,new,changed,'changed')
    if not (changed):
        raise AssertionError()
