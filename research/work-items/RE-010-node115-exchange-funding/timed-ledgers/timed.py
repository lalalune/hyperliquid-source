"""Carry the guard snapshot through both paired settlement calls."""
import sys
from pathlib import Path
from unittest.mock import patch
parent=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(parent/'owner-clock'),str(parent/'paired-ledgers')]
import check
from clock import enter,img,x,STACK,OWNER,fragment
t=check.t

class Skip(Exception):
    pass

def run(words,period,last,stop,changes=None):
    report=[]
    calls=[]
    machines=[]
    def start(cpu,pc,*args):
        if pc==0x2bdfbb8:
            machines.append(cpu)
            _,taken,bucket=enter(cpu,words,period,last)
            report.extend([taken,bucket])
            if not taken:
                raise Skip
            cpu.calls[0x5c842e0]=lambda c: None
            fragment(cpu,0x2bdfb53,(0x2bdfb78,))
            original=cpu.slots[0x44770f0]
            def settle(c):
                ptr=c.regs[x.RCX]
                calls.extend(c.memory.read(ptr+4*i,4) for i in range(3))
                original(c)
            cpu.slots[0x44770f0]=settle
        return fragment(cpu,pc,*args)
    with patch.object(t,'fragment',start):
        try:
            results=check.run(2,2,stop,changes)
        except Skip:
            results=['skip']
    cpu,=machines
    current=cpu.memory.read(OWNER+0x4160,8)
    assert current==report[1]
    # A second visit with the persisted word, independent of the interrupted stack.
    again=x.Machine(img)
    again.memory.reset()
    _,retry,stored=enter(again,words,period,current)
    return [*report,*calls,*results,retry,stored]

if __name__=='__main__':
    for va in (0x2bdf8f0,0x44770f0):
        print('FDE',*map(hex,img.exact_fde(va)))
    for y,o,s,n,p in [(1970,1,1,123456,1),(1970,50,61367,296000001,1),
                      (2024,366,86399,1000111111,3600000),(2100,60,7,789012345,2**32)]:
        words=(y<<13|o<<4|13,s,n)
        q=run(words,p,0,2)[1]
        for last in (0,q-1,q,q+1):
            for stop in range(3):
                print(*words,p,last,stop,*run(words,p,last,stop))
    for va,old,new in [(0x2bdfb65,8,4),(0x2bdfe76,8,0),(0x2bdfe82,0,8)]:
        assert img.blob[img.offset(va)]==old
        good=run(words,p,0,2)
        bad=run(words,p,0,2,{va:new})
        assert good!=bad
        print('detected',hex(va),old,new,good[2:8],bad[2:8])
