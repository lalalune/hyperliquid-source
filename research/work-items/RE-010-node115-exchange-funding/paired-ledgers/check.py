"""Exercise both count checks in the existing two-row evaluator."""
from pathlib import Path
import sys
from unittest.mock import patch
import importlib.util as util
spec=util.spec_from_file_location("distribution",Path(__file__).resolve().parents[1]/"tree-distribution/probe.py")
t=util.module_from_spec(spec)
spec.loader.exec_module(t)
x=t.x

def run(a,b,stop,changes=None):
    events=[]
    phase=["read"]
    def start(cpu,pc,*args):
        if pc==0x2bdfbb8:
            m=cpu.memory
            m.write(t.OWNER+0x3ad0,8,a)
            m.write(t.OWNER+0x7d0,8,b)
            m.statics[0x64e4ea8]=t.slots[0x64e4ea8]
            def diag(c):
                assert (c.regs[x.RDI],c.regs[x.RSI])==(5,0x648b978),'diagnostic'
                events.append(phase[0])
            cpu.slots[t.slots[0x64e4ea8]]=diag
        if pc==0x2bdfda9:
            phase[0]="settle"
        return fragment(cpu,pc,*args)
    fragment=t.fragment
    with patch.object(t,'fragment',start):
        result=t.case(0,7,stop,changes)
    return [*events,':',*result]

if __name__=='__main__':
    print('FDE',*map(hex,t.img.exact_fde(0x2bdf8f0)),hex(t.slots[0x64e4ea8]))
    for a in range(3):
        for b in range(3):
            for stop in range(min(a,b)+1):
                print(a,b,stop,*run(a,b,stop))
    for va,old,new in [(0x2bdfbf2,0x42,0x47),(0x2bdfe27,0x42,0x47),
                       (0x2bdfbd0,5,4),(0x2bdfe05,5,4)]:
        assert t.img.blob[t.img.offset(va)]==old
        try:
            bad=run(2,1,1,{va:new})
        except AssertionError as error:
            assert str(error) in ('diagnostic','order')
            bad=str(error)
        assert bad!=run(2,1,1)
        print('detected',hex(va),old,new,bad)
