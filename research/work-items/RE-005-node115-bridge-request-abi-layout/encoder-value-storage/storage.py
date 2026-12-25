from pathlib import Path
import subprocess
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'encoder-collector-return'))
import check as target
from check import record, run, base, x

class Trace(target.Trace):
    def _free(self,m):
        events.append(-m.regs[x.RSI])
        super()._free(m)

    def _malloc(self, m):
        events.append(m.regs[x.RDI])
        allocations.append(m.regs[x.RDI])
        super()._malloc(m)

target.Trace = Trace
allocations = []
events = []

def observe(key, patch=None):
    allocations.clear()
    events.clear()
    _, (cap,ptr,n), result, frees = run(key, patch)
    assert events == allocations + [-size for _,size in frees]
    alloc = allocations.copy()
    if result[2]:
        assert alloc.pop() == result[2]
    if cap:
        assert frees.pop(0) == (ptr, cap*32)
    return (''.join(f' +{a}' for a in alloc) +
            ''.join(f' -{size}' for p,size in frees) + f' ={n}')

record([0x169e350,0x169c190,0x169dcc0,0x169c7c0],0x47b72c,10)
keys = [line.split(' ')[1] for line in
        (base/'encoder-nested-sequences/offline.log').read_text().splitlines()
        if line.startswith('0x')]
expected = []
for key in keys:
    expected.append(observe(key))
    print(key, '=>',expected[-1])
for va,value in [(0x169e4be,0),(0x169c816,4)]:
    changed = observe(keys[3],{va:value})
    assert expected[3] != changed
    print('mutation',hex(va),value,changed)
for exe in sys.argv[1:3]:
    got = subprocess.check_output([exe],text=True,input=''.join(k+'\n' for k in keys)).splitlines()
    bad = []
    for i,(a,b) in enumerate(zip(expected,got,strict=True)):
        print(i, b)
        if a!=b:
            bad.append(i)
    print(exe,len(got),'mismatches',len(bad),bad)
    assert len(got)==72 and len(bad)==(61 if '--baseline' in sys.argv else 0)
