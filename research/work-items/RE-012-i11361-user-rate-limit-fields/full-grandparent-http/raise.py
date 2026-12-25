# SPDX-License-Identifier: MIT
"""RE-012 #11361. Follow two consecutive internal splits on the debit."""
from pathlib import Path
import struct

base = Path(__file__).resolve().parent.parent/'cross-root-http/cross.py'
source = base.read_text().split("\nif __name__ ==")[0]
# Retain both return observers, copy/search checks and the Rust differential.
source = source[:source.index('        mem.put_bytes(tree,')] + '''
        seed(mem)
''' + source[source.index('    def allocate(m):'):]
for old,new in [
    ('83+', '479+'), ('[3,4]', '[4,5]'),
    ('top if top in plan else root', 'crown if crown in plan else top'),
    ('1+(addr == top)', '2+(addr == crown)'),
    ('if src == branch+240:', """if src == top+240:
            check(n == 32,'upper shift')
        if src == branch+240:""")]:
    assert source.count(old) == (2 if old in ('83+','top if top in plan else root') else 1)
    source = source.replace(old,new)
exec(compile(source,str(base),'exec'))

def packed(keys):
    # Extend the original one-byte suffix into the preceding byte.
    return b''.join((int.from_bytes(d.key(0),'big')+k).to_bytes(20,'big') for k in keys)

upper,crown = leaf+3072,leaf+3584
dividers = list(range(190,586,36))
siblings = [leaf+16384+4096*i for i in range(11)]
cold = {}
for pivot,parent in zip(dividers,siblings,strict=True):
    children = [parent+512*i for i in range(1,7)]
    cold[parent] = (list(range(pivot+6,pivot+36,6)),children)
    for j,ptr in enumerate(children):
        k = pivot+1+6*j
        cold[ptr] = (list(range(k,k+5)),[])

before[top] = (dividers,[root,*siblings])
for plan in (debit,settled):
    plan[top] = ([60,*dividers[:4]],[root,branch,*siblings[:4]])
    plan[upper] = (dividers[5:],siblings[4:])
    plan[crown] = ([334],[top,upper])
for plan in (before,debit,settled):
    plan.update(cold)
    def walk(ptr,height):
        keys,children = plan[ptr]
        assert len(children) == (len(keys)+1 if height else 0)
        for i,k in enumerate(keys):
            if height:
                yield from walk(children[i],height-1)
            yield k
        if height:
            yield from walk(children[-1],height-1)
    keys = list(walk(crown,3) if crown in plan else walk(top,2))
    assert keys == sorted(set(keys)) and len(keys) == 479+int(plan is not before)+int(plan is settled)
pool = [(232,right),(328,branch),(328,upper),(328,crown),(232,credit_right)]
transfers[4:4] = [(2156,3080,120),(2320,3304,56),(2056,2076,80),(2288,2296,32)]

def seed(mem):
    mem.put_bytes(tree,struct.pack('<3Q',top,2,479))
    for ptr,(keys,edges_here) in before.items():
        header = bytes(8)+packed(keys).ljust(220,b'\xa5')+struct.pack('<HH',0,len(keys))
        slots = struct.pack('<12Q',*(edges_here+[0]*(12-len(edges_here)))) if edges_here else b''
        mem.put_bytes(ptr,header+slots)
    for parent,(_,edges_here) in before.items():
        for j,ptr in enumerate(edges_here):
            mem.write(ptr,8,parent)
            mem.write(ptr+228,2,j)
    snapshot(mem,before)


if __name__ == '__main__':
    run([(0x35068ff,3,2,'upper shift'),(0x35069ed,228,226,'parent'),
         (0x3506a56,192,200,'height')])
