# SPDX-License-Identifier: MIT
"""RE-012 #11361. Stop propagation at an existing height-two root."""
from pathlib import Path
import struct

base = Path(__file__).resolve().parent.parent/'cross-root-http/cross.py'
source = base.read_text().split("\nif __name__ ==")[0]
# Keep the two settlement attempts, return observer and Rust comparator.
# Replace the height-one initializer and adjust count / allocation expectations.
source = source[:source.index('        mem.put_bytes(tree,')] + '''
        seed(mem)
''' + source[source.index('    def allocate(m):'):]
for old,new in [('83+','119+'),('[3,4]','[2,3]'),
                ('if src == branch+240:',"""if src == top+240:
            check(n == 8,'upper edge width')
        if src == branch+240:""")]:
    assert source.count(old) == (2 if old == '83+' else 1)
    source = source.replace(old,new)
exec(compile(source,str(base),'exec'))

# A second complete internal subtree occupies the old root's last edge.
cold = leaf+0x4000
children = [cold+512*i for i in range(1,7)]
unchanged = {cold:([196,202,208,214,220],children)}
for j,ptr in enumerate(children):
    start_key = 191+6*j
    unchanged[ptr] = (list(range(start_key,start_key+5)),[])
for plan in (before,debit,settled):
    plan.update(unchanged)
    plan[top] = ([190],[root,cold]) if plan is before else ([60,190],[root,branch,cold])
    assert sum(len(row) for row,_ in plan.values()) == 119+int(plan is not before)+int(plan is settled)
pool = [(232,right),(328,branch),(232,credit_right)]
transfers[4:4] = [(2056,2076,20),(2288,2296,8)]


def seed(mem):
    mem.put_bytes(tree,struct.pack('<3Q',top,2,119))
    for ptr,(keys,edges_here) in before.items():
        header = bytes(8)+packed(keys).ljust(220,b'\xa5')+struct.pack('<HH',0,len(keys))
        slots = struct.pack('<12Q',*(edges_here+[0]*(12-len(edges_here)))) if edges_here else b''
        mem.put_bytes(ptr,header+slots)
    for parent,(_,edges_here) in before.items():
        for j,ptr in enumerate(edges_here):
            mem.write(ptr,8,parent)
            mem.write(ptr+228,2,j)
    snapshot(mem,before)


run([(0x3506b5c,3,2,'upper edge width'),(0x3506bdf,228,226,'parent'),
     (0x3506848,228,226,'keys')])
