# SPDX-License-Identifier: MIT
"""RE-012 #11361. Trace an occupied slot after two internal splits."""
from pathlib import Path
import runpy
from bisect import bisect_left

base = Path(__file__).resolve().parent.parent/'full-grandparent-http/raise.py'
run = runpy.run_path(str(base))['run']
g = run.__globals__
before,debit,leaf,top,crown,check,x,context = (
    g[k] for k in 'before debit leaf top crown check x context'.split())
original = g['install_pair']
# Preserve debit rank. Move the old internal divider from 60 to 70.
def label(k):
    return k if k < 60 else k+10

for plan in before,debit:
    for addr,(keys,links) in plan.items():
        plan[addr] = (list(map(label,keys)),links)
g['settled'] = debit
g['pool'].pop()
del g['transfers'][-4:]
hits = []


def watch(cpu,events):
    original(cpu,events)
    hits.clear()
    step = cpu.step
    def observe(ins):
        pc = step(ins)
        if pc in (0x4477b23,0x4477b28,0x4477ab5,0x447dd43,0x447dd48,0x447dcd5):
            debit_path = pc >= 0x447d000
            if pc in (0x4477ab5,0x447dcd5):
                # Equal comparisons cannot fall through to child selection.
                check(g['reads'][-1] != expected_hit,'equal descent')
            elif pc in (0x4477b23,0x447dd43):
                hits.append(('insert',debit_path))
            else:
                # A call also returns to the occupied continuation.
                if hits and hits[-1] == ('insert',debit_path):
                    hits.append(('return',debit_path))
                else:
                    hits.append(('hit',debit_path,g['reads'][-1]))
        return pc
    cpu.step = observe


expected_hit = (70,top-leaf,0)
def audit(mem,paid):
    turn = context['turn']
    g['snapshot'](mem,debit if paid else before)
    check(mem.read(g['tree']+16,8) == 479+bool(paid),'size')
    for key,want in [('allocs',g['pool']),('returns',[4]),('copies',g['transfers'])]:
        check(g[key] == (want if paid else []),key)
    expected,paths = [],[]
    if turn < context['count']:
        for j,q in enumerate((43,70,43,43)):
            new = turn or j > 0
            plan,node = (debit,crown) if new else (before,top)
            while True:
                keys,children = plan[node]
                pos = bisect_left(keys,q)
                expected.extend((q,node-leaf,i) for i in range(min(pos+1,len(keys))))
                if q in keys:
                    paths.append(('hit',j == 0,expected[-1]))
                    break
                if not children:
                    paths.extend([('insert',j == 0),('return',j == 0)])
                    break
                node = children[pos]
    check(g['reads'] == expected,'descent')
    check(hits == paths,'branch')
    print('attempt/paths/copies/search',turn,hits,g['copies'],expected)


g.update(audit=audit,install_pair=watch)
if __name__ == '__main__':
    run([(0x4477aa8,0x7c,0x09,'equal descent'),(0x3506a56,192,200,'height')])
