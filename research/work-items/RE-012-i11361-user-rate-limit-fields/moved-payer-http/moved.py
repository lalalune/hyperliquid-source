# SPDX-License-Identifier: MIT
"""RE-012 #11361. Payer moves from leaf to internal slot during credit."""
from pathlib import Path
import runpy
from bisect import bisect_left

probe = runpy.run_path(str(Path(__file__).resolve().parent.parent/'internal-hit-http/hit.py'))
g = probe['g']
check,context,leaf,top,crown,root,before,after = (
    g[k] for k in 'check context leaf top crown root before debit'.split())
hits = probe['hits']
watch = probe['watch']
# Slot 4 has a different key before insertion. Inspect actual bytes.
watch.__globals__['expected_hit'] = None


def install(cpu,events):
    watch(cpu,events)
    step = cpu.step
    def observe(ins):
        pc = step(ins)
        if pc in (0x4477ab5,0x447dcd5):
            q,offset,i = g['reads'][-1]
            key = cpu.memory.bytes_at(leaf+offset+8+20*i,20)
            check(key != g['d'].key(q),'equal descent')
        return pc
    cpu.step = observe


g['install_pair'] = install

# Keep the same order and copy widths, changing which account is absent.
def label(k):
    if k <= 35:
        return k
    return {36:43,37:50,43:70}.get(k,k+30)


def inorder(plan,node):
    keys,children = plan[node]
    for i,k in enumerate(keys):
        if children:
            yield from inorder(plan,children[i])
        yield k
    if children:
        yield from inorder(plan,children[-1])


for plan,node in [(before,top),(after,crown)]:
    for addr,(keys,links) in plan.items():
        plan[addr] = (list(map(label,keys)),links)
    seq = list(inorder(plan,node))
    assert sorted(set(seq)) == seq and len(seq) == 479+int(plan is after)
assert before[leaf][0][6] == after[root][0][4] == 43
assert 70 not in before[leaf][0] and after[g['right']][0][1] == 70


def audit(mem,paid):
    turn = context['turn']
    g['snapshot'](mem,after if paid else before)
    check(mem.read(g['tree']+16,8) == 479+bool(paid),'size')
    for key,want in [('allocs',g['pool']),('returns',[4]),('copies',g['transfers'])]:
        check(g[key] == (want if paid else []),key)
    reads,paths = [],[]
    if turn < context['count']:
        for j,q in enumerate((43,70,43,43)):
            plan,node = (after,crown) if turn or j >= 2 else (before,top)
            while True:
                keys,children = plan[node]
                pos = bisect_left(keys,q)
                reads.extend((q,node-leaf,i) for i in range(min(pos+1,len(keys))))
                if q in keys:
                    paths.append(('hit',j == 0,reads[-1]))
                    break
                if not children:
                    check(j == 1 and not turn,'unexpected miss')
                    paths.extend([('insert',False),('return',False)])
                    break
                node = children[pos]
    check(g['reads'] == reads,'descent')
    check(hits == paths,'paths')
    print('attempt/paths/copies/search',turn,hits,g['copies'],g['reads'])


g['audit'] = audit
g['run']([(0x4477aa8,124,9,'equal descent'),(0x447dcc8,124,9,'equal descent')])
