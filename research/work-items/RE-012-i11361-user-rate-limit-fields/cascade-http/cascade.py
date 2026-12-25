# SPDX-License-Identifier: MIT
"""RE-012 #11361. Carry a full leaf split through a full internal node."""
from pathlib import Path

sibling = Path(__file__).resolve().parent.parent/'sibling-http/sibling.py'
src = sibling.read_text().split('\nfor width,index in')[0]
src = src[:src.index('    expected_moves =')] + '    copies(paid)\n' + src[src.index('    expected = []'):]
src = src.replace('node = root','node = top if turn or idx else root')
src = src.replace('== root and mem.read(tree+8,8) == 1',
                  '== (top if paid else root) and mem.read(tree+8,8) == 1+bool(paid)')
exec(compile(src,str(sibling),'exec'))
exec(compile('def reject('+sibling.read_text().split('def reject(')[1].split('\nlayout(10,0)')[0],
             str(sibling),'exec'))
build = layout
branch,top = leaf+1536,leaf+2048


def copies(paid):
    if turn or not paid:
        check(not moves,'unexpected copy')
        return
    rank = before[root][1].index(leaf)
    mid = 4 if rank < 5 else 5 if rank <= 6 else 6
    # The copied right subtree has one more edge than separator.
    count = 10-mid
    left,right_offset = root-leaf,branch-leaf
    expected = [(128,520,100),
                (left+28+20*mid,right_offset+8,20*count),
                (left+240+8*mid,right_offset+232,8*(count+1))]
    if rank <= mid:
        base,pos,tail = left,rank,mid-rank
    else:
        base,pos,tail = right_offset,rank-mid-1,11-rank
    if tail:
        k,e = base+8+20*pos,base+240+8*pos
        expected.extend([(k,k+20,20*tail),(e,e+8,8*tail)])
    check(moves == expected,'copies')


def layout(width,index):
    global nodes
    build(width,index)
    pool.extend([(328,branch),(328,top)])
    keys,edges = after[root]
    split = 5 if index < 5 or index == 6 else 6
    after[root] = keys[:split],edges[:split+1]
    after[branch] = keys[split+1:],edges[split+1:]
    after[top] = [keys[split]],[root,branch]
    nodes.update((branch,top))
    print('expected levels',after[top][0],after[root][0],after[branch][0])


# Extend the synthetic ordering below key 0 without changing either account.
original_key = d.key
def ordered_key(n):
    if n >= 0:
        return original_key(n)
    return original_key(0)[:18]+bytes([17,256+n])


d.key = ordered_key
for j in range(12):
    run(11,j)
b.dump((0x58c23a0,0x55f5af0,*a.writer,*scope['extra'],*g['debit'],*settle,insert),env['seen'])

layout(11,0)
reject(0x3506731,72,64,'size')
reject(0x3506848,228,226,'parent')
reject(0x35069ae,228,226,'parent')
