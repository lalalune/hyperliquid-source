"""MIT. Infer balanced node partitions before consulting the release stream."""
import contextlib
import io
import runpy
from pathlib import Path

p = Path(__file__).resolve().parent
for sibling in ('tree-cursor','tree-release-guards','tree-successor','tree-left-spine'):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        data = runpy.run_path(str(p.parent/sibling/'replay.py'))
    assert out.getvalue() == (p.parent/sibling/'trace.txt').read_text(encoding="utf-8")
    print(sibling,'trace reproduced')
nav = data['nav']
print('RE-010 #115',nav['base']['digest'])
for start,end in [(0x244b8e0,0x244b928),(0x244b7d0,0x244b816),
                  (0x242dfc0+245,0x242dfc0+338),(0x242e150+245,0x242e150+338)]:
    for i in nav['decoder'].disasm(nav['image'].get(start,end-start),start):
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())


def project(layout):
    keys = {}
    for k,field in enumerate(layout):
        node,index = map(int,field.split('.'))
        group = keys.setdefault(node,[])
        assert len(group) == index < 11
        group.append(k)
        assert node == group[0]

    # For these fixtures every internal node has at least two keys.
    # The largest inter-key gap proposes a root. Validate each split,
    # occupancy, equal child heights and uniqueness before using it.
    def partition(lo,hi):
        assert lo < hi
        groups = [g for g in keys.values() if lo <= g[0] < hi]
        assert sum(map(len,groups)) == hi-lo and all(g[-1] < hi for g in groups)
        if len(groups) == 1:
            return 0,groups[0],[]
        gaps = [(max(b-a for a,b in zip(g,g[1:])),g) for g in groups]
        gap,root = max(gaps)
        assert gap > 1 and sum(d == gap for d,_ in gaps) == 1
        children = [partition(a+1,b) for a,b in zip([lo-1]+root,root+[hi])]
        heights = {h for h,_,_ in children}
        assert len(heights) == 1 and all(len(g) >= 5 for _,g,_ in children)
        return heights.pop()+1,root,children

    tree = partition(0,len(layout))
    def visit(height,group,children):
        for index,key in enumerate(group):
            if height:
                yield from visit(*children[index])
            yield f'k{key}/8'
        if height:
            yield from visit(*children[-1])
        yield f'n{group[0]}/{2576 if height else 2480}'
    return tree[0],list(visit(*tree))


lines = (p/'observed.txt').read_text(encoding="utf-8").splitlines()
cases = [(str(n),r) for n in (1,11,24,70,180,480,1400) for r in ('false','true')]
total = nodes = inversions = 0
for (n,r),before,after in zip(cases,lines[::2],lines[1::2],strict=True):
    size,reverse,*layout = before.split()
    assert (size,reverse) == (n,r) and len(layout) == int(n)
    h,expected = project(layout)
    if int(n) >= 24:
        flat = [f"k{k}/8" for k in range(int(n))]
        flat.extend(e for e in expected if e.startswith("n"))
        assert flat != after.split()
        broken = layout.copy()
        broken[1] = broken[0]
        try:
            project(broken)
        except AssertionError:
            print(n,r,"duplicate slot and deferred node frees rejected")
        else:
            raise AssertionError("reused slot")
    actual = after.split()
    assert expected == actual
    # Swap every adjacent pair and change each node's size independently.
    for j,event in enumerate(actual):
        bad = actual.copy()
        if event.startswith('n'):
            nodes += 1
            bad[j] = event.split('/')[0] + ('/2576' if event.endswith('/2480') else '/2480')
            assert bad != expected
        if j:
            bad = actual.copy()
            bad[j-1],bad[j] = bad[j],bad[j-1]
            assert bad != expected
            inversions += 1
    total += len(actual)
    print(n,r,'height',h,'events',len(actual),'node frees',len(actual)-int(n))
print('events',total,'size changes rejected',nodes,'order changes rejected',inversions)
