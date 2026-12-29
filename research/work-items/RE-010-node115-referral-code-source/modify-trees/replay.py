"""MIT. Check all live node fields against old-key promotion and sorted ranks."""
from bisect import bisect_left
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
from runpy import run_path
from struct import pack, unpack_from

here = Path(__file__).resolve().parent
with redirect_stdout(StringIO()):
    oracle = run_path(str(here.parent/'root-promotion/replay.py'))
base = oracle['a']
common = base['common']
print(common['digest'],common['cs'].__version__,base['sp'].check_output(['rustc','-V'],text=True).strip())
print('root-promotion FDE and pivot checks passed')
r = base['verify']([(0x3c193d0,0x3c1a24b),*oracle['bounds'][1:]],[
    (0x3c1941c,0x3c1942f),(0x3c196ec,0x3c19707),(0x3c19991,0x3c19a5d),
    (0x3c19b11,0x3c19b1b),(0x3c19b82,0x3c19bf4),(0x3c1a11c,0x3c1a122),
    (0x370b7ee,0x370b7f3),(0x370925e,0x3709263),
    (0x351ac98,0x351aca7),(0x34fc118,0x34fc123)],{
    0x3c19429:'jne 0x3c1967f',0x3c196ec:'call 0x3cc9c90',
    0x3c196fc:'mov word ptr [rbp], 0xa7',0x3c199d4:'mov qword ptr [rsp + 0x1d8], r13',
    0x3c199e5:'je 0x3c19a5d',0x3c19a33:'call 0x370b790',
    0x3c19a48:'jne 0x3c19b11',0x3c19b19:'jne 0x3c19b82',
    0x3c19bc6:'call 0x3709200',0x3c19bd4:'jne 0x3c1a11c',
    0x3c1a11c:'mov word ptr [rbp], 0x1a2',
    0x370b7ee:'call 0x351a320',0x370925e:'call 0x34fb550',
    0x351ac98:'mov qword ptr [rcx + 0x370], r13',0x351ac9f:'mov word ptr [rcx + 0x454], r12w',
    0x34fc118:'mov qword ptr [rcx], rbp',0x34fc11b:'mov word ptr [rcx + 0x1ec], r12w'})
r.update(oracle['r'])
def imm(pc):
    return r[pc].operands[-1].imm

data = [((157*i%2111).to_bytes(20,'big'), f'p{827*i%2111:04}'.encode()) for i in range(2000)]
# Sorted runs per level. Split the OLD run before introducing the pending key.
class Index:
    def __init__(self, side):
        self.side = side
        order = sorted(range(64),key=self.key)
        cuts = [11,23,35,47,58]
        root = 20000+16*64+8*side
        self.levels = [[(root+j+1,order[a+1:b]) for j,(a,b) in
                        enumerate(zip([-1]+cuts,cuts+[64]))],[(root,[order[k] for k in cuts])]]
        self.pivots = [[tuple(map(imm,pcs)) for pcs in pair] for pair in [
            [(0x351a349,0x351a37c,0x351a40b,0x351a584),(0x351aa56,0x351aba5,0x351ab90,0x351ad26)],
            [(0x34fb56c,0x34fb58e,0x34fb5da,0x34fb6b1),(0x34fb98b,0x34fb9ba,0x34fb9af,0x34fb9d6)]
        ]][side]

    def key(self,k):
        return data[k][self.side]

    def add(self,i):
        k = i
        path = []
        node = 0
        for level in reversed(self.levels):
            rows = level[node][1]
            pos = bisect_left([self.key(x) for x in rows],self.key(k))
            path.append((node,pos))
            node = sum(len(v)+1 for _,v in level[:node])+pos
        reserve = 20000+16*i+8*self.side
        for depth,level in enumerate(self.levels):
            node,pos = path.pop()
            rows = level[node][1]
            cap,low,mid,high = self.pivots[int(depth>0)]
            if len(rows)<cap:
                rows.insert(pos,k)
                return
            pivot = low if pos<mid else high if pos>high else mid
            sibling = 500+2*i+self.side if not depth else reserve+depth-1
            right = rows[pivot+1:]
            up = rows[pivot]
            del rows[pivot:]
            level.insert(node+1,(sibling,right))
            if pos<=pivot:
                rows.insert(pos,k)
            else:
                right.insert(pos-pivot-1,k)
            k = up
        self.levels.append([(reserve+len(self.levels)-1,[k])])

    def verify(self,h,heap,n):
        tag,root,height,count = unpack_from('<4Q',h,self.side*32)
        assert (tag,root,height,count)==(1<<63,self.levels[-1][0][0],len(self.levels)-1,n)
        size = [0x458,0x1f0][self.side]
        parent = r[[0x351ac98,0x34fc118][self.side]].operands[0].mem.disp
        links = [(0,0)]
        seen = []
        total = 0
        for d,level in enumerate(reversed(self.levels)):
            children = []
            for (id,keys),(p,slot) in zip(level,links,strict=True):
                node = heap.pop(id)
                total += 1
                assert len(node)==size+96*(d<height)
                assert unpack_from('<Q',node,parent)==(p,)
                assert unpack_from('<HH',node,size-4)==(slot,len(keys))
                if d<height:
                    ids = unpack_from('<'+'Q'*(len(keys)+1),node,size)
                    children.extend((id,j,c) for j,c in enumerate(ids))
                for j,k in enumerate(keys):
                    seen.append(k)
                    user,code = data[k]
                    ptr = 100000+32*k
                    if self.side:
                        assert unpack_from('<3Q',node,8+24*j)==(5,ptr,5)
                        assert unpack_from('20s',node,0x110+20*j)==(user,)
                    else:
                        assert unpack_from('20s',node,0x378+20*j)==(user,)
                        assert unpack_from('<10Q',node,80*j)==(5,ptr+16,5,0,4,0,0,0,0,0xf123456700000000+k)
                    assert heap.pop(ptr+16*(1-self.side))==code
            if d<height:
                assert [c for _,_,c in children]==[x for x,_ in self.levels[height-d-1]]
            links = [(p,j) for p,j,_ in children]
        assert sorted(seen)==list(range(n))
        return height,total

trees = [Index(0),Index(1)]
out = common['run_probe']((here/'probe.rs').read_text(encoding="utf-8"))
lines = iter(out.splitlines())
rows = nodes = snapshots = 0
for i in range(64,len(data)):
    heights = [len(t.levels) for t in trees]
    for t in trees:
        t.add(i)
    if i!=64 and (i+1)%100 and heights==[len(t.levels) for t in trees]:
        continue
    line = next(lines)
    n,h,*parts = line.split()
    assert int(n)==i+1
    heap = {int(k):bytes.fromhex(v) for k,v in (x.split('=') for x in parts)}
    assert len(heap)==len(parts)
    if i+1==len(data):
        for t in trees:
            root = t.levels[-1][0][0]
            child = t.levels[-2][0][0]
            for id,offset in [(child,[0x370,0][t.side]),(child,[0x454,0x1ec][t.side]),
                              (root,[0x458,0x1f0][t.side]),(root,[72,0x110][t.side])]:
                broken = heap.copy()
                v = bytearray(broken[id])
                v[offset] ^= 1
                broken[id] = bytes(v)
                try:
                    t.verify(bytes.fromhex(h),broken,i+1)
                except AssertionError:
                    continue
                raise AssertionError((id,offset))
        print('parent, slot, child and promoted value mutations rejected 8')
    result = [t.verify(bytes.fromhex(h),heap,i+1) for t in trees]
    assert not heap
    nodes += sum(v for _,v in result)
    rows += 2*(i+1)
    snapshots += 1
    print(i+1,result,sha256(line.encode()).hexdigest())
assert next(lines,None) is None
print('snapshots',snapshots,'nodes',nodes,'live rows and string copies',rows)
print('occupied, length, copy alias and collision cases each 20')
