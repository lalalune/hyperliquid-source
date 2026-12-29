"""MIT. Compare successive Rust registrations to separate ordered leaf lists."""
from pathlib import Path
from runpy import run_path
from struct import pack, pack_into
from hashlib import sha256
from bisect import bisect_left
here=Path(__file__).resolve().parent
a=run_path(str(here.parent/'address-index/replay.py'))
bounds=[(0x3cc9c90,0x3cca3a2),(0x351a320,0x351b725),(0x34fb550,0x34fc37b),
        (0x370b790,0x370b963),(0x3709200,0x3709386)]
r=a['verify'](bounds,[(0x3cc9e56,0x3cc9e69),(0x3cca12d,0x3cca203),
  (0x351aa56,0x351aa65),(0x34fb98b,0x34fb9af),(0x351a349,0x351a382),
  (0x34fb56c,0x34fb594),(0x351a401,0x351a411),(0x34fb5d0,0x34fb5e0),
  (0x351a584,0x351a58a),(0x34fb6b1,0x34fb6b7),*bounds[-2:]],{
 0x3cc9e63:'je 0x3cca12d',0x3cca169:'movzx ecx, word ptr [rcx + 0x1ee]',
 0x3cca1f6:'mov rcx, qword ptr [rcx + r15*8 + 0x1f0]',0x3cca1fe:'jmp 0x3cca160',
 0x351aa56:'cmp r11, 0xb',0x351aa5f:'jae 0x351ab90',0x34fb98b:'cmp rbx, 0xb',
 0x34fb9a9:'jb 0x34fbf8c',0x370b7ee:'call 0x351a320',0x370925e:'call 0x34fb550',
 0x3709301:'inc qword ptr [rbp + 0x10]',0x370b8df:'inc qword ptr [r12 + 0x10]',
 0x351a349:'cmp r13, 0xb',0x34fb56c:'cmp r12, 0xb',0x351a37c:'mov r13d, 4',
 0x351a40b:'mov r13d, 5',0x351a584:'mov r13d, 6',0x34fb58e:'mov r12d, 4',
 0x34fb5da:'mov r12d, 5',0x34fb6b1:'mov r12d, 6'})
r.update(a['verify'](bounds[1:3],[(0x351a9f0,0x351aa65),(0x351ab90,0x351abb2),
 (0x351ad20,0x351af5a),(0x351b33d,0x351b4fc),(0x34fb970,0x34fbb96),
 (0x34fbe37,0x34fbf58)],{
 0x351a9f0:'movzx r10d, word ptr [r9 + 0x454]',0x351ab90:'cmp r10w, 5',
 0x351aba5:'mov r12d, 4',0x351ad26:'cmp r10d, 6',0x351ad2e:'mov r12d, 5',
 0x351ad56:'mov r12d, 6',0x351ad60:'mov edi, 0x4b8',
 0x351af42:'mov qword ptr [rdx + 0x370], r15',0x351af49:'mov word ptr [rdx + 0x454], cx',
 0x351b34a:'jne 0x351a9f0',0x351b410:'mov edi, 0x4b8',0x351b445:'inc rax',
 0x351b462:'mov qword ptr [r13 + 8], rax',0x351b4e5:'mov qword ptr [r14 + rax*8 + 0x460], r15',
 0x34fb97c:'movzx edx, word ptr [r13 + 0x1ec]',0x34fb9af:'cmp dx, 5',
 0x34fb9ba:'mov r15d, 4',0x34fb9d6:'cmp edx, 6',0x34fb9de:'mov r15d, 5',
 0x34fba08:'mov r15d, 6',0x34fba10:'mov edi, 0x250',0x34fbb82:'mov qword ptr [rdx], rbx',
 0x34fbb85:'mov word ptr [rdx + 0x1ec], cx',0x34fbe53:'jne 0x34fb970',
 0x34fbe93:'mov edi, 0x250',0x34fbec4:'inc rax',0x34fbedf:'mov qword ptr [r15 + 8], rax',
 0x34fbf46:'mov qword ptr [r14 + rax*8 + 0x1f8], rbx'}))

# Each node is (opaque id, sorted row numbers, child nodes).
class Tree:
    def __init__(self,side,data):
        self.side=side
        self.height=1
        self.edges=[]
        self.splits=0
        base=30+10*side
        order=sorted(range(64),key=lambda i:data[i][side])
        cuts=[11,23,35,47,58]
        self.root=(base,[order[k] for k in cuts],
                   [(base+1+j,order[l+1:h],[]) for j,(l,h) in
                    enumerate(zip([-1]+cuts,cuts+[64]))])

    def add(self,i,data):
        s=self.side
        ids=iter([3000+4*i+2*s,3001+4*i+2*s])
        def descend(node):
            _,keys,children=node
            pos=bisect_left([data[k][s] for k in keys],data[i][s])
            if children:
                result=descend(children[pos])
                if not result:
                    return
                new,child=result
                pcs=[(0x351aa56,0x351aba5,0x351ab90,0x351ad26),
                     (0x34fb98b,0x34fb9ba,0x34fb9af,0x34fb9d6)][s]
            else:
                new=i
                pcs=[(0x351a349,0x351a37c,0x351a40b,0x351a584),
                     (0x34fb56c,0x34fb58e,0x34fb5da,0x34fb6b1)][s]
            cap,low,mid,high=[r[pc].operands[-1].imm for pc in pcs]
            result=None
            if len(keys)==cap:
                if children:
                    self.edges.append(pos)
                else:
                    self.splits+=1
                k=low if pos<mid else mid if pos<=high else high
                sibling=(next(ids) if children else 500+2*i+s,keys[k+1:],children[k+1:])
                result=keys[k],sibling
                del keys[k:]
                del children[k+1:]
                if pos>k:
                    _,keys,children=sibling
                    pos-=k+1
            keys.insert(pos,new)
            if children:
                children.insert(pos+1,child)
            return result
        result=descend(self.root)
        if result:
            key,right=result
            self.root=(next(ids),[key],[self.root,right])
            self.height+=1

    def emit(self,mem,data):
        size=0x1f0 if self.side else 0x458
        def visit(entry,parent,index):
            id,group,children=entry
            node=mem[id]=bytearray(size+96 if children else size)
            pack_into('<Q',node,0 if self.side else 0x370,parent)
            pack_into('<HH',node,size-4,index,len(group))
            for j,c in enumerate(children):
                pack_into('<Q',node,size+8*j,c[0])
                visit(c,id,j)
            for t,k in enumerate(group):
                x,y=data[k]
                ptr=10000+16*k
                user=bytes([x])*20
                if self.side:
                    pack_into('<3Q',node,8+t*24,4,ptr,4)
                    pack_into('<20s',node,0x110+t*20,user)
                else:
                    pack_into('<20s',node,0x378+t*20,user)
                    pack_into('<10Q',node,t*80,4,ptr+8,4,0,4,0,0,0,0,0)
        visit(self.root,0,0)
        return pack('<4Q',1<<63,self.root[0],self.height,len(data))

def compare(probe,limit,first):
    out=iter(a['common']['run_probe'](probe.read_text(encoding="utf-8")).splitlines())
    for mode in range(5):
        def pair(i):
            return [(i,200-i),(200-i,i),(i,i),(200-i,200-i),(37*i%211,83*i%211)][mode]
        data=list(map(pair,range(64)))
        trees=[Tree(j,data) for j in range(2)]
        for i in range(64,limit):
            data.append(pair(i))
            for t in trees:
                t.add(i,data)
            mem={10000+16*k+off:f'p{y:03}'.encode() for k,(_,y) in enumerate(data) for off in [0,8]}
            raw=b''.join(t.emit(mem,data) for t in trees)
            raw+=b''.join(pack('>Q',id)+v for id,v in sorted(mem.items()))
            line=next(out)
            assert line==f'{mode} {i} '+raw.hex(),(mode,i,line[:20])
            print(mode,i+1,*(t.height for t in trees),sha256(raw).hexdigest())
            if first and any(t.height==2 for t in trees):
                break
        print('leaf splits and parent edges',[(t.splits,t.edges) for t in trees])
    assert next(out,None) is None

if __name__=='__main__':
    compare(here/'probe.rs',150,True)
