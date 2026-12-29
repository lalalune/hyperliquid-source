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
out=iter(a['common']['run_probe']((here/'probe.rs').read_text(encoding="utf-8")).splitlines())

def immediates(*addresses):
    return [r[pc].operands[-1].imm for pc in addresses]

class Index:
    def __init__(self,side,data):
        self.side=side
        self.root=30+10*side
        self.limit,self.leaf,self.low,self.mid,self.high=immediates(*(
            (0x34fb98b,0x34fb56c,0x34fb58e,0x34fb5da,0x34fb6b1) if side else
            (0x351aa56,0x351a349,0x351a37c,0x351a40b,0x351a584)))
        # Existing paired-tree-write bulk-load result.
        order=sorted(range(64),key=lambda i:data[i][side])
        cuts=[11,23,35,47,58]
        self.parent=[order[k] for k in cuts]
        self.groups=[(self.root+1+i,order[l+1:h]) for i,(l,h) in
                     enumerate(zip([-1]+cuts,cuts+[64]))]
        self.splits=0

    def add(self,i,data):
        def find(group):
            return bisect_left([data[k][self.side] for k in group],data[i][self.side])
        edge=find(self.parent)
        group=self.groups[edge][1]
        pos=find(group)
        if len(group)==self.leaf:
            if len(self.parent)==self.limit:
                return False
            self.splits+=1
            pivot=self.low if pos<self.mid else self.mid if pos<=self.high else self.high
            right=group[pivot+1:]
            self.parent.insert(edge,group[pivot])
            del group[pivot:]
            self.groups.insert(edge+1,(500+i*2+self.side,right))
            if pos>pivot:
                pos-=pivot+1
                group=right
        group.insert(pos,i)
        return True

    def emit(self,mem,data):
        size=0x1f0 if self.side else 0x458
        for j,(id,group) in enumerate([(self.root,self.parent)]+self.groups):
            node=mem[id]=bytearray(size if j else size+96)
            if j:
                pack_into('<Q',mem[self.root],size+8*(j-1),id)
                pack_into('<Q',node,0 if self.side else 0x370,self.root)
                pack_into('<H',node,size-4,j-1)
            pack_into('<H',node,size-2,len(group))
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
        return pack('<4Q',1<<63,self.root,1,len(data))

for mode in range(3):
    def pair(i):
        return [(i,200-i),(200-i,i),(37*i%211,83*i%211)][mode]
    data=list(map(pair,range(64)))
    trees=[Index(j,data) for j in range(2)]
    for i in range(64,150):
        data.append(pair(i))
        line=next(out)
        if not all(tree.add(i,data) for tree in trees):
            assert line==f'stop {mode} {i}',(mode,i,line[:10])
            print(line,'root split required, both indexes unchanged')
            break
        mem={10000+16*k+offset:f'p{y:03}'.encode() for k,(_,y) in enumerate(data) for offset in [0,8]}
        raw=b''.join(tree.emit(mem,data) for tree in trees)
        raw+=b''.join(pack('>Q',id)+v for id,v in sorted(mem.items()))
        assert line==f'{mode} {i} '+raw.hex(),(mode,i)
        print(mode,i+1,*(t.splits for t in trees),sha256(raw).hexdigest())
    else:
        raise AssertionError('did not reach root split')
assert next(out,None) is None
