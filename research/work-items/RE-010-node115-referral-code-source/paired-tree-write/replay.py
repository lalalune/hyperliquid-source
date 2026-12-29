"""MIT. Offline #115 paired insertion comparison with a split-before-insert oracle."""
from pathlib import Path
from runpy import run_path
from struct import pack,pack_into
from hashlib import sha256
here=Path(__file__).resolve().parent
a=run_path(str(here.parent/'address-index/replay.py'))
bodies=[(0x38825b0,0x3882740),(0x35696a0,0x3569dd0),(0x35273b0,0x3527767),
        (0x370b790,0x370b963),(0x3709200,0x3709386),(0x351a320,0x351b725),(0x34fb550,0x34fc37b)]
r=a['verify'](bodies+[(0x3c193d0,0x3c1a24b),(0x3cc9c90,0x3cca3a2)],
    [(0x3c1998e,0x3c19bf4),(0x3cc9e56,0x3cc9f38),*bodies],{
0x3c19a33:'call 0x370b790',0x3c19bc6:'call 0x3709200',0x3cc9ebf:'call 0x38825b0',
0x3882617:'mov edi, 0x1f0',0x3882695:'call 0x35696a0',0x3569976:'cmp rax, 0xb',
0x35699b4:'mov edi, 0x250',0x35699eb:'mov qword ptr [r14], r15',
0x3569ad8:'mov qword ptr [r15 + rax*8 + 0x1f8], r14',0x3569ae6:'mov word ptr [r14 + 0x1ec], ax',
0x3569cda:'cmp rax, 5',0x3569ceb:'call 0x35273b0',0x352740c:'mov word ptr [r15 + 0x1ee], ax',
0x352753b:'movups xmmword ptr [rcx + rsi*8 + 8], xmm0',
0x370b7ee:'call 0x351a320',0x370b8df:'inc qword ptr [r12 + 0x10]',
0x370925e:'call 0x34fb550',0x3709301:'inc qword ptr [rbp + 0x10]',
0x351a349:'cmp r13, 0xb',0x351a368:'cmp r13, 5',0x351a37c:'mov r13d, 4',
0x351a3fb:'je 0x351a572',0x351a401:'cmp r13, 6',0x351a40b:'mov r13d, 5',
0x351a411:'mov bpl, 1',0x351a584:'mov r13d, 6',0x351a596:'mov edi, 0x458',
0x351a530:'mov word ptr [r9 + 0x456], r13w',0x351aa56:'cmp r11, 0xb',
0x351ac2d:'mov word ptr [r13 + 0x456], cx',0x351ac9f:'mov word ptr [rcx + 0x454], r12w',
0x34fb56c:'cmp r12, 0xb',0x34fb57e:'cmp r12, 5',0x34fb58e:'mov r12d, 4',
0x34fb5ca:'je 0x34fb69f',0x34fb5d0:'cmp r12, 6',0x34fb5da:'mov r12d, 5',
0x34fb5e0:'mov bpl, 1',0x34fb6b1:'mov r12d, 6',0x34fb6d9:'mov edi, 0x1f0',
0x34fb66e:'lea rax, [r15 + r15*4]',0x34fb675:'mov dword ptr [r13 + rax*4 + 0x120], edx',
0x34fb680:'movups xmmword ptr [r13 + rax*4 + 0x110], xmm0',
0x34fb98b:'cmp rbx, 0xb',0x34fc0b1:'mov word ptr [rbp + 0x1ee], r8w',
0x34fc11b:'mov word ptr [rcx + 0x1ec], r12w'})
def imm(addr):
    return r[addr].operands[-1].imm

def tree(reverse,rank,addr,key):
    root=40 if reverse else 30
    size=imm(0x34fb6d9 if reverse else 0x351a596)
    limit=imm(0x34fb56c if reverse else 0x351a349)
    separators=[]
    leaves=[(root+1,[])]
    for k in range(64):
        if len(leaves[-1][1])==limit:
            separators.append(k)
            leaves.append((root+len(leaves)+1,[]))
        else:
            leaves[-1][1].append(k)
    while len(leaves[-1][1])<imm(0x3569cda):
        leaves[-1][1].insert(0,separators[-1])
        separators[-1]=leaves[-2][1].pop()
    edge=sum(x<rank for x in separators)
    pos=rank-(separators[edge-1]+1 if edge else 0)
    leaf=leaves[edge][1]
    if len(leaf)==limit:
        low,mid,high=[imm(pc) for pc in ((0x34fb58e,0x34fb5da,0x34fb6b1) if reverse
                                        else (0x351a37c,0x351a40b,0x351a584))]
        pivot=low if pos<mid else mid if pos<=high else high
        separators.insert(edge,leaf[pivot])
        right=leaf[pivot+1:]
        del leaf[pivot:]
        leaves.insert(edge+1,(root+7,right))
        if pos>pivot:
            leaf,pos=right,pos-pivot-1
    leaf.insert(pos,None)
    nodes={root:bytearray(size+96)}
    for j,(id,group) in enumerate(leaves):
        pack_into('<Q',nodes[root],size+j*8,id)
        nodes[id]=bytearray(size)
        pack_into('<Q',nodes[id],0 if reverse else 0x370,root)
        pack_into('<H',nodes[id],size-4,j)
    for id,group in [(root,separators)]+leaves:
        node=nodes[id]
        pack_into('<H',node,size-2,len(group))
        for i,k in enumerate(group):
            if k is None:
                user=addr
                ptr=(5000 if reverse else 5100) if key else 1
                n,quota=len(key),0
            else:
                user=bytes([2*k+1])*20
                ptr=1000+8*k+(0 if reverse else 4)
                n,quota=1,0
            if reverse:
                pack_into('<3Q',node,8+24*i,n,ptr,n)
                pack_into('<20s',node,0x110+20*i,user)
            else:
                pack_into('<20s',node,0x378+20*i,user)
                pack_into('<10Q',node,80*i,n,ptr,n,0,4,0,0,0,0,quota)
    return b''.join(nodes[i] for i in sorted(nodes))
out=a['common']['run_probe']((here/'probe.rs').read_text(encoding="utf-8"))
assert len(out.splitlines())==65
for rank,line in enumerate(out.splitlines()):
    j=(37*rank+13)%65
    addr=bytes([2*rank])*20
    key=bytes([2*j-1,120]) if j else b''
    headers=b''.join(pack('<4Q',1<<63,x,1,65) for x in (30,40))
    expected=headers+tree(False,rank,addr,key)+tree(True,j,addr,key)+key*2
    assert bytes.fromhex(line)==expected,(rank,j)
    print('matched ranks',rank,j,len(expected),sha256(expected).hexdigest())
print('65 paired snapshots, 4160 setup writes, 8450 membership checks, 130 repeat rejections, 65 alias errors, missing splits',
      sum(i<48 or (37*i+13)%65<48 for i in range(65)))
