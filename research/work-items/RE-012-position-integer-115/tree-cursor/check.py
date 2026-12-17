"""Independent recursive oracle over synthetic position nodes."""
import sys
from pathlib import Path
from struct import pack_into
import capstone
here = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(here.parent/'grouped-flat'))
from check import records, compare, elf, src

a,b = 0x238ddb0,0x238dfd4
caller = (0x2370ff0,0x23714de)
records([(a,b),caller],[(0x64df830,0x1680c10)],
        [(a,b),(0x2371070,0x237109c),(0x23712c0,0x23712f6)])
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True
code = {i.address:i for i in md.disasm(elf[a-4096:b-4096],a)}
assert sum(i.size for i in code.values()) == b-a
print('capstone',capstone.__version__,len(code),'instructions')
def offset(pc):
    return code[pc].operands[-1].mem.disp
def imm(pc):
    return code[pc].operands[-1].imm
parent,edge,length,children = map(offset,[0x238deb0,0x238dec3,0x238dddb,0x238de20])
keys = imm(0x238df85)
stride = 1 << imm(0x238df8b)
scale = code[0x238df81].operands[-1].mem.scale
assert (parent,edge,length,children,keys,stride,scale)==(704,800,802,808,712,64,8)
assert imm(0x238dedf)==children+scale and offset(0x238ddb1)==64

inputs,expected = [],[]
def run(front,count,rows,error='end',tag=1):
    back = [111,222,333,444]
    words = [tag,*front,*back,count]
    inputs.append('run '+' '.join(map(str,words))+'\n')
    result = ''
    for key,value,after in rows[:count]:
        count -= 1
        words = [1,*after,*back,count]
        result += f'{key}/{value.hex()}@{words} '
    if count:
        words[-1] -= 1
    expected.append(result+f'{error}@{words} ')

for depth,width,leaf in [(0,0,1),(0,0,11),(1,1,5),(1,11,11),(2,5,5),(3,2,3),(8,1,1),(9,1,1)]:
    inputs.append('clear\n')
    nodes,rows = {},[]
    def build(h,p=0,slot=0):
        addr = (len(nodes)+1)*1024
        n = width if h else leaf
        data = nodes[addr] = bytearray([0xad])*(904 if h else children)
        pack_into('<Q',data,parent,p)
        pack_into('<HH',data,edge,slot,n)
        def child(i):
            ptr,first = build(h-1,addr,i)
            pack_into('<Q',data,children+scale*i,ptr)
            return first
        first = child(0) if h else addr
        for i in range(n):
            k = 10000+len(rows)
            value = bytes((k+j*17)%256 for j in range(60))
            pack_into('<Q',data,keys+i*scale,k)
            data[i*stride:i*stride+60] = value
            after = [addr,0,i+1]
            rows.append((k,value,after))
            if h:
                after[:] = [child(i+1),0,0]
        return addr,first
    root,_ = build(depth)
    for addr,data in nodes.items():
        inputs.append(f'node {addr} {data.hex()}\n')
    n = len(rows)
    print('tree',depth,width,leaf,len(nodes),n)
    for start in sorted({0,1,n//2,n-1,n}):
        front = rows[start-1][2] if start else [0,root,depth]
        for count in sorted({0,min(1,n-start),(n-start)//2,n-start}):
            run(front,count,rows[start:])
        run(front,n-start+1,rows[start:],'PastRoot')
    run([root,depth,0],1,rows[(n-width)//(width+1):] if depth else rows)
run([0,0,0],0,[],tag=0)
run([0,0,0],2,[],'Tag',tag=0)
run([999,0,0],1,[],'Image')
inputs += ['clear\n','node 1 ff\n']
run([1,0,0],1,[],'Image')
print('cursor runs',len(expected))
print('sample',expected[1][:250].rstrip())
compare(here,src/'position_cursor.rs',{},inputs,expected,[
    ('712 + 8 * i','704 + 8 * i'),('64 * i','60 * i'),
    ('816 + 8 * i','808 + 8 * i'),('node, 800','node, 802'),
    ('node, 802','node, 800'),('index + 1','index'),
    ('height - 1','height'),('state[0] as u32 != 1','state[0] as u32 == 1')])
