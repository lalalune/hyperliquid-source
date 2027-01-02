"""Continue the prior target projection at the loop back edge."""
from pathlib import Path
from collections import Counter
import struct,sys,subprocess as sp,runpy

p=Path(__file__).resolve().parents[1]
caller=runpy.run_path(str(p/'tag95-tracker/replay.py'))
step=runpy.run_path(str(p/'tag95-drain/replay.py'))
# Reserve stack above both 43-node images.
step["project"].__globals__.update(S=50000,O=50100,T=51000)
code=step['decode'](step['target'])
sha=step['sha']
cleanup=caller['cleanup']
for pc,op,args in [(0x53dc150,'mov','rdi, rbx'),(0x53dc153,'mov','rsi, r14'),
                   (0x53dc15b,'cmp','qword ptr [rsp + 0x50], 0'),
                   (0x53dc161,'jne','0x53dc150'),(0x53dc163,'add','rsp, 0x68'),
                   (0x53dc167,'pop','rbx'),(0x53dc168,'pop','r14'),(0x53dc16a,'ret','')]:
    i=cleanup[pc]
    if not ((i.mnemonic,i.op_str)==(op,args)):
        raise AssertionError()
high=1<<63
def cases():
    for width,height in [(1,0),(5,0),(11,0),(1,1),(2,1),(5,1),(11,1),(1,2),(2,2),(5,2),(1,3)]:
        image=bytearray(512)
        def build(h,parent,slot):
            n=len(image)
            image.extend(bytes(512))
            struct.pack_into('<Q',image,n,parent)
            struct.pack_into('<HH',image,n+316,slot,width)
            if h:
                for j in range(width+1):
                    child=build(h-1,n,j)
                    struct.pack_into('<Q',image,n+320+8*j,child)
            return n
        root=build(height,0,0)
        total=(width+1)**(height+1)-1
        for count in sorted({0,1,total//2,total-1,total,total+1}):
            right=(high,root,height,count)
            for left in [(high+1,0,0,0),right,(high,0,0,count+1)]:
                yield left,right,image
        # Equal counts, first record differs on a separate tree.
        copy=build(height,0,0)
        image[copy+height*512+8]=1
        yield (high,copy,height,total),(high,root,height,total),image
    for word in (0,1,32,1<<59,high-1,high,high+1,high+3,high+5):
        yield (high+2,0,0,0),(word,0 if word==high else 512,0,0),bytes(1024)

def result(row,body):
    hand=caller['project'](*row)
    if hand[0]==0x53786c0:
        return [1]
    if hand[0]==0x53dc16a:
        return [0]
    if hand[0]==0x635de30:
        return [0,*hand[1:]]
    if hand[0]!=0x51dcbd0:
        return [hand[0]]
    state=list(hand[2:])
    out=[31,32,33]
    effects=[]
    for _ in range(1024):
        trace=step['project'](body,state,out,row[2],seen)
        status,state,out=trace[0],trace[1:10],trace[10:13]
        effects.extend(trace[13:])
        if status or not out[0]:
            return [status,*effects]
    raise AssertionError('loop')

seen=set()
rows=list(cases())
blob=b''.join(struct.pack('<9Q',len(image),*a,*b)+image for a,b,image in rows)
actual=sp.check_output([Path(sys.argv[1]).parent/'join'],input=blob)
got=[list(map(int,line.split())) for line in actual.splitlines()]
if not (len(got)==len(rows)):
    raise AssertionError()
for j,row in enumerate(rows):
    x=result(row,code)
    if not (x==got[j]):
        raise AssertionError((j,x,got[j]))
print('loop PASS',len(rows),Counter(hex(x[0]) for x in got),'release triples',sum(len(x)//3 for x in got),'visited',len(seen))
print('fixtures',sha(blob),'result',sha(actual))
for site in [0x51dccca,0x51dccea,0x51dcdeb,0x51dcf4b]:
    raw=bytearray(step['target'])
    pos=site-step['start']+code[site].size-1
    raw[pos]^=1
    alt=step['decode'](raw)
    j=next(j for j,row in enumerate(rows) if result(row,alt)!=got[j])
    print('joined mutation detected',hex(step['start']+pos),j)
