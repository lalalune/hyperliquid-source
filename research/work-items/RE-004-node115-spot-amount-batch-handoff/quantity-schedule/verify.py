import collections, hashlib, json, random, runpy, struct, subprocess, sys
from pathlib import Path
from static_flow import decode, ops, elf, digest, mask

gate=runpy.run_path(str(Path(__file__).resolve().parents[1]/'quantity-threshold/verify.py'))
start,end=0x24b96e0,0x24b989e
assert gate['arg'](0x1517)==start
decode(start,end,False)
def arg(offset,i=-1):
    return ops[0x24b9000+offset][2][i][0]
def field(offset,i=-1):
    operand,size=ops[0x24b9000+offset][2][i]
    return operand[-1],size

assert arg(0x790)[-1]==-1 and arg(0x795)==1
assert arg(0x798)[2]==4 and arg(0x79c)[2]==8
assert [ops[0x24b9000+i][1] for i in (0x7a7,0x7aa,0x7b5,0x817,0x854)]==[
    'setl','setg','seta','seta','seta']
assert arg(0x829)[-1]-0x28==arg(0x820)[-1]==20
assert ops[0x24b982e][0]+arg(0x82e)[-1]==0x64dfb50
assert arg(0x848)==arg(0x85b)==0x24b97cb
fields=[field(0x79c),field(0x7af),field(0x814,0),(arg(0x820)[-1],arg(0x824)),field(0x851,0)]
assert fields==[(8,4),(12,4),(16,4),(20,20),(0,8)]
counts=collections.Counter()

def rises(parent,item):
    for j,(off,width) in enumerate(fields):
        def read(row):
            x=row[off:off+width]
            return x if j==3 else int.from_bytes(x,'little',signed=j==0)
        a,b=read(parent),read(item)
        if a!=b:
            counts['compare'+str(j)]+=1
            if j==0 and (a<0)!=(b<0):
                counts['signed_control']+=1
            if j==3 and parent[:8]!=item[:8] and (a>b)!=(parent[:8]>item[:8]):
                counts['account_order_control']+=1
            return a>b
    counts['equal']+=1
    return False

rng=random.Random(3908)
raw,out=bytearray(),bytearray()
for i in range(4096):
    if i%64==0:
        heap=[]
    mode=i//64%6
    time=[rng.choice([0,1,2**31,2**32-1]) if mode<=j else 7 for j in range(3)]
    account=bytes(19)+bytes([rng.randrange(4) if mode<=3 else 0])
    key=rng.choice([0,mask,2**63,1,256]) if mode<5 else 1
    stamp=struct.pack('<III',*time)
    item=struct.pack('<Q',key)+stamp+account
    v=bytearray(104)
    seconds=gate['bits'](rng.choice([60.,119.99,120.]))
    amount=int(i%13==0)
    counter=rng.choice([0,1,2,3,mask]) if i%7==0 else 0
    struct.pack_into('<QQ',v,8,1,seconds)
    struct.pack_into('<QQQ',v,48,amount,0,counter)
    raw.extend(item+v)
    result=gate['project'](1,seconds,amount,counter,key)
    v[64:84]=result[:8]+stamp
    if len(result)==60:
        counts['queued']+=1
        pos=len(heap)
        heap.append(item)
        while pos:
            parent=(pos-1)>>1
            if not rises(heap[parent],item):
                break
            heap[pos]=heap[parent]
            pos=parent
        heap[pos]=item
    else:
        counts['removed']+=1
    out.extend(v)
    out.append(len(heap))
    out.extend(b''.join(heap))
actual=subprocess.check_output([sys.argv[1]],input=raw)
assert actual==out,next(i for i,(x,y) in enumerate(zip(actual,out)) if x!=y)
assert len(counts)==10 and min(counts.values())>0
sha=lambda x:hashlib.sha256(x).hexdigest()
print('matched',4096,len(out),dict(counts),sha(raw),sha(out))

if len(sys.argv)>2:
    code=Path(sys.argv[2]).read_bytes()
    target=elf[start-4096:end-4096]
    diff=[i for i,(a,b) in enumerate(zip(target,code)) if a!=b]
    print(json.dumps(dict(label='enqueue_side_two',target_sha256=digest,va=hex(start),
        source_sha256=sha(Path(sys.argv[3]).read_bytes()),target_size=len(target),
        compiled_size=len(code),compiled_sha256=sha(code),target_body_sha256=sha(target),
        raw_equal=code==target,unequal_common_offsets=diff,compiled_hex=code.hex())))
