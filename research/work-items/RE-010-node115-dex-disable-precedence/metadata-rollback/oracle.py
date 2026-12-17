import capstone as cs
import sys
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
data=open(sys.argv[1],'rb').read()
body={}
print('capstone',cs.__version__)
for a,b in [(0x446bf88,0x446bf9d),(0x3c42130,0x3c4265d),(0x3c42660,0x3c4287e),(0x3d16b20,0x3d16b84)]:
    for i in md.disasm(data[a-4096:b-4096],a):
        body[i.address]=i
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())
    assert i.address+i.size==b
def imm(a):
    op=body[a].operands[-1]
    assert op.type==cs.CS_OP_IMM
    return op.imm
assert [imm(a) for a in (0x446bf88,0x3c422f4,0x3c42384)]==[0x3c42130,0x3d16b20,0x3c42660]
limit,count,dec,keymin,limit2,stride,magic,shift,scale=map(imm,[
    0x3c42157,0x3c42185,0x3c4224a,0x3c4226b,0x3c42283,0x3c422fd,0x3c42326,0x3c42336,0x3c426cb])
long,full,duplicate,precision,keyerr,long2,ok,rollback=map(imm,[
    0x3c42176,0x3c4218e,0x3c42229,0x3c42256,0x3c42445,0x3c42423,0x3c423a6,0x3c425d0])
assert imm(0x3c426df)==2 and imm(0x3c4284c)==0xad
def project(n,p,l,dup,k,d,member,l2,fail,mode):
    if l>=limit:return long,0,0,n
    if n>count:return full,0,0,n
    if n and dup:return duplicate,0,0,n
    if d>dec:return precision,0,0,n
    trace=int(k>=keymin)
    if trace and not member:return keyerr,0,trace,n
    if l2>=limit2:return long2,0,trace,n
    trace|=2
    if fail:return 0x9999,0,trace,n
    asset=min(p*stride+n,2**64-1)
    q=asset*magic>>(64+shift)
    index=asset-q*stride
    if q==p and index<n+1:
        trace|=4|((scale-(d if index==n else 3))<<4)
        if mode==0:return ok,asset,trace,n+1
    return rollback,0,trace,n
from collections import Counter
tags=Counter()
bad_order=zero=missing_pop=0
for line in open(sys.argv[2]):
    fields=list(map(int,line.split()))
    want=project(*fields[:10])
    assert tuple(fields[10:])==want,(fields,want)
    tag,_,trace,_=want
    tags[tag]+=1
    bad_order+=tag==duplicate and fields[5]>dec
    zero+=bool(trace&4 and fields[9]==1)
    missing_pop+=tag==rollback
assert len(tags)==8 and min(bad_order,zero,missing_pop)>0
print(dict(cases=sum(tags.values()),tags=dict(tags),mismatches=0,precision_first=bad_order,accept_zero=zero,omit_pop=missing_pop))
