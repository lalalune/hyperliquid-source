import collections, hashlib, runpy, struct, subprocess, sys
from pathlib import Path
from static_flow import decode, ops, mask, run

gate=runpy.run_path(str(Path(__file__).resolve().parents[1]/'quantity-threshold/verify.py'))
decode(0x2d32af0,0x2d32dde,False)
decode(0x2a81550,0x2a81a68,False)
def arg(pc,i=-1):
    return ops[pc][2][i][0]
def off(pc,i=-1):
    return arg(pc,i)[-1]

assert arg(0x2d31455)==0x2d32af0 and arg(0x2d32b38)==0x2d2d020
assert arg(0x2d32c50)==0x2a81550 and off(0x2d32c35)==144
assert arg(0x2d32c64)==off(0x2d31122)==96
assert arg(0x2d32d40)==144 and arg(0x2d32d84)==arg(0x2d32d71)==712
for pc in (0x2d32d45,0x2d32d89):
    assert ops[pc][0]+off(pc)==0x64df508
# Propagate source byte indices through the caller's stack copies.
def copies(start,end,stack):
    regs={}
    for pc in sorted(k for k in ops if start<=k<end):
        _,op,args=ops[pc]
        assert op in ('movups','movaps','mov')
        (dst,size),(src,_) = args
        if isinstance(dst,str):
            assert src[0]=='rsp'
            regs[dst]=stack[src[-1]:src[-1]+size]
        else:
            assert dst[0]=='rsp'
            stack[dst[-1]:dst[-1]+size]=regs[src]
stack=list(range(1024))
copies(0x2d32bd2,0x2d32c2d,stack)
assert stack[off(0x2d32c2d):off(0x2d32c2d)+104]==list(range(16,120))
stack=list(range(1024))
copies(0x2d32cb0,0x2d32d30,stack)
src=off(0x2d32d38)
dst=off(0x2d32d30)-off(0x2d32d7c)
assert stack[src:src+120]==list(range(136,256))
assert off(0x2d32c78,0)==src+120 and off(0x2d32c6c,0)==src+136
base=off(0x2d32d7c)
print('entry base, view, signal, key, clock, account',base,dst,dst+120,
      *[off(pc,0)-base for pc in (0x2d32d4b,0x2d32c9c,0x2d32c85)])
decode(0x2d301b0,0x2d3082e,False)
accumulated=0
rows=[]
expected=[]
counts=collections.Counter()
for i,line in enumerate(Path('src/node115-spot-scalar-conversions/tests/view_vectors.tsv').read_text().splitlines()[1:]):
    f=line.split('\t')
    if f[0]!='1' or int(f[1])>=4096:
        continue
    v=list(map(int,f[:17]))
    v[0]=i
    v[2]=min(v[2],4096)
    key=mask-i
    if v[13] and v[14]:
        mem={0x64e4ea8:0x4524e40,16:10000,24:1,1048:v[13]-1,1056:v[14]-1,
             10600:0,10608:1,10616:1}
        run(0x2d3039a,0x2d30414,dict(r13=0,rbp=1000,rsp=3000,r12=7,r15=9),mem,set())
        assert (mem[1048],mem[1056])==tuple(v[13:15])
        accumulated+=2
        variants=range(4)
    else:
        variants=range(2)
    for parity in variants:
        v[0]=parity
        rows.append(' '.join(map(str,v+[key])))
        if len(gate['project'](v[10],v[11],v[13],mask,key))!=28:
            result='queue'
        elif (v[16]>>16)&255==2:
            result='absent'
        elif f[17]=='panic':
            result={'token':'TokenIndex','sub':'DecimalScale'}.get(f[18],'PairIndex')
        else:
            slot=bytearray([0xa5])*712
            def word(pos,x):
                struct.pack_into('<Q',slot,pos,x)
            word(0,arg(0x2d32d53))
            word(dst,int(f[19]))
            if f[19]=='1':
                word(dst+off(0x2a819a1,0),int(f[20],16))
            slot[dst+off(0x2a8199a,0)]=arg(0x2a8199a)
            for pc,h in zip((0x2a8196e,0x2a81973,0x2a81978),[f[21],*f[23].split(':')]):
                word(dst+off(pc,0),int(h,16))
            word(dst+off(0x2a8197d,0),int(f[24]))
            word(dst+off(0x2a81996,0),v[15])
            ctx=dst+off(0x2a81956,0)
            slot[ctx:ctx+20]=bytes(range(11,31))
            for load,store in [(0x2a81583,0x2a81966),(0x2a8158c,0x2a81986),(0x2a815a1,0x2a8198e)]:
                slot[dst+off(store,0)]=(v[16]>>(8*(off(load)-32)))&255
            word(dst+120,(arg(0x2d31430)+arg(0x2d3143a))&mask)
            word(off(0x2d32d4b,0)-base,key)
            for pc,n,b in [(0x2d32c9c,12,3),(0x2d32c85,20,91)]:
                pos=off(pc,0)-base
                slot[pos:pos+n]=bytes([b])*n
            result=f[18]+' '+slot.hex()
        counts['entry' if ' ' in result else result]+=1
        expected.append(result)
raw='\n'.join(rows)+'\n'
actual=subprocess.check_output([sys.argv[1]],input=raw,text=True)
assert actual.splitlines()==expected,next((i for i,(x,y) in enumerate(zip(actual.splitlines(),expected)) if x!=y),-1)
print('tag418',accumulated,'matched',len(rows),dict(counts),*[hashlib.sha256(x.encode()).hexdigest() for x in (raw,actual)])
