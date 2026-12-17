"""Follow the actual header conversion and iterator calls for tag 2 storage."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'read-frontier'))
from probe import x,img,STACK,CH,fragment

def trace(keys,head,mode,second=False,changes=None):
    cpu=x.Machine(img,changes)
    m,r=cpu.memory,cpu.regs
    m.reset(0x22000)
    r[x.RSP]=STACK
    data=CH+0x2000
    flag=CH+0x4000
    m.write(flag,1,mode)
    for i,v in enumerate((8,data,head,0)):
        m.write(STACK+0x280+8*i,8,v)
    cpu.real={0x4dd9ad0,0x4dc14b0,0x57f47c0,0x57eddb0,0x580cf10,
              0x2dc3de0,0x2db7420,0x24c5280,0x24ba2b0,0x24d9b90}
    def move(c):
        dst,src,n=r[x.RDI],r[x.RSI],r[x.RDX]
        assert n<=128 and n%16==0
        m.copy(dst,src,n)
        r[x.RAX]=dst
    for slot in (0x64df568,0x64df508):
        m.statics[slot]=slot
        cpu.slots[slot]=move
    call=0x2be099b if second else 0x54b776b
    for i,k in enumerate(keys):
        r[x.RDI],r[x.RSI],r[x.RDX]=STACK+0x280,k,1000+i
        fragment(cpu,call,(call+5,),5000)
    assert m.read(STACK+0x298,8)==len(set(keys))
    start,dispatch,inner,leaf,ret,slot=(
        (0x2be0b06,0x22c06b0,None,0x294c650,0x22c06ff,0x388) if second else
        (0x54b78d6,0x5346dd0,0x5b89b80,0x543ee50,0x5b89ba0,0x388))
    m.write(STACK+slot,8,flag)
    cpu.real={dispatch,inner,leaf}
    fragment(cpu,start,(leaf,),140)
    state,capture=r[x.RDI],r[x.RSI]
    assert capture==state+72 and m.read(capture,8)==flag
    out=[]
    for i in range(len(keys)+1):
        if i:
            r[x.RDI],r[x.RSI]=state,capture
            cpu.push(ret)
        fragment(cpu,leaf,(ret,),320)
        ptr=r[x.RAX]
        if not ptr:
            return out
        out.extend([m.read(ptr,8),m.read(ptr+8,8)])
    raise ValueError('missing end')

if __name__=='__main__':
    for va in [0x54b66b0,0x2bdf8f0,0x5346dd0,0x5b89b80,0x543ee50,0x22c06b0,0x294c650,0x4dd9ad0,0x4dc14b0,0x57f47c0,0x57eddb0,0x580cf10,0x2dc3de0,0x2db7420,0x24c5280,0x24ba2b0,0x24d9b90]:
        print('FDE',*map(hex,img.exact_fde(va)))
    for keys in [[136,125,135,124,125,1],[125],[135],[125,135],[124,125,126,134,135,136],
                 [0,125,135,1<<63,(1<<64)-1],[1,2,3,125,135,136,137,138]]:
        for head in range(8):
            for mode in (0,1,2,3,255):
                args=keys,head,mode
                a,b=trace(*args),trace(*args,True)
                assert a==b
                print(mode,head,len(keys),*keys,'|',len(a)//2,*a)
    for va,old,new,mode in [(0x543eeec,125,124,2),(0x294c6f5,135,134,2),
                            (0x543ee9c,2,3,3),(0x4dd9b86,0x19,0x01,0)]:
        assert img.blob[img.offset(va)]==old
        args=[136,125,135,124,125,1],6,mode,va==0x294c6f5
        good,bad=trace(*args),trace(*args,changes={va:new})
        assert good!=bad
        print('detected',hex(va),good,bad)
