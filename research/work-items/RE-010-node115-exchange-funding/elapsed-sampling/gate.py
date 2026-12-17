"""Interpret the two caller snippets and the date leaf as data."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'read-frontier'))
from probe import x, img, slots, OWNER, STACK, MAX

def signed(n,bits):
    return (n ^ (1<<(bits-1))) - (1<<(bits-1))

def trace(first, stamp, threshold, second=False, changes=None):
    cpu=x.Machine(img,changes)
    m,r=cpu.memory,cpu.regs
    m.reset(0x22000)
    r[x.RSP]=STACK
    m.write(STACK+24,8,OWNER)
    m.write(STACK+0x298,8,1)
    m.write(OWNER+0x4200,8,threshold)
    assert slots[0x64e0fc0]==0x162a290
    m.statics[0x64e0fc0]=0x162a290
    cpu.real={0x162a290}
    pc,offset,yes,no=((0x2be0a45,0x4c8,0x2be0b06,0x2be0c3d) if second else
                      (0x54b7815,0x4b0,0x54b78d6,0x54b7a0d))
    for a,words in [(OWNER+0x4208,first),(STACK+offset,stamp)]:
        for i,v in enumerate(words):
            m.write(a+4*i,4,v)
    for _ in range(220):
        if pc in (yes,no,0x162a41e):
            out=[m.read(OWNER+0x4208+4*i,4) for i in range(6)]
            return out+([2,0] if pc==0x162a41e else [int(pc==yes),cpu.xmm[1]&MAX])
        if pc==0x162a39a:
            assert cpu.read_code(pc,3)==bytes.fromhex('48f7ea')
            product=signed(r[x.RAX],64)*signed(r[x.RDX],64)
            r[x.RAX],r[x.RDX]=product&MAX,(product>>64)&MAX
            pc+=3
        elif pc in (0x54b789d,0x2be0acd):
            assert cpu.read_code(pc,4)==bytes.fromhex('f20f2ac6')
            cpu.xmm[0]=x.to_bits(float(signed(r[x.RSI]&0xffffffff,32)))
            pc+=4
        else:
            pc=cpu.step(x.decode(cpu.read_code,pc))
    raise ValueError(hex(pc))

if __name__=='__main__':
    for va in (0x54b66b0,0x2bdf8f0,0x162a290):
        print('FDE',*map(hex,img.exact_fde(va)))
    a=2024<<13|17
    pairs=[
        ((0,12,34),(a,2,1)), ((a,2,1),(a,2,1)), ((a,2,1),(a,2,2)),
        ((a,2,3),(a,2,2)), ((a,0,0),(a,1,0)), ((a,0,0),(a,1,500000000)),
        ((a,2,900000000),(a,3,5)), ((a,59,1500000000),(a,60,1)),
        ((a,60,1),(a,59,1500000000)), ((a,86399,999999999),(a+16,0,0)),
        ((2023<<13|365<<4|1,86399,1),(a,1,2)),
        ((0xffffe011,1,1),(17,1,2)), ((0x80000011,0,0),(0x7ffff6d1,0,1)),
        ((a,3,0),(a,1,0)), ((a,1,2),(0,1,2)), ((1,1,1),(a,1,1))]
    for first,stamp in pairs:
        midpoint=trace(first,stamp,0)[-1]
        for t in sorted({x.to_bits(v) for v in (-1.,-0.,0.,1.,1.5,float('inf'),float('-inf'),float('nan'))}
                        | {midpoint,max(0,midpoint-1),midpoint+1}):
            result=trace(first,stamp,t)
            assert result==trace(first,stamp,t,True)
            print(*first,*stamp,t,*result)
    for va,old,new,i,t in [(0x54b78d1,0x86,0x82,4,1.),(0x2be0b01,0x86,0x83,4,0.),
                           (0x54b78a5,0xa7,0xa8,5,1.),(0x162a403+3,0x80,0x81,9,0.)]:
        assert img.blob[img.offset(va)]==old
        args=(*pairs[i],x.to_bits(t),va==0x2be0b01)
        good,bad=trace(*args),trace(*args,changes={va:new})
        assert good!=bad
        print('detected',hex(va),good,bad)
