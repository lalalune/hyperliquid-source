"""Static slices of the cancellation caller plus both ledger calls."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import verify as v

x = v.x
image = v.p.load()
print(v.TARGET)
assert image.relative()[0x64e5a48] == 0x4487db0
assert image.relative()[0x64e5ad8] == v.MAIN
for pc in [0x23ee00b,0x23ce3e0,0x23cd2d0,v.MAIN,0x4487db0,0x4483bb0]:
    a,b = image.fde(pc)
    print("fde",hex(a),hex(b),v.digest(v.blob(image,a,b-a)))

class Cycle(v.Replay):
    def linear(self,pc,end):
        while pc < end:
            row = x.decode(self.read_code,pc)
            pc = self.step(row)
        assert pc == end

    def copy(self,pc):
        assert v.blob(image,pc,2)==b'\xff\x15'
        assert pc+6+int.from_bytes(v.blob(image,pc+2,4),'little',signed=True)==0x64df508
        self.memory.copy(self.regs[x.RDI],self.regs[x.RSI],self.regs[x.RDX])

    def run(self,entry,args,stack=()):
        result = super().run(entry,args,stack)
        if entry != v.MAIN:
            return result
        m,r,f = self.memory,self.regs,self.f
        assert m.read(v.RESULT,8)==v.LIMIT+27
        self.real = v.REAL | {0x4718140,0x4718230,0x3ec9970,0x3ec9730}
        m.statics[0x64df4a0] = image.relative()[0x64df4a0]
        self.slots[m.statics[0x64df4a0]] = lambda c: None
        sp = v.STATE+0x2000
        book = v.STATE+0x4000
        slot = sp+0x8d0
        r[x.RSP] = sp
        r[x.RBP] = f.quantity
        m.write(sp+0xa0,8,f.requested)
        self.linear(0x23ee1e8,0x23ee200)
        # Model the inserted slot after a partial maker fill.
        m.write(slot+0xe0,8,f.quantity-self.filled)
        m.write(slot+0xb0,8,f.price)
        m.write(slot+0xd2,1,f.side)
        m.write(book+0x110,8,f.asset)
        m.write(book+0x118,8,f.quantity-self.filled)
        m.write(sp+8,8,book)
        m.write(sp+0x38,8,v.ARG+24)
        m.write(sp+0x40,4,f.side)
        r[x.RBX] = slot
        self.linear(0x23cf9d6,0x23cf9e7)
        self.copy(0x23cf9e7)
        self.linear(0x23cfae0,0x23cfaf7)
        assert not self.cf
        self.total = r[x.R15]
        self.linear(0x23cfc92,0x23cfca7)
        self.copy(0x23cfca7)
        self.linear(0x23cfe64,0x23cfe6c)
        self.linear(0x23cfe95,0x23cfea5)
        m.copy(r[x.RDI],r[x.RSI],r[x.RDX])
        self.linear(0x23cfea8,0x23cfeb0)
        r[x.RAX] = v.CH
        self.linear(0x23d0279,0x23d029c)
        params = {k:r[k] for k in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9)}
        assert m.bytes_at(params[x.RDX],20)==v.ADDRESS
        self.forwarded = params[x.R9]
        super().run(0x4487db0,params)
        return result

    def cycle(self,f,filled):
        self.filled = filled
        state = self.probe(f).split(' ',1)[1]
        return f"{self.total} {state}"

cpu = Cycle(image)
for asset in (0,10001):
    for side in (0,1):
        for present in (-1,0,1):
            f = v.Fixture(asset=asset,side=side,quantity=25,requested=25,price=48000,present=present)
            for filled in (0,1,12,24):
                print("input",f.line(),filled)
                print("target",cpu.cycle(f,filled))
                assert cpu.forwarded == 25
for pc,old,new in [(0x23cfeac,0x38,0x30),(0x23d0298,0x40,0x48),(0x23d0289,0xb0,0xb8)]:
    assert v.blob(image,pc,1)==bytes([old])
    test = Cycle(image,{pc:new})
    state = test.cycle(f,12)
    assert state != cpu.cycle(f,12)
    print("mutation",hex(pc),old,new,test.forwarded,state)
