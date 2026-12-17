from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import verify as v
x=v.x
image=v.p.load()
start=0x4487db0
class Release(v.Replay):
    def probe(self,f):
        return super().probe(f).split(" ",1)[1]
    def run(self,entry,args,stack=()):
        if entry!=v.MAIN:
            return super().run(entry,args,stack)
        self.real=v.REAL|{0x4718140,0x4718230,0x3ec9970,0x3ec9730}
        self.memory.statics[0x64df4a0]=0x635de30
        self.slots[0x635de30]=lambda c:None
        f=self.f
        super().run(start,{x.RDI:v.CH,x.RSI:f.asset,x.RDX:v.ARG+24,x.RCX:f.side,x.R8:f.price,x.R9:f.requested})
        # Adapt the parent fixture only. Drop its unused status word below.
        self.called=1
        return v.RESULT

assert image.relative()[0x64e5a48]==start
print(v.TARGET)
for pc in [0x23d029c,0x58e34ee,0x58e412e,start,0x4483bb0,0x4718140,0x4718230]:
    a,b=image.fde(pc)
    print("fde",hex(a),hex(b),v.digest(v.blob(image,a,b-a)))
    if pc!=a:
        call=v.blob(image,pc,6)
        assert call[:2]==b'\xff\x15' and pc+6+int.from_bytes(call[2:],"little",signed=True)==0x64e5a48
        print("call",hex(pc),call.hex(),"64e5a48 ->",hex(start))

cases=[]
for side in (0,1):
    fields=dict(side=side,price=48000,aggregate=80000,bid=0 if side else 1200000,
                ask=1200000 if side else 0,bids=0 if side else 25,asks=25 if side else 0,
                old_pos=-5 if side else 5,pos=-7 if side else 7)
    for n in (1,24,25,26):
        for key in (0,10001):
            cases.append(v.Fixture(**fields,requested=n,asset=key))
    for delta in [dict(price=48001),dict(price=47999),dict(aggregate=0),dict(aggregate=90000),
                  dict(present=-1),dict(present=0),dict(price=v.HI),dict(price=1,requested=26)]:
        cases.append(v.Fixture(**(fields|dict(requested=25)|delta)))
    for lev in (-2,-1,5):
        for tier in (-1,7,25):
            cases.append(v.Fixture(side=side,requested=10,leverage=lev,tier=tier))
    cases.append(v.Fixture(side=side,requested=10,aggregate=v.MAX))

cpu=Release(image)
for f in cases:
    print("input",f.line())
    print("target",cpu.probe(f))
for pc,old,new,i in [(0x4487f33,0,1,0),(0x44840f9,1,0x29,0),(0x4484102,0x29,1,4),
                      (0x448426d,0x75,0x74,4)]:
    assert v.blob(image,pc,1)==bytes([old])
    result=Release(image,{pc:new}).probe(cases[i])
    assert result!=cpu.probe(cases[i])
    print("mutation",hex(pc),old,new,i,result)
