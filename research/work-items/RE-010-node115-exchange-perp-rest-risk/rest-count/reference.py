"""Static account-counter paths followed by admission on the updated count."""
from dataclasses import replace
import sys
sys.path.insert(0,sys.argv[1])
import verify as v

x=v.x
elf=v.p.load()
print(v.TARGET)
add,remove=0x23fcb20,0x23f6680
for site,callee in [(0x23eebce,add),(0x23d025e,remove),(0x23ede73,0x2a82220)]:
    assert x.decode(x.Machine(elf).read_code,site).target==callee
    for va in (site,callee):
        a,b=elf.fde(va)
        print("fde",hex(a),hex(b),v.digest(v.blob(elf,a,b-a)))

def update(f,fn,patch=None):
    c=x.Machine(elf,patch)
    m=c.memory
    row=v.MODE+8
    m.put_bytes(v.USER,bytes([f.tag])*20)
    m.write(row+32,8,f.count)
    def hash_user(cpu):
        assert m.bytes_at(cpu.regs[x.RDX],20)==bytes([f.tag])*20
        cpu.regs[x.RAX]=123
    def find(cpu):
        assert cpu.regs[x.RDI]==v.STATE+0x980
        cpu.regs[x.RAX]=1
    def entry(cpu):
        assert m.read(cpu.regs[x.RDI]+8,8)==v.STATE+0x968
        cpu.regs[x.RAX]=row
    def empty(cpu):
        cpu.regs[x.RAX]=v.SPOT
        m.write(v.SPOT,8,0)
    c.calls={0x2b6e540:hash_user,0x26fe6d0:find,0x26f6bd0:entry,
             0x2db7db0:lambda cpu:None,0x2423be0:empty,0x26d4e50:lambda cpu:None}
    args=(v.USER,1,v.STATE) if fn==add else (v.STATE,v.USER,f.asset,1)
    c.run(fn,dict(zip((x.RDI,x.RSI,x.RDX,x.RCX),args)))
    return m.read(row+32,8)

gate=v.Replay(elf)
def status(f):
    answer=gate.probe(0x23ea310,f)
    assert gate.reply[0] in (0,v.LIMIT+24),answer
    return gate.reply[0]

for asset in (0,10001):
    for side in (0,1):
        for count,volume,tag in [(0,0,5),(998,0,5),(999,0,5),(999,500000000,5),
                                 (1000,500000000,5),(2**64-1,0,255)]:
            f=v.Fixture(asset=asset,side=side,count=count,perp=volume,tag=tag,oid=123,client=0)
            assert status(f)==0
            inserted=replace(f,count=update(f,add))
            removed=replace(f,count=update(inserted,remove))
            print("input",f.line())
            print("target",inserted.count,status(inserted),removed.count,status(removed))
for fn,pc,old,new,n in [(add,0x23fcbe7,0x44,0x45,2**64-1),
                         (remove,0x23f6746,0x74,0x75,0)]:
    assert v.blob(elf,pc,1)==bytes([old])
    case=replace(f,count=n)
    got=update(case,fn,{pc:new})
    assert got!=update(case,fn)
    print("mutation",hex(pc),old,new,n,got)
