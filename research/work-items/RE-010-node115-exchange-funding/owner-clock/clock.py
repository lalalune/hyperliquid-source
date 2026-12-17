"""Owner time through both unsigned division paths."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'read-frontier'))
from probe import img,x,OWNER,STACK,fragment,MAX

def enter(cpu,words,period,last):
    m=cpu.memory
    cpu.regs[x.R14]=OWNER
    cpu.regs[x.RSP]=STACK
    m.write(STACK+24,8,OWNER)
    for i,w in enumerate(words):
        m.write(OWNER+96+4*i,4,w)
    m.write(OWNER+0x4158,8,period)
    m.write(OWNER+0x4160,8,last)
    fragment(cpu,0x2bdfa26,(0x2bdfad1,),90)
    millis=cpu.regs[x.RAX]
    end=fragment(cpu,0x2bdfad1,(0x2bdfb53,0x2be0629),60)
    return millis,int(end==0x2bdfb53),m.read(OWNER+0x4160,8)

if __name__=='__main__':
    print("FDE",*map(hex,img.exact_fde(0x2bdf8f0)))
    cpu=x.Machine(img)
    cpu.memory.reset()
    def words(y,o,s,n,flags=0):
        return ((y<<13 | o<<4 | flags)&0xffffffff,s,n)
    times=[words(y,1,0,0) for y in (-262144,-400,-399,0,1,1900,1970,2000,2100,2400,262143)]
    times.extend([words(1969,365,86399,n) for n in (999999999,1000000000,1999999999)])
    times.extend([words(1970,1,0,n,15) for n in (999999,1000000,1000001,999999999)])
    times.extend([words(1970,50,61367,n) for n in (295999999,296000000)])
    times.extend([words(2000,366,86399,1999999999),words(2100,60,1,123456789),
                  words(262143,511,0xffffffff,0xffffffff,15)])
    for t in times:
        now=enter(cpu,t,1,0)[0]
        for p in (1,3600000,2**32-1,2**32,MAX):
            q=now//p
            for last in sorted({0,max(0,q-1),q,q+1,MAX}):
                print(*t,p,last,*enter(cpu,t,p,last))
    for t in (times[6],times[-1]):
        try:
            enter(cpu,t,0,7)
        except x.Halt as exc:
            assert str(exc).startswith('division by zero') and cpu.memory.read(OWNER+0x4160,8)==7
            print('excluded',exc)
        else:
            raise AssertionError
    for va,old,new,t,last in [(0x2bdfacf,0x4f,0x4c,times[0],0),
                              (0x2be0249,0x87,0x82,times[15],0),
                              (0x2bdfb01,0x76,0x77,times[-1],0),
                              (0x2bdfb4e,0x86,0x82,times[6],0)]:
        assert img.blob[img.offset(va)]==old
        mutant=x.Machine(img,{va:new})
        mutant.memory.reset()
        good=enter(cpu,t,1,last)
        bad=enter(mutant,t,1,last)
        assert good!=bad
        print('detected',hex(va),old,new,t,last,good,bad)
