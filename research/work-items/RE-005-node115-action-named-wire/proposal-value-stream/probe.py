"""One trace from proposal entry through the nested string and integer calls."""
import contextlib
import io
from pathlib import Path
import runpy
import sys

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root/'proposal-years'))
import years
with contextlib.redirect_stdout(io.StringIO()):
    ring = runpy.run_path(str(root/'proposal-votes/probe.py'))
pair, image, run = years.pair, years.image, years.run
r = pair.r
base = r.STR_AT+0x10000
sites = set()


class Wrapped(years.Years,ring['Votes']):
    def run(self,start):
        data = self.add_region(base,40*17+40)
        data[680:] = b'T'*32+b'proposal'
        for i in range(17):
            off = 40*i
            data[off:off+20] = bytes([255-i])*20
            r.put(data,off+24,8,127+i)
            data[off+32] = i%3
        words = [32,base+680,32,8,base+712,8,17,base,15,count,2**32]
        for i,word in enumerate(words):
            self.store(r.sa_ST_AT+8*i,8,word)
        self.store(r.sa_ST_AT+120,1,2)
        before = bytes(data)
        super().run(start)
        assert before == data

    def transfer(self,target,call,va):
        if call and target in (r.sa_WS,r.sa_U64):
            sites.add((va-5,target))
            if target == r.sa_WS:
                arg = bytes(self.load(self.regs[6]+i,1) for i in range(self.regs[2]))
                args.append('s'+arg.hex())
            else:
                args.append('u'+str(self.regs[2]))
        return super().transfer(target,call,va)


def attempt(*case,**options):
    args.clear()
    output = run(*case,**options)
    return (*output, args.copy())


args = []
run.__globals__['End'] = Wrapped
print("capstone",years.prior["cs"].__version__)
pair.evidence([0x241d410,0x226cf70,0x227e5c0,0x2d57390,0x2235830,pair.PAIR,
               pair.RECORD,pair.ADDRESS,r.sa_ADDRH,0x2459ba0,0x245a590,r.sa_WS,r.sa_U64])
for mode in (0,1):
    for count in (0,3,15,16):
        case = mode, ((-10000 << 13)+16+8)&0xffffffff,86399,1000000001
        wire,status,trace,values = attempt(*case)
        assert len(trace)==len(values)==5+2*mode+2*count
        print("wire",mode,count,wire.hex())
        for j,(_,n) in enumerate(trace,1):
            prefix,error,calls,actual = attempt(*case,fault=j)
            assert calls == trace[:j] and prefix == wire[:n-3] and actual == values[:j]
            print("stop",j,values[j-1],n-3,error.hex())
for va,target in sorted(sites):
    print("call",hex(va),hex(target),image.code(va,16).hex())
for site,value in [(0x2235a18,16),(0x241d60a,0x58),(0x227e632,33)]:
    assert attempt(*case,mutation={site:value}) != (wire,status,trace,values)
    print("detected",hex(site))
