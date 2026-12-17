"""Inject null only at the name clone, leaving native branches intact."""
import collections
import hashlib
from pathlib import Path
import runpy
import subprocess
import sys

prior = runpy.run_path(str(Path(__file__).resolve().parents[1]/'perp-dispatch/check.py'))
Perp, g, t, builders, status = (prior[k] for k in ('Perp','g','t','builders','status'))


class Names(Perp):
    def setup_vector(self,m):
        super().setup_vector(m)
        rel = status["rel"]
        assert rel[0x64df498]==0x141e264
        m.memory.statics[0x64df498] = 0x141e264
        m.real |= {0x141e264}
        m.memory.statics[0x64df490] = rel[0x64df490]
        m.slots[rel[0x64df490]] = self.failure

    def alloc(self,m):
        n = m.regs[t.RDI]
        if n in (1,3):
            self.names.append(n)
            if len(self.names)==self.reject:
                m.regs[t.RAX]=0
                return
        super().alloc(m)

    def failure(self,m):
        a,n = m.regs[t.RDI],m.regs[t.RSI]
        assert (a,n)==(1,self.names[-1]), (a,n)
        assert len(self.names)==self.reject
        self.error = f'name{a}.{n}'
        raise prior['Null']

    def trial(self,index,wanted,skip,mode,fail):
        self.names,self.reject,self.error = [],fail,None
        result = self.execute(index,wanted,skip,mode,0)
        if self.error:
            assert result.startswith('null')
            result = self.error+result[4:]
        return ''.join(f'1.{n},' for n in self.names)+':'+result


print(t.SHA256)
print("0x141e264",g.raw(0x141e264,21).hex())
for slot in [0x64df480,0x64df498,0x64df490,0x64df4a0]:
    print(hex(slot),hex(status['rel'][slot]))
for a,lo,hi,fail in zip(builders,[0x5181e61,0x5182c1b],[0x5181ea3,0x5182c62],[0x5182173,0x5182fe2]):
    start,end = g.image.exact_fde(a)
    print(hex(start),hex(end),hashlib.sha256(g.raw(start,end-start)).hexdigest())
    for x,y in [(lo,hi),(fail,end)]:
        print(hex(x),g.raw(x,y-x).hex())
lines = subprocess.check_output([sys.argv[1]],text=True).splitlines()
counts = collections.Counter()
seen = set()
for line in lines:
    *args,expected = line.split(' ',5)
    rig = Names()
    result = rig.trial(*map(int,args))
    assert result==expected,(args,result[:120],expected[:120])
    kind = result.split(':',1)[1].split()[0]
    if not counts[kind]:
        print(args,result[:130])
    counts[kind]+=1
    seen.update(rig.machine.seen)
assert len(lines)==72 and counts['name1.1']==26 and counts['name1.3']==26,counts
assert {0x518217d,0x5182fec,0x5a17f97,0x5a17fb1,0x5a18357,0x5a18371}<=seen
assert hashlib.sha256("\n".join(lines).encode()).hexdigest()=="ebb28a87dc43c992f54c38250085223c7df717aed913a67bacc6049cf92506d7"
print(counts,hashlib.sha256('\n'.join(lines).encode()).hexdigest())
for pc,ordinal in [(0x5182173,1),(0x5182fe2,4)]:
    assert g.raw(pc,5)==bytes.fromhex('bf01000000')
    try:
        Names({pc+1:2}).trial(0,0,0,0,ordinal)
    except AssertionError as e:
        assert e.args==((2,3),)
        print('rejected alignment',hex(pc),e)
    else:
        raise AssertionError(pc)
