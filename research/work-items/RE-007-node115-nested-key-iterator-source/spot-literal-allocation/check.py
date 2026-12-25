"""Static differential at the fixed symbol allocation on both spot paths."""
from pathlib import Path
import collections
import hashlib
import runpy
import subprocess
import sys

prior = runpy.run_path(str(Path(__file__).resolve().parents[1]/'spot-dispatch/check.py'))
Spot, g, t, builders, status = (prior[k] for k in ('Spot','g','t','builders','status'))
if not __debug__:
    raise SystemExit('requires assertions')


class Literal(Spot):
    def setup_vector(self,m):
        super().setup_vector(m)
        if self.mode in (7,8):
            # Force fallback even with the deliberately bad scale fixtures.
            m.memory.write(self.context+216+16,8,0)
        rel = status['rel']
        assert rel[0x64df498]==0x141e264
        for slot in (0x64df498,0x64df490):
            m.memory.statics[slot] = rel[slot]
        m.real |= {0x141e264}
        m.slots[rel[0x64df490]] = self.stop

    def alloc(self,m):
        if m.regs[t.RDI]==9:
            self.literal_count += 1
            if self.literal_count==self.reject:
                m.regs[t.RAX] = 0
                return
        super().alloc(m)

    def stop(self,m):
        args = m.regs[t.RDI],m.regs[t.RSI]
        assert args==(1,9),args
        assert self.literal_count==self.reject
        self.failed = True
        raise prior['Null']

    def trial(self,index,wanted,skip,mode,fail):
        self.literal_count,self.reject,self.failed = 0,fail,False
        result = self.execute(index,wanted,skip,mode,0)
        if self.failed:
            assert result.startswith('null')
            result = 'literal1.9'+result[4:]
        return '1.9,'*self.literal_count+':'+result


print(t.SHA256)
assert g.raw(0x7db4e1,9)==b"PURR/USDC"
print("0x7db4e1",g.raw(0x7db4e1,9).hex())
print('0x141e264',g.raw(0x141e264,21).hex())
for slot in (0x64df480,0x64df498,0x64df490):
    print(hex(slot),hex(status['rel'][slot]))
for a,branch in zip(builders,[0x5182592,0x5182aab]):
    start,end = g.image.exact_fde(a)
    print(hex(start),hex(end),hashlib.sha256(g.raw(start,end-start)).hexdigest())
    print(hex(branch),g.raw(branch,end-branch).hex())
counts = collections.Counter()
seen = set()
lines = subprocess.check_output([sys.argv[1]],text=True).splitlines()
for line in lines:
    *args, expected = line.split(' ',5)
    rig = Literal()
    result = rig.trial(*map(int,args))
    assert result==expected,(args,result[:155],expected[:155])
    kind = result.split(':',1)[1].split()[0]
    if not counts[kind]:
        print(args,result[:160])
    counts[kind]+=1
    seen.update(rig.machine.seen)
print(counts,hashlib.sha256('\n'.join(lines).encode()).hexdigest())
assert counts=={"literal1.9":30,"Pair":28,"ok":10,"Token":2,"Decimals":2}
assert len(lines)==72 and {0x5182619,0x5182b32,0x141e264}<=seen
for pc,skip in [(0x518260f,0),(0x5182b28,1)]:
    assert g.raw(pc,5)==bytes.fromhex('bf01000000')
    try:
        Literal({pc+1:2}).trial(1,0,skip,0,1)
    except AssertionError as e:
        assert e.args==((2,9),)
        print('rejected alignment',hex(pc),e)
    else:
        raise AssertionError(pc)
