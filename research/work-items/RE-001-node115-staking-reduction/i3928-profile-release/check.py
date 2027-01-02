"""Offline profile build -> normal destruction, using the prior caller differential."""
from pathlib import Path
from subprocess import check_output
from contextlib import redirect_stdout
from hashlib import sha256
from struct import unpack_from
import io, runpy, sys

here = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
with redirect_stdout(io.StringIO()) as output:
    chain = runpy.run_path(str(here.parent/'i3928-profile-output/chain.py'))
old = (here.parent/'i3928-profile-output/offline.log').read_text()
lines = output.getvalue().splitlines()
if not (lines[8:] == old.splitlines()[8:]):
    raise AssertionError()
print(*lines[:8], *lines[-10:], sep='\n')
image, x, Search, leaf, source = (chain[k] for k in ('image','x','Search','leaf','source'))
print('release.rs', sha256((source.parent/'profile_build/release.rs').read_bytes()).hexdigest())
chain['dump'](0x3934540,0x3934891)
for line in check_output(['readelf','-Wr','artifacts/node/115/hl-node'], text=True).splitlines():
    if line.startswith('00000000064df4a0'):
        if not (line.endswith('635de30')):
            raise AssertionError()
        print(line)


class Drop(Search):
    def trace(self, data):
        self.setup(data[:24])
        self.memory.put_bytes(leaf,data[24:])
        self.memory.statics[0x64df4a0] = 0x635de30
        pc, result = 0x3934540, ''
        for _ in range(50000):
            if pc in (0x393469a,0x3934815,0x393484f):
                if pc != 0x393484f:
                    if not (self.regs[x.R12] == 0x635de30):
                        raise AssertionError()
                if not (self.regs[x.RDX] == 0):
                    raise AssertionError()
                result += f' {self.regs[x.RDI]:x}/{self.regs[x.RSI]}'
                pc = self.pop() if pc == 0x393484f else pc+3
            elif pc == 0:
                if not (self.regs[x.RSP] == x.STACK_TOP):
                    raise AssertionError()
                return result+' ok'
            else:
                pc = self.advance(pc)
        raise AssertionError('step bound')


cases = [bytes.fromhex(s[23:]) for s in chain['expected'] if s.startswith('return a201')]
if not (len(cases) == 217 and all(len(c)==12320 for c in cases)):
    raise AssertionError()
cases = [c[:24]+c[32:] for c in cases]
machine = Drop(image)
expected = [machine.trace(c) for c in cases]
large = max(cases,key=lambda c:int.from_bytes(c[16:24],'little'))
root = unpack_from('<Q',large)[0]-leaf+24
bad = []
for off in (16,root+0x220,24+0x218,24+0x21a):
    buf = bytearray(large)
    buf[off] ^= 128
    bad.append(buf)
actual = sys.modules['replay'].probe(b''.join(cases+bad),here)
if not (actual[:len(expected)] == expected):
    raise AssertionError()
if not (len(actual)==len(cases)+len(bad)):
    raise AssertionError()
for i,line in enumerate(actual):
    print(i,line)
for row in actual[len(cases):]:
    if not (row.endswith(' invalid')):
        raise AssertionError()
for at in (0x3934838,0x393482d):
    m = Drop(image,{at:0x88})
    if not (any(m.trace(c)!=e for c,e in zip(cases,expected))):
        raise AssertionError()
    print(hex(at),'size mutation detected')
print('matches',len(expected),'events',sum(s.count('/') for s in expected))
