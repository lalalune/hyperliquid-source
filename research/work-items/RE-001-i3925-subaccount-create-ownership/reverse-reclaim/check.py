"""MIT. RE-010 #3925, static reserve through its return."""
import hashlib
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'reverse-growth'))
from growth import Growth, GROW, capacity, Stop, SHA, T, M, ROW, CTRL, H, x, check, words


class Reclaim(Growth):
    def __init__(self,image,patch=None):
        super().__init__(image,patch)
        self.events = []
        self.memory.statics[0x64df568] = 0x64df568
        self.slots[0x64df568] = self.mirror
        # x86_115 lacks signed packed byte compare. Only these encodings.
        for va,raw,reg,disp in [(0x3ee2d74,'660f640c3e',1,0),
                                (0x3ee2d86,'660f644c3e10',1,16),
                                (0x3ee2da9,'660f64043e',0,0)]:
            code = bytes.fromhex(raw)
            check(self.read_code(va,len(code))==code,'pcmpgtb')
            self.cache[va] = SimpleNamespace(va=va,reg=reg,disp=disp,end=va+len(code))

    def mirror(self,m):
        check(tuple(m.regs[i] for i in (x.RDI,x.RSI,x.RDX))==(CTRL+self.n,CTRL,16),'memmove')
        m.memory.put_bytes(CTRL+self.n,m.memory.bytes_at(CTRL,16))
        m.regs[x.RAX] = CTRL+self.n
        self.events.append('mirror')

    def step(self,row):
        if isinstance(row,SimpleNamespace):
            check(self.xmm[row.reg]==0,'compare lhs')
            addr = self.regs[x.RSI]+self.regs[x.RDI]+row.disp
            lanes = bytes(255 if b>=128 else 0 for b in self.memory.bytes_at(addr,16))
            self.xmm[row.reg] = int.from_bytes(lanes,'little')
            return row.end
        if row.va in (0x3ee32d0,0x3ee3020):
            raise Stop(row.va)
        if row.va in (0x3ee2e21,0x3ee2f6a,0x3ee2fa0,0x3ee2ecb):
            self.events.append(hex(row.va))
        return super().step(row)

    def setup(self,n,positions,bad=None):
        self.n = n
        self.length = k = len(positions)
        self.events = []
        m = self.memory
        m.reset(16384)
        self.header = words(64,ROW,k,CTRL,n-1,0,k,3,4)
        m.put_bytes(M,self.header)
        self.rows = [words(H)+bytes([32+i])*20+bytes([112+i])*20 for i in range(k)]
        m.put_bytes(ROW,b''.join(self.rows))
        ids = [999]*n
        tags = bytearray([255]*n)
        for j in range(capacity(n)):
            group,lane = divmod(j,16)
            tags[(H+8*group*(group+1)+lane)%n] = 128
        for i,pos in enumerate(positions):
            check(tags[pos]==128,'fixture')
            tags[pos] = H>>57
            ids[pos] = k if pos==bad else i
        self.payload = words(*reversed(ids))+tags
        m.put_bytes(CTRL-8*n,self.payload+tags[:16])

    def oracle(self):
        return subprocess.check_output([sys.argv[1]],input=words(self.n,self.length)+
                                       self.payload+b''.join(self.rows))

    def test(self,n,positions,bad=None):
        self.setup(n,positions,bad)
        k,m = self.length,self.memory
        try:
            result = self.run(GROW,{x.RDI:M+24,x.RSI:1,x.RDX:ROW,x.RCX:k,x.R8:1})
        except Stop as e:
            pc = e.args[0]
            check(m.bytes_at(M,72)==self.header,'early header')
            if bad is None:
                check(pc==0x3ee3020 and k==capacity(n)//2 and self.events==['reserve'],'cutoff')
            else:
                check(pc==0x3ee32d0 and self.regs[x.RCX]==k,'invalid')
                check(('0x3ee2f6a' in self.events)==(bad==30),'swap bounds')
            print(n,k,bad,hex(pc),self.events)
            return
        check(bad is None and result==0x8000000000000001,'return')
        check(m.bytes_at(M,72)==words(64,ROW,k,CTRL,n-1,capacity(n)-k,k,3,4),'descriptor')
        check(m.bytes_at(ROW,48*k)==b''.join(self.rows),'rows')
        expected = self.oracle()
        check(len(expected)==9*n+16 and m.bytes_at(CTRL-8*n,len(expected))==expected,'index')
        print(n,positions,hashlib.sha256(expected).hexdigest(),self.events)


if __name__=='__main__':
    image = x.load_image(expected=SHA)
    print(SHA,sys.version.split()[0],image.exact_fde(GROW))
    rig = Reclaim(image)
    for n in (16,32,64):
        k = capacity(n)//2
        for count in (0,1,k-1,k):
            rig.test(n,[(30+i)%n for i in range(count)])
    for positions in ([14],[14,30],[14,15,16,30,31],[14,15,16,17,18,19,20,21,22,23,24,25]):
        rig.test(32,positions)
    rig.test(64,list(range(14,30))+list(range(30,40))+[0])
    for bad in (14,30):
        rig.test(32,[14,30],bad)
    for va,old,new in [(0x3ee2f1f,16,32),(0x3ee2f53,57,56),(0x3ee2e24,57,56)]:
        check(rig.read_code(va,1)==bytes([old]),'anchor')
        try:
            Reclaim(image,{va:new}).test(32,[30] if va==0x3ee2e24 else [14,30])
        except ValueError as exc:
            check(str(exc)=='index','unexpected failure')
            print('rejected',hex(va),old,new,str(exc))
        else:
            raise ValueError('mutation survived')
