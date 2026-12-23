"""MIT. Full reverse table, spare row capacity. Static interpretation only."""
import hashlib
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'reverse-readback'))
from readback import Reader
from replay import Insert, Stop, SHA, T, M, ROW, CTRL, NEW, H, KEY, OWNER, x, check, words

ALLOC = T+5120
GROW = 0x3ee2c20


def capacity(n):
    return n-1 if n <= 8 else 7*n//8


class Growth(Insert):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real.add(GROW)
        self.memory.statics.update({s:image.relative()[s] for s in (0x64e62c0,0x64df480)})
        self.memory.statics[0x64df750] = 0x64df750
        self.slots.update({0x6355830:self.allocate, 0x64df750:self.fill})
        self.calls[0x3ddd030] = self.release

    def allocate(self, m):
        check(m.regs[x.RDI] == self.size*9+16, 'allocation')
        self.events.append('alloc')
        m.regs[x.RAX] = ALLOC

    def fill(self, m):
        check((m.regs[x.RDI],m.regs[x.RSI],m.regs[x.RDX]) ==
              (ALLOC+self.size*8,255,self.size+16), 'fill')
        m.memory.put_bytes(m.regs[x.RDI], b'\xff'*(self.size+16))
        self.events.append('fill')
        m.regs[x.RAX] = m.regs[x.RDI]

    def release(self, m):
        check(m.memory.bytes_at(m.regs[x.RDI]+24,32) == self.old, 'old descriptor')
        self.events.append('drop')

    def step(self, row):
        if row.va == GROW:
            check(tuple(self.regs[i] for i in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8)) ==
                  (M+24,1,ROW,self.length,1), 'growth arguments')
            self.events.append('reserve')
        if row.va == 0x3ee332d:
            raise Stop(row.va)
        return super().step(row)

    def full(self, n, bad=False, mixed=False):
        m = self.memory
        m.reset(16384)
        self.events = []
        count = self.length = capacity(n)
        size = self.size = 4 if n == 1 else n*2
        self.old = words(CTRL,n-1,0,count)
        header = words(64,ROW,count)+self.old+words(3,4)
        m.put_bytes(M,header)
        m.put_bytes(NEW,OWNER)
        hashes = [H if not mixed else ((i+1)<<57) + 30 + n*(i%2) for i in range(count)]
        rows = [words(hashes[i])+bytes([i+32])*20+bytes([i+112])*20 for i in range(count)]
        m.put_bytes(ROW,b''.join(rows))
        slots = [None]*n
        for i in range(count):
            group,lane = divmod(i,16)
            slots[(H+8*group*(group+1)+lane)%n] = i
        tags = bytes(255 if v is None else hashes[v]>>57 for v in slots)
        if bad:
            slots[next(j for j,v in enumerate(slots) if v is not None)] = count
        indices = b''.join(words(0 if v is None else v) for v in reversed(slots))
        m.put_bytes(CTRL-8*n,indices+tags.ljust(16,b'\xff')+tags[:16])
        try:
            self.run(0x366aa68,{x.R15:T,x.R14:NEW})
        except Stop as e:
            pc = e.args[0]
        else:
            raise ValueError('exit')
        if bad:
            check(pc == 0x3ee332d and self.regs[x.RAX] == count and
                  m.bytes_at(M,72) == header and self.events == ['reserve','alloc','fill'], 'bounds')
            print(n,'invalid index',count,hex(pc))
            return
        check(pc == 0x366aa89 and self.events == ['reserve','alloc','fill','drop'], 'exit')
        check(m.bytes_at(M,72) == words(64,ROW,count+1,ALLOC+8*size,size-1,
              capacity(size)-count-1,count+1,3,4),'header')
        rows.append(words(H)+KEY+OWNER)
        check(m.bytes_at(ROW,48*len(rows)) == b''.join(rows),'rows')
        expected = subprocess.check_output([sys.argv[1]],input=words(n,count)+indices+tags+b''.join(rows))
        check(len(expected)==size*9+16 and m.bytes_at(ALLOC,len(expected))==expected,'index')
        order = [v for v in slots if v is not None]+[count]
        print(n,size,hex(pc),hashlib.sha256(expected).hexdigest(),order)
        if mixed:
            return
        if count == 0:
            return
        reader = Reader(self)
        for rank,i in enumerate(order):
            reader.query("owner",rows[i][8:28],rows[i][28:],order[:rank+1])
        reader.query('missing',bytes(20),None,order)


if __name__ == '__main__':
    image = x.load_image(expected=SHA)
    print(SHA,sys.version.split()[0])
    a,b = image.exact_fde(GROW)
    print(hex(a),hex(b),hashlib.sha256(image.blob[image.offset(a):image.offset(a)+b-a]).hexdigest())
    rig = Growth(image)
    for n in (1,4,8,16,32,64):
        rig.full(n)
        if n>1:
            rig.full(n,True)
            rig.full(n,mixed=True)
    for address,before,after in [(0x3ee3155,4,3),(0x3ee31b9,57,56)]:
        check(rig.read_code(address,1)[0] == before,'anchor')
        try:
            Growth(image,{address:after}).full(32,mixed=True)
        except ValueError as exc:
            check(str(exc)=='index','unexpected mismatch')
            print('rejected',hex(address),before,after,str(exc))
        else:
            raise ValueError('mutation survived')
