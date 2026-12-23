"""MIT. Static row reservation after a full reverse index grows."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'reverse-growth'))
from growth import Growth, Reader, ALLOC, capacity
from replay import Stop, SHA, T, M, ROW, CTRL, NEW, H, KEY, OWNER, x, check, words

DEST = T+10000
EXACT, ONE, LAYOUT = 0x43bd880, 0x43bd700, 0x43bd550


class Reserve(Growth):
    def __init__(self, image, patch=None):
        super().__init__(image, patch)
        self.real.update((EXACT, ONE, LAYOUT))
        self.memory.statics[0x64df588] = image.relative()[0x64df588]
        self.slots[0x635a7a0] = self.resize

    def resize(self, m):
        self.attempts.append(m.regs[x.RSI])
        check(m.regs[x.RDI] == ROW, 'resize source')
        check(m.memory.bytes_at(M,24) == words(self.length,ROW,self.length), 'premature move')
        check(m.memory.bytes_at(M+24,32) == self.index, 'index publication')
        if len(self.attempts) <= self.failures:
            m.regs[x.RAX] = 0
        else:
            m.memory.put_bytes(DEST,m.memory.bytes_at(ROW,48*self.length))
            m.memory.put_bytes(ROW,b'!'*(48*self.length))
            m.regs[x.RAX] = DEST

    def step(self,row):
        if row.va in (EXACT,ONE):
            self.sequence.append(row.va)
            check((self.regs[x.RDI],self.regs[x.RSI],self.regs[x.RCX],self.regs[x.R8])
                  == (M,self.length,8,48), 'row ABI')
        if row.va == 0x43bd77a:
            raise Stop(row.va)
        return super().step(row)

    def case(self,n,failures):
        m = self.memory
        m.reset(16384)
        self.events, self.attempts, self.sequence = [], [], []
        self.failures = failures
        k = self.length = capacity(n)
        size = self.size = n*2
        limit = capacity(size)
        cap, length, used, attempts = subprocess.check_output(
            [sys.argv[1],str(k),str(limit),str(failures)],text=True).strip().split(' ',3)
        cap,length,used = map(int,(cap,length,used))
        self.old = words(CTRL,n-1,0,k)
        self.index = words(ALLOC+8*size,size-1,limit-used,used)
        m.put_bytes(M,words(k,ROW,k)+self.old+words(3,4))
        m.put_bytes(NEW,OWNER)
        rows = [words(H)+bytes([100+i])*20+bytes([200+i])*20 for i in range(k)]
        m.put_bytes(ROW,b''.join(rows))
        slots = [None]*n
        for i in range(k):
            slots[(H+i)%n] = i
        tags = bytes(255 if i is None else 53 for i in slots)
        indices = b''.join(words(i or 0) for i in reversed(slots))
        m.put_bytes(CTRL-8*n,indices+tags.ljust(16,b'\xff')+tags[:16])
        try:
            self.run(0x366aa68,{x.R15:T,x.R14:NEW})
        except Stop as exc:
            exit_va = exc.args[0]
        else:
            raise ValueError('no stop')
        check(self.events == ['reserve','alloc','fill','drop'], 'index growth')
        check(self.attempts == json.loads(attempts),'request bytes')
        check(self.sequence == ([EXACT] if failures==0 else [EXACT,ONE]),'retry')
        moved = length > k
        base = DEST if moved else ROW
        check(m.bytes_at(M,72)==words(cap,base,length)+self.index+words(3,4),'descriptor')
        appended = words(H)+KEY+OWNER
        expected = subprocess.check_output([sys.argv[2]],input=words(n,k)+indices+tags+b''.join(rows)+appended)
        check(m.bytes_at(ALLOC,len(expected)) == expected,'published index bytes')
        if moved:
            rows.append(appended)
            check(exit_va==0x366aa89 and m.bytes_at(ROW,k*48)==b'!'*(k*48),'move')
        else:
            check(exit_va==0x43bd77a and (self.regs[x.RDI],self.regs[x.RSI]) ==
                  (8,48*(k+1)) and m.bytes_at(self.out,32)==b'?'*32,'failure exit')
        check(m.bytes_at(base,48*length+16)==b''.join(rows)+b'\xa5'*16,'rows')
        print(n,failures,self.attempts,hex(exit_va),m.bytes_at(M,72).hex(),
              hashlib.sha256(expected).hexdigest())
        if moved:
            order = [v for v in slots if v is not None]+[k]
            reader = Reader(self)
            for j,i in enumerate(order):
                reader.query('moved',rows[i][8:28],rows[i][28:],order[:j+1])
            reader.query('absent',bytes(20),None,order)


if __name__ == '__main__':
    image = x.load_image(expected=SHA)
    print(SHA,sys.version.split()[0])
    for va in (EXACT,ONE,LAYOUT):
        a,b = image.exact_fde(va)
        print(hex(a),hex(b),hashlib.sha256(image.blob[image.offset(a):image.offset(a)+b-a]).hexdigest())
    rig = Reserve(image)
    for n in (4,8,16,32):
        for failures in (0,1,2):
            rig.case(n,failures)
    for va,old,new,failures,reason in [
        (0x3ecea6b,48,40,0,'row ABI'),
        (0x3ecea9a,1,2,1,'request bytes'),
        (0x43bd8fc,0x3e,0x36,0,'descriptor'),
    ]:
        check(rig.read_code(va,1)[0]==old,'anchor')
        try:
            Reserve(image,{va:new}).case(8,failures)
        except ValueError as exc:
            check(str(exc)==reason,'unexpected rejection')
            print('rejected',hex(va),old,new,reason)
        else:
            raise ValueError('mutation survived')
