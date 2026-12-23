"""MIT. RE-010 #3925. Reclaim before duplicate detection in the creation caller."""
import hashlib
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'reverse-reclaim'))
from check import Reclaim, Stop, SHA, T, M, ROW, CTRL, H, x, check, words, capacity
from growth import Reader, NEW, KEY, OWNER


def probes(index,n):
    order = []
    for g in range(n//16):
        empty = False
        for lane in range(16):
            pos = (H+8*g*(g+1)+lane)%n
            tag = index[8*n+pos]
            if tag == 255:
                empty = True
            else:
                check(tag==H>>57,'fingerprint')
                off = 8*(n-pos-1)
                order.append(int.from_bytes(index[off:off+8],'little'))
        if empty:
            return order
    raise ValueError('no empty group')


class Creation(Reclaim):
    def step(self,row):
        if row.va==0x3ece870:
            check(self.memory.bytes_at(CTRL-8*self.n,len(self.index))==self.index,'reserve index')
            self.events.append('resume')
        return super().step(row)

    def create(self,n,positions,hit,read=True):
        self.setup(n,positions)
        k,m = self.length,self.memory
        m.put_bytes(NEW,OWNER)
        if hit is not None:
            old = bytes(range(150+hit,170+hit))
            self.rows[hit] = words(H)+KEY+old
            m.put_bytes(ROW+48*hit,self.rows[hit])
        self.index = self.oracle()
        try:
            self.run(0x366aa68,{x.R15:T,x.R14:NEW})
        except Stop as e:
            pc = e.args[0]
        else:
            raise ValueError('missing exit')
        check(self.events[:2]==['reserve','mirror'] and self.events[-1]=='resume','path')
        index = bytearray(self.index)
        if hit is None:
            check(pc==0x366aa89,'forward')
            result = words(k)+bytes(1)+b'?'*23
            self.rows.append(words(H)+KEY+OWNER)
            pos = next(j for g in range(n//16) for lane in range(16)
                       if index[8*n+(j:=(H+8*g*(g+1)+lane)%n)]==255)
            off = 8*(n-pos-1)
            index[off:off+8] = words(k)
            index[8*n+pos] = H>>57
            index[9*n:] = index[8*n:8*n+16]
        else:
            check(pc==0x366ac25,'duplicate edge')
            result = words(hit)+bytes([1])+old+b'?'*3
            self.rows[hit] = words(H)+KEY+OWNER
        end = len(self.rows)
        check(m.bytes_at(self.out,32)==result,'prior owner')
        check(m.bytes_at(ROW,48*end)==b''.join(self.rows),'owner rows')
        check(m.bytes_at(M,72)==words(64,ROW,end,CTRL,n-1,capacity(n)-end,end,3,4),'counts')
        check(m.bytes_at(CTRL-8*n,len(index))==index,'final index')
        order = probes(index,n)
        check(sorted(order)==list(range(end)),'reachable')
        print('create',n,positions,hit,hex(pc),result.hex(),hashlib.sha256(index).hexdigest(),order)
        if read:
            reader = Reader(self)
            for rank,i in enumerate(order):
                reader.query('owner',self.rows[i][8:28],self.rows[i][28:],order[:rank+1])
            reader.query('missing',bytes(20),None,order)


if __name__=='__main__':
    image = x.load_image(expected=SHA)
    print(SHA,sys.version.split()[0])
    for va in (0x366a620,0x47159b0,0x3ece840,0x3ee2c20,0x366af60,0x366b040,0x3ed25b0):
        print(*map(hex,image.exact_fde(va)))
    rig = Creation(image)
    for n,positions in [(32,[14,30]),(32,[14,15,16,30,31]),
                        (64,list(range(14,30))+list(range(30,40))+[0])]:
        for hit in (None,0,len(positions)-1):
            rig.create(n,positions,hit)
    for va,old,new,error in [(0x3eceb36,44,43,'prior owner'),(0x3eceb56,28,27,'owner rows'),
                             (0x366aa82,1,0,'duplicate edge')]:
        check(rig.read_code(va,1)==bytes([old]),'anchor')
        try:
            Creation(image,{va:new}).create(32,[14,30],1,False)
        except ValueError as exc:
            check(str(exc)==error,'wrong mutation effect')
            print('rejected',hex(va),old,new,error)
        else:
            raise ValueError('mutation survived')
