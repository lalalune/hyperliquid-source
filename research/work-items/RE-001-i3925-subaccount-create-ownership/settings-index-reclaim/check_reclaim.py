"""MIT. Child settings index reclamation, static #115 paths only."""
import hashlib
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'settings-index-growth'))
from check import SHA, im, x, check, slots, base, rows, ctrl, arg, key, child
from check import entry, get, grow, words, cap, Stop


class Table(x.Machine):
    def __init__(self, patches=None):
        super().__init__(im,patches)
        self.real = {grow,0x3ee6280}
        self.memory.statics.update(slots)
        self.memory.statics.update({0x64df508:1,0x64df568:2})
        self.slots = {1:self.copy,2:self.mirror}
        # The shared decoder lacks signed packed byte comparison. Limit
        # the extension to the three verified zero-left encodings here.
        for pc,raw,reg,disp in [(0x3ed8af4,'660f640c3e',1,0),
                                (0x3ed8b06,'660f644c3e10',1,16),
                                (0x3ed8b29,'660f64043e',0,0)]:
            op = bytes.fromhex(raw)
            check(self.read_code(pc,len(op))==op,'encoding')
            self.cache[pc] = SimpleNamespace(va=pc,reg=reg,disp=disp,end=pc+len(op))

    def copy(self,c):
        r = c.regs
        c.memory.copy(r[x.RDI],r[x.RSI],r[x.RDX])
        r[x.RAX] = r[x.RDI]

    def mirror(self,c):
        check(tuple(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))==(ctrl+self.n,ctrl,16),'mirror')
        self.copy(c)

    def step(self,op):
        if isinstance(op,SimpleNamespace):
            check(self.xmm[op.reg]==0,'lhs')
            addr = self.regs[x.RSI]+self.regs[x.RDI]+op.disp
            mask = bytes(255 if b>=128 else 0 for b in self.memory.bytes_at(addr,16))
            self.xmm[op.reg] = int.from_bytes(mask,'little')
            return op.end
        if op.va in (0x3ed8db2,0x3ed9050):
            raise Stop(op.va)
        if op.va in (0x3ed8cf4,0x3ed8d47,0x3ed8ba5):
            self.actions.append(hex(op.va))
        if op.va==0x26f64b2:
            self.restored = self.memory.bytes_at(ctrl-8*self.n,9*self.n+16)
            check(self.memory.read(base+40,8)==cap(self.n)-self.k,'growth left')
        return super().step(op)

    def test(self,n,positions,bad=None):
        self.actions = []
        self.restored = None
        self.seen.clear()
        self.n = n
        k = self.k = len(positions)
        m = self.memory
        m.reset(32768)
        header = words(64,rows,k,ctrl,n-1,0,k,11,22)
        m.put_bytes(base,header)
        keys = [bytes([child[0]^i])+child[1:] for i in range(1,k+1)]+[child]
        hashes = [((i+1)<<57)+30 for i in range(k)]
        tags = bytearray([255]*n)
        ids = [999]*n
        for j in range(cap(n)):
            g,l = divmod(j,16)
            tags[(30+8*g*(g+1)+l)%n] = 128
        home = tags.index(255)
        hashes.append((71<<57)+home)
        m.put_bytes(arg,words(base+24,base,hashes[-1])+child)
        for i,pos in enumerate(positions):
            check(tags[pos]==128,'fixture')
            ids[pos] = k if bad==pos else i
            tags[pos] = hashes[i]>>57
        payload = words(*reversed(ids))+tags
        m.put_bytes(ctrl-8*n,payload+tags[:16])
        original = b''.join(bytes([i+1])*224+words(hashes[i])+keys[i]+bytes(4) for i in range(k))
        m.put_bytes(rows,original)
        try:
            result = self.run(entry,{x.RDI:arg})
        except Stop as e:
            pc = e.args[0]
            check(m.bytes_at(base,72)==header and m.bytes_at(rows,len(original))==original,'early state')
            if bad is None:
                check(pc==0x3ed8db2 and k==cap(n)//2,'cutoff')
            else:
                check(pc==0x3ed9050 and self.regs[x.RCX]==k,'bounds')
                check((0x3ed8cf4 in self.seen)==(bad==30),'swap')
            print(n,k,bad,hex(pc),self.actions,m.bytes_at(ctrl,n).hex())
            return
        check(bad is None and result==rows+256*k,'result')
        # Feed only the cached hash into the prior 48-byte row model.
        projected = b''.join(original[j+224:j+232]+bytes(40) for j in range(0,len(original),256))
        expected = subprocess.check_output([sys.argv[1]],input=words(n,k)+payload+projected)
        check(self.restored==expected,'restored')
        check(m.bytes_at(base,72)==words(64,rows,k+1,ctrl,n-1,cap(n)-k-1,k+1,11,22),'descriptor')
        check(m.bytes_at(rows,len(original))==original and m.bytes_at(result+224,28)==words(hashes[-1])+child,'append')
        for i,address in enumerate(keys+[bytes(20)]):
            m.put_bytes(key,address)
            self.calls = {0x4717440:lambda c: c.regs.__setitem__(x.RAX,hashes[i%(k+1)])}
            found = self.run(get,{x.RDI:base,x.RSI:key})
            check(found==(rows+256*i if i<=k else 0),'lookup')
        print(n,positions,home,self.actions,k+2,expected.hex())
        return k+2


print(SHA,sys.version.split()[0])
for a,b in [(entry,0x26f67f0),(grow,0x3ed9141),(get,0x4716fd3),(0x3ee6280,0x3ee63bc)]:
    check(im.exact_fde(a)==(a,b),'FDE')
    print(hex(a),hex(b),hashlib.sha256(im.blob[im.offset(a):im.offset(a)+b-a]).hexdigest())
check(im.relative()[0x64e63e0]==grow,'slot')
vm = Table()
queries = 0
for n in (16,32,64):
    cutoff = cap(n)//2
    for k in (0,1,cutoff-1,cutoff):
        queries += vm.test(n,[(30+i)%n for i in range(k)]) or 0
for positions in ([14],[14,30],[14,15,16,30,31],list(range(14,26))):
    queries += vm.test(32,positions)
for bad in (14,30):
    vm.test(32,[14,30],bad)
print('queries',queries)
for pc,old,alternate in [(0x3ed8c13,8,7),(0x3ed8c18,224,216)]:
    check(im.blob[im.offset(pc)]==old,'mutation')
    try:
        Table({pc:alternate}).test(32,[14,30])
    except ValueError as e:
        check(str(e)=='restored','unexpected divergence')
        print('rejected',hex(pc),old,alternate,str(e))
    else:
        raise ValueError('mutation survived')
