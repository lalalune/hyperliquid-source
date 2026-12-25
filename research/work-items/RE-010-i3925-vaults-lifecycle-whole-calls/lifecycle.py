"""Whole calls of the node #115 vault handlers on persistent state."""
import struct,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
import replay as r
from replay import x,require

CREATE,TRANSFER,DISTRIBUTE,MODIFY=0x283b2e0,0x283c6b0,0x283cf80,0x2bde430
OK=0x1a2
M=x.MASK[8]
MAP,TOTALS=0xa18,0x968

linked_decode=x.decode
def decode(read,va):
    """The decoder of `replay`, plus the moves of one half of a vector."""
    raw=bytes(read(va,16)); i=0; prefix=set()
    while raw[i] in (0x66,0xf2,0xf3,0x2e): prefix.add(raw[i]); i+=1
    if raw[i]&0xf0==0x40: i+=1
    if raw[i]!=0x0f: return linked_decode(read,va)
    two,mod=raw[i+1],raw[i+2]>>6
    if two==0xbd and 0xf3 in prefix: raise x.Halt("lzcnt at %#x"%va)
    if two==0xc2 and 0xf2 in prefix and mod!=3:
        # cmpsd with a memory operand: the operands of addsd, then the predicate.
        code=bytearray(raw); code[i+1]=0x58
        row=linked_decode(lambda a,n: bytes(code[a-va:a-va+n]),va)
        # An operand relative to rip counts from the end, which is one byte later.
        if raw[i+2]&0xc7==5: row.b=(*row.b[:4],row.b[4]+1,False)
        row.op,row.target=("cmpsd",raw[row.size]); row.size+=1; row.next=va+row.size
        return row
    if two not in (0x12,0x16,0x17) or prefix&{0xf2,0xf3}: return linked_decode(read,va)
    # Read the same operands through an encoding that the shared decoder has.
    code=bytearray(raw)
    if 0x66 in prefix: code[code.index(0x66)]=0x2e
    if two==0x17: code[i+1]=0x13
    row=linked_decode(lambda a,n: bytes(code[a-va:a-va+n]),va)
    row.op={0x17:"store high",0x12:"movhlps" if mod==3 else row.op,0x16:"movlhps" if mod==3 else row.op}[two]
    return row
x.decode=decode

class World(r.World):
    def step_vector(self,row,op):
        if op=="store high": self.put(row.a,8,self.xmm[row.b[1]]>>64)
        elif op=="movhlps": self.set_low(row.a[1],self.xmm[row.b[1]]>>64)
        elif op=="movlhps": self.xmm[row.a[1]]=self.xmm[row.a[1]]&M|(self.xmm[row.b[1]]&M)<<64
        elif op=="cmppd":
            left,right=self.xmm[row.a[1]],self.vector(row.b); out=0
            for shift in (0,64):
                a,b=(x.to_float(v>>shift&M) for v in (left,right)); un=a!=a or b!=b
                if (a==b,a<b,a<=b,un)[row.target&3]!=bool(row.target&4): out|=M<<shift
            self.xmm[row.a[1]]=out
        else: super().step_vector(row,op)
    def fill_index(self,at,base,stride,keys,hash_fn):
        """An index map of any size; the inherited one has room for 14 keys."""
        n=len(keys); size=16
        while size*7//8<n: size*=2
        ctrl=self.new(8*size+size+16)+8*size; tags=bytearray([255]*size); seeds=r.SEEDS
        for i,k in enumerate(keys):
            h=self.call(hash_fn,(*seeds,k)); at_group=h&size-1; jump=0
            while True:
                slot=next((at_group+j&size-1 for j in range(16) if tags[at_group+j&size-1]==255),None)
                if slot is not None: break
                jump+=16; at_group=at_group+jump&size-1
            tags[slot]=h>>57; self.words(ctrl-8*(slot+1),i)
        self.memory.put_bytes(ctrl,bytes(tags+tags[:16]))
        self.words(at,n,base,n,ctrl,size-1,size*7//8-n,n,*seeds)
        self.live[ctrl-8*size]=9*size+16
    def open(self,cash,routes=(),remainder=bytes([254])*20,price=1.0,mode=0):
        self.build(sorted(cash),cash=0)
        S,CH,F=self.S,self.CH,self.F
        for a in self.index_rows(CH+0x60,0x98): self.words(a+0x48,cash[self.b(a+0x80,20)])
        self.ring(S+MAP)
        self.memory.write(S+0xb9a,1,mode)
        # The clock of the last transfer: the first second of the day of `clock`.
        self.memory.put_bytes(S+0x42a0,struct.pack("<III",0xf6401a,0,0))
        self.words(CH+0x4e0,x.to_bits(price))
        # One DEX record of books, holding the empty book.
        books=self.zero(0x200); self.words(books,1,self.B,1); self.words(S+0x3ac0,1,books,1)
        p=self.zero(32*max(1,len(routes)))
        for i,(who,rate) in enumerate(routes): self.memory.put_bytes(p+32*i,who); self.words(p+32*i+24,x.to_bits(rate))
        self.words(F+0x48,len(routes),p if routes else 8,0,len(routes)); self.memory.put_bytes(F+0x98,remainder)
    def string(self,at,text): self.words(at,len(text),self.new(len(text),text),len(text))
    def reply(self,R):
        """Byte 0 is the reply case; 0xf holds an error whose tag is at +0x10."""
        case=self.u(R,1)
        return self.u(R+0x10,2) if case==15 else self.b(R+1,20) if case==2 else (OK if case==14 else (_ for _ in ()).throw(x.Halt("reply %d"%case)))
    def create(self,user,name,desc,usd,fee,nonce):
        A=self.zero(0x60); R=self.zero(0x100)
        self.words(A,int(fee is not None),fee or 0)
        self.string(A+0x10,name); self.string(A+0x28,desc); self.words(A+0x40,usd,nonce)
        self.call(CREATE,(R,A,self.new(20,user),self.S)); return self.reply(R)
    def transfer(self,user,vault,deposit,usd):
        A=self.zero(0x20); R=self.zero(0x100)
        self.words(A,usd); self.memory.put_bytes(A+8,vault+bytes([deposit]))
        self.call(TRANSFER,(R,A,self.new(20,user),self.S)); return self.reply(R)
    def distribute(self,user,vault,usd):
        A=self.zero(0x20); R=self.zero(0x100)
        self.words(A,usd); self.memory.put_bytes(A+8,vault)
        self.call(DISTRIBUTE,(R,A,self.new(20,user),self.S)); return self.reply(R)
    def modify(self,user,vault,deposits,closes):
        """0x2bde430 is called as its router arm does; its result starts with the tag."""
        R=self.zero(0x100)
        self.call(MODIFY,(R,self.S,self.new(20,user),self.new(22,bytes([deposits,closes])+vault))); return self.u(R,2)
    def at(self,day,sec,ns):
        # A date of chrono: the year 1970, the day of the year and the flags of the year.
        self.memory.put_bytes(self.S+0x60,struct.pack("<III",1970<<13|day<<4|10,sec,ns))
    def cash_row(self,user):
        return next(a for a in self.index_rows(self.CH+0x60,0x98) if self.b(a+0x80,20)==user)
    def entries(self,vault):
        """The depositors of a vault: a ring of up to 64 rows, or a B-tree."""
        at=vault+0x50
        if self.q(at)!=r.LIMIT: return [(self.b(a,20),a+0x18) for a in self.ring_rows(at,0x48)]
        root,height,n=(self.q(at+8*i) for i in (1,2,3)); out=[]
        def walk(node,h):
            count=self.u(node+NODE["count"],2)
            for i in range(count+1):
                if h: walk(self.q(node+NODE["edges"]+8*i),h-1)
                if i<count: out.append((self.b(node+NODE["keys"]+20*i,20),node+0x30*i))
        if n: walk(root,height)
        require(len(out)==n,"depositor count"); return out
    def vaults(self): return [(self.b(a,20),a+0x18) for a in self.ring_rows(self.S+MAP,0xd0)]

    def state(self,name):
        """One line per row of the state. `name` prints an address."""
        out=[]
        f=lambda at: "%016x"%self.q(at)
        for a in self.index_rows(self.CH+0x60,0x98):
            require(all(self.q(a+at)==0 for at in (0x18,0x40)),"no positions")
            out.append("cash\t%s\t%d"%(name(self.b(a+0x80,20)),self.s(a+0x48)))
        for key,v in self.vaults():
            require(self.b(v+0x8c,20)==key,"stored address")
            text=[self.b(self.q(v+at+8),self.q(v+at+16)).decode() for at in (0x20,0x38)]
            out.append("\t".join(["vault",name(key),name(self.b(v+0xa0,20)),str(self.u(v,4)),f(v+0x70),f(v+0x78),
                self.b(v+0x80,12).hex(),self.b(v+0xb4,4).hex(),*text]))
            rows=["\t".join(["entry",name(key),name(user),f(at),str(self.q(at+8)),str(self.s(at+16)),
                self.b(at+24,12).hex(),self.b(at+36,12).hex()]) for user,at in self.entries(v)]
            if len(rows)>8: rows=["entries\t%s\t%d\t%016x"%(name(key),len(rows),fnv("\n".join(rows)))]
            out+=rows
        for a in self.index_rows(self.S+TOTALS,0x60):
            out.append("totals\t%s\t%d\t%d"%(name(self.b(a+0x48,20)),self.s(a+0x18),self.s(a+0x20)))
        out.append("sums\t%d\t%d"%(self.s(self.CH+0x4a8),self.s(self.F+0x178)))
        out.append("last\t"+self.b(self.S+0x42a0,12).hex())
        require(self.q(self.S+0x58)==0,"nesting count")
        return out

# Offsets in a node of the B-tree of depositors: values at 0, 0x30 bytes each.
NODE=dict(keys=0x218,count=0x2f6,edges=0x2f8)

def fnv(text):
    h=0xcbf29ce484222325
    for c in text.encode(): h=(h^c)*0x100000001b3&M
    return h
