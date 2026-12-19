"""Whole calls of the node #115 perpetual matching engine on persistent state.

The target's own code creates every level, slab slot, map entry and account
record. This module supplies the empty exchange state, the allocator and the
C library calls, then reads the resulting memory back as text."""
import sys,struct,collections
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'tools'))
import x86_115 as x
LIMIT=1<<63; MAX=2*LIMIT-1
M=x.MASK[8]
ALLOC,FREE,REALLOC=0x6355830,0x635de30,0x635a7a0
LOG=0x4524e40
SEEDS=(123,987)
OP=0x58fc770; INSERT=0x5901dd0; CANCEL=0x58e0280

class Real:
    """Every FDE start in .text is followed unless a stub takes it."""
    def __init__(s,image,stubs):
        s.ends=image.fde_ends; p=image.named['.plt']; s.plt=range(p['address'],p['address']+p['size'])
        s.stubs=stubs; s.hit=set()
    def __contains__(s,t):
        if t in s.plt: return True
        if t in s.stubs or t not in s.ends: return False
        s.hit.add(t); return True

def imports(image):
    d,s=image.named['.dynsym'],image.named['.dynstr']
    out={}
    rows=list(image.relocations())
    r=image.named['.rela.plt']
    for at in range(r['offset'],r['offset']+r['size'],24):
        slot,info,add=struct.unpack_from('<QQq',image.blob,at); rows.append((slot,7,add,info>>32))
    for slot,kind,add,sym in rows:
        if sym:
            n=struct.unpack_from('<I',image.blob,d['offset']+24*sym)[0]+s['offset']
            out[slot]=image.blob[n:image.blob.index(b'\0',n)].decode()
    return out

THREAD=x.HEAP_BASE+0x10000  # fs base
base_decode=x.decode
def decode(read,va):
    """The shared decoder, plus scalar cmpsd with any of the eight predicates."""
    raw=bytes(read(va,16)); i=1
    if raw[0]==0x64:
        row=decode(lambda a,n: read(a,n),va+1)
        def fs(o):
            if not o or o[0]!="m": return o
            return ("m",o[1],o[2],o[3],o[4]+THREAD,False)
        return x.Insn(va,row.size+1,row.op,fs(row.a),fs(row.b),row.width,row.cc,row.target)
    if raw[0]==0xf2:
        rex=0
        if raw[i]&0xf0==0x40: rex=raw[i]; i+=1
        if raw[i:i+2]==b"\x0f\xc2" and raw[i+2]>=0xc0:
            rm=raw[i+2]
            return x.Insn(va,i+4,"cmpsd",("x",(rm>>3&7)|(rex&4)<<1),("x",(rm&7)|(rex&1)<<3),target=raw[i+3])
    return base_decode(read,va)
x.decode=decode

class Linked(x.Memory):
    """Initial process image: relative relocations applied, .data and .bss writable."""
    def __init__(self,image,got):
        super().__init__(image)
        blob=bytearray(image.blob)
        spans=sorted((s['address'],s['address']+s['size'],s['offset']-s['address']) for s in image.mapped)
        starts=[s[0] for s in spans]
        import bisect
        for slot,val in list(image.relative().items())+list(got.items()):
            lo,hi,d=spans[bisect.bisect_right(starts,slot)-1]
            assert lo<=slot<hi
            blob[slot+d:slot+d+8]=(val&M).to_bytes(8,'little')
        self.blob=blob; self.spans=spans; self.starts=starts; self.bisect=bisect.bisect_right
        data,bss=image.named['.data'],image.named['.bss']
        self.low,self.high=data['address'],bss['address']+bss['size']
        self.first=bytes(blob[data['offset']:data['offset']+data['size']]).ljust(self.high-self.low,b'\0')
        self.data=bytearray(self.first)
        self.touched=set()
    def locate(self,a,n):
        if x.HEAP_BASE<=a and a+n<=x.HEAP_BASE+x.HEAP_SIZE: return self.heap,a-x.HEAP_BASE
        if self.stack_base<=a and a+n<=x.STACK_TOP: return self.stack,a-self.stack_base
        if self.low<=a and a+n<=self.high: self.touched.add(a); return self.data,a-self.low
        return None,0
    def bytes_at(self,a,n):
        b,at=self.locate(a,n)
        if b is not None: return bytes(b[at:at+n])
        i=self.bisect(self.starts,a)-1
        if i>=0:
            lo,hi,d=self.spans[i]
            if a+n<=hi: return bytes(self.blob[a+d:a+d+n])
        raise x.Halt('read outside every mapping: %#x'%a)

class World(x.Machine):
    # The engine copy 0x5900070/0x5909b30 reads every exchange field from
    # 0x7c0 up at +0xb70 (RE-006-node115-engine-copy); 0 for 0x58fc770.
    SHIFT=0
    ENTRY=OP
    CANCEL_ENTRY=CANCEL
    def field(self,o): return o+self.SHIFT if o>=0x7c0 else o
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.step_limit=3_000_000
        got=imports(image)
        m=self.memory=Linked(image,{k:k for k in got})
        self.logs=[]
        lib=dict(memcpy=self.copy,memmove=self.copy,memset=self.fill,memcmp=self.cmp,bcmp=self.cmp,getrandom=self.random)
        for slot,name in got.items():
            if lib.get(name): self.slots[slot]=lib[name]
        self.slots[ALLOC]=self.alloc; self.slots[FREE]=self.free
        self.calls[ALLOC]=self.alloc; self.calls[FREE]=self.free
        self.slots[REALLOC]=self.realloc; self.calls[REALLOC]=self.realloc
        self.slots[LOG]=self.log; self.calls[LOG]=self.log
        self.real=Real(image,self.slots.keys()|self.calls.keys())
        self.slots_real=self.real
        m.reset()
        self.top=THREAD+0x1000
        t,b=image.named['.tdata'],image.named['.tbss']
        size=b['address']+b['size']-t['address']
        base=THREAD-(size+63&-64)
        self.memory.put_bytes(base,bytes(THREAD-base))
        self.memory.put_bytes(base,bytes(image.blob[t['offset']:t['offset']+t['size']]))
        self.words(THREAD,THREAD)
        self.live={}
        self.stubbed=collections.Counter()
        self.statics_read=set()
    def step_vector(self,row,op):
        if op=="cvtsi2sd" and not self.encoding_rex(row)&8:
            v=self.get(row.b,4); v-=(v>>31)<<32
            self.set_low(row.a[1],x.to_bits(float(v))); return
        if op=="cmpsd":
            a,b=(x.to_float(self.low(v)) for v in (row.a,row.b)); un=a!=a or b!=b
            r=(a==b,a<b,a<=b,un)[row.target&3]
            self.set_low(row.a[1],M if bool(r)!=bool(row.target&4) else 0); return
        super().step_vector(row,op)
    def back(self,count=12):
        sp=self.regs[x.RSP]; out=[]
        for a in range(sp,x.STACK_TOP-0x100,8):
            v=self.q(a)
            try: f=self.image.fde(v)[0]
            except Exception: continue
            for n in (5,6,2,3):
                try: r=x.decode(self.read_code,v-n)
                except Exception: continue
                if r.op in('call','calli') and r.next==v: out.append((hex(f),hex(v))); break
            if len(out)>=count: break
        return out
    # helpers
    def new(self,n,data=None):
        a=self.top; self.top+=(n+31)&-16
        assert self.top<x.HEAP_BASE+x.HEAP_SIZE
        if data is not None: self.memory.put_bytes(a,data)
        return a
    def zero(self,n): return self.new(n,bytes(n))
    def words(self,at,*w):
        for i,v in enumerate(w): self.memory.write(at+8*i,8,v&M)
    def q(self,at): return self.memory.read(at,8)
    # stubs
    def copy(self,c):
        d,s,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        if n: c.memory.copy(d,s,n)
        c.regs[x.RAX]=d; self.stubbed['memcpy']+=1
    def fill(self,c):
        d,v,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        if n: c.memory.put_bytes(d,bytes([v&255])*n)
        c.regs[x.RAX]=d; self.stubbed['memset']+=1
    def cmp(self,c):
        a,b,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        a,b=(c.memory.bytes_at(v,n) if n else b'' for v in (a,b))
        c.regs[x.RAX]=((a>b)-(a<b))&x.MASK[4]; self.stubbed['memcmp']+=1
    def alloc(self,c):
        n=c.regs[x.RDI]; a=self.new(n); self.live[a]=n; c.regs[x.RAX]=a; self.stubbed['alloc']+=1
    def realloc(self,c):
        a,n=c.regs[x.RDI],c.regs[x.RSI]; old=self.live.pop(a)
        b=self.new(n); self.live[b]=n; c.memory.copy(b,a,min(old,n)); c.memory.put_bytes(a,b'\xdd'*old)
        c.regs[x.RAX]=b; self.stubbed['realloc']+=1
    def free(self,c):
        a,n=c.regs[x.RDI],c.regs[x.RSI]
        if self.live.pop(a,None)!=n: raise x.Halt('free %#x %#x'%(a,n))
        c.memory.put_bytes(a,b'\xdd'*n); self.stubbed['free']+=1
    def random(self,c):
        d,n=c.regs[x.RDI],c.regs[x.RSI]
        if n!=16: raise x.Halt('getrandom size')
        self.words(d,*SEEDS); c.regs[x.RAX]=n; self.stubbed['getrandom']+=1
    def log(self,c): self.logs.append(c.regs[x.RSI]); self.stubbed['log']+=1


    # state
    def ring(self,at,stride=0): self.words(at,0,8,0,0)
    def index_map(self,at,seeds=True):
        self.words(at,0,8,0,self.empty_ctrl,0,0,0)
        if seeds: self.words(at+0x38,*SEEDS)
    def fill_index(self,at,base,stride,keys,hash_fn):
        n=len(keys); ctrl=self.new(16+16+16*8); ctrl+=16*8
        tags=bytearray([255]*16)
        for i,k in enumerate(keys):
            h=self.call(hash_fn,(SEEDS[0],SEEDS[1],k)); slot=h&15
            while tags[slot]!=255: slot=(slot+1)&15
            tags[slot]=h>>57; self.words(ctrl-8*(slot+1),i)
        self.memory.put_bytes(ctrl,bytes(tags*2))
        self.words(at,n,base,n,ctrl,15,14-n,n,*SEEDS)
        # allocation size of the table, so that the target may free it
        self.live[ctrl-16*8]=16*8+32
    def call(self,entry,args):
        order=(x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9)
        return self.run(entry,dict(zip(order,args)),tuple(args[6:]))
    def build(self,users,cash=100_000_000,asset=0,px=50000):
        m=self.memory
        self.empty_ctrl=0x5f7170
        self.users=users; self.cash=cash
        S=self.S=self.zero(0x9000)
        put=self.words
        put(S+0x38,100)
        self.clock(25)
        CH=self.CH=self.zero(0x510)
        name=self.new(16,b"ABC"+bytes(13))
        META=self.zero(32); put(META,3,name,3); m.write(META+0x18,4,50); m.write(META+0x1d,1,2)
        put(CH,1,META,1)
        TABLES=self.zero(0x400); TIERS=self.zero(40)
        put(CH+0x30,LIMIT,TABLES,0,1); m.write(TABLES+0x2f6,2,1); m.write(TABLES+0x2c8,4,50)
        put(TABLES+0x18,1,TIERS,0,1); put(TIERS,0,0,0,0,25)
        put(CH+0x50,0)
        AC=self.AC=self.zero(0x98*len(users))
        uk=[]
        for i,u in enumerate(users):
            a=AC+0x98*i
            self.ring(a); put(a+0x48,cash); m.put_bytes(a+0x80,u); uk.append(a+0x80)
            self.ring(a+0x28)
        self.live[AC]=0x98*len(users)
        self.fill_index(CH+0x60,AC,0x98,uk,0x4717440)
        self.index_map(CH+0xa8)
        self.ring(CH+0xf0)
        put(CH+0x110,0,0,0); put(CH+0x128,0,0,0)
        PR=self.zero(96); put(CH+0x148,1,PR,1); put(PR,px,0,0,0,px); put(PR+80,0xf6401a|(20<<32),0)
        for i in range(3): self.ring(CH+0x318+32*i)
        put(CH+0x378,LIMIT); self.ring(CH+0x380); self.ring(CH+0x3a0); put(CH+0x3c0,1000)
        put(S+self.field(0x7c0),1,CH,1)
        # fee tracker
        F=S+self.field(0x7d8)
        self.F=F
        put(F+0x30,0,8,0)
        put(F+0x48,0,8,0,0); m.put_bytes(F+0x98,bytes([254])*20)
        put(F+0x68,x.to_bits(0.00045),x.to_bits(0.00015))
        put(CH+0x4e0,x.to_bits(1.))
        self.index_map(F+0xb0)
        self.index_map(S+0x3f0)
        self.index_map(S+self.field(0x968))
        put(S+self.field(0xa58),x.to_bits(120.))
        B=self.B=self.zero(0x120)
        self.index_map(B,False)
        self.index_map(B+0x38)
        put(B+0x80,0,8,0,0,0)
        for off in (0xa8,0xc8,0xe8): self.ring(B+off)
        put(B+0x110,asset)
    def clock(self,sec,ns=0):
        self.memory.put_bytes(self.S+0x60,struct.pack('<III',0xf6401a,sec,ns))
    def place(self,user,side,px,lots,tif=2,reduce=0,client=None,priority=0,entry=None):
        m=self.memory
        R=self.zero(0x100); ROWS=self.zero(72); ARG=self.zero(0x60); EV=self.new(24); U=self.new(20,user)
        self.words(ROWS,int(lots!=0),lots,tif,0x200,px,0,side|(reduce<<8)|((client is not None)<<16))
        if client is not None: m.put_bytes(ROWS+51,client)
        self.words(ARG,0,8,0,LIMIT); self.words(ARG+0x50,(priority<<32)|int(priority!=0))
        self.words(EV,0,8,0)
        self.call(entry or self.ENTRY,(R,self.B,ROWS,U,ARG,self.S,EV))
        return R,EV
    def cancel(self,user,oid,code=2):
        """0x58e0280(book,&user,oid,exchange,events,code), as 0x5573a3b calls it."""
        U=self.new(20,user); EV=self.new(24); self.words(EV,0,8,0)
        self.call(self.CANCEL_ENTRY,(self.B,U,oid,self.S,EV,code))
        return self.regs[x.RAX]&255,EV

    # readers
    def u(self,at,n): return self.memory.read(at,n)
    def s(self,at,n=8):
        v=self.u(at,n); return v-(v>>(8*n-1)<<(8*n))
    def b(self,at,n): return self.memory.bytes_at(at,n) if n else b""
    def ring_rows(self,at,stride):
        """(address) of each live element in an L1Map, in key order."""
        cap,ptr,head,n=(self.q(at+8*i) for i in range(4))
        if cap!=LIMIT: return [ptr+stride*((head+i)%cap) for i in range(n)]
        raise x.Halt("tree form: use level_rows")
    def level_rows(self,at):
        """Book halves: ring entries (key, 0x80-byte level) or a B-tree of the same."""
        if self.q(at)!=LIMIT: return [(self.s(a),a+8) for a in self.ring_rows(at,0x88)]
        root,height,n=(self.q(at+8*i) for i in (1,2,3)); out=[]
        def walk(node,h):
            count=self.u(node+0x5e2,2)
            for i in range(count):
                if h: walk(self.q(node+0x5e8+8*i),h-1)
                out.append((self.s(node+0x588+8*i),node+0x80*i))
            if h: walk(self.q(node+0x5e8+8*count),h-1)
        if n: walk(root,height)
        require(len(out)==n,"half length"); return out
    def address_set(self,at):
        root,height,n=(self.q(at+8*i) for i in range(3)); out=[]
        def walk(node,h):
            count=self.u(node+0xe6,2)
            for i in range(count):
                if h: walk(self.q(node+0xe8+8*i),h-1)
                out.append(self.b(node+8+20*i,20))
            if h: walk(self.q(node+0xe8+8*count),h-1)
        if n: walk(root,height)
        require(len(out)==n and out==sorted(out),"address set"); return out
    def index_rows(self,at,stride): return [self.q(at+8)+stride*i for i in range(self.q(at+16))]

    def name(self,user): return NAMES.get(user) or user.hex()
    def description(self,d,closed):
        tail=[self.u(d+0x100,1)]
        if not closed:
            # 0 rejected, with the status at +0x121, or 1 accepted. The bytes in
            # between, and the status of an accepted order, can be stale.
            require(tail[0]<2,"order outcome")
            if not tail[0]: tail.append(self.u(d+0x121,1))
        text=[self.b(self.q(d+k+8),self.q(d+k+16)).decode() for k in (0,24,72)]
        require(text[1]=="N/A" and self.q(d+0x40)==0,"ordinary order")
        cloid=self.b(d+0x95,16).hex() if self.u(d+0x94,1) else "-"
        return " ".join(map(str,[self.name(self.b(d+0xec,20)),text[0],text[2],self.q(d+0x70),self.q(d+0x78),
            "/".join(str(self.u(d+0xe0+4*i,4)) for i in range(3)),
            *("%016x"%self.q(d+k) for k in (0x60,0x68,0x88)),
            self.u(d+0x90,1),self.u(d+0x92,1),self.u(d+0x93,1),cloid,self.u(d+0xa5,1),*tail]))
    def events(self,EV,fills=(),fills_raw=()):
        ptr,n=self.q(EV+8),self.q(EV+16); out=[]; tags=[]; self.closed_codes=[]
        for a in (ptr+0x2b8*i for i in range(n)):
            tag=self.q(a); tags.append(tag)
            if tag==2:
                kind=self.q(a+8)  # 0 append, 1 append before, 2 resize, 3 removal
                require(kind<4,"level change kind")
                live=bytearray(b"\1"*77); 
                if kind in (0,3): live[16:24]=bytes(8)
                if kind==3: live[24:32]=bytes(8)
                raw=self.b(a,77)
                out.append("change "+"".join("%02x"%v if k else ".." for v,k in zip(raw[8:],live[8:])))
            elif tag in (6,8):
                # 0x5b02270: per fill one tag 6 and two tag 8 records. The payload
                # at +8 is the fill with +0x240/+0x248 swapped (RE-004 fill side events).
                p=a+8; j=tags.count(6)-1; require(0<=j<len(fills),"fill event index")
                require(self.fill_line(p,0x248)==fills[j] and self.q(p+0x240)==self.q(self.R_fill(j)+0x248),"event carries the fill")
                if tag==6:
                    # Observed constants: payload +0x278 = 1, +0x29a = 1, zero between.
                    # Bytes from +0x29b on are not always written by the target (stale
                    # stack in 141 of 170 records; RE-006-i3915-event-record-unwritten),
                    # so they are not checked. The earlier check required zero to +0x2a4.
                    require(self.q(p+0x278)==1 and self.b(p+0x280,0x1b)==bytes(0x1a)+b"\1","fill event tail")
                    out.append("event fill %d"%j)
                else:
                    k=(tags.count(8)-1)%2
                    side=self.u(p+0x282,1); require(side==k,"side order")
                    # +0x278 mark price from the asset table (fill +0x260 is 0); +0x280/+0x281
                    # the r9d bytes; +0x283 the 33 caller bytes, 01 then zeros here.
                    require(self.q(fills_raw[j]+0x260)==0,"fill +0x260")
                    require(self.u(p+0x280,2)==0 and self.b(p+0x283,33)==b"\1"+bytes(32),"side event tail")
                    out.append("event side %d %d %d"%(j,side,self.q(p+0x278)))
            elif tag==10:
                # The incoming order's record again (from +0x38), behind an emptied
                # vector (capacity 0 or 1, length 0), a flag at +0x18 and the word 3.
                d=a+8; flag=self.q(d+24)
                require(self.q(d)<2 and self.q(d+16)==0 and flag<2 and self.q(d+32)==0 and self.q(d+40)==3 and self.q(d+48)==0,"tag 10 head")
                require(self.b(d+0x38,0xf0)==self.last_order,"tag 10 repeats the order record")
                out.append("event open %d"%flag)
            elif tag==3:
                if self.q(a+8)==LIMIT+2: tags[-1]="end"; out.append("event end"); continue
                # LIMIT selects a closed-order status. Otherwise the word is the
                # capacity of the symbol in the record of the incoming order.
                closed=self.q(a+8)==LIMIT; d=a+16 if closed else a+8
                require(closed or self.q(a+8)<LIMIT,"order record")
                if not closed: self.last_order=self.b(d+0x38,0xf0)
                else: self.closed_codes.append(self.u(d+0x100,1))
                out.append(("status " if closed else "order ")+self.description(d,closed))
        return out,tags
    def fill_line(self,a,px_at=0x240):
        """A fill record at a. Events carry the fill with +0x240/+0x248 swapped."""
        side=[" ".join(map(str,(self.name(self.b(p+0xf8,20)),self.q(p+0xf0),self.s(p+8),"-" if self.b(p+0xf8,20) in PROTECTED_USERS else self.s(p+0xb0)))) for p in (a,a+0x120)]
        return "fill %s %s %d %d %d %s %d"%(*side,self.q(a+px_at),self.q(a+0x250),self.q(a+0x258),
                   "/".join(str(self.u(a+0x268+4*i,4)) for i in range(3)),self.u(a+0x274,1))
    def fills(self,R):
        return [self.fill_line(a) for a in (self.q(R+8)+0x278*i for i in range(self.q(R+16)))]
    def state(self):
        B,CH,S=self.B,self.CH,self.S; out=[]
        out.append("book %d %d %d"%(self.q(S+0x38),self.q(B+0x108),self.q(B+0x118)))
        seen={}; slab=self.q(B+0x88); slots=self.q(B+0x90); total=0
        for side,off in enumerate((0xa8,0xc8)):
            for key,level in self.level_rows(B+off):
                px=key if side else -key; rows=[]; prev=None; at=(self.q(level),self.q(level+8)); size=0
                while at[0]&1:
                    i=at[1]; o=slab+0x110*i; require(i<slots and i not in seen,"slot link")
                    require((self.q(o)&1,self.q(o+8) if prev is not None else 0)==(int(prev is not None),prev or 0),"back link")
                    require((self.q(o+0xb0),self.u(o+0xd2,1))==(px,side),"slot key")
                    cloid=self.b(o+0xc2,16).hex() if self.u(o+0xc1,1) else "-"
                    bid=self.u(o+0xdc,4) if self.u(o+0xd8,4) else 0
                    cap=self.q(o+0x28) if self.q(o+0x20) else "-"
                    ro=self.u(o+0xc0,1)
                    rows.append(",".join(map(str,(self.q(o+0xf0),self.name(self.b(o+0xf8,20)),self.q(o+0xe0),self.q(o+0xe8),
                        ro,cap if ro else "-",self.u(o+0x10d,1),self.u(o+0x10c,1),self.q(o+0xb8),cloid,bid))))
                    seen[i]=o; size+=self.q(o+0xe0); prev=i; at=(self.q(o+0x10),self.q(o+0x18))
                require((self.q(level+0x10)&1,self.q(level+0x18))==(1,prev),"tail")
                require((self.q(level+0x70),self.q(level+0x78))==(size,len(rows)),"level totals"); total+=size
                out.append("level %d %d %d %d %s"%(side,px,size,len(rows)," ".join(rows)))
        require(total==self.q(B+0x118) and len(seen)==self.q(B+0x98),"book totals")
        free=self.q(B+0xa0); vacant=set()
        while len(vacant)+len(seen)<slots:
            require(free<slots and free not in vacant|seen.keys() and self.q(slab+0x110*free)==2,"free list")
            vacant.add(free); free=self.q(slab+0x110*free+8)
        require(free==slots,"free list end")
        oids=sorted(self.q(o+0xf0) for o in seen.values())
        require(sorted(self.q(a+8) for a in self.index_rows(B,24))==oids,"oid map")
        # owner -> two maps with equal (client id, hash, oid) contents
        ways=[sorted((self.b(a+0x88,20),self.b(r,16),self.q(r+24)) for a in self.index_rows(B+0x38,0xa0)
                     for r in self.index_rows(a+way,32)) for way in (0,0x38)]
        require(ways[0]==ways[1],"client id maps")
        out.extend("client %s %s %d"%(self.name(u),c.hex(),o) for u,c,o in ways[0])
        owners=collections.Counter(self.b(o+0xf8,20) for o in seen.values())
        for a in self.ring_rows(B+0xe8,0x70):
            who=self.b(a,20); require(self.q(a+0x68)==owners.pop(who,0),"owner slot set")
            cap,ptr,head,n=(self.q(a+0x18+8*i) for i in range(4))
            if n: out.append("reduce %s %s"%(self.name(who),",".join(str(self.q(ptr+8*((head+i)%cap))) for i in range(n))))
        require(not owners,"owner without a user record")
        opened={self.b(a+0x48,20):self.q(a+0x28) for a in self.index_rows(S+self.field(0x968),0x60)}
        active,touched=self.address_set(CH+0x110),self.address_set(CH+0x128)
        for a in sorted(self.index_rows(CH+0x60,0x98),key=lambda a:self.b(a+0x80,20)):
            who=self.b(a+0x80,20); pos="-"
            for p in self.ring_rows(a,72):
                require(self.q(p)==self.q(B+0x110),"position asset")
                mode=self.u(p+8,4)
                pos=" ".join(map(str,(self.s(p+0x18),mode,self.u(p+12,4),self.s(p+16) if mode else "-",self.u(p+0x40,4))))
            row=(self.name(who),self.s(a+0x48),who in active,who in touched,opened.pop(who,0),pos)
            if row[1:]!=(self.cash,False,False,0,"-"): out.append("user %s %d %d %d %d %s"%row)
        for a in sorted(self.index_rows(CH+0xa8,0x70),key=lambda a:self.b(a+0x58,20)):
            rows=[self.q(a+8)+72*i for i in range(self.q(a+16))]; require(len(rows)==1,"one asset")
            r=rows[0]; out.append("index %s %d %d %d %d %d %d %d %d"%(self.name(self.b(a+0x58,20)),self.q(a+0x48),self.q(r),self.q(r+8),
                self.q(r+16),self.q(r+24),self.q(r+32),self.s(r+40),self.u(r+48,4)))
        def one(at):
            rows=self.ring_rows(at,16); return self.s(rows[0]+8) if rows else 0
        out.append("house %d %d %d %d %d"%(one(CH+0xf0),one(CH+0x380),self.s(CH+0x4a8),self.q(CH+0x4e8),self.s(self.F+0x178)))
        return out
    def transact(self,op):
        """One line of the vector format. Returns the target's reply and state lines."""
        kind,*f=op.split(); before=len(self.logs)
        if kind=="clock":
            self.clock(int(f[0]),int(f[1])); return []
        user=USERS[f[0]]
        if kind=="cancel":
            code,EV=self.cancel(user,int(f[1])); out,tags=self.events(EV)
            head=["reply cancel %d"%code]; fills=[]
        else:
            side,px,lots,tif,ro=map(int,f[1:6]); cloid=None if f[6]=="-" else bytes.fromhex(f[6])
            R,EV=self.place(user,side,px,lots,tif,ro,cloid,int(f[7]))
            ok=self.q(R)!=LIMIT
            raw=[self.q(R+8)+0x278*i for i in range(self.q(R+16))] if ok else []
            self.R_fill=lambda j: raw[j]
            out,tags=self.events(EV,self.fills(R) if ok else [],raw)
            if self.q(R)==LIMIT:
                code=self.q(R+8); require(code>>63,"error reason")
                extra=["%016x"%self.q(R+k) for k in (16,24)] if code==LIMIT+6 else ["%016x"%self.q(R+16)] if code==LIMIT+1 else []
                head=["reply error "+" ".join([str(code^LIMIT),*extra])]; fills=[]
            else:
                fills=self.fills(R); head=["reply ok %d %d"%(self.q(R+0x38),self.u(R+0x51,1))]
            require(tags.count(6)==len(fills) and tags.count(8)==2*len(fills),"fill events")
        self.tags=tags; require(len(self.logs)==before,"unexpected diagnostic")
        return head+fills+out+self.state()

def require(ok,what):
    if not ok: raise AssertionError(what)
USERS={c:bytes([v])*20 for c,v in zip("ABCDEF",(0x91,0x23,0x57,0x42,0x05,0xe7))}
PROTECTED=0x421a520  # returns whether an address is one of the eight in the table
for name,text in (("P","010461c14e146ac35fe42271bdc1134ee31c703a"),("Q","31ca8395cf837de08b24da3f660e77761dfb974b")):
    USERS[name]=bytes.fromhex(text)
NAMES={v:k for k,v in USERS.items()}
# 0x421a520 skips the fee step for these. The charge word is then stale.
PROTECTED_USERS={USERS["P"],USERS["Q"]}
