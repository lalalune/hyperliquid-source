import sys, hashlib, subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'deferred-growth'))
from trace import d
g,t=d.g,d.t
entries=(0x5a11b80,0x5a11970)
deps=(0x4dca730,0x4dc6530,0x4ddbc50,0x4ddcd70,0x4da8440,0x4da8570,
      d.outer,0x57f4350,0x580d190,0x580c610)

class Take(d.Drain):
    def __init__(self, patches=None):
        super().__init__(patches)
        m=self.machine
        m.real |= set(deps)
        for slot, hook in [(0x64dfb50,self.compare),(0x64df568,self.move_bytes),
                           (0x64df4a0,self.release)]:
            m.memory.statics[slot]=t.MARK_BASE+slot
            m.slots[t.MARK_BASE+slot]=hook

    def move_bytes(self,m):
        dst,src,n=[m.regs[r] for r in (t.RDI,t.RSI,t.RDX)]
        m.memory.put_bytes(dst,m.memory.bytes_at(src,n))
        m.regs[t.RAX]=dst

    def rows(self,h,stride):
        mem=self.machine.memory
        cap,ptr,head,n=[mem.read(h+i,8) for i in (0,8,16,24)]
        assert n<=cap and head<cap
        return [ptr+stride*((head+i)%cap) for i in range(n)]

    def setup(self,n,head):
        m=self.machine
        mem=m.memory
        mem.reset(0x10000)
        m.seen.clear()
        self.arena=t.NestedArena(mem)
        self.base=self.arena.allocate(88)
        self.addr=self.arena.allocate(20)
        self.result=self.arena.allocate(88)
        self.held={}
        groups=[(bytes([x])*20,t.InnerCollection("ring",range(1,n+1),capacity=n+1,head=head))
                for x in (1,2,3)]
        h=t.OuterCollection("ring",groups,capacity=4,head=3)
        self.write_words(self.base+56,self.outer_header(h,0))
        for p in self.rows(self.base+56,56):
            self.held[mem.read(p+32,8)]=(n+1)*96
            for i,r in enumerate(self.rows(p+24,96)):
                x=mem.read(p,1)
                mem.put_bytes(r+8,bytes((x+i+j)%256 for j in range(88)))
                mem.write(r+16,1,(x+i)%2)

    def run_one(self,entry,n,head,x,key):
        self.setup(n,head)
        m=self.machine
        mem=m.memory
        mem.put_bytes(self.addr,bytes([x])*20)
        m.run(entry,{t.RDI:self.result,t.RSI:self.base,t.RDX:self.addr,t.RCX:key})
        result='-' if mem.read(self.result+8,1)==2 else mem.bytes_at(self.result,88).hex()
        line=f"{n} {head} {x} {key} {result}"
        groups=self.rows(self.base+56,56)
        assert len(groups)==len(self.held)
        for p in groups:
            assert mem.read(p+32,8) in self.held
            a=mem.read(p,1)
            assert mem.bytes_at(p,20)==bytes([a])*20
            line+=f" |{a}"
            for r in self.rows(p+24,96):
                line+=f" {mem.read(r,8)}:{mem.bytes_at(r+8,88).hex()}"
        return line

if __name__=='__main__':
    print(t.SHA256)
    sha=lambda b:hashlib.sha256(b).hexdigest()
    for va in entries+deps:
        start,end=g.image.exact_fde(va)
        data=g.raw(start,end-start)
        print(hex(start),hex(end),sha(data),data.hex() if va in entries else "-")
    lines=subprocess.check_output([sys.argv[1]],text=True).splitlines()
    for entry in entries:
        rig=Take()
        seen=set()
        for line in lines:
            args=list(map(int,line.split()[:4]))
            actual=rig.run_one(entry,*args)
            assert actual==line,(args,actual[:220],line[:220])
            seen.update(rig.machine.seen)
        print(hex(entry),len(lines),sha(('\n'.join(lines)+'\n').encode()),sorted(hex(a) for a in deps if a in seen))
        assert len(lines)==860
        for offset,args,old,new in [(0x7f,(1,1,0,1),2,1),(0x103,(1,1,1,1),0,1)]:
            va=entry+offset
            assert g.raw(va,1)==bytes([old])
            wrong=Take({va:new}).run_one(entry,*args)
            assert wrong!=rig.run_one(entry,*args)
            print("rejected",hex(va),old,new,sha(wrong.encode()))
