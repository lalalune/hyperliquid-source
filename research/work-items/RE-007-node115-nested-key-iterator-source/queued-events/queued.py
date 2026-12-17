"""Trace both dispatch phases, including duplicate pops after map mutation."""
import hashlib
import runpy
import subprocess
import sys
from pathlib import Path

lib = runpy.run_path(str(Path(__file__).resolve().parents[1]/"live-take/live.py"))
Live, d, g, t, takes, remove, prune, sha = (lib[k] for k in
    ("Live","d","g","t","takes","remove","prune","sha"))


from trace import Growth, grow, finish, slot


class Queue(Live):
    fail = None
    request = Growth.request

    def alloc(self,m):
        if finish in m.seen:
            self.request(m,0,m.regs[t.RDI])
        else:
            super().alloc(m)

    def move(self,m):
        if finish in m.seen:
            self.request(m,m.regs[t.RDI],m.regs[t.RSI])
        else:
            super().move(m)

    def builder(self,m,tag):
        out,body,book = [m.regs[r] for r in (t.RDI,t.RSI,t.RDX)]
        data = m.memory.bytes_at(body,88+16*tag)
        if self.spot:
            assert book==self.context+0x90
            market = -1
        else:
            market,rem = divmod(book-self.markets,0x510)
            assert rem==0 and 0<=market<4
        self.calls.append(f"{tag}:{market}:{data.hex()}")
        m.memory.put_bytes(out,bytes((data[-1]+tag+j)%256 for j in range(120)))
        m.regs[t.RAX] = out

    def run(self,index,n,wanted,mode,repeats):
        m,mem = self.prepare(n,n,1)
        self.calls,self.sizes,self.markers = [],[],0
        self.spot = index%2
        self.stride = 712 if self.spot else 696
        self.context = self.arena.allocate(0x1400)
        self.markets = self.arena.allocate(4*0x510)
        self.write_words(self.context+(0x1338 if index>=2 else 0x7c8),(self.markets,4))
        mem.put_bytes(self.context+96,bytes(range(12)))
        vector = self.arena.allocate(24)
        cap = 3*(n+1)
        dest = self.arena.allocate(cap*self.stride)
        self.write_words(vector,(cap,dest,0))
        for p in self.rows(self.base+56,56):
            r, = self.rows(p+24,96)
            mem.write(r+24,8,39999 if mode&1 else wanted)
        items = [(4,1),(1,0)]
        for p in self.rows(self.base+24,56):
            x = mem.read(p,1)
            for r in self.rows(p+24,112):
                k = mem.read(r,8)
                mem.write(r+8,8,wanted if not (mode&2 and (x+k)%2) else wanted+1)
                items.extend([(x,k)]*repeats)
        queue = self.arena.allocate(40*len(items))
        tmp = self.arena.allocate(40)
        self.write_words(self.base,(len(items),queue,0))
        m.real |= set(d.visits+list(g.collectors)+[d.push,d.pop])
        for i,(x,k) in enumerate(items):
            mem.put_bytes(tmp,d.layout.pack(k,(-2,1,3)[i%3],i%2,i,bytes([x])*20))
            m.run(d.push,{t.RDI:self.base,t.RSI:tmp})
        self.requests = []
        m.real |= {grow,finish}
        mem.statics[slot] = grow
        mem.statics[0x64df6a0] = t.MARK_BASE+0x64df6a0
        m.slots[t.MARK_BASE+0x64df6a0] = self.stop
        m.calls[0x44e0810] = self.marker
        for tag,va in enumerate(([0x5181da0,0x5182b60],[0x51821b0,0x5182640])[self.spot]):
            m.calls[va] = lambda m,tag=tag:self.builder(m,tag)
        start = 0x5a164d0+index*0x640
        m.seen.clear()
        m.run(start,{t.RDI:self.base,t.RSI:wanted,t.RDX:self.context,t.RCX:vector})
        assert {start+0x5e1,grow,finish,d.pop,d.push,d.visits[index],takes[self.spot]} <= m.seen
        assert self.markers==(0 if self.spot else len(self.calls))
        assert len(self.calls)==mem.read(vector+16,8)<=cap
        line = f"{index} {n} {wanted} {mode} {repeats}"
        for i,call in enumerate(self.calls):
            p = dest+i*self.stride
            line += f" {call}/{mem.bytes_at(p,136).hex()}/{mem.bytes_at(p+152,40).hex()}"
        line += self.snapshot()
        for i in range(mem.read(self.base+16,8)):
            line += ' '+mem.bytes_at(queue+i*40,40).hex()
        return line


if __name__ == '__main__':
    print(t.SHA256)
    assert g.image.relative()[slot]==grow
    print('relative',hex(slot),hex(grow))
    lines = subprocess.check_output([sys.argv[1]],text=True).splitlines()
    assert len(lines)==288
    for index in range(4):
        start = 0x5a164d0+index*0x640
        for va in (start,d.visits[index],d.pop,d.push):
            a,b = g.image.exact_fde(va)
            print(hex(a),hex(b),sha(g.raw(a,b-a)))
        a,b = g.image.exact_fde(d.visits[index])
        for builder in ([0x5181da0,0x5182b60],[0x51821b0,0x5182640])[index%2]:
            calls = [pc for pc in range(a,b-4) if g.raw(pc,5)==b'\xe8'+(builder-pc-5).to_bytes(4,'little',signed=True)]
            pc, = calls
            print('call',hex(pc),g.raw(pc,5).hex(),hex(builder))
        rig = Queue()
        digest = hashlib.sha256()
        counts = [0,0]
        seen = set()
        growth = set()
        for line in lines:
            args = list(map(int,line.split()[:5]))
            if args[0]!=index:
                continue
            actual = rig.run(*args)
            assert actual==line,(args,next((i for i,(x,y) in enumerate(zip(actual,line)) if x!=y),-1),actual[:180],line[:180])
            digest.update((line+'\n').encode())
            for call in rig.calls:
                counts[int(call[0])] += 1
            growth.add(tuple(rig.requests))
            seen.update(rig.machine.seen)
        assert {remove[index%2],prune[index%2]} <= seen
        print("deferred allocations",sorted(growth))
        print(index,counts,digest.hexdigest())
        args = (index,1,10000,1,3)
        baseline = rig.run(*args)
        print('shadow',baseline)
        va = takes[index%2]+0x28b
        assert g.raw(va,1)==b'\x01'
        try:
            wrong = Queue({va:0}).run(index,3,9999,0,2)
            assert index%2
        except lib['prev']['MarketStop']:
            assert index%2==0
            wrong = 'market-stop'

        assert wrong!=rig.run(index,3,9999,0,2)
        print('rejected',hex(va),'market-stop' if not index%2 else sha(wrong.encode()))
