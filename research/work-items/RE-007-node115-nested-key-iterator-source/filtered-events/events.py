"""Follow the two filtered take returns through the actual finish callers."""
import runpy
import sys
import hashlib
import subprocess
from pathlib import Path

lib = runpy.run_path(str(Path(__file__).resolve().parents[1]/"filtered-take/check.py"))
Take, entries, d, g, t = (lib[k] for k in ("Take", "entries", "d", "g", "t"))
takes = [0x5a10250, 0x5a10560]
sha = lambda data: hashlib.sha256(data).hexdigest()


class MarketStop(Exception):
    pass


class Join(Take):
    def stop(self, m):
        assert m.regs[t.RDI] == 0x7d3212 and m.regs[t.RSI] == 43
        assert m.memory.read(m.regs[t.RDX],2) == 0x156
        raise MarketStop

    def copy(self, m):
        if m.regs[t.RDX] == 288:
            super().copy(m)
        else:
            assert m.regs[t.RDX] in (144, self.stride)
            self.move_bytes(m)

    def move(self, m):
        old = self.ptr
        super().move(m)
        assert self.held.pop(old)*2 == self.sizes[-1]
        self.held[self.ptr] = self.sizes[-1]

    def status(self, m):
        out, body, book = (m.regs[r] for r in (t.RDI, t.RSI, t.RDX))
        data = m.memory.bytes_at(body, 88)
        assert int.from_bytes(data[16:24], "little") == self.wanted
        x, key = data[:2]
        market = (book-self.markets)//0x510
        if self.spot:
            assert book == self.context+0x90
            market = -1
        else:
            assert book == self.markets+0x510*market and 0 <= market < 4
        self.calls.append(f"{market}:{data.hex()}")
        m.memory.put_bytes(out, bytes((x*7+key+j)%256 for j in range(120)))
        m.regs[t.RAX] = out

    def marker(self, m):
        assert m.memory.read(m.regs[t.RDI], 2) == 0x156
        self.markers += 1

    def run(self, index, n, head, wanted, mode):
        self.setup(n, head)
        m = self.machine
        mem = m.memory
        self.write_words(self.base, (0,8,0,t.TREE_MARKER,0,0,0))
        self.wanted = wanted
        self.spot = index%2
        self.stride = 712 if self.spot else 696
        self.calls, self.sizes, self.markers = [], [], 0
        self.context = self.arena.allocate(0x1400)
        self.markets = self.arena.allocate(4*0x510)
        self.write_words(self.context+(0x1338 if index >= 2 else 0x7c8), (self.markets,4))
        mem.put_bytes(self.context+96, bytes(range(12)))
        vector = self.arena.allocate(24)
        dest = self.arena.allocate((3*n+1)*self.stride)
        self.write_words(vector, (3*n+1,dest,1))
        mem.put_bytes(dest, b'Z'*self.stride)
        for p in self.rows(self.base+56,56):
            x = mem.read(p,1)
            for r in self.rows(p+24,96):
                k = mem.read(r,8)
                mem.put_bytes(r+8, bytes([x,k]))
                mem.write(r+24,8,wanted if (x+k)%3 >= mode else wanted^1)
        m.real |= set(d.visits+list(entries)+takes+list(g.collectors)+[d.pop])
        m.calls[0x44e0810] = self.marker
        m.calls[0x51821b0 if self.spot else 0x5181da0] = self.status
        start = 0x5a164d0+index*0x640
        slot = 0x64df6a0
        mem.statics[slot] = t.MARK_BASE+slot
        m.slots[t.MARK_BASE+slot] = self.stop
        try:
            m.run(start, {t.RDI:self.base,t.RSI:wanted,t.RDX:self.context,t.RCX:vector})
        except MarketStop:
            assert not self.spot and wanted >= 40000 and mode == 0
            assert not self.calls and mem.read(vector+16,8) == 1
            groups = self.rows(self.base+56,56)
            remaining = [(mem.read(p,1),[mem.read(r,8) for r in self.rows(p+24,96)])
                         for p in groups]
            keys = list(range(1,n+1))
            assert remaining == ([(1,keys[1:])] if n>1 else [])+[(2,keys),(3,keys)]
            return "market-stop "+str(remaining)
        assert start+0x5e1 in m.seen and d.pop in m.seen
        if self.calls:
            assert {d.visits[index],takes[self.spot],entries[self.spot]} <= m.seen
        assert self.markers == (0 if self.spot else len(self.calls))
        assert mem.read(vector+16,8) == len(self.calls)+1
        assert mem.bytes_at(dest,self.stride) == b'Z'*self.stride
        line = f"{index} {n} {head} {wanted} {mode}"
        for i, call in enumerate(self.calls,1):
            p = dest+i*self.stride
            line += f" {call}/{mem.bytes_at(p,136).hex()}/{mem.bytes_at(p+152,40).hex()}"
        groups = self.rows(self.base+56,56)
        assert len(groups)==len(self.held)
        for p in groups:
            line += f" |{mem.read(p,1)}"
            for r in self.rows(p+24,96):
                line += f":{mem.read(r,8)}"
        return line

if __name__ == "__main__":
    print(t.SHA256)
    for va in [0x5a164d0+i*0x640 for i in range(4)]+d.visits+takes:
        start,end = g.image.exact_fde(va)
        data = g.raw(start,end-start)
        print(hex(start),hex(end),sha(data),data.hex() if va in takes+d.visits else "-")
    lines = subprocess.check_output([sys.argv[1]],text=True).splitlines()
    assert len(lines)==512
    for index in range(4):
        rig = Join()
        digest = hashlib.sha256()
        events = cases = 0
        for line in lines:
            args = list(map(int,line.split()[:5]))
            if args[0]!=index:
                continue
            actual = rig.run(*args)
            assert actual==line,(args,actual[:560],line[:560])
            events += len(rig.calls)
            cases += 1
            digest.update((actual+"\n").encode())
        print(index,cases,events,digest.hexdigest())
        assert (cases,events)==(128,816)
        sample = (index,2,2,10000,0)
        baseline = rig.run(*sample)
        print("sample",baseline.split()[5])
        marker = bytes.fromhex("48c78424")+ (0x200 if index%2 else 0x210).to_bytes(4,"little")+bytes.fromhex("04000000")
        start,end = g.image.exact_fde(d.visits[index])
        body = g.raw(start,end-start)
        assert body.count(marker)==1
        tag = start+body.index(marker)+8
        bad = Join({tag:5}).run(*sample)
        assert bad != baseline
        print("rejected event tag",hex(tag),sha(bad.encode()))
        if index%2==0:
            for wanted in (40000,t.U64):
                for n in (1,5):
                    result = rig.run(index,n,n,wanted,0)
                    assert result.startswith("market-stop")
                    print(index,wanted,result)
