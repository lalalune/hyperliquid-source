"""Compare the actual take paths with Rust on independently populated rings."""
import hashlib
import runpy
import subprocess
import sys
from pathlib import Path

prev = runpy.run_path(str(Path(__file__).resolve().parents[1]/"filtered-events/events.py"))
Join, entries, d, g, t, takes, sha = (prev[k] for k in
    ("Join", "entries", "d", "g", "t", "takes", "sha"))
remove = [0x4ddfa30, 0x4dde450]
prune = [0x4dddf70, 0x4ddfdc0]
helpers = [d.inner, d.outer, 0x580c850, 0x580c610]


class Live(Join):
    def prepare(self, n, head, filtered):
        self.setup(filtered, filtered)
        m = self.machine
        mem = m.memory
        m.real |= set(entries) | set(remove+prune+helpers+takes)
        groups = []
        for x in range(1,4):
            rows = t.InnerCollection("ring", range(1,n+1), capacity=n+1, head=head)
            groups.append((bytes([x])*20,rows))
        live = t.OuterCollection("ring", groups, capacity=4, head=3)
        self.write_words(self.base+24, g.Collection.outer_header(self, live, 1))
        for p in self.rows(self.base+24,56):
            x = mem.read(p,1)
            self.held[mem.read(p+32,8)] = (n+1)*112
            for r in self.rows(p+24,112):
                k = mem.read(r,8)
                mem.put_bytes(r+8, bytes(range(x+k,x+k+104)))
                mem.write(r+42,1,k%2)
        return m,mem

    def inner_header(self, collection, phase):
        return g.Collection.inner_header(self, collection, phase)

    def snapshot(self, full=True):
        mem = self.machine.memory
        out = ''
        held = {}
        for offset,stride in [(56,96),(24,112)]:
            out += ' /'
            for p in self.rows(self.base+offset,56):
                held[mem.read(p+32,8)] = mem.read(p+24,8)*stride
                out += f" {mem.read(p,1)}"
                for r in self.rows(p+24,stride):
                    out += f":{mem.read(r,8)}"
                    if full:
                        out += '.'+mem.bytes_at(r+8,stride-8).hex()
        assert self.held == held
        return out

    def case(self, va, n, head, filtered, x, k):
        m,mem = self.prepare(n,head,filtered)
        out = self.arena.allocate(120)
        mem.put_bytes(self.addr,bytes([x])*20)
        m.run(va,{t.RDI:out,t.RSI:self.base,t.RDX:self.addr,t.RCX:k})
        if mem.read(out,8):
            assert mem.read(out,8)==1 and mem.read(out+16,2)==0xd4
            result = 'd4'
        else:
            tag = mem.read(out+8,8)
            assert tag in (0,1)
            result = str(tag)+'.'+mem.bytes_at(out+16,88+16*tag).hex()
        return f"{n} {head} {filtered} {x} {k} {result}"+self.snapshot()


if __name__ == "__main__":
    print(t.SHA256)
    for va in takes+remove+prune+helpers:
        start,end = g.image.exact_fde(va)
        body = g.raw(start,end-start)
        print(hex(start),hex(end),sha(body),body.hex() if va in remove+prune else '-')
    lines = subprocess.check_output([sys.argv[1]],text=True).splitlines()
    for i,va in enumerate(takes):
        rig = Live()
        digest = hashlib.sha256()
        seen = set()
        counts = [0]*3
        for line in lines:
            args = list(map(int,line.split()[:5]))
            actual = rig.case(va,*args)
            assert actual==line,(args,actual[:300],line[:300])
            digest.update((actual+'\n').encode())
            counts['01d'.index(actual.split()[5][0])] += 1
            seen.update(rig.machine.seen)
        assert set(helpers+[remove[i],prune[i],entries[i]]) <= seen
        print(hex(va),len(lines),counts,digest.hexdigest())
        for off,old,new,args in [(0x1bf,0xd4,0xd5,(0,0,0,2,1)),
                                 (0x28b,1,0,(1,1,0,2,1))]:
            assert g.raw(va+off,1)==bytes([old]),hex(va+off)
            try:
                wrong = Live({va+off:new}).case(va,*args)
            except AssertionError:
                wrong = 'invalid'
            baseline = rig.case(va,*args)
            assert wrong != baseline
            print('control',hex(va+off),old,new,sha(baseline.encode()),sha(wrong.encode()))
