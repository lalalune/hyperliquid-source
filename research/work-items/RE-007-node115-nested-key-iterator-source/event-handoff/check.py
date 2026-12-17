"""Compare event fields and the precise dispatch stop frontier."""
from pathlib import Path
import hashlib
import runpy
import subprocess
import sys

prev = runpy.run_path(str(Path(__file__).resolve().parents[1]/"queued-events/queued.py"))
Queue, d, g, t, sha = (prev[k] for k in ("Queue","d","g","t","sha"))
MarketStop = prev["lib"]["prev"]["MarketStop"]


class Completed(Exception):
    pass


class Boundary(Queue):
    def builder(self,m,tag):
        if not self.spot and m.regs[t.RDX] == self.markets+4*0x510:
            raise IndexError("past table")
        super().builder(m,tag)

    def setup_vector(self, m):
        pass

    def prepare(self, *args):
        m, mem = super().prepare(*args)
        run = m.run

        def intercept(entry, regs):
            if entry == d.push:
                return run(entry, regs)
            self.events = regs[t.RCX]
            self.setup_vector(m)
            run(entry, regs)
            raise Completed

        m.run = intercept
        return m, mem

    def project(self, result):
        mem = self.machine.memory
        length = mem.read(self.events+16,8)
        dest = mem.read(self.events+8,8)
        line = ""
        for i, call in enumerate(self.calls):
            line += " "+call
            if i+self.prefix < length:
                p = dest+(i+self.prefix)*self.stride
                line += f"/{mem.bytes_at(p,136).hex()}/{mem.bytes_at(p+152,40).hex()}"
        assert length-self.prefix == len(self.calls)-int(result.startswith("null"))
        # At early stops the collector/deferred allocations are still held.
        if result != "ok":
            children = {mem.read(p+32,8) for off in (24,56) for p in self.rows(self.base+off,56)}
            self.held = {k:v for k,v in self.held.items() if k in children}
        line += " "+result+self.snapshot()
        queue = mem.read(self.base+8,8)
        for i in range(mem.read(self.base+16,8)):
            line += " "+mem.bytes_at(queue+40*i,40).hex()
        return line

    prefix = 0

    def case(self,index,wanted,skip,n):
        try:
            self.run(index,3,wanted,skip,n)
        except Completed:
            return self.project("ok")
        except MarketStop:
            assert not self.spot
            # RDX is replaced by the diagnostic pointer. Recover the quotient
            # at the compare from the saved register observation.
            return self.project("market"+str(self.market))

    def __init__(self, patches=None):
        super().__init__(patches)
        m = self.machine
        step = m.step

        def watch(row):
            if row.va in (0x5a17f4b,0x5a1830b):
                self.market = m.regs[t.RDX]
            return step(row)
        m.step = watch


if __name__ == "__main__":
    print(t.SHA256)
    lines = subprocess.check_output([sys.argv[1]],text=True).splitlines()
    assert len(lines)==144
    for i,va in enumerate(d.visits):
        start,end = g.image.exact_fde(va)
        print(hex(start),hex(end),sha(g.raw(start,end-start)))
        h = hashlib.sha256()
        stops = calls = 0
        for line in lines:
            args = list(map(int,line.split()[:4]))
            if args[0]!=i:
                continue
            rig = Boundary()
            got = rig.case(*args)
            assert " ".join(map(str,args))+got==line,(args,got[:160],line[:180])
            h.update((line+"\n").encode())
            calls += len(rig.calls)
            stops += " market" in got
        print(i,calls,stops,h.hexdigest())
        if not i%2:
            pc = va+0x183
            print(hex(pc-25),g.raw(pc-25,38).hex())
            assert g.raw(pc,2)==b"\x0f\x83"
            args = (i,40000,1,3)
            print("boundary",*args,Boundary().case(*args))
            try:
                Boundary({pc+1:0x87}).case(*args)
            except IndexError:
                print("rejected market == count reached builder",hex(pc+1))
            else:
                raise AssertionError("accepted mutation")
