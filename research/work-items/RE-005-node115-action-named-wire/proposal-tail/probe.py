"""Read the proposer and quorum calls through to their inner writers."""
import contextlib
import io
from pathlib import Path
import runpy

with contextlib.redirect_stdout(io.StringIO()):
    p = runpy.run_path(str(Path(__file__).resolve().parents[1]/"proposal-record/probe.py"))
r, image, run = p["r"], p["image"], p["run"]
print(r.SHA256)
for a,b in r.fde_rows(image,[p["BODY"],r.sa_ADDRH,p["QUORUM"],p["CATEGORY"],r.sa_WS,r.sa_U64]).values():
    print(hex(a),hex(b),p["hashlib"].sha256(image.code(a,b-a)).hexdigest())


class Tail(p["Proposal"]):
    def transfer(self, target, call, va):
        if call and target in (r.sa_WS,r.sa_U64):
            self.sites.append((va,target,self.load(r.SER_AT+16,8)-3))
            if len(self.sites) == self.fail:
                if target == r.sa_WS:
                    self.regs[0],self.regs[2] = 1,0x1234
                else:
                    self.store(self.regs[7],8,1)
                    self.store(self.regs[7]+8,8,0x1234)
                return None
        return super().transfer(target,call,va)


def attempt(case,fail,room=0,change=None):
    m = Tail(image, change or {})
    m.sites, m.fail = [],fail
    wire,status,calls = run(m,*case,room)
    return wire,status,calls,m.sites


for mode in (0,1):
    for i,q in enumerate([0,127,128,255,256,65535,65536,2**32-1,2**32,2**64-1]):
        case = mode,i%4,32,q
        wire,status,outer,sites = attempt(case,0)
        if i == 0:
            for va,target,n in sites:
                print("call",hex(va-5),hex(target),image.code(va-5,20).hex())
        assert [t for _,t,_ in sites] == [r.sa_WS]*(3+mode*2)+[r.sa_U64]
        print("wire",mode,i%4,q,wire.hex())
        for j,(_,t,n) in enumerate(sites,1):
            result = attempt(case,j)
            assert result == attempt(case,j,2000)
            prefix,err,calls,trace = result
            assert prefix == wire[:n] and trace == sites[:j]
            assert calls == outer[:len(calls)] and len(calls) < len(outer)
            assert err == b''.join(x.to_bytes(8,'little') for x in (2**63,1,0x1234))
            print("stop",j,hex(t),n,err.hex())
for site,mask in [(0x2459c09,3),(0x241d61a,1),(0x241d60a,8)]:
    assert attempt(case,j,change={site:image.code(site,1)[0]^mask}) != result or attempt(case,0,change={site:image.code(site,1)[0]^mask})[0] != wire
    print("detected",hex(site))
