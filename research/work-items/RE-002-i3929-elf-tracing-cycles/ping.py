"""Test a second futures lock on the send and receive sides of h2 ping."""
from contextlib import redirect_stdout
import io
from pathlib import Path
import sys
import tomllib

if not __debug__:
    raise RuntimeError("assertions required")
here = Path(__file__).resolve().parent
assert len(sys.argv) == 5
probe = Path(sys.argv.pop())
with redirect_stdout(io.StringIO()) as baseline:
    import check as c
assert baseline.getvalue() == (here/"offline.log").read_text()
print("node",c.u.SHA256)


def packages(folder):
    with (folder/"Cargo.lock").open("rb") as lock:
        data = tomllib.load(lock)["package"]
        return {name:[p for p in data if p["name"] == name] for name in {p["name"] for p in data}}


harness = c.base/"RE-002-i3929-h2-tracing-log-census/harness"
assert (probe/"Cargo.lock").read_bytes() == (c.base/"RE-002-node115-tokio-h2-atomic-waker/Cargo.lock").read_bytes()
for name in ("Cargo.toml","src/main.rs","src/lib.rs"):
    assert (harness/name).read_bytes() == (probe/name).read_bytes()
old,new = packages(harness),packages(probe)
assert old.keys() == new.keys()
changes = sorted(k for k in old if new[k] != old[k])
assert changes == ["futures-channel","futures-core"]
for k in changes:
    before, = old[k]
    after, = new[k]
    assert (before["version"],after["version"]) == ("0.3.34","0.3.31")
    print(k,before["checksum"],after["checksum"])

e = c.u.Image((probe/"base").read_bytes())
e.tag = "waker"
e.dyn = c.relas(e,".rela.dyn")
e.absolute = c.relas(e,".rela.data.rel.ro") | c.relas(e,".rela.data")
e.syms = list(e._symtab(".symtab",".strtab"))
e.text = c.relas(e,".rela.text")
e.starts = sorted(e.fdes)
e.records = {a:c.cycle(e,a) for a,name in sorted(e.names.items()) if "__CALLSITE4META" in name}
e.refs = c.references(e)
c.probes[e.tag] = e
control = c.probes["http"]
for x in (control,e):
    print(x.tag,c.sha(x.data))
assert c.Counter(key for key,_ in e.records.values()) == c.Counter(key for key,_ in control.records.values())
for m,opts in c.matches.items():
    opts.extend((e.tag,a) for a,(key,_) in e.records.items() if key == c.target[m][0])
t = c.t
added = {}
for f,group in sorted(c.paths.items()):
    if f in c.paired_rows:
        continue
    for tag,s,sites,result in c.paired(f,group):
        assert tag == e.tag
        added[f] = sites
        print("additional",hex(f),hex(s),result)
        for m,a in sites.items():
            ip,uses = group[m]
            slot = c.dest(e,s+ip)
            assert c.compare(e,c.binding(e,slot),0x5d000d0)
            print("site",hex(m),hex(a),hex(slot),ip,sorted(uses))
assert set(added) == {0x17a5b10} and len(added[0x17a5b10]) == 3


def follow(x,s,f,i,slot):
    # An indirect call via the final four-byte displacement at +i.
    assert x.body(s+i-2,2) == t.body(f+i-2,2) == b"\xff\x15"
    k,idx,addend = x.text[s+i]
    assert (k,addend) == (9,-4) and c.dest(t,f+i) == slot
    g = c.dest(x,s+i)
    h,j = c.binding(x,g),c.binding(t,slot)
    assert h == x.syms[idx][2]
    print("edge",x.tag,hex(s),hex(f),i,hex(g),hex(slot),hex(h),hex(j),x.names[h])
    return h,j


def differences(x,s,f,lo):
    n = t.fdes[f]["end"]-f
    assert x.fdes[s]["end"]-s == n
    fields = [(i,x.text[s+i][0]) for i in range(n) if s+i in x.text]
    skip = {i+j for i,k in fields for j in range(4)}
    a,b = x.body(s,n),t.body(f,n)
    diffs = [j for j in range(n) if a[j]!=b[j] and j not in skip]
    print("comparison",x.tag,hex(s),hex(f),n,c.sha(a),c.sha(b),sum(i==j for i,j in zip(a,b)),
          fields,diffs,a[lo:lo+6].hex(),b[lo:lo+6].hex())
    if x is control:
        assert diffs == list(range(lo,lo+6)) and not c.compare(x,s,f)
    else:
        assert not diffs and c.compare(x,s,f)
    return fields


for x in (control,e):
    f = 0x2e67120
    (s,sites,result), = [(s,sites,result) for tag,s,sites,result in c.paired(f,c.paths[f]) if tag==x.tag]
    print("caller",x.tag,hex(s),hex(f),result)
    h,j = follow(x,s,f,25,0x64e2540)
    assert j == 0x17a61a0
    assert differences(x,h,j,84) == [(117,9),(284,9)]
    for i,slot in ((117,0x64e0758),(284,0x64e05b8)):
        a,b = follow(x,h,j,i,slot)
        result = c.compare(x,a,b)
        assert result
        print("helper",result)
    recv, = [a for a,name in x.names.items() if a in x.fdes and "PingPong9recv_ping" in name]
    differences(x,recv,0x17a5b10,276)
