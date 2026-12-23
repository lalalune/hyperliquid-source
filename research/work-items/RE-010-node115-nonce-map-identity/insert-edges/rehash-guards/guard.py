"""Static #115 comparison of the nonce reserve_rehash in-place cleanup."""
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import edges
from edges import r


def symbol(e, addr):
    names = e.table(".strtab")
    [(name, n)] = [(names[i:names.index(0,i)].decode(), n)
                   for i,info,_,_,v,n in struct.iter_unpack("<IBBHQQ", e.table(".symtab"))
                   if v == addr and info & 15 == 2 and n]
    return name, n


def reserve(e,t,f):
    edges.inspect(e,t,f)
    ins = r.entry.analyse(e,t,f)["helpers"][hex(edges.VA)]["compiled_start"]
    [(s,n)] = [(a,n) for i,_,_,_,a,n in r.fields(e,ins,1036) if i == 221]
    v = t.relative(0x64e6290)
    assert v == 0x3ee0ed0 and f[v]["end"]-v == 1953 and n == 1954
    a,b = e.read(s,n),t.read(v,1953)
    print("reserve_rehash",hex(s),r.entry.digest(a),hex(v),r.entry.digest(b))
    return s,a,v,b


def cleanup(e,s,a,v,b,i,j,target,label):
    for data,start,off in [(a,s,i),(b,v,j)]:
        assert data[off-6:off] == bytes.fromhex("488d7c2418e8")
        print("cleanup",hex(start+off-1),data[off-6:off+4].hex(),
              hex(r.entry.dest(data,start,off)))
    assert r.entry.dest(b,v,j) == target
    u = r.entry.dest(a,s,i)
    [(k,d,base)] = [(k,d,base) for off,k,d,_,base,_ in r.fields(e,s,len(a)) if off==i]
    assert k == 4 and base+d+4 == u
    name,n = symbol(e,u)
    print(name,n)
    assert "ScopeGuard" in name and label in name
    return u,n


def location(e,t,x,y):
    path,line,col = r.location(e,x)
    assert (path,line,col) == r.location(t,y)
    print("Location",hex(x),hex(y),path.decode(),line,col)


def inspect(e,t,f):
    s,a,v,b = reserve(e,t,f)
    assert a[440:463] == b[440:463] == bytes.fromhex(
        "48c74424200000000048c74424280800000048895c2418")
    print("guard setup",hex(s+440),hex(v+440),b[440:463].hex())
    w = 0x3ddcee0
    u,n = cleanup(e,s,a,v,b,1936,0x3ee165f-v,w,"rehash_in_place")
    assert n == f[w]["end"]-w == 286
    x,y = e.read(u,n),t.read(w,n)
    print("probe",x.hex(),"target",y.hex())
    sites = {}
    expected = {153:"sub",224:"add",237:"mul",250:"sub",263:"add",276:"add"}
    for off,k,d,name,base,size in r.fields(e,u,n):
        left,right = r.entry.dest(x,u,off),r.entry.dest(y,w,off)
        sites[off] = left,right
        print(off,k,d,hex(left),hex(right))
        if k == 2:
            assert off in expected and base+d+4 == left
            location(e,t,left,right)
        else:
            op = expected.pop(off-6)
            assert k == 9 and d == -4 and "panic_const_"+op+"_overflow" in name
            dest = t.relative(right)
            assert e.relative(left) == base and dest == {"sub":0x1681e40,"add":0x1681da0,"mul":0x1681dc0}[op]
            assert f[dest]["end"]-dest == size
            print(op,hex(base),hex(dest),size)
    assert not expected and len(sites)==12
    mask = {i+j for i in sites for j in range(4)}
    def same(l,h):
        return (all(l[i]==h[i] for i in range(n) if i not in mask)
                and all((r.entry.dest(l,u,i),r.entry.dest(h,w,i)) == pair
                        for i,pair in sites.items()))
    assert same(x,y)
    for i in range(n):
        def flip(data):
            return data[:i]+bytes([data[i]^1])+data[i+1:]
        assert not same(flip(x),y) and not same(x,flip(y))
    print("raw",sum(i==j for i,j in zip(x,y)),n,"unmasked",n-len(mask),"rejected",2*n)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=r.root/"work") as tmp:
        edges.pair(r.build(Path(tmp)/"one"),r.build(Path(tmp)/"two"),inspect)
