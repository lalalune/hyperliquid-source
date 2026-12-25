"""Static nonce reserve: in-place movement and all outgoing panic edges."""
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from guard import edges, location, r, reserve

# Conditional branches out of the common loop, paired by cold block VA.
EXITS = {
    0x2f89c: 0x3ee161d, 0x2f7d2: 0x3ee155e, 0x2f7c0: 0x3ee154c,
    0x2f7f4: 0x3ee1580, 0x2f7ae: 0x3ee153a, 0x2f7a5: 0x3ee1531,
    0x2f80c: 0x3ee1598, 0x2f815: 0x3ee15a1, 0x2f8b7: 0x3ee1635,
    0x2f8a8: 0x3ee1626,
}
PANIC = {"panic_const_add_overflow": 0x1681da0, "panic_const_mul_overflow": 0x1681dc0,
         "panic_bounds_check": 0x1680cbf, "panic_const_sub_overflow": 0x1681e40}


def decode(start, data):
    cs = edges.cs
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    code = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in code.values()) == len(data)
    return code


def show(x, y):
    print(hex(x.address), x.bytes.hex(), hex(y.address), y.bytes.hex(),
          (y.mnemonic+" "+y.op_str).rstrip())


def cold(e, t, f, left, right, fields, p, q):
    for _ in range(6):
        x, y = left[p], right[q]
        show(x, y)
        assert x.mnemonic == y.mnemonic
        if x.mnemonic == "jmp":
            p, q = int(x.op_str, 16), int(y.op_str, 16)
            continue
        if x.mnemonic in ("lea", "call"):
            assert x.bytes[:-4] == y.bytes[:-4]
            k, d, name, base, size = fields[p+x.size-4]
            u, v = (r.entry.dest(z.bytes,z.address,z.size-4) for z in (x,y))
            print("field", k, d, hex(base), hex(u), hex(v))
            if x.mnemonic == "call":
                [label] = [key for key in PANIC if key in name]
                dest = t.relative(v)
                assert k == 9 and d == -4 and e.relative(u) == base
                assert dest == PANIC[label] and dest in f
                print(label, hex(dest), size, f[dest]["end"]-dest)
                return
            assert k == 2 and base+d+4 == u
            location(e,t,u,v)
        else:
            assert x.mnemonic == "mov" and x.bytes == y.bytes
        p += x.size
        q += y.size
    raise AssertionError("no panic call")


def inspect(e,t,f):
    s,a,v,b = reserve(e,t,f)
    assert s == 0x2f160
    left,right = decode(s,a),decode(v,b)
    fields = {s+i:rest for i,*rest in r.fields(e,s,len(a))}
    lo,hi = 463,0x3ee12be-v
    assert not any(s+lo <= x < s+hi for x in fields)
    sites = {}
    for p,x in left.items():
        i = p-s
        if lo <= i < hi:
            y = right[v+i]
            show(x,y)
            assert x.size == y.size and x.mnemonic == y.mnemonic
            if x.mnemonic.startswith("j"):
                u,w = int(x.op_str,16),int(y.op_str,16)
                assert u in left and w in right
                if u in EXITS:
                    assert w == EXITS[u] and x.size in (5,6)
                    sites[i+x.size-4] = (u,w)
                else:
                    assert lo <= u-s < hi and u-s == w-v
    assert {u for u,w in sites.values()} == set(EXITS)
    assert s+hi in left and v+hi in right
    for u,w in EXITS.items():
        cold(e,t,f,left,right,fields,u,w)
    mask = {i+j for i in sites for j in range(4)}
    def match(x,y):
        return (all(i in mask or x[i]==y[i] for i in range(lo,hi))
                and all((r.entry.dest(x,s,i),r.entry.dest(y,v,i)) == pair
                        for i,pair in sites.items()))
    assert match(a,b)
    for i in range(lo,hi):
        def flip(x):
            return x[:i]+bytes([x[i]^1])+x[i+1:]
        assert not match(flip(a),b) and not match(a,flip(b))
    print("exit rel32 offsets",list(sites))
    print("length raw outside-fields rejected",hi-lo,sum(x==y for x,y in zip(a[lo:hi],b[lo:hi])),
          hi-lo-len(mask),2*(hi-lo))
    for n in (4,8,16,32,64,128,256):
        for start in range(n):
            for i in range(n):
                mirror = ((i-16)&(n-1))+16
                assert mirror == (max(n,16)+i if i<16 else i)
                dist = (i-start)%n
                for j in range(n):
                    same = (((i-start)^(j-start))&(n-1)) < 16
                    assert same == (dist//16 == ((j-start)%n)//16)
        print("B group triples", n, n**3)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=r.root/"work") as tmp:
        edges.pair(*(r.build(Path(tmp)/n) for n in ("one","two")),inspect)
