"""Exercise the two normalized maps, local lookup, recovery and fraction branch."""
import itertools
import math
import struct
import sys

from machine import HERE, LEFT, Maps, load_image, key


def fixtures(trusted):
    numbered = lambda n: [(key(i + 1), i + 1) for i in range(n)]
    for chain in (1,2,3):
        needed = 2 if chain != 3 else 3
        base = numbered(needed)
        policy = [(key(21),key(41)),(key(22),key(42)),(key(23),key(42))]
        valid = [(key(23),42),(key(21),41),(key(22),42)]
        for mask in range(1 << len(trusted[chain])):
            rows = [r for i,r in enumerate(numbered(len(trusted[chain]))) if mask & (1 << i)]
            yield "first", chain, rows[::-1], valid, policy, 0.5, False
        for n in range(4):
            p = policy[:n]
            for k in range(n+1):
                fraction = k / n if n else 0.0
                for f in (fraction, math.nextafter(fraction, math.inf),
                          math.nextafter(fraction, -math.inf), -0.0, 0.0, 1.0, -1.0,
                          math.nan, math.inf, -math.inf):
                    yield "fraction", chain, base, valid[1:][:k] + valid[:max(0,k-2)], p, f, False
        for use_tree in (True,False):
            for rows in itertools.product((0,41,42,43),repeat=3):
                peer = [(key(21+i),v) for i,v in enumerate(rows)]
                yield "member",chain,base[::-1],peer,policy,0.5,use_tree
            for i in range(20):
                alternate = bytearray(key(22))
                alternate[i] ^= 128
                yield "key",chain,base,[(bytes(alternate),42)],policy,0.02,use_tree
                expected = bytearray(key(42))
                expected[i] ^= 128
                yield "signer",chain,base,[(key(22),42)],[(key(22),bytes(expected))],0.1,use_tree
            for x,y in ((0,1),(1,0),(1,2),(2,1),(1,1)):
                dup = [(key(1),x)] + base[1:] + [(key(1),y)]
                yield "left_dup",chain,dup,valid,policy,0.5,use_tree
                dup = [(key(21),x+40),(key(21),y+40)]
                yield "right_dup",chain,base,dup,policy,0.1,use_tree
            yield "aliases",chain,base,valid[::2],policy,0.5,use_tree
            yield "unlisted",chain,base,[(key(20),42),(key(24),41)],policy,0.01,use_tree
        yield "foreign",chain,base+[(key(8),70),(key(9),0)],valid,policy,0.5,False
    # Force the insertion/long sort boundary and the ring/tree boundary.
    # Each of the two independent sort wrappers sees equal keys in
    # different runs, including an early row whose replacement changes a vote.
    for n in (0,1,2,19,20,21,22,31,32,33,63,64,65,66,96,127,128):
        base = numbered(2)
        p = [(key(i),key(i)) for i in range(7,n+7)]
        rows = [(a,i) for i,(a,_) in enumerate(p,7)]
        for perm in (rows[::-1], rows[::2]+rows[1::2]):
            yield "size",2,base,perm,p,0.5,False
            yield "first_size",2,perm,base,p,0.5,False
            for sig in (0,1):
                first = [(key(1),1-sig)] + perm + [(key(2),2),(key(1),sig)]
                last = [(key(7),7*sig)] + perm + [(key(7),7*(1-sig))]
                yield "both",2,first,last,p,0.99,False
            if n:
                yield "last",2,base,[(key(7),0)]+perm+[(key(7),0)],p,(n-1)/n,False
                yield "restore",2,base,[(key(7),0)]+perm+[(key(7),7)],p,(n-1)/n,False


def address(value):
    # Fixed-width big-endian values with redundant leading zero bytes omitted.
    return value.lstrip(bytes(1)).hex() or '00'


def table(run):
    trusted = {}
    for chain in (1,2,3):
        run.init()
        trusted[chain] = run.build(LEFT,chain)
    lines = ["name\tchain\tpolicy_tree\tfraction_bits\tpolicy\tleft\tright\trecoveries\ttag\thashes\terrors"]
    for name,chain,a,b,policy,f,tree in fixtures(trusted):
        lookup={i:(None if i == 0 else key(i)) for i in range(256)}
        lookup.update(enumerate(trusted[chain],1))
        tag,hashes,na,nb,trace,errors = run.check_map(chain,a,b,policy,f,lookup,tree)
        assert na==len(dict(a)) and nb==len(dict(b))
        left=[sig for _,sig in sorted(dict(a).items())]
        first=len(set(lookup[i] for i in left).intersection(trusted[chain]))
        ok=3*first > 2*len(trusted[chain])
        right=[]
        matched=0
        misses=[]
        if ok:
            allowed=dict(policy)
            for addr,sig in sorted(dict(b).items()):
                if addr not in allowed:
                    continue
                right.append(sig)
                if lookup[sig] == allowed[addr]:
                    matched+=1
                else:
                    misses.append(126 if lookup[sig] is None else 302)
            ok=f==0.0 or not f*len(allowed)>=matched
        assert trace==left+right, (name,chain,trace,left,right)
        assert tag==(0x44 if ok else 0x3d), (name,chain,f,tag)
        assert errors==misses and hashes==1+len(right)
        def cells(seq):
            return ','.join(address(k)+'='+str(v) for k,v in seq)
        bits=struct.pack(">d",f).hex()
        calls=','.join(str(i)+'='+('-' if lookup[i] is None else address(lookup[i])) for i in trace)
        lines.append('\t'.join([name,str(chain),str(int(tree)),bits,cells((a,address(v)) for a,v in policy),
                               cells(a),cells(b),calls,str(tag),str(hashes),','.join(map(str,errors))]))
    return '\n'.join(lines)+'\n'


if __name__ == "__main__":
    run=Maps(load_image())
    data=table(run)
    path=HERE/"cases.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(data)
    assert path.read_bytes() == data.encode()
    print(len(data.splitlines())-1, "map cases", run.machine.steps, "steps",len(run.machine.seen),"instructions")
