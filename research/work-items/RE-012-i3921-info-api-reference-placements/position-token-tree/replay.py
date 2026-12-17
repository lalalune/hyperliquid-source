"""Tag-two trees across the state, token and account indexes."""
import pathlib, runpy, struct
here = pathlib.Path(__file__).resolve().parent
ring = runpy.run_path(str(here.parent/"position-token-ring/replay.py"))
h = ring["h"]
pack = struct.pack_into
L = 1 << 63

def inspect():
    a,b=0x2a88650,0x2a88a1b
    frame=(0x2a88650,0x2a88a1b,"e6614a78f17c3f0e518beeb5f0dca9a6a594a3d350b346d55bf1ea668f839bc2",0x2a888fe)
    h.inspect_target([(*frame[:3],0x2a8880d)])
    line,=[l for l in h.run("readelf","-wf",h.target).splitlines() if f"pc={a:016x}..{b:016x}" in l]
    print(line)
    # Verify the node count and child array displacements.
    raw=h.target.read_bytes()
    for addr,offset,expected in [(0x2a887a9,3,362),(0x2a8880d,4,368)]:
        at=addr-4096+offset
        assert struct.unpack_from("<I",raw,at)[0]==expected
        print(hex(addr),"displacement",expected)

def cases():
    # Two complete subtrees, each with 11 separators and 12 full leaves.
    keys=[L-286+2*j for j in range(287)]
    keys[0],keys[-1]=2,2*L-2
    amounts={k:70000+31*j for j,k in enumerate(keys)}
    def tree(d,header):
        d.extend(bytes(41000-len(d)))
        pack("<4Q",d,header,L,27000,2,len(keys))
        def node(addr,items,children=()):
            pack("<H",d,addr+362,len(items))
            for j,key in enumerate(items):
                pack("<Q",d,addr+8+8*j,key)
                pack("<3Q",d,addr+96+24*j,amounts[key]*100+112,13,L)
            for j,child in enumerate(children):
                pack("<Q",d,addr+368+8*j,child)
        node(27000,[keys[143]],[27500,28000])
        for side in range(2):
            part=keys[144*side:144*side+143]
            leaves=[28500+480*(side*12+j) for j in range(12)]
            node(27500+500*side,part[11::12],leaves)
            for j,leaf in enumerate(leaves):
                node(leaf,part[12*j:12*j+11])

    for token in keys+[k-1 for k in keys]+[2*L-1]:
        a,g,d,w=ring["fixture"](token,amounts.get(token,0))
        tree(d,19000)
        yield a,g,d,w
    for off,val,token,expect in [
        (19008,0,2,0),(19016,64,2,None),(19008,40999,2,None),
        (27368,0,2,None),(27376,0,2,70000),(27368,0,L,amounts[L]),
        (27362,12,2,None),(27500+362,12,2,None),(28500+362,12,2,None),
        (19016,0,2,0),(19024,0,2,70000),(28596,12,2,0),
        (28596,2*L-1,2,(2*L-14)//100)]:
        a,g,d,w=ring["fixture"](token,expect or 0)
        tree(d,19000)
        pack("<H" if off in [27362,27862,28862] else "<Q",d,off,val)
        yield a,g,d,w if expect is not None else "ContextSnapshot"

    oracle=ring["prev"]["accounts"]["oracle"]()
    for i,(a,g,d,_) in enumerate(ring["prev"]["cases"]()):
        if d[19164]!=2: continue
        token=keys[(i//16*53)%287]
        limit=70100+i
        w=ring["fixture"](token,min(limit,amounts[token]))[-1]
        pack("<Q",d,ring["ctx"]+88,token)
        pack("<q",d,ring["ctx"]+0x488,limit)
        d[14560]=3 # fallback fails if the state index misses
        tree(d,25112)
        key=d[128:148]
        d[25200:25220]=key
        seed=bytes([i//16+90])*16
        value=oracle(seed+key)
        pack("<4Q",d,1272,25000,2,26000,31)
        d[1320:1336]=seed
        slot=value%32
        lanes=bytearray([255]*32)
        lanes[slot]=value>>57
        pack("<Q",d,26000-8*(slot+1),1)
        d[26000:26048]=lanes+lanes[:16]
        yield a,g,d,w

if __name__=="__main__":
    inspect()
    h.compare(list(cases()))
