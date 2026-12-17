"""Read-only tag-two position projections for Linux #115."""
import pathlib, runpy, struct
here = pathlib.Path(__file__).resolve().parent
prev = runpy.run_path(str(here.parent/"position-miss-index/replay.py"))
h = prev["h"]
h.here = here
pack = struct.pack_into
L = 1 << 63
ctx = 17296

def inspect():
    frames = [
        (0x2a88a20,0x2a88aea,"905c244ea9fe33f3851399326686469b26efa532995e6ad54330197c85d3109e",0x2a88aa1),
        (0x2a88650,0x2a88a1b,"e6614a78f17c3f0e518beeb5f0dca9a6a594a3d350b346d55bf1ea668f839bc2",0x2a888fe),
        (0x4716cc0,0x4716d8d,"6018d62a21a0da654a217c07fa8bd3aeec97b318884973a9b3dbc5e80e8cae3e",0x4716d50),
        (0x3ee69c0,0x3ee6aec,"dcac672855f5932d46570da45e12f18a53a84c3cbd06ee07915637a61ae5b6d7",0x3ee6a4e),
        (0x45584b0,0x45585d1,"1efd73cd0cb516ac291a6d28230f91c441e5953af233dd06c3d4f176560b91fa",0x455851f),
    ]
    h.inspect_target(frames+[(0x2c65ceb,0x2c65d23,"ce05dd907e4cb399dcc86ce8cb8036248171b72182e82ac568938c7a1236ee0e",0x2c65d16)])
    lines=h.run("readelf","-wf",h.target).splitlines()
    for a,b,*_ in frames:
        line,=[l for l in lines if f"pc={a:016x}..{b:016x}" in l]
        print(line)
    print(h.run("objdump","-s","-j",".data","--start-address=0x64fd958","--stop-address=0x64fd9ac",h.target).rstrip())

def fixture(token,extra,group=1):
    a,g,d,w=prev["flags"]["cache"]["snapshot"](group,extra)
    d.extend(bytes(25000-len(d)))
    d[14560]=2
    pack("<Q",d,16000+1296*group+88,token)
    pack("<Q",d,16000+1296*group+0x378,L)
    pack("<QQ",d,256+0x3f8,19000,1)
    d[19088:19108]=d[128:148]
    return a,g,d,w

def cases():
    keys=[1,4,5,L-1,L,L+1,2*L-1]
    for head in range(7):
        for n in range(1,8):
            for token in keys+[2,6,L+2]:
                amount=123456+keys.index(token) if token in keys[:n] else 0
                a,g,d,w=fixture(token,amount)
                pack("<4Q",d,19000,7,20000,head,n)
                for j,k in enumerate(keys[:n]):
                    pack("<4Q",d,20000+32*((head+j)%7),k,(123456+j)*100+116,17,L)
                yield a,g,d,w
    for x,y in [(0,1),(99,0),(100,0),(101,0),(2*L-1,0),(2*L-1,L),(L,L-200)]:
        for cap,b,c in [(L,-1,1),(0,0,-1),(1,101,1),(2,L-1,-1),(0,1,-L),(0,1,2),(0,-1,0)]:
            amount=max(0,x-y)//100
            a,g,d,w=fixture(3,amount if cap==L else min(amount,max(0,b-c)))
            pack("<Q",d,ctx+0x378,cap)
            pack("<q",d,ctx+0x488,b)
            pack("<q",d,ctx+0x4a8,c)
            pack("<4Q",d,19000,1,20000,0,1)
            pack("<3Q",d,20000,3,x,y)
            yield a,g,d,"TokenLimit" if b<0 and cap!=L else w
    for i in range(20):
        a,g,d,w=fixture(5,77)
        d[19088+i]^=1
        pack("<4Q",d,14800,1,20000,0,1)
        pack("<3Q",d,20000,5,7700,0)
        yield a,g,d,w
    for off,v,e in [(14880,3,"UserInitialization"),(19024,1,"ContextSnapshot"),(1272,0,"ContextSnapshot"),(1280,0,None)]:
        a,g,d,w=fixture(1,0)
        pack("<Q",d,off,v)
        yield a,g,d,e or w
    yield fixture(3,0,0)
    a,g,d,w=fixture(0,0)
    pack("<Q",d,16088,1)
    yield a,g,d,w
    oracle=prev["accounts"]["oracle"]()
    for i in range(32):
        for fault in ["hit","empty","index"]:
            a,g,d,w=fixture(9,0 if fault=="empty" else 555555)
            seed=bytes([i])*16
            value=oracle(seed+d[128:148])
            pack("<4Q",d,1272,19000,2,22000,31)
            d[1320:1336]=seed
            d[19088]^=1
            d[19200:19220]=d[128:148]
            pack("<4Q",d,19112,1,20000,0,1)
            pack("<3Q",d,20000,9,55555500,0)
            lanes=bytearray([254]*32)
            for j,idx in [(0,0),(19,1)]:
                slot=(value+j)%32
                lanes[slot]=value>>57
                pack("<Q",d,22000-8*(slot+1),2 if fault=="index" else idx)
            if fault=="empty": lanes[(value+1)%32]=255
            d[22000:22048]=lanes+lanes[:16]
            yield a,g,d,"AccountIndex" if fault=="index" else w

if __name__=="__main__":
    inspect()
    h.compare(list(cases()))
