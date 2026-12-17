"""State user selection and group miss through cross prices, static #115."""
import pathlib, runpy, struct
here = pathlib.Path(__file__).resolve().parent
cache = runpy.run_path(str(here.parent/'position-group-cache/replay.py'))
h = cache['h']
h.here = here
pack = struct.pack_into

def inspect():
    h.inspect_target([
        (0x2c7ffd3,0x2c80041,"a6543531c0e7ba7e5efb7493ec55408461f3745a2c911e62c430b56c43b0c69f",0x2c80023),
        (0x24226c0,0x24227d7,"bf98d575499166c3f2f1abe262923f354c53d78e370eabc5521a8dda9a3fa3c4",0x2422723),
        (0x24bfa00,0x24bfb0f,"43fc2064d77bd75623bccddb035578c113920915b4f9df3c1e266fc3aef98041",0x24bfae8),
        (0x2a8a600,0x2a8a76f,"f2ab791b3e5c498cce2134ceb4beedacb13543b8798183b27866ea1c41d8ac27",0x2a8a63c),
        (0x2c65980,0x2c659e2,"348c090e8957bc724ec8459c40375e6fa16bbb9ddd4012588054af8d67ca1913",0x2c659cb),
        (0x2c65c58,0x2c65c83,"dc827a7caf1f61ec6e4cd26faa2b08be862d3eb4d29b9c86c391f89904d6e1a4",0x2c65c65),
        (0x2c65ceb,0x2c65d23,"ce05dd907e4cb399dcc86ce8cb8036248171b72182e82ac568938c7a1236ee0e",0x2c65d16)])
    frames=h.run("readelf","-wf",h.target).splitlines()
    for a,b in [(0x2a8a600,0x2a8a76f),(0x2c65980,0x2c66554),(0x24bfa00,0x24bfb0f),(0x24226c0,0x24227d7)]:
        line,=[l for l in frames if f"pc={a:016x}..{b:016x}" in l]
        print(line)
    line,=[l for l in h.run("readelf","-rW",h.target).splitlines() if l.startswith("00000000064e71a8 ")]
    assert line.split()[-2:] == ["R_X86_64_RELATIVE","64fd9b0"]
    print(line.strip()+h.run("objdump","-s","-j",".data","--start-address=0x64fd9b0","--stop-address=0x64fd9f8",h.target).rstrip())

def expected(tag,flags,w):
    # Four low-bit combinations, in little-endian order, as branched at 2c659cb/2c65c58.
    agg,mode="GroupAggregate","GroupModeTwo"
    routes={0:[w]*4,1:[w]*4,2:[mode,mode,w,w],4:[agg,w,agg,w]}
    return routes.get(tag,[agg,agg,w,w])[flags]

def cases():
    for tag in [0,1,2,3,4,5,255]:
        for flags in range(4):
            for diff in range(-2,20):
                a,g,d,w=cache["snapshot"](1,0)
                pack("<2Q",d,256+0x14e0,15000,int(diff!=-2))
                d[15072:15092]=d[128:148]
                if diff>=0: d[15072+diff]^=128
                d[15068],d[14560]=(tag,2^tag) if diff==-1 else (2^tag,tag)
                d[256+0x7b8:256+0x7ba]=bytes([254+(flags&1),254+(flags>>1)])
                if diff%2:
                    pack("<4Q",d,14000,4,14100,3,2)
                    pack("<Qq",d,14148,0,777)
                    pack("<Qq",d,14100,2,-777)
                yield a,g,d,expected(tag,flags,w)
    for off,val,stop in [(14564,3,"UserInitialization"),(256+0x14e0,0,"ContextSnapshot"),
                         (256+0x14e0,999999,"ContextSnapshot"),(256+0x1340,1,"GroupIndex")]:
        a,g,d,w=cache["snapshot"](1,0)
        pack("<2Q",d,256+0x14e0,15000,1)
        d[15072:15092]=d[128:148]
        pack("<Q",d,off,val)
        yield a,g,d,stop
    a,g,d,w=cache["snapshot"](1,-123)
    pack("<4Q",d,14000,2,14100,1,1)
    pack("<Qq",d,14116,1,-123)
    d[14564]=3
    yield a,g,d,w

if __name__=="__main__":
    inspect()
    h.compare(list(cases()))
