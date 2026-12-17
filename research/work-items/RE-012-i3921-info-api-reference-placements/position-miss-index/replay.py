"""Two independent indexed lookups on a #115 position cache miss."""
import pathlib, runpy, struct
here = pathlib.Path(__file__).resolve().parent
flags = runpy.run_path(str(here.parent/"position-miss-flags/replay.py"))
accounts = runpy.run_path(str(here.parent/"position-accounts/replay.py"))
h = flags["h"]
h.here = here
pack = struct.pack_into

def inspect():
    frames=[
        (0x2a8a600,0x2a8a76f,"f2ab791b3e5c498cce2134ceb4beedacb13543b8798183b27866ea1c41d8ac27",0x2a8a6cd),
        (0x26fe6d0,0x26fe80c,"37355f3f2f6df4d1bf03135a19669a4bc5e6e81192a64f89525f4b1a225611ba",0x26fe768),
        (0x2b6e540,0x2b6e6ab,"9a965fdd0e713d4e961e730dff4c6ef165a65b2ae29d6be2615db6516c11f15f",0x2b6e614),
        (0x2b41610,0x2b417e7,"2de0e4e06f65af3f729cc6b2a4d12d7dcbbcb25902272a15c5f238c5096ed8b0",0x2b41633),
        (0x4717440,0x47175ab,"3f621caba6f50fd5cacd184a1748efb0c12582e595915a58cc28bf793a074ec3",0x47174b4),
        (0x45927a0,0x4592977,"46001f65ce48b616e874560625e13f23d66afeb8acc11f10e0b26be987353ea3",0x45927c3)]
    h.inspect_target(frames)
    lines=h.run("readelf","-wf",h.target).splitlines()
    raw=h.target.read_bytes()
    for a,b,*_ in frames:
        line,=[l for l in lines if f"pc={a:016x}..{b:016x}" in l]
        print(line)
    for a,b,n,offsets in [(0x2b6e540,0x4717440,363,[117,118,119]),(0x2b41610,0x45927a0,471,[35])]:
        x,y=[raw[i-4096:i+n-4096] for i in (a,b)]
        diffs=[(i,u,v) for i,(u,v) in enumerate(zip(x,y)) if u!=v]
        print(hex(a),hex(b),n,"target vs target differences",diffs)
        assert [d[0] for d in diffs]==offsets

def cases():
    oracle=accounts["oracle"]()
    for i in range(64):
        key=bytes.fromhex(h.sha(bytes([i])))[:20]
        for fault in ["first","second","third","fourth","empty","tag","wrong","index","late","full","badmask","guard","null","short","two","aggregate"]:
            a,g,d,w=flags["cache"]["snapshot"](1,0)
            d.extend(bytes(25000-len(d)))
            d[128:148]=key
            d[14560]=2
            # Different seed and row order for each map. Cross account target at index zero.
            for state in (False,True):
                if state:
                    base,rows,ctrl,stride,k=256+0x14d8,19000,21000,96,72
                    match=1
                    d[rows+stride+68]={"two":2,"aggregate":4}.get(fault,1)
                else:
                    base,rows,ctrl,stride,k=16000+1296+96,22000,24500,152,128
                    match=0
                    d[rows:rows+152]=d[8704:8856]
                seed=bytes.fromhex(h.sha(bytes([i,state])))[:16]
                value=oracle(seed+key)
                tag=value>>57
                pack("<4Q",d,base+8,rows,2,ctrl,63)
                d[base+56:base+72]=seed
                for j in range(2):
                    pos=rows+j*stride+k
                    d[pos:pos+20]=key
                    if j!=match: d[pos+i%20]^=1
                controls=bytearray([254]*64)
                def put(delta,code,index):
                    slot=(value+delta)%64
                    controls[slot]=code
                    pack("<Q",d,ctrl-8*(slot+1),index)
                start={"first":0,"second":16,"fourth":32}.get(fault,48) if state else 16
                hit=start+2+i%13
                put(start,tag,1-match)
                put(start+1,255,0)
                put(hit,tag,match)
                if state:
                    if fault=="empty": put(15,255,0)
                    if fault=="wrong": d[rows+stride+k+i%20]^=1
                    if fault=="tag": put(hit,tag^1,1)
                    if fault=="index": put(start,tag,2)
                    if fault=="late": put(start+15,tag,2)
                    if fault=="full": controls[:]=bytes([254])*64
                    if fault=="badmask": pack("<Q",d,base+32,60)
                    if fault=="null": pack("<Q",d,base+8,0)
                    if fault=="short": pack("<Q",d,base+8,len(d)-100)
                    if fault=="guard": d[14564]=3
                d[ctrl:ctrl+80]=controls+controls[:16]
            yield a,g,d,{"empty":"GroupModeTwo","wrong":"GroupModeTwo","tag":"GroupModeTwo",
                         "two":"GroupModeTwo","aggregate":"GroupAggregate","index":"AccountIndex",
                         "full":"AccountIndex","badmask":"AccountIndex","guard":"UserInitialization",
                         "null":"ContextSnapshot","short":"ContextSnapshot"}.get(fault,w)

if __name__=="__main__":
    inspect()
    h.compare(list(cases()))
