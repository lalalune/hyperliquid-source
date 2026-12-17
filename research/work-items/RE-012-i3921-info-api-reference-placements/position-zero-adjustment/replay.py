"""Static #115 zero-token caller differential."""
import pathlib, re, runpy, struct
here=pathlib.Path(__file__).resolve().parent
ring=runpy.run_path(str(here.parent/"position-token-ring/replay.py"))
h=ring["h"]
h.here=here
pack=struct.pack_into
L=1<<63
raw=h.target.read_bytes()
def keys():
    asm=h.run("objdump","-d","--start-address=0x421a520","--stop-address=0x421a67b",h.target)
    refs=[int(x,16) for x in re.findall('# ([0-9a-f]+)',asm)]
    assert len(refs)==16
    for a,b in zip(refs[::2],refs[1::2]):
        assert raw[a+4:a+16]==bytes(12)
        yield raw[b:b+16]+raw[a:a+4]

def inspect():
    frames=[
        (0x2a88650,0x2a88a1b,"e6614a78f17c3f0e518beeb5f0dca9a6a594a3d350b346d55bf1ea668f839bc2",0x2a88725),
        (0x447c3b0,0x447c612,"047ecd587b1ed2a55bc0dd8cbf3c88b649d98658280ef97ddef7afb054359eb4",0x447c489),
        (0x421a520,0x421a67b,"1cca9f56ea42750dc34140f648d5042af50cb1dcce518f3c484e693504851a3a",0x421a549),
        (0x47171f0,0x47172bd,"74362d24d0c71d92b39acc2099d473e7dbf14a11abeca567a14f4a07852d5cce",0x4717293),
        (0x3ee6af0,0x3ee6c1c,"c99cea62b46f23ac2d6c741266fc89d2c021003693adda435ce446c0367b4c1e",0x3ee6b84),
        (0x4716be0,0x4716cb6,"713942c901614f370d45e6a4389b568921d907c03a1b3f5a3de0e90cad07d7d7",0x4716c19),
        (0x3beb980,0x3bebd62,"dc0fa79ea0f26ce952051901ca3051f87e43242681eaaaf550c585d2c6eaf7ad",0x3beba23),
    ]
    h.inspect_target(frames)
    lines=h.run("readelf","-wf",h.target).splitlines()
    for a,b,*_ in frames:
        print(next(l for l in lines if f"pc={a:016x}..{b:016x}" in l))
    lines=h.run("readelf","-rW",h.target).splitlines()
    for slot,dest in [(0x64e7178,"447c3b0"),(0x64e6d20,"3beb980"),(0x64e5ae8,"421a520")]:
        line,=[l for l in lines if l.startswith(f"{slot:016x} ")]
        assert line.split()[-2:]==["R_X86_64_RELATIVE",dest]
        print(line)
    for a in [0x4590b8,0x459010,0x459360,0x458e50]:
        print(hex(a),raw[a:a+8].hex(),struct.unpack_from("<d",raw,a)[0])
    for k in keys(): print("exemption",k.hex())

def fixture(balance,amount,expected,key=bytes(range(20)),limit=None):
    a,g,d,w=ring["fixture"](0,expected)
    d[128:148]=d[8832:8852]=d[20128:20148]=d[21088:21108]=key
    pack("<QQ",d,16104,20000,1)
    pack("<q",d,20072,balance)
    pack("<QQ",d,16176,21000,1)
    pack("<q",d,21072,amount)
    if limit is not None:
        pack("<Q",d,17296+0x378,0)
        pack("<q",d,17296+0x488,limit)
    return a,g,d,w

def cases():
    factor=struct.unpack_from("<d",raw,0x4590b8)[0]
    for x in [100,0,1,99,101,199,987654,2**53-1,2**53+1,L-1,L*100//101-3000]:
        deduction=min(L-1,int(float(x)*factor))
        for b in [-L,-1,0,min(L-1,deduction+123456),L-1]:
            for limit in [None,0,12345]:
                yield fixture(b,x,min(max(b-deduction,0),limit if limit!=None else L-1),limit=limit)
    for key in keys():
        yield fixture(121212,-1,121212,key)
        for i in range(20):
            mutated=bytearray(key)
            mutated[i]^=128
            yield fixture(121212,10000,111112,mutated)
    for off,v,want in [(16112,0,76543),(20128,0,76543),(16184,0,88888),(21088,0,88888),
                       (16104,0,"ContextSnapshot"),(16176,0,"ContextSnapshot"),
                       (21072,L,"TokenLimit"),(20024,1,"GroupModeTwo")]:
        a,g,d,w=fixture(88888,10000,want if isinstance(want,int) else 0)
        pack("<Q",d,9072,86643)
        pack("<Q",d,off,v)
        yield a,g,d,w if isinstance(want,int) else want
    oracle=ring["prev"]["accounts"]["oracle"]()
    for i in range(32):
        for fault in ("hit","bad","absent"):
            a,g,d,w=fixture(111111,10000,111111 if fault=="absent" else 101011)
            for base,row,ctrl,size in [(16096,20000,23000,152),(16168,21000,24000,112)]:
                seed=bytes([i+size])*16
                value=oracle(seed+d[128:148])
                pack("<4Q",d,base+8,row,2,ctrl,31)
                d[base+56:base+72]=seed
                d[row+size:row+2*size]=d[row:row+size]
                d[row+size-24]^=1
                lanes=bytearray([254]*32)
                for j,index in [(0,0),(18,1)]:
                    slot=(value+j)%32
                    lanes[slot]=value>>57
                    pack("<Q",d,ctrl-8*(slot+1),index)
                if size==112:
                    if fault=="bad": pack("<Q",d,ctrl-8*(slot+1),2)
                    if fault=="absent": lanes[value%32]=255
                d[ctrl:ctrl+48]=lanes+lanes[:16]
            yield a,g,d,"AccountIndex" if fault=="bad" else w

if __name__=="__main__":
    inspect()
    h.compare(list(cases()))
