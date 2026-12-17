"""Nonzero mode from caller record through isolated available margin."""
import pathlib
import struct
import sys

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/"position-store-ring"))
import compare as h
h.here = here
pack = struct.pack_into
limit = 1<<63


def inspect():
    frames = [
        (0x4716be0,0x4716cb6,"713942c901614f370d45e6a4389b568921d907c03a1b3f5a3de0e90cad07d7d7",0x4716c19),
        (0x3beb700,0x3beb972,"fea574e8264076e7e4fd7a71576f5c6444a209a270ff148aec8528713e8fe983",0x3beb913),
        (0x455cb20,0x455cc3c,"43f42d9d8d01cc9fbd132a02d7bfa80edcdf51c41209e3ec4f8a4a68df18b789",0x455cb55),
        (0x448b800,0x448b967,"28e48e2f74911cafdf7b586d07be0f397e428608f6283d6185fa112472f33b1d",0x448b8aa)]
    h.inspect_target(frames+[
        (0x2f06805,0x2f0683b,"d8373804dd8edfde1841c0728aef4af8b1755f61f559e565e6be7af4aa708048",0x2f06805),
        (0x2f06921,0x2f0695b,"1c01bc59b50d9b4a53ed5eee0ab65c6156e68dfee800d7c65e4342882892d4d9",0x2f06921),
        (0x2f065d6,0x2f06693,"6a85146d3ca5a5e3076b951c06c9d63d95190381548cdcc6679dc639bf54dd9c",0x2f06622)])
    lines=h.run("readelf","-wf",h.target).splitlines()
    for a,b,*_ in frames:
        line,=[l for l in lines if f"pc={a:016x}..{b:016x}" in l]
        print(line)
    lines=h.run("readelf","-rW",h.target).splitlines()
    for slot,dest in [(0x64e95d8,"448b800"),(0x64e6dc0,"3c43150"),(0x64e6d20,"3beb980")]:
        line,=[l for l in lines if l.startswith(f"{slot:016x} ")]
        assert line.split()[-2:]==["R_X86_64_RELATIVE",dest]
        print(line)
    raw=h.target.read_bytes()[0x7cf4cc:0x7cf4dc]
    targets=[hex(0x7cf4cc+x) for x in struct.unpack("<4i",raw)]
    print("jump table 0x7cf4cc",raw.hex(),targets)
    assert targets[2]=="0x448b890"


def expected(available):
    # Caller size 1, mark 2M, scale 2, independent saved position.
    candidate=(max(-limit,min(limit-1,available+500000)-2000000)/1000000)/(-0.75)
    bits=struct.unpack("<Q",struct.pack("<d",candidate))[0] if 0<candidate<=1e15 else 0
    return f"2000000 2000011 500000 {bits}"


def case(layout,idx,qty,delta,fault=""):
    data=bytearray(13500)
    asset=10001
    pack("<IIqq",data,0,1,3,11,1)
    pack("<I",data,56,50)
    pack("<4Q",data,64,96,0,0,128)
    pack("<QQ",data,96,0,256)
    data[128:148]=bytes(range(20))
    pack("<QQ",data,256+0x1338,6400,2)
    ctx=7696
    pack("<QQ",data,ctx+8,9200,2)
    pack("<4Q",data,ctx+48,2,9600,0,2)
    pack("<Q",data,ctx+80,1)
    pack("<QQ",data,ctx+104,8704,1)
    pack("<QQ",data,ctx+336,9300,2)
    pack("<Q",data,9300+96+32,2000000)
    for i in range(2):
        slot=9600+72*i
        pack("<I",data,slot,50+i)
        pack("<4Q",data,slot+32,1,9800+40*i,0,1)
        data[9832+40*i]=2+2*i
    data[8832:8852]=data[128:148]
    def saved(addr):
        pack("<IIqq",data,addr,1,0,delta,qty)
        pack("<I",data,addr+56,51)
    if layout=="ring":
        pack("<4Q",data,8704,7,10000,5,6)
        for i in range(6):
            slot=10000+72*((i+5)%7)
            pack("<Q",data,slot,asset+2*(i-idx))
            if i==idx: saved(slot+8)
    else:
        pack("<4Q",data,8704,limit,10000,1,11)
        pack("<H",data,10000+0x322,1)
        pack("<QQ",data,10000+0x328,11000,12000)
        for node in (11000,12000): pack("<H",data,node+0x322,5)
        for i in range(11):
            node,j=(11000,i) if i<5 else (10000,0) if i==5 else (12000,i-6)
            pack("<Q",data,node+0x2c8+j*8,asset+2*(i-idx))
            if i==idx: saved(node+64*j)
    def clamp(x): return min(limit-1,max(-limit,x))
    product=qty*2000000
    equity=clamp(product+delta)
    want=expected(clamp(equity-abs(product)//8)) if product==clamp(product) else "MarkOrProduct"
    if fault.startswith("byte"):
        data[8832+int(fault[4:])]^=128
        want=expected(0)
    elif fault=="empty":
        data[ctx+112]=0
        want=expected(0)
    elif fault=="many":
        data[ctx+112]=2
        want="AccountIndex"
    elif fault=="guard": want="AccountInitialization"
    elif fault=="wrong":
        data[10000]=0
        want="ExpectedIsolated"
    elif fault=="cycle":
        pack("<Q",data,10000+0x328,10000)
        want="ContextSnapshot"
    elif fault=="count":
        data[10000+0x322]=12
        want="ContextSnapshot"
    elif fault=="miss":
        pack("<Q",data,11000+0x2c8,asset-1)
        want=expected(0)
    elif fault=="default":
        data[ctx+112]=0
        data[9000:9032]=data[8704:8736]
    return asset,int(fault=="guard"),data,want


def cases():
    for layout,n in [("ring",6),("tree",11)]:
        for i in range(n):
            for q in [-3,-1,1,2]:
                for delta in [-limit,-250001,0,limit-1]:
                    yield case(layout,i,q,delta)
            yield case(layout,i,limit-1,0)
    for fault in ["empty","many","guard","cycle","count","miss","default",*[f"byte{i}" for i in range(20)]]:
        yield case("tree",0,-1,10,fault)
    yield case("tree",5,-1,0,"wrong")
    for mode in [0,2,256,2**32-1]:
        asset,guard,data,want=case("ring",2,-1,250000)
        pack("<I",data,0,mode)
        yield asset,guard,data,("CrossMode" if not mode else want.replace("2000011","666666"))
    data=bytearray(60)
    yield 0,3,data,"flat"


if __name__=="__main__":
    inspect()
    bad=struct.unpack("<Q",struct.pack("<d",((-limit-1500000)/1000000)/(-0.75)))[0]
    print("initial unclamped oracle case 0", bad, "corrected",expected(-limit))
    assert expected(-limit).split()[-1] != str(bad)
    h.compare(list(cases()))
