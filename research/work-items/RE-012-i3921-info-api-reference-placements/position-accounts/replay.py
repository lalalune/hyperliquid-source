"""Static account probe, through isolated position price bits."""
import pathlib
import runpy
import struct

here = pathlib.Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/"position-isolated/replay.py"))
h = base["h"]
h.here = here
pack = struct.pack_into

def inspect():
    frames = [
        (0x4716be0,0x4716cb6,"713942c901614f370d45e6a4389b568921d907c03a1b3f5a3de0e90cad07d7d7",0x4716c52),
        (0x3ee6740,0x3ee687c,"9fb55735a6acbcde9cff493b5bb1781d63ea497da9db06815ae4ecc60ad43c2c",0x3ee67cb),
        (0x4717440,0x47175ab,"3f621caba6f50fd5cacd184a1748efb0c12582e595915a58cc28bf793a074ec3",0x4717510),
        (0x45927a0,0x4592977,"46001f65ce48b616e874560625e13f23d66afeb8acc11f10e0b26be987353ea3",0x45928fa)]
    h.inspect_target(frames+[
        (0x2f065d6,0x2f06693,"6a85146d3ca5a5e3076b951c06c9d63d95190381548cdcc6679dc639bf54dd9c",0x2f065fd)])
    lines=h.run("readelf","-wf",h.target).splitlines()
    for a,b,*_ in frames:
        line,=[l for l in lines if f"pc={a:016x}..{b:016x}" in l]
        print(line)

def oracle():
    # Reuse just the reviewed static instruction reduction before the fees test.
    path=pathlib.Path("research/work-items/RE-004-node115-vlm-accounting/table-hash/replay.py")
    assert h.sha(path.read_bytes())=="69aceebe0f44bddcf39772e092f73b9b478b535d01622055b09040c95c950f04"
    scope={"print":lambda *args:None}
    exec(compile(path.read_text().split("\ncmd = ")[0],str(path),"exec"),scope)
    return scope["expected"]

def cases():
    address_hash=oracle()
    for i in range(64):
        seed=bytes.fromhex(h.sha(str(i).encode()))[:16]
        key=bytes.fromhex(h.sha(seed))[:20]
        value=address_hash(seed+key)
        tag=value>>57
        for fault in ("first","second","third","fourth","empty","index","after","guard","wrong","key","full","short"):
            asset,_,data,want=base["case"]("tree" if i%2 else "ring",i%6,-1,i*100)
            data.extend(bytes(3000))
            data[128:148]=key
            data[14000:14032]=data[8704:8736]
            data[14128:14148]=key
            data[13976:13996]=key
            data[13976+i%20]^=1
            pack("<4Q",data,7696+104,13848,2,16000,63)
            data[7696+152:7696+168]=seed
            ctrl=bytearray([254])*64
            def put(delta,code,index=0):
                slot=(value+delta)%64
                ctrl[slot]=code
                pack("<Q",data,16000-8*(slot+1),index)
            # Closed-form group offsets, independent of the Rust probe loop.
            distance={"first":0,"second":16,"fourth":32}.get(fault,48)
            put(distance,tag)
            put(distance+1,255)
            put(distance+2+i%13,tag,1)
            if fault=="empty":
                put(15,255)
                want=base["expected"](0)
            if fault=="wrong":
                put(distance+2+i%13,tag^1,1)
                want=base["expected"](0)
            if fault=="key":
                data[14128+i%20]^=1
                want=base["expected"](0)
            if fault=="index":
                put(distance,tag,2)
                want="AccountIndex"
            if fault=="after": put(distance+15,tag,2)
            if fault=="full":
                ctrl[:]=bytes([254])*64
                want="AccountIndex"
            if fault=="guard": want="AccountInitialization"
            data[16000:16080]=ctrl+ctrl[:16]
            if fault=="short":
                del data[16008:]
                want="ContextSnapshot"
            yield asset,int(fault=="guard"),data,want

if __name__=="__main__":
    inspect()
    h.compare(list(cases()))
