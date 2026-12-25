"""Check the exact layout of the synthetic files independently of RocksDB."""
from collections import Counter
import ctypes
import ctypes.util
from dataclasses import dataclass
from struct import pack, unpack_from
from trace44 import HERE, require, digest

DICT = b"rocksdb.compression_dict"
PROP = b"rocksdb.properties"
SEQ = b"rocksdb.external_sst_file.global_seqno"
MASK = 0xffffffff
NAMES = {4:b"LZ4", 5:b"LZ4HC", 7:b"ZSTD", 64:b"ZSTDNotFinal"}
HASHES = {
    "fixtures.txt": "471bc01885057f30ccdb5e87fbd355c9ed3488dba69ddcc5d54d8d6a1fe46503",
    "negative.txt": "8a2ef816ad07388482a34e27f3cfe9748b5194cc129294b83bdf3719f93a64fd",
    "special.txt": "301b885348aa6f242bdd9f74120b542b00d177b55073ab158b109f70e907c0a3",
    "encoded.txt": "e26a3c89afe234f0e3660e7b108dc3f211a038b7d3abe34255d68b4402d48762",
    "logs/observations.log": "4e4f32e9addb6162ab2a90a4b085077d6c15f4357433abcf0ef284f7b8a497e1",
}

name = ctypes.util.find_library("xxhash")
require(name, "install-free replay needs the xxHash shared library")
xx = ctypes.CDLL(name)
for fn,ret,args in [(xx.XXH32,ctypes.c_uint32,[ctypes.c_uint32]),
                    (xx.XXH64,ctypes.c_uint64,[ctypes.c_uint64]),
                    (xx.XXH3_64bits,ctypes.c_uint64,[])]:
    fn.restype = ret
    fn.argtypes = [ctypes.c_void_p,ctypes.c_size_t,*args]


def checksum(kind, body, tag):
    tagged = body + bytes([tag])
    if kind == 0:
        return 0
    if kind == 1:
        crc = MASK
        for v in tagged:
            crc ^= v
            for _ in range(8): crc = (crc>>1) ^ (0x82f63b78 if crc&1 else 0)
        crc ^= MASK
        return (((crc>>15)|(crc<<17))+0xa282ead8)&MASK
    if kind == 2: return xx.XXH32(tagged,len(tagged),0)
    if kind == 3: return xx.XXH64(tagged,len(tagged),0)&MASK
    require(kind==4,"checksum selector")
    return (xx.XXH3_64bits(body,len(body)) ^ (tag*0x6b9083d9)) & MASK


def vi(b, p):
    n = 0
    for k in range(10):
        require(p<len(b), "truncated handle")
        n |= (b[p]&127) << (7*k)
        p += 1
        if b[p-1]<128: return n,p
    raise ValueError("unterminated handle")


def handle(b,p=0,exact=True):
    offset,p = vi(b,p)
    n,p = vi(b,p)
    if exact: require(p==len(b),"unexpected trailing handle bytes in writer output")
    return (offset,n),p


def entries(b, base):
    count = unpack_from("<I",b,len(b)-4)[0]
    end = len(b)-4*(count+1)
    require(count and end>0,"restart count")
    offsets = unpack_from(f"<{count}I",b,end)
    p,previous = 0,b""
    keys,starts = {},{}
    while p<end:
        start = p
        shared,p = vi(b,p)
        n,p = vi(b,p)
        length,p = vi(b,p)
        starts[start] = shared
        require(shared<=len(previous) and p+n+length<=end,"entry size")
        key = previous[:shared]+b[p:p+n]
        require(key>previous,"ordered keys")
        p += n
        keys[key] = (b[p:p+length],base+p)
        p += length
        previous = key
    require(p==end and offsets[0]==0 and list(offsets)==sorted(set(offsets)) and
            all(starts[i]==0 for i in offsets),"restart offsets")
    return keys


def logical(v):
    s = bytes(36+(13*i+5*v)%79 for i in range(180+17*v))
    def vi2(n): return bytes([128 | (n&127),n>>7])
    return (b"\0\x0c"+vi2(len(s))+b"acct"+pack("<Q",1)+s+
            b"\x04\x0a"+vi2(len(s)-3)+b"-z"+pack("<Q",1)+s[3:]+pack("<II",0,1))


@dataclass
class Row:
    name: str
    v: int
    tag: int
    data: tuple
    sst: bytes
    plain: bytes
    history: bytes


def rows(filename):
    for line in (HERE/filename).read_text().splitlines():
        mode,v,t,off,n,h,p,d = line.split()
        r = Row(mode,int(v),int(t),(int(off),int(n)),bytes.fromhex(h),
                bytes.fromhex(p),b"" if d=="-" else bytes.fromhex(d))
        require(r.plain==logical(r.v) and r.history in (b"",r.plain[:128]),"logical bytes")
        require(b"synthetic-sst-host-000115" in r.sst and len(r.sst)<4096,"synthetic table")
        yield r


def parts(sst,h):
    off,n = h
    require(0<=off<=off+n and off+n+5<=len(sst),"extent")
    return sst[off:off+n],sst[off+n],unpack_from("<I",sst,off+n+1)[0]


def table(r):
    data = r.sst
    if r.v==0:
        require(data[-8:]==pack("<Q",0xdb4775248b80fb57),"legacy magic")
        tail,kind,handles = 48,1,data[-48:-8]
    else:
        require(data[-12:]==pack("<IQ",r.v,0x88e241b785f4cff7),"current magic")
        tail,kind,handles = 53,data[-53],data[-52:-12]
    require(kind==(0 if r.name=="no-checksum" else max(1,min(r.v,4))),"checksum choice")
    m,p = handle(handles,0,False)
    index,p = handle(handles,p,False)
    require(not any(handles[p:]) and m[0]+m[1]+5==len(data)-tail,"footer handles")

    def read(h,tag=0):
        b,t,stored = parts(data,h)
        require(t==tag and checksum(kind,b,t)==stored,"tag or checksum")
        return b

    meta = entries(read(m),m[0])
    require(meta.keys()==({DICT,PROP} if r.history else {PROP}),"directory keys")
    h = {name:handle(value)[0] for name,(value,_) in meta.items()}
    props = entries(read(h[PROP]),h[PROP][0])
    require(props[b"rocksdb.compression"][0]==NAMES[r.tag],"compression name")
    require(props[b"rocksdb.creating.host.identity"][0]==b"synthetic-sst-host-000115","host")
    require(props[SEQ][0]==bytes(8),"external sequence")
    require(props[b"rocksdb.num.data.blocks"][0]==b"\x01" and
            props[b"rocksdb.num.entries"][0]==b"\x02","entry counts")
    expected = f"max_dict_bytes={len(r.history)};".encode()
    require(expected in props[b"rocksdb.compression_options"][0],"dictionary sampling property")
    require(vi(props[b"rocksdb.data.size"][0],0)[0]==r.data[1]+5,"data property")
    require(props[b"rocksdb.index.key.is.user.key"][0]==bytes([r.v>=3]) and
            props[b"rocksdb.index.value.is.delta.encoded"][0]==bytes([r.v>=4]),"index flags")

    # The only data entry in this index is a restart, hence an absolute
    # handle even when the index permits subsequent delta-encoded values.
    idx = read(index)
    require(idx[-8:]==pack("<II",0,1),"one index restart")
    shared,p = vi(idx,0)
    length,p = vi(idx,p)
    if r.v<4:
        value_size,p = vi(idx,p)
        require(p+length+value_size==len(idx)-8,"index length")
    require(not shared and idx[p:p+length]==b"acct-z"+(pack("<Q",1)if r.v<3 else b""),"separator")
    first,_ = handle(idx[p+length:-8])
    require(first==r.data,"data handle from index")
    block = read(first,r.tag)
    if r.tag<7 and r.v<2:
        require(block[:8]==pack("<Q",len(r.plain)),"LZ4 legacy size")
    else:
        n,p = vi(block,0)
        require(n==len(r.plain),"varint capacity")
        if r.tag>=7:
            require(block[p:p+4]==bytes.fromhex("28b52ffd") and block[p+4]&3==0,"zero-ID frame")
    blocks = {"data":first, "index":index}
    if r.history:
        require(read(h[DICT])==r.history,"raw dictionary")
        blocks["dict"] = h[DICT]
    blocks.update({"props":h[PROP], "meta":m})
    end = 0
    for off,n in blocks.values():
        require(off==end,"unexpected gap or overlap")
        end += n+5
    require(end+tail==len(data),"whole file coverage")
    return dict(checksum=kind, blocks=blocks, seq=props[SEQ][1],
                meta_value=meta[DICT][1] if r.history else None, bytes=len(data))


def check_cases():
    for k,v in HASHES.items():
        require(digest((HERE/k).read_bytes())==v,k)
    good = {}
    for r in rows("fixtures.txt"):
        require(r.name=="sst","fixture prefix")
        good[r.v,r.tag,len(r.history)] = r,table(r)
    require(good.keys()=={(v,t,n) for v in range(6) for t in NAMES for n in [0,128]},"positive grid")
    return good


def control(r, original, info):
    # Predict same-length edits from the intact file and discovered extents.
    # Only the named integrity-valid controls get a new trailer checkword.
    m = info["meta_value"]
    blocks = info["blocks"]
    kind = info["checksum"]
    data = bytearray(original.sst)
    mode = r.name
    changed = mode.split("-")[0]
    off,n = blocks[changed]
    pos = off+n
    outcome = "2 - 2 2"
    checksummed = False
    if mode.endswith("-checksum"):
        data[pos+1] ^= 1
        if mode=="data-checksum": outcome = "2 - 0 0"
    elif mode=="dict-byte":
        data[off+31] ^= 1
    elif mode=="dict-type":
        data[pos] ^= 1
    else:
        checksummed = True
        if mode=="dict-range":
            data[m+1:m+3] = b"\x80\x10"
            require(handle(data[m:m+3])[0]==(off,2048) and off+2048>len(data),"invalid extent")
            outcome = f"0 0:{off}:2048 2 2"
            off,n = blocks["meta"]
        elif mode=="meta-handle":
            data[m:m+3] = b"\x80"*3
            try: handle(data[m:m+3])
            except ValueError as err: require(str(err)=="truncated handle","wrong failure")
            else: raise ValueError("invalid handle accepted")
            outcome = "0 2:0:0 2 2"
        elif mode=="meta-neighbor":
            require(data[m-len(DICT):m]==DICT,"index key")
            data[m-1] = ord("u")
            require(DICT not in entries(data[off:off+n],off),"neighbor lookup")
            outcome = "0 0:0:0 0 0"
        elif mode=="meta-null":
            data[m:m+3] = bytes(3)
            require(handle(data[m:m+3],0,False)==((0,0),2),"absent with suffix")
            outcome = "0 0:0:0 0 0"
        elif mode=="dict-tagged":
            data[pos] = r.tag
            outcome = "0 - - -"
        elif mode=="dict-replaced":
            data[off:off+n] = b"!"*n
            outcome = "0 - - -"
        else: raise ValueError("unknown mutation")
        pos = off+n
        data[pos+1:pos+5] = pack("<I",checksum(kind,bytes(data[off:pos]),data[pos]))
    require(bytes(data)==r.sst and r.data==original.data,"complete mutation "+mode)
    b,t,c = parts(r.sst,(off,n))
    require((checksum(kind,b,t)==c)==checksummed,"trailer disposition "+mode)
    return f"mutation {r.v} {r.tag} {mode} {outcome}"


def verify_files():
    good = check_cases()
    expected,stats = Counter(),Counter()
    for (v,t,n),(r,info) in good.items():
        b = info["blocks"]
        outcome = "error different" if n else "equal equal"
        h = b["dict"][0] if n else 0
        expected[f"file {v} {t} {n} {len(r.sst)} {r.data[1]} {h} {b['props'][0]} {b['meta'][0]} {outcome}"] += 1
        for cache in (0,1):
            state = "1:1:0 1:1:1 1:1:2" if cache and n else "0:0:0 0:0:0 0:0:0"
            expected[f"read {v} {t} {n} {cache} {state}"] += 1
        if n: expected[f"pin {v} {t} 1:1:0 7"] += 1
    for r in rows("negative.txt"):
        require(len(r.history)==128,"negative source")
        result = control(r,*good[r.v,r.tag,128])
        expected[result] += 1
        stats[result.split(" ",4)[4].split(" ",2)[-1]] += 1
    require(stats=={"2 2":32,"0 0":12,"- -":8},"negative controls")
    special = {}
    for r in rows("special.txt"):
        require(r.tag==7 and r.history==r.plain[:128],"special history")
        if r.name=="global-seqno":
            src,info = good[r.v,7,128]
            pos = info["seq"]
            require(r.sst==src.sst[:pos]+pack("<Q",42)+src.sst[pos+8:] and r.data==src.data,
                    "sequence-only change")
            body,t,stored = parts(r.sst,info["blocks"]["props"])
            require(checksum(info["checksum"],body,t)!=stored,"raw sequence check should fail")
            expected[f"sequence {r.v} 7 {pos} 42 2 0 0"] += 1
            special[r.name+str(r.v)] = pos
        elif r.name=="no-checksum":
            special[r.name] = table(r)
            expected["read 5 7 128 0 0:0:0 0:0:0 0:0:0"] += 1
            expected["none 5 7 0 2"] += 1
        else: raise ValueError("unknown case")
    require(len(special)==7,"special cases")
    extra, = rows("encoded.txt")
    src,info = good[5,7,128]
    off,n = info["blocks"]["dict"]
    require(extra.name=="encoded" and extra.data==src.data and extra.history==src.history and
            extra.v==5 and extra.tag==7 and src.sst[:off]==extra.sst[:off] and
            src.sst[off+n+5:]==extra.sst[off+n+5:],"encoded dictionary isolation")
    payload,t,stored = parts(extra.sst,(off,n))
    require(t==7 and checksum(info["checksum"],payload,t)==stored,"encoded checksum")
    require(payload.startswith(bytes.fromhex("800128b52ffd2080")),"encoded prefix")
    header = int.from_bytes(payload[8:11],"little")
    rest = payload[11+(header>>3):]
    require(header&7==5 and rest==pack("<II",0x184d2a50,10)+bytes(10),"complete inner stream")
    expected["encoded 5 7 0 0 0 0 0"] += 1
    expected["encoded 5 7 1 0 1 0 128"] += 1
    require(Counter((HERE/"logs/observations.log").read_text().splitlines())==expected,
            "native observations disagree")
    return dict(positive={f"{v}-{t}-{n}":info for (v,t,n),(r,info) in good.items()},
                special=special, control_open_codes=dict(stats),
                records=sum(expected.values()), bytes=sum(len(r.sst) for r,_ in good.values()))
