"""Generate in-memory SST controls and expected policies from prior writer fixtures."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys

if not __debug__:
    raise SystemExit("Assertions required")
PREV = Path("research/work-items/RE-009-i3910-dicttable44")
BASE = json.loads((PREV/"records.json").read_text())
MAX = (1<<56)-1
OFF = (1<<64)-1
PROP = b"rocksdb.properties"
STATS = b"rocksdb.stats"
SEQ = b"rocksdb.external_sst_file.global_seqno"
VERSION = b"rocksdb.external_sst_file.version"
COMPARE = b"rocksdb.comparator"
TYPE = b"rocksdb.block.based.table.index.type"
KEY = b"rocksdb.index.key.is.user.key"
DELTA = b"rocksdb.index.value.is.delta.encoded"
ORDER = b"leveldb.BytewiseComparator"


def vi(x):
    return bytes([x]) if x<128 else bytes([128|(x&127)]) + vi(x>>7)


def fixed(x, width=4):
    return x.to_bytes(width,"little")


def read(data, p):
    value = 0
    for i in range(5):
        c = data[p+i]
        value |= (c&127) << (7*i)
        if c < 128:
            return value,p+i+1
    raise ValueError(p)


def fields(data):
    assert data[-8:] == pack("<II",0,1)
    prev = b""
    p = 0
    result = {}
    while p<len(data)-8:
        shared,p = read(data,p)
        length,p = read(data,p)
        size,p = read(data,p)
        name = prev[:shared]+data[p:p+length]
        p += length
        assert name > prev
        result[name] = (data[p:p+size],p)
        p += size
        prev = name
    assert p == len(data)-8
    return result


def block(entries,restart=0):
    data = bytearray()
    offsets = [0]
    old = b""
    for i,(k,v) in enumerate(entries):
        if i and restart and i%restart==0:
            offsets.append(len(data))
            old = b""
        common=0
        for a,b in zip(k,old):
            if a!=b:
                break
            common+=1
        data += vi(common)+vi(len(k)-common)+vi(len(v))+k[common:]+v
        old = k
    for offset in offsets:
        data += fixed(offset)
    return bytes(data)+fixed(len(offsets))


def frame(payload,tag=0):
    data = payload + bytes([tag])
    crc = 0xffffffff
    for x in data:
        crc ^= x
        for _ in range(8):
            crc = (crc>>1) ^ (0x82f63b78 if crc&1 else 0)
    crc ^= 0xffffffff
    return data + fixed((((crc>>15)|(crc<<17))+0xa282ead8) & 0xffffffff)


def policy(seq=0,include=1,full=1,kind=0):
    return f"ok {kind} {include} {full} {seq}"


def generate():
    rows = {}
    def add(name,data,handle,result,mode="I",largest=None,limit=None,native=None):
        assert name not in rows
        pos,n = handle if handle else (0,0)
        if limit is None:
            limit = n
        request = f'{name} {mode} {largest if largest is not None else "-"} {pos} {n} {limit} {data.hex()}'
        if native is None:
            native = result if result.startswith("ok ") else "2"
        rows[name] = (request,result,native)


    for casefile in ("fixtures","special","encoded","negative"):
        path = PREV/(casefile+".txt")
        assert sha256(path.read_bytes()).hexdigest() == BASE["hashes"][path.name]
        for line in path.read_text().splitlines():
            label,v,t,_,_,raw,_,d = line.split()
            if casefile=="negative" and label!="props-checksum":
                continue
            v,t,m = int(v),int(t),0 if d=="-" else 128
            info=BASE["tables"]["positive"][f"{v}-{t}-{m}"]
            current=bytes.fromhex(raw)
            desired=policy(42 if label=="global-seqno" else 0,int(v<3),int(v<4))
            if label=="props-checksum":
                desired="Stored"
            add(f"{label}-{v}-{t}-{m}",current,info["blocks"]["props"],desired,
                "O" if label in ("props-checksum","encoded") else "I")
            if (casefile,v,t,m)==("fixtures",1,7,0):
                original=current
                layout=info
    p,n=layout["blocks"]["props"]
    base=original[p:p+n]
    props={k:v for k,(v,_) in fields(base).items()}
    assert block(sorted(props.items()))==base
    assert props[COMPARE]==ORDER and props[VERSION]==fixed(2) and props[SEQ]==bytes(8)
    idx=layout["blocks"]["index"]

    def table(payload,tag=0,alias="primary",corrupt=None):
        stored=bytearray(frame(payload,tag))
        if corrupt:
            corrupt(stored)
        handle=(p,len(payload))
        value=vi(p)+vi(len(payload))
        metadata={
            "primary":[(PROP,value)],
            "legacy":[(STATS,value)],
            "neighbor":[(b"rocksdb.statsx",value)],
            "both":[(PROP,value),(STATS,b"\0\0")],
            "null-first":[(PROP,b"\0\0"),(STATS,value)],
            "legacy-suffix":[(STATS,value+b"\0")],
        }[alias]
        if alias in ("neighbor","null-first"):
            handle=None
        meta=block(metadata,1)
        offset=p+len(stored)
        footer=b"\1"+(vi(offset)+vi(len(meta))+vi(idx[0])+vi(idx[1])).ljust(40,b"\0")+original[-12:]
        return original[:p]+stored+frame(meta)+footer,handle

    assert table(base)[0]==original

    def edit(changes):
        adjusted=props.copy()
        for key,value in changes.items():
            if value is None:
                adjusted.pop(key)
            else:
                adjusted[key]=value
        return sorted(adjusted.items())

    def variant(label,replace,result,mode="I",largest=None,native=None):
        add(label,*table(block(edit(replace))),result,mode,largest,native=native)

    for alias in ("legacy","both","legacy-suffix","neighbor","null-first"):
        present=alias not in ("neighbor","null-first")
        add(alias,*table(base,alias=alias),policy(0 if present else OFF),"I" if present else "O")
    for value,largest,select in (
            (0,None,0),(0,0,0),(0,42,42),(0,MAX-1,MAX-1),(0,MAX,0),(0,OFF,0),
            (42,None,42),(42,42,42),(42,0,None),(42,43,None),(42,MAX,42),
            (42,OFF,42),(MAX,None,MAX),(MAX+1,None,None),(OFF,None,None)):
        variant(f"seq-{value}-{largest}", {SEQ:fixed(value,8)},
                "InvalidSequence" if select is None else policy(select),
                "I" if select is not None else "O",largest)
    variant("normal",{SEQ:None,VERSION:None},policy(OFF),largest=42)
    variant("v1",{VERSION:fixed(1),SEQ:None},policy(OFF),largest=42)
    variant("version-missing",{VERSION:None},"InvalidExternalVersion","O")
    variant("v1-forbidden",{VERSION:fixed(1)},"InvalidExternalVersion","O")
    variant("v0-forbidden",{VERSION:fixed(0)},"InvalidExternalVersion","O")
    variant("v0-no-seq",{VERSION:fixed(0),SEQ:None},"InvalidExternalVersion","R")
    variant("v3",{VERSION:fixed(3),SEQ:fixed(12,8)},policy(12))
    variant("large-version",{VERSION:fixed(0xffffffff),SEQ:None},policy(0))
    variant("v2-absent",{SEQ:None},policy(0))
    variant("v2-implicit",{SEQ:None},policy(77),largest=77)
    variant("fixed-suffix",{VERSION:fixed(2)+b"!",SEQ:fixed(39,8)+b"!",TYPE:bytes(4)+b"!"},policy(39))
    for key,expected in ((VERSION,4),(TYPE,4),(SEQ,8)):
        for length in range(expected):
            variant(f"short-{key.decode()}-{length}",{key:bytes(length)},"ShortField","R")
    variant("defaults",{KEY:None,DELTA:None,TYPE:None,COMPARE:None},policy())
    for suffix in (b"",b"rocksdb.ReverseBytewiseComparator",ORDER+b"\0",b"unknown"):
        variant("order-"+(suffix.hex() or "empty"),{COMPARE:suffix},"UnsupportedComparator","O",native=policy())
    variant("low-byte",{TYPE:fixed(256)},policy())
    for kind in (1,2,3,4,255):
        variant(f"kind-{kind}",{TYPE:fixed(kind)},policy(kind=kind) if kind < 4 else "Index","R")
    for label,value,flag in (("invalid",b"\x80",1),("empty",b"",1),("first",b"\0\xff",1),
                             ("noncanonical",b"\x80\0",1),("one-tail",b"\x01\0",0),
                             ("multibyte",vi(256),0),("max",vi(OFF),0)):
        variant("flags-"+label,{KEY:value,DELTA:value},policy(0,flag,flag),"O")
    for length in (0,1,126,127,128,255,256,16383,16384):
        variant("unknown-"+str(length),{b"zz":b"x"*length},policy())
    ordered=sorted(props.items())
    for label,data in (
        ("duplicate",ordered+[ordered[-1]]),
        ("duplicate-user",sorted(ordered+[(KEY,b"\1")])),
        ("descending",ordered[:-2]+ordered[-2:][::-1])):
        add(label,*table(block(data)),"Unsorted","O")
    for restart in (1,2,5,33):
        add("restart-"+str(restart),*table(block(ordered,restart)),policy())
    q=fields(base)[SEQ][1]
    def replace_seq(b):
        b[q:q+8]=fixed(96,8)
    def replace_more(b):
        replace_seq(b)
        b[fields(base)[b"rocksdb.creating.host.identity"][1]]^=1
    add("retry",*table(base,corrupt=replace_seq),policy(96))
    add("retry-known",*table(base,corrupt=replace_seq),policy(96),largest=96)
    add("retry-mismatch",*table(base,corrupt=replace_seq),"InvalidSequence","O",largest=42)
    add("retry-extra",*table(base,corrupt=replace_more),"Stored","O")
    add("compressed",*table(base,tag=7),"Compressed","R")
    # Preserve the earlier controls, which used the final short-field
    # loop counter and selected a limit of six and a handle size of eight.
    add("tiny-limit",*table(base),"Limit { size: 866, limit: 6 }","R",limit=6)
    add("short-handle",original,(p,8),"Compressed(100)","R")
    assert n == len(base) == 866
    add("limit",*table(base),"Limit { size: 866, limit: 865 }","R",limit=n-1)
    add("overlap-meta",original,(p,n+1),"InvalidHandle","R")
    add("overflow",original,(OFF,8),"InvalidHandle","R")
    add("null",original,(0,0),policy(OFF),"R")
    add("no-directory",*table(base[:-8]),"MalformedBlock","R")
    add("bad-shared",*table(b"\1"+base[1:]),"MalformedBlock","R")
    add("bad-restart",*table(base[:-8]+fixed(1)+fixed(1)),"MalformedBlock","R")
    add("excess-restarts",*table(base[:-4]+fixed(0x40000000)),"MalformedBlock","R")
    add("high-count",*table(base[:-4]+fixed(0x80000001)),"MalformedBlock","R")
    add("overflow-length",*table(b"\0"+vi(1<<32)+b"\0"+base[-8:]),"MalformedBlock","R")
    add("short-value",*table(b"\0\0"+vi(0xffffffff)+base[-8:]),"MalformedBlock","R")
    add("truncated",*table(base[:-8]+b"\x80"+base[-8:]),"MalformedBlock","R")
    add("empty",*table(block([])),policy(OFF),"R")
    # 2048 keys sharing 64 KiB. Reconstructing a separate owned copy of
    # every key would retain more than 128 MiB of repeated prefixes.
    common = 65536
    encoded = bytearray(b"\0"+vi(common+2)+b"\0"+b"z"*common+b"\0\0")
    for i in range(1,2048):
        encoded+=vi(common)+b"\2\0"+i.to_bytes(2,"big")
    add("long-prefix",*table(bytes(encoded)+base[-8:]),policy(OFF),"R")
    return rows


if __name__=="__main__":
    for request,_,_ in generate().values():
        print(request)
