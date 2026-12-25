"""Typed Rust cleanup / catch-all rows used by Rayon join_context."""
from compiler import require
from outside import instructions,word,uleb,lsda_length
import struct


def actions(data,code):
    starts={i.address for i in instructions(code,0)}
    require(len(data)==lsda_length(data),"LSDA alignment")
    typed=data[1]==0x9b
    p=2
    if typed:
        t,p=uleb(data,p)
        t+=p
        require(t==len(data)-4 and data[t-4:]==bytes(8),"catch-all and empty specification")
    require(data[p]==1,"ULEB rows")
    length,p=uleb(data,p+1)
    end=p+length
    rows=[]
    last=0
    while p<end:
        start,p=uleb(data,p)
        span,p=uleb(data,p)
        pad,p=uleb(data,p)
        action,p=uleb(data,p)
        require(start in starts and pad in starts and last<=start and span>0 and start+span<=len(code),
                "LSDA call range")
        last=start+span
        rows.append([start,span,pad,action])
    require(p==end and any(r[2] for r in rows),"LSDA rows")
    if not typed:
        require(not any(data[end:]) and all(r[3]==0 for r in rows),"cleanup-only LSDA")
        return rows,{}
    # Single-byte SLEB pairs. A displacement is relative to its own address.
    # Type 1 points at a null typeinfo (catch-all). Filter -1 selects the
    # empty specification after the type table. Filter zero means cleanup.
    table={}
    for action in sorted({r[3] for r in rows} - {0}):
        i=end+action-1
        chain=[]
        seen=set()
        while True:
            require(end<=i<t-5 and i not in seen,"action chain")
            seen.add(i)
            a,b=data[i:i+2]
            require(a<128 and b<128,"action not one byte")
            chain.append(a if a<64 else a-128)
            if b==0:
                break
            i+=1+(b if b<64 else b-128)
        table[str(action)]=chain
    if set(table)=={"1","3"}:
        require(table=={"1":[-1],"3":[1]} and data[end:end+4]==b"\x7f\0\x01\0",
                "catch-all table")
        end+=4
    else:
        require(table=={"1":[-1],"5":[1,0]} and data[end:end+6]==b"\x7f\0\0\0\x01\x7d",
                "cleanup chain")
        end+=6
    require(0<=t-4-end<4 and not any(data[end:]),"type table padding")
    return rows,table


def predict_frame(v,rt,pc,obj):
    layout=v.layout[pc]
    code=bytes.fromhex(obj["body"])
    sites,types=actions(bytes.fromhex(obj["lsda"]),code)
    addr,cie=layout["frame"],layout["cie"]
    c=bytearray.fromhex(obj["cie"])
    require(c[19:23]==bytes(4),"personality RELA")
    struct.pack_into("<i",c,19,rt["personality"]-cie-19)
    require(v.at(cie,len(c),".eh_frame")==c,"personality CIE")
    f=bytearray.fromhex(obj["fde"])
    require(f[8:12]==bytes(4) and word(f,12)==len(code)
            and f[16:21]==b"\x04"+bytes(4),"full FDE and RELA")
    n=layout["frame_size"]
    require(abs(n-len(f))<=4 and not any(f[n:]),"CFI adjustment")
    f=(f+bytes(4))[:n]
    struct.pack_into("<IIi",f,0,n-4,addr+4-cie,pc-addr-8)
    frames={}
    for option in layout["lsda_options"]:
        struct.pack_into("<i",f,17,option-addr-17)
        frames[hex(option)]=f.hex()
    base=v.base[".eh_frame_hdr"]
    return dict(**layout,cie_bytes=c.hex(),call_sites=sites,action_chains=types,
                header=struct.pack("<ii",pc-base,addr-base).hex(),
                candidates=frames,exception=obj["lsda"])
