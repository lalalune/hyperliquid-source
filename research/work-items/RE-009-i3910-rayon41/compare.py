"""Compare independently formed Rust forecasts to #115 only after freezing their inputs."""
import json
import struct
import sys
from compiler import P,require,verify
from forecast import ADDR,SCOPE,BRIDGE,relaxed
from outside import DIGEST,sha,word,logical_lsda_length

sys.path.insert(0,"tools")
from byte_progress import compare
from unwind_compare_115 import load_target

ADD=("join","cold_job","cross_job","right")
WRITE=sys.argv[1:]==["--record"]


def load(k):
    return json.loads((P/k).read_bytes())


def store(name,data):
    if type(data)==dict:
        data=(json.dumps(data,indent=2)+"\n").encode()
    if WRITE:
        (P/name).write_bytes(data)
    require((P/name).read_bytes()==data,"changed "+name)


def relocations(obj):
    out=[]
    for off,name,kind,addend in obj["fields"]:
        r=dict(offset=off,kind=kind,addend=addend,symbol=name)
        if kind==22:
            r.update(relaxation="gottpoff-ie-le")
        out.append(r)
    return out


def changed(a,b):
    return [i for i,(x,y) in enumerate(zip(a,b,strict=True)) if x!=y]


def read(t,section,address,n):
    offset=t._offset(section,address)
    t._offset(section,address+n-1)
    return t.data[offset:offset+n]


def metadata(t,key,plan,stock):
    m=plan["frame"]
    pc=plan["pc"]
    f=t.frame(pc)
    require((t.fdes[pc]["end"],f["range"],f["cie_va"],f["fde"])==
            (pc+len(plan["bytecode"])//2,len(plan["bytecode"])//2,m["cie"],m["frame"]),"frame identity")
    cf=bytes.fromhex(m["cie_bytes"])
    require(read(t,".eh_frame",m["cie"],len(cf))==cf,"CIE")
    require([list(x) for x in f["sites"]]==m["call_sites"],"actions")
    raw=bytes.fromhex(m["exception"])
    logical=logical_lsda_length(raw)
    require(raw[:logical]==f["lsda"] and not any(raw[logical:]),"logical LSDA")
    pos=f["lsda_va"]
    bases=m["lsda_options"]
    require(pos in bases and len(bases)==(20 if key in ("cold_job","right") else 1),"LSDA options")
    body=read(t,".eh_frame",m["frame"],m["frame_size"])
    candidates=[]
    for option in bases:
        b=bytes.fromhex(m["candidates"][hex(option)])
        x=b==body
        y=read(t,".gcc_except_table",option,len(raw))==raw
        require(x==y==(option==pos),"exception alternative")
        candidates.append(dict(address=option,frame_equal=x,exception_equal=y))
    specs=[("index",".eh_frame_hdr",m["row"],bytes.fromhex(m["header"])),
           ("fde",".eh_frame",m["frame"],bytes.fromhex(m["candidates"][hex(pos)])),
           ("lsda",".gcc_except_table",pos,raw)]
    records={}
    for i,section,address,b in specs:
        require(read(t,section,address,len(b))==b,"unwind record "+i)
        conditional=i!="index" and len(bases)>1
        n=logical if i=="lsda" else len(b)
        entry=dict(address=address,section=section,length=len(b),data_size=n,sha256=sha(b[:n]),
                   status="revealed address" if conditional else "independent")
        if key in ADD and not conditional:
            entry["data_source_offset"]=len(stock)
            stock+=b[:n]
        records[i]=entry
    return dict(**records,sites=m["call_sites"],alternatives=candidates,
                conditional_fde_offsets=list(range(17,21)) if len(bases)>1 else [])


def compare_one(t,key,plan,nodes,storage,stock):
    pc=plan["pc"]
    o=nodes[key]
    source=bytes.fromhex(o["body"])
    n=len(source)
    native=t.body(pc,n)
    predicted=bytes.fromhex(plan["bytecode"])
    require(ADDR[key]==pc,"identity")
    before=compare(source,native,relocations(o))
    require(before["relocation_qualified"],"fixed disagreement")
    for f,(offset,name,kind,add) in zip(plan["fields"],o["fields"],strict=True):
        require([offset,kind,add]==[f["offset"],f["kind"],f["addend"]],"RELA identity")
        want=f["dest"] if kind in (22,23) else f["dest"]+add-pc-offset
        require(word(predicted,offset)==word(native,offset)==want==f["value"],"wrong field")
    after=compare(predicted,native,[])
    require(after["raw_equal"],"placement")
    meta=metadata(t,key,plan,stock)
    offset=len(storage)
    storage+=predicted
    r=dict(id=f"node115-i3910-rayon41-{pc:x}" if key in ADD else None,role=key,start=pc,end=pc+n,
           component="foundation",dependency=("rust-core" if key=="result" else "vendored-crates"),
           source_offset=offset,source_length=n,code_proposal=key in ADD,
           target_body_sha256=sha(native),source_body_sha256=sha(predicted),object_body_sha256=sha(source),
           source_symbol=o["symbol"],before=before,after=after,
           placed_relocations=len(plan["fields"]),metadata=meta,
           cleanup_copy_condition=[1230,1254] if key=="join" else [])
    print(f"{key:<10} {pc:#x} {n:4d} raw {before['raw_equal_bytes']:4d} "
          f"fixed {before['equal_non_relocation_bytes']:4d} placed {after['raw_equal_bytes']:4d} "
          f"fields {len(plan['fields']):2d} sites {len(meta['sites']):2d} "
          f"LSDA {meta['lsda']['data_size']:3d} options {len(meta['alternatives']):2d}")
    return r


def contrasts(t,nodes,forecast):
    info={}
    for key,pc in (("cold",0x2959d30),("cross",0x295d130),("bridge",BRIDGE),("folder",0x457ccb0)):
        o=nodes[key]
        source=bytes.fromhex(o["body"])
        n=len(source)
        require(t.fdes[pc]["end"]==pc+n,"contrast extent")
        result=compare(source,t.body(pc,n),relocations(o))
        if key=="bridge":
            require(result["non_relocation_difference_offsets"]==forecast["bridge_fixed_differences"],
                    "bridge disagreement")
        else:
            require(result["relocation_qualified"],"prior context")
        info[key]=dict(start=pc,end=pc+n,comparison=result)
    require(t.fdes[0x26e1660]["end"]-0x26e1660==394,"outer worker")
    info["wrong_outer_worker"]=dict(start=0x26e1660,node_length=394,compiler_length=438,
        constructor_slot=32,visit_slot=24,extra_drop_site=0x457cd8b)
    return info


def main():
    forecast=load("forecast.json")
    nodes=load("objects.json")
    verify(nodes)
    require(forecast["target"]==DIGEST,"scope")
    a=load("anchors.json")
    require(a["queued"]["job"]==a["roots"]["callback"]==ADDR["right"] and
            all(a["roots"]["roots"][name]==ADDR[name] for name in ADD[:-1]),"incomplete anchors")
    t=load_target()
    stock=bytearray()
    data=bytearray()
    rows=[compare_one(t,k,forecast["plans"][k],nodes,data,stock) for k in (*ADD,"result","stack")]
    for group in (rows[:4],rows):
        print(len(group),"sections",
              sum(x["before"]["bytes"] for x in group),"bytes",
              sum(x["before"]["raw_equal_bytes"] for x in group),"raw before",
              sum(x["before"]["non_relocation_bytes"] for x in group),"fixed",
              sum(x["placed_relocations"] for x in group),"RELA")
    print("unconditional new unwind candidates",len(stock),"bytes")
    store("placed.bin",data)
    store("unwind.bin",stock)
    store("comparison.json",dict(target_sha256=DIGEST,records=rows,
          context=contrasts(t,nodes,forecast),forecast_sha256=sha((P/"forecast.json").read_bytes())))


if __name__=="__main__":
    main()
