"""Match location runs for bytes and h2 methods against node 115."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
F = runpy.run_path(str(PACKET.parent/"RE-002-node115-fmt-string-link/rebuild.py"))
Z,S,T,digest,fields,require,read = (F[k] for k in ("Z","S","T","digest","fields","require","read"))
CENSUS = "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc"
PREFIX = "RE-002-node115-"
PRIOR = {
    "thinlto-wave2-census/census.json": CENSUS,
    "zforks-wave3-byte-matches/records.json": "1636da857dcf05ff78f791a97e363b3c663f939d91310440d70b77a3a9efaea6",
    "zforks-thinlto-byte-matches/records.json": "72094a52fcf49e02bef297354f3cf132e1f03f40e9fd32e7c8c4d3e53e34c94c",
}
LENGTHS = {185:"BytesMut17extend_from_slice",51:"BufMut$GT$13remaining_mut",
           608:"Buf$GT$15chunks_vectored",636:"Buf$GT$15chunks_vectored"}


def sources(p,args):
    registry = args.registry.read_bytes()
    lock = (PACKET.parent/F["SV"]/"Cargo.lock").read_bytes()
    require(digest(registry)==Z["REGISTRY"] and digest(lock)==F["LOCKS"][F["SV"]],"previous records")
    p.reg = {w["start"]:w for w in json.loads(registry)["windows"]}
    records = {}
    for rel,expected in PRIOR.items():
        raw = (PACKET.parent/(PREFIX+rel)).read_bytes()
        require(digest(raw)==expected,"census")
        records.update({r["start"]:r for r in json.loads(raw)["records"]
                        if r["crate"] in ("bytes","h2") and r["end"]-r["start"] in LENGTHS
                        and LENGTHS[r["end"]-r["start"]] in r["symbol"]})
    members = [f for f in sorted(args.sv.glob("thinlto_sv1-*.rcgu.o"))
               if f.name.split(".")[1].startswith(("h2-","core-","bytes-","thinlto_sv1")) and
               f.read_bytes()[:4]==b"\x7fELF"]
    p.symbols,_ = T["objects"](members)
    p.rows,p.got_options = {},{}
    p.order = {}
    source = {}
    for length,method in LENGTHS.items():
        (o,t), = [(x,y) for n,(x,y) in p.symbols.items() if y["st_size"]==length and method+"17h" in n
                  and (".h2-" in x.filename if length<600 else ".thinlto_sv1." in x.filename)]
        raw = o.get_section(t["st_shndx"]).data()
        refs = fields(o,t)
        require(len(raw)==length and t["st_value"]==0 and
                all(raw[j:j+4]==bytes(4) and k in (2,9) and a==-4 for j,k,a,s in refs),"source extent")
        p.order[length] = sorted(p.function(o,t)[2])
        require(len(p.order[length])==(3 if length>600 else 1),"all matching FDEs")
        for v in p.order[length]:
            r,w = p.reg[v],records[v]
            require(r["source"]["body_sha256"]==w["source_body_sha256"]==digest(raw)!=
                    w["target_body_sha256"]==r["target_body_sha256"] and
                    r["end"]==w["end"]==p.frames[v]==v+length,"complete registered body")
            expect = [(f["offset"],f["kind"],f["addend"],f["width"]) for f in w["relocations"]]
            require([(j,k,a,4) for j,k,a,s in refs]==expect,"registered layout")
            p.rows[v] = dict(r,alternate_id=r["id"])
        source[digest(raw)] = (o,t,raw,refs)
    return source


def descriptor(p,obj,num):
    path,line,col = S["R"]["source_location"](obj,{"st_shndx":num})
    if not path.startswith(b"/rustc/"):
        root,file = path.rsplit(b"/src/",1)
        crate = root.split(b"/")[-1]
        vendor = {b"h2-0.3.26":b"h2",b"bytes-1.11.1":b"bytes",b"http-0.2.12":b"http-0.2.12"}
        path = b"/z_vendor/"+vendor[crate]+b"/src/"+file
    require(p.ro.count(path+b"\0")==1,"unique path")
    end = p.ro.index(path+b"\0")+len(path)
    begin = end-len(path) if path.startswith(b"/rustc/") else p.ro.rindex(b"\0",0,end)+1
    data = struct.pack("<QQII",0,end-begin,line,col)
    lo = p.relro["sh_addr"]
    options = [k for k,v in p.slots.items() if v==p.base+begin and lo<=k<=lo+p.relro["sh_size"]-24 and
               read(p.relro,k,24)==data]
    return dict(source=path.decode(),line=line,column=col,candidates=sorted(options))


def sections(obj):
    return [i for i,sec in enumerate(obj.iter_sections()) if sec.name.startswith(".data.rel.ro")]


def locate(p,obj,refs,length):
    # The 185-byte method uses four of eight consecutive locations. For
    # Limit, three adjacent vtables distinguish duplicate location runs.
    order = sections(obj)
    indices = [p.resolve(obj,s)[1]["st_shndx"] for j,k,a,s in refs if k==2]
    first = order.index(indices[0])
    block = order[first-1:first+7] if length==185 else order[first-2:first+2]
    tables = [] if length==185 else order[first-5:first-2]
    desc = [descriptor(p,obj,i) for i in block]
    require([d["line"] for d in desc]==([112,593,1119,1789,1790,707,1183,1191]
            if length==185 else [1183,1191,1178,1119]),"location sequence")
    starts = [pos for pos in desc[0]["candidates"]
              if all(pos+24*j in d["candidates"] for j,d in enumerate(desc))]
    blobs = [obj.get_section(i).data() for i in tables]
    require(all(len(b)==32 for b in blobs),"table width")
    chosen, = [v for v in starts if read(p.relro,v-32*len(tables),32*len(tables))==b"".join(blobs)]
    for n,i in enumerate(tables):
        expected = fields(obj,{"st_shndx":i})
        slots = sorted(q for q in range(0,32,8) if chosen+(n-3)*32+q in p.slots)
        require([q for q,k,a,s in expected if (k,a)==(1,0)]==slots,"vtable pointer layout")
    return {i:(chosen+24*block.index(i),desc[block.index(i)]) for i in indices},dict(
        descriptors=desc,starts=starts,prefix=[b.hex() for b in blobs],chosen=chosen)


def enumerate_slots(p,obj,refs):
    # Select from all 23 source locations without inspecting reader operands.
    # Require adjacent h2 framing or the same HTTP map location as in sv1.
    (idx,) = [p.resolve(obj,s)[1]["st_shndx"] for j,k,a,s in refs if k==2]
    order = sections(obj)
    require(idx==order[0],"enumerate first")
    desc,header = [descriptor(p,obj,i) for i in order[:2]]
    require(desc["source"].endswith("/iter/adapters/enumerate.rs") and len(desc["candidates"])==23
            and header["source"].endswith("/header/map.rs"),"enumerate and HTTP")
    framing = []
    objects = {o for o,t in p.symbols.values() if ".thinlto_sv1." in o.filename}
    for member in sorted(objects,key=lambda o:o.filename):
        if b"/codec/framed_write.rs" not in member.stream.getvalue():
            continue
        for num in sections(member):
            if member.get_section(num)["sh_size"]!=24:
                continue
            try:
                path,l,c = S["R"]["source_location"](member,{"st_shndx":num})
            except (ValueError,TypeError,AttributeError):
                continue
            if path.endswith(b"/h2-0.3.26/src/codec/framed_write.rs"):
                framing.append(descriptor(p,member,num))
    require(len(framing)==5,"framed write descriptors")
    labels,_,_ = S["external_refs"](p.text,p.rows,set())
    nearby = []
    for addr in desc["candidates"]:
        for delta in (24,48):
            v = addr+delta
            for d in ([header] if delta==24 else [])+framing:
                if v not in d["candidates"]:
                    continue
                sites = sorted(labels[v])
                require(sites,"outside reference")
                for q in sites:
                    ins = read(p.text,q,7)
                    require(ins[:2] in (b"\x48\x8d",b"\x4c\x8d") and ins[2]&199==5 and
                            q+7+struct.unpack_from("<i",ins,3)[0]==v,"outside location reference")
                nearby.append(dict(address=addr,delta=delta,file=d["source"],line=d["line"],
                                   column=d["column"],sites=sites))
    options = sorted({r["address"] for r in nearby})
    require(len(options)==len(p.order[608])==len(p.order[636]) and
            all(a<b for a,b in zip(p.order[608],p.order[636])) and
            all(a<b for a,b in zip(p.order[636],p.order[608][1:])),"ordered pairs")
    for length in (608,636):
        for rank,va in enumerate(p.order[length]):
            closest = min((abs(va-site),row["address"]) for row in nearby for site in row["sites"])
            require(closest[1]==options[rank],"adjacent location users agree with both method orders")
    return options,dict(enumerate=desc,header=header,framing=framing,support=nearby)


def compare(args):
    p = S["Placement"](args.sv)
    compiled = sources(p,args)
    predicted,locations,proof = {},{},{}
    enum = None
    for v,r in sorted(p.rows.items()):
        obj,t,raw,refs = compiled[r["source"]["body_sha256"]]
        length = len(raw)
        if length>600:
            if enum is None:
                enum,proof["readers"] = enumerate_slots(p,obj,refs)
                owner = obj
                first = tuple(s["st_shndx"] for j,k,a,s in refs if k==2)
            require(obj==owner and first==tuple(s["st_shndx"] for j,k,a,s in refs if k==2),
                    "shared compiler location")
            locs = {first[0]:(enum[p.order[length].index(v)],proof["readers"]["enumerate"])}
        else:
            locs,proof[str(length)] = locate(p,obj,refs,length)
        proposals = []
        for ref in refs:
            j,k,a,s = ref
            if k==2:
                target,desc = locs[s["st_shndx"]]
                locations[v,j] = desc
                out = F["field"](ref,"location",target,[desc["source"],desc["line"],desc["column"]])
            elif s.name=="memcpy":
                out = F["field"](ref,"import",p.imports[s.name],s.name)
            else:
                dst = Z["H"]["G"]["core_slot"](p,*p.resolve(obj,s))
                out = F["field"](ref,"GOT",dst,p.got[dst])
            proposals.append(out)
        predicted[v] = proposals,[]
    negative = []
    for v,r in sorted(p.rows.items()):
        raw = compiled[r["source"]["body_sha256"]][2]
        r["original_equal"] = sum(a==b for a,b in zip(raw,read(p.text,v,len(raw))))
        for f in predicted[v][0]:
            if f["role"]!="location":
                continue
            j = f["offset"]
            for other in locations[v,j]["candidates"]:
                if other==f["destination"]:
                    continue
                wrong = struct.pack("<i",other+f["addend"]-j-v)
                negative.append(dict(id=r["id"],offset=j,alternative=other,predicted=wrong.hex(),
                                     rejected=wrong!=read(p.text,v+j,4)))
    inputs = dict(baseline_sha256=Z["REGISTRY"],prior=PRIOR,lock=F["LOCKS"][F["SV"]],locations=proof,
                  other_locations=negative)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(len(negative)==180 and all(test["rejected"] for test in negative),"other locations")
    require(len(json.loads(result["linked-comparison.json"])["records"])==8,"complete FDEs")
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("sv",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
