"""Place the three hashbrown capacity wrappers against node 115."""
from bisect import bisect_left,bisect_right
import argparse
import json
import re
from pathlib import Path
import runpy
import struct

import capstone



PACKET = Path(__file__).resolve().parent
H = runpy.run_path(str(PACKET.parent/"RE-002-node115-hashbrown-seed-link/rebuild.py"))
R = runpy.run_path(str(PACKET.parent/"RE-002-node115-hashbrown-reserve-link/rebuild.py"))
F,Z,S,T,digest,fields,require,read,W4,W4_RECORDS,W4_CODE = (
    H[k] for k in ("F","Z","S","T","digest","fields","require","read","W4","W4_RECORDS","W4_CODE"))
V = runpy.run_path(str(PACKET.parent/"RE-002-node115-indexmap-version-link/rebuild.py"))
LOCK = V["LOCK"]


def sources(p,args):
    require(digest(args.lock.read_bytes())==LOCK,"IndexMap 2.10 harness")
    raw = (W4/"bodies.bin").read_bytes()
    records = (W4/"census.json").read_bytes()
    prior = args.registry.read_bytes()
    require(digest(records)==W4_RECORDS and digest(raw)==W4_CODE and digest(prior)==Z["REGISTRY"],"census inputs")
    reg = {r["start"]:r for r in json.loads(prior)["windows"]}
    p.alloc_error, = [v for v,r in reg.items() if r["label"]=="alloc::alloc::handle_alloc_error"]
    row = reg[p.alloc_error]
    require(row["target_body_sha256"]==row["source"]["body_sha256"]==digest(read(p.text,p.alloc_error,19)) and
            p.frames[p.alloc_error]==p.alloc_error+19,"allocation wrapper")
    p.got_options = {}
    p.rows,wanted,originals = {},{},{}
    p.omit = {w["start"] for w in json.loads(records)["records"] if w["crate"]=="hashbrown"}
    for w in json.loads(records)["records"]:
        v = w["start"]
        size = w["end"]-v
        if w["crate"]!="hashbrown" or size!=325:
            continue
        r = reg[v]
        body = raw[w["source_offset"]:w["source_offset"]+size]
        key = digest(body)
        require(r["id"]==f"node115-w4-thinlto-vendored-crates-{v:x}" and r["end"]==p.frames[v]==w["end"] and
                key==w["source_body_sha256"]==r["source"]["body_sha256"]!=r["target_body_sha256"]==w["target_body_sha256"],
                "original registered section")
        layout = [(x["offset"],x["kind"],x["addend"]) for x in w["relocations"]]
        require(wanted.setdefault(key,layout)==layout and all(x["width"]==4 for x in w["relocations"]),"field layout")
        p.rows[v] = dict(r,alternate_id=r["id"])
        originals[r["id"]] = dict(versions=w["candidate_versions"],symbol=w["symbol"])
    names = ("hl_w20_vd_lib","hl_w20_vd_bin","core-","alloc-")
    paths = [f for f in sorted(args.deps.glob("hl_w20_vd_bin*-*.rcgu.o"))
             if f.name.split(".")[1].startswith(names) and f.read_bytes()[:4]==b"\x7fELF"]
    p.symbols,_ = T["objects"](paths)
    compiled = {}
    for name,(obj,t) in sorted(p.symbols.items()):
        if t["st_info"]["type"]!="STT_FUNC" or not obj.filename.split(".")[1].startswith(names):
            continue
        body = obj.get_section(t["st_shndx"]).data()
        key = digest(body)
        if key not in wanted:
            continue
        refs = fields(obj,t)
        require(t["st_size"]==len(body) and not t["st_value"] and
                [(j,k,a) for j,k,a,s in refs]==wanted[key] and all(body[j:j+4]==bytes(4) for j,k,a,s in refs),
                "compiler extent and raw fields")
        compiled.setdefault(key,(obj,t,body,refs))
    require(len(p.rows)==3 and set(compiled)==set(wanted) and len(wanted)==1,"original capacity template")
    return compiled,originals


def evidence(p,compiled):
    (o,t,b,refs), = compiled.values()
    d = {r[0]:r for r in refs}
    owner,literal = p.resolve(o,d[34][-1])
    value,options = p.literal(owner,literal)
    section = owner.get_section(literal["st_shndx"])
    require(value==b"\xff"*16 and section.name==".rodata.cst16" and section["sh_addralign"]==16,
            "merged aligned empty marker")
    msg,strings = p.literal(*p.resolve(o,d[175][-1]))
    key = V["key_for"](p,o,d[182][-1])
    require(msg==R["OVERFLOW"] and key==(R["RAW"],35,40),"capacity overflow descriptor")
    panic = R["static_link"](p,o,d[193],{})["destination"]
    code,base = bytearray(p.text.data()),p.text["sh_addr"]
    for v in p.omit:
        code[v-base:p.frames[v]-base] = bytes(p.frames[v]-v)
    frames,sites,markers = sorted(p.frames),[],[]
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    pattern = b"\x48\x8d\x3d....\x48\x8d\x15....\xbe\x39\0\0\0\xff\x15"
    for m in re.finditer(pattern,code,re.S):
        q = base+m.start()
        fn = frames[bisect_right(frames,q)-1]
        if fn in p.omit or q+25>p.frames[fn]:
            continue
        string,loc,slot = [q+j+4+struct.unpack_from("<i",code,m.start()+j)[0] for j in (3,10,21)]
        if string not in strings or slot!=panic or loc not in p.slots:
            continue
        if R["descriptor"](p,loc)==key:
            sites.append((q,fn,string,loc))
        # The sibling sysroot table uses the same static empty group on its
        # zero-capacity path, next to its separate line 37 panic sequence.
        path = b"/rust/deps/hashbrown-0.16.1/src/raw/mod.rs"
        start = p.slots[loc]-p.base
        if p.ro[start:start+len(path)]!=path or read(p.relro,loc,24)!=struct.pack("<QQII",0,len(path),37,40):
            continue
        if q+35>p.frames[fn] or code[m.end()+4:m.end()+10]!=b"\x0f\x57\xc0"+b[31:34]:
            continue
        ptr = q+35+struct.unpack_from("<i",code,m.end()+10)[0]
        ins = {x.address:(x.mnemonic,x.op_str) for x in md.disasm(code[fn-base:q+35-base],fn)}
        if (ptr in options and ptr%16==0 and ins.get(q+25)==("xorps","xmm0, xmm0") and
                ins.get(q+28,("",""))[1].startswith("rbx, [rip ")):
            markers.append(dict(va=fn,site=q+28,address=ptr,descriptor=loc))
    chosen, = {x["address"] for x in markers}
    linked = {}
    for v in sorted(p.rows):
        i = bisect_left(sites,(v,))
        require(i>0,"preceding panic witness")
        site,fn,string,loc = sites[i-1]
        require(0<v-site<16384 and p.frames[fn]<=v,"local preceding overflow")
        linked[v] = dict(va=fn,site=site,literal=string,location=loc)
    require(len({x["location"] for x in linked.values()})==3,"distinct vendor records")
    return key,options,strings,dict(chosen=chosen,markers=markers,locations=linked,panic=panic,
                                      copies=len(options),aligned=sum(n%16==0 for n in options))


def compare(args):
    p = S["Placement"](args.deps)
    compiled,originals = sources(p,args)
    key,opts,strings,proof = evidence(p,compiled)
    (o,t,b,refs), = compiled.values()
    predicted,tests = {},[]
    for v,row in sorted(p.rows.items()):
        links = []
        local = proof["locations"][v]
        for ref in refs:
            j,k,a,s = ref
            if j==34:
                links.append(F["field"](ref,"empty group",proof["chosen"],proof["markers"][0]["site"]))
                options = [q for q in opts if q%16==0]
            elif j==175:
                links.append(F["field"](ref,"overflow",local["literal"],local["site"]))
                options = strings
            else:
                links.append(R["static_link"](p,o,ref,{key:local["location"]}))
                options = [q["location"] for q in proof["locations"].values()] if j==182 else []
            tests.extend((v,links[-1],q) for q in options if q!=links[-1]["destination"])
        predicted[v] = links,[]
    for v,row in p.rows.items():
        row["original_equal"] = sum(a==c for a,c in zip(b,read(p.text,v,len(b)),strict=True))
    rejected = []
    for v,field,dst in tests:
        j = field["offset"]
        alt = struct.pack("<i",dst+field["addend"]-v-j)
        rejected.append(dict(id=p.rows[v]["id"],offset=j,other=dst,encoded=alt.hex(),
                             rejected=read(p.text,v+j,4)!=alt))
    inputs = dict(baseline_sha256=Z["REGISTRY"],wave4=W4_RECORDS,source_archive=W4_CODE,lock=LOCK,
                  representatives=originals,proof=proof,controls=rejected)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(len(rejected)==444 and all(c["rejected"] for c in rejected) and
            len(json.loads(result["linked-comparison.json"])["records"])==3 and
            json.loads(result["partial-comparison.json"])["all_fields"]==dict(placed=21,relocations=21,unresolved=0),
            "complete capacity cohort")
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("lock",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
