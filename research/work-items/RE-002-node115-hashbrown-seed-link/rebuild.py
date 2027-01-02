"""Check hashbrown raw table drops, inserts, removals and lookups against node 115."""
import argparse
from bisect import bisect_right
import json
from pathlib import Path
import re
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
F = runpy.run_path(str(PACKET.parent/"RE-002-node115-fmt-string-link/rebuild.py"))
Z,S,T,digest,fields,require,read = (F[k] for k in ("Z","S","T","digest","fields","require","read"))
W4 = PACKET.parent/"RE-002-node115-thinlto-wave4-census"
W4_RECORDS = "e10d28380eb8adb98bd7f5b9acea5d0927ba357445c71b61eba431e7995c7ba4"
W4_CODE = "2c1b3154a658b8c0714ff25b8cdcb61c2d884e5d325396919cedf9dbd2924b16"
LOCK = "f148f9b5526daa2eb315d399272ecc31660fd3ed938442ebb70e14f7968caa23"
MANIFEST = "8ce765166be38e8b39c68414854c934305e3e04b2acd9be8d176521427fa7907"
SEED = "_ZN8foldhash4seed6global"


def sources(p,args):
    require(digest(args.lock.read_bytes())==LOCK and digest(args.lock.with_name("Cargo.toml").read_bytes())==MANIFEST,
            "pinned compiler inputs")
    raw = (W4/"bodies.bin").read_bytes()
    records = (W4/"census.json").read_bytes()
    prior = args.registry.read_bytes()
    require(digest(records)==W4_RECORDS and digest(raw)==W4_CODE and digest(prior)==Z["REGISTRY"],"census inputs")
    reg = {r["start"]:r for r in json.loads(prior)["windows"]}
    p.rows,wanted,originals = {},{},{}
    for w in json.loads(records)["records"]:
        v = w["start"]
        size = w["end"]-v
        if w["crate"]!="hashbrown" or size not in (255,256,276,376,603):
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
    names = ("revm_context_interface-","revm_handler-","foldhash-","hashbrown-","core-","alloc-")
    paths = [f for f in sorted(args.deps.glob("thinlto_w3_revm41-*.rcgu.o")) if f.name.split(".")[1].startswith(names)]
    p.symbols,_ = T["objects"](paths)
    compiled = {}
    for name,(obj,t) in sorted(p.symbols.items()):
        if t["st_info"]["type"]!="STT_FUNC":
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
    require(len(p.rows)==17 and set(compiled)==set(wanted) and len(wanted)==6,"all six original templates")
    return compiled,originals


def seed(p):
    def symbol(key):
        item, = [x for name,x in p.symbols.items() if name.startswith(SEED+key)]
        return item

    obj,t = symbol("19GLOBAL_SEED_STORAGE")
    section = obj.get_section(t["st_shndx"])
    require(section["sh_type"]=="SHT_NOBITS" and t["st_size"]==56 and section["sh_addralign"]==8,"seed layout")
    edge,sites = {},[]
    for key in ("10GlobalSeed9init_slow","20generate_global_seed"):
        o,sym,addresses = p.function(*symbol(key))
        va, = addresses
        require(va not in p.rows and p.frames[va]-va==sym["st_size"],"unique outside foldhash function")
        for j,k,a,s in fields(o,sym):
            if s.name==t.name or key.endswith("init_slow"):
                dst = va+j-a+struct.unpack("<i",read(p.text,va+j,4))[0]
                if k==4:
                    require(p.function(o,s)[1].name.startswith(SEED+"20generate_global_seed"),"named direct callee")
                    edge[va+j] = dst
                else:
                    require(k==9 and s.name==t.name,"storage reference")
                    sites.append(dict(va=va,name=sym.name,offset=j,slot=dst,length=sym["st_size"],
                                      source_sha256=digest(o.get_section(sym["st_shndx"]).data())))
    require(len(sites)==2 and list(edge.values())==[sites[1]["va"]] and sites[0]["va"]!=sites[1]["va"],
            "outside witnesses agree on generator")
    slot, = {x["slot"] for x in sites}
    at = p.got[slot]
    bss = p.text.elffile.get_section_by_name(".bss")
    require(slot==p.slot_for(at) and not at%8 and bss["sh_addr"]<=at<=bss["sh_addr"]+bss["sh_size"]-56,
            "unique RELATIVE to aligned zero storage")
    return slot,dict(static=t.name,storage=at,slot=slot,edge=edge,witnesses=sites)


def shuffle(p,obj,ref,raw):
    j,k,a,s = ref
    value,options = p.literal(*p.resolve(obj,s))
    require(k==2 and a==-5 and len(value)==16 and len(options)>1,"aliased 16-byte vector")
    code,base = bytearray(p.text.data()),p.text["sh_addr"]
    for v in p.rows:
        code[v-base:p.frames[v]-base] = bytes(p.frames[v]-v)
    frames = sorted(p.frames)
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    witnesses = []
    for m in re.finditer(re.escape(raw[j-4:j]),code):
        q = m.end()+base
        dst = q-a+struct.unpack_from("<i",code,m.end())[0]
        if dst not in options or code[m.end()+4]!=raw[j+4]:
            continue
        fn = frames[bisect_right(frames,q)-1]
        if fn in p.rows or q+5>p.frames[fn]:
            continue
        for ins in md.disasm(code[fn-base:q+5-base],fn):
            if ins.address==q-4 and ins.size==9 and ins.mnemonic=="shufpd":
                witnesses.append(dict(va=fn,site=q,destination=dst))
    chosen, = {x["destination"] for x in witnesses}
    require(len({x["va"] for x in witnesses})>=2 and not chosen%16,"independent vector references")
    return chosen,dict(value=value.hex(),options=options,witnesses=witnesses)


def compare(args):
    p = S["Placement"](args.deps)
    compiled,originals = sources(p,args)
    slot,proof = seed(p)
    predicted,controls = {},[]
    for v,row in sorted(p.rows.items()):
        obj,t,body,refs = compiled[row["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j,k,a,s = ref
            if k==2:
                vector,aliases = shuffle(p,obj,ref,body)
                links.append(F["field"](ref,"vector",vector,aliases["value"]))
                controls.extend((v,links[-1],x) for x in aliases["options"] if x!=vector)
            elif s.name==proof["static"]:
                links.append(F["field"](ref,"storage",slot,proof["storage"]))
                controls.append((v,links[-1],p.imports["_rjem_sdallocx"]))
            elif s.name=="_rjem_sdallocx":
                links.append(F["field"](ref,"deallocator",p.imports[s.name],s.name))
                controls.append((v,links[-1],p.imports["_rjem_malloc"]))
            else:
                x,y,hits = p.function(obj,s)
                addr, = hits
                require(k==9 and "reserve_rehash" in s.name and addr not in p.rows and y["st_size"]==1083,
                        "unique reserve helper")
                links.append(F["field"](ref,"callee",p.slot_for(addr),addr))
                controls.append((v,links[-1],slot))
        predicted[v] = links,[]
    rejected = []
    for v,field,dst in controls:
        row = p.rows[v]
        body = compiled[row["source"]["body_sha256"]][2]
        native = read(p.text,v,len(body))
        row["original_equal"] = sum(a==b for a,b in zip(body,native,strict=True))
        j = field["offset"]
        data = struct.pack("<i",dst+field["addend"]-v-j)
        require(native[j:j+4]!=data,"alternate rejected")
        rejected.append(dict(id=row["id"],offset=j,other=dst,encoded=data.hex()))
    inputs = dict(baseline_sha256=Z["REGISTRY"],wave4=W4_RECORDS,source_archive=W4_CODE,lock=LOCK,
                  manifest=MANIFEST,representatives=originals,storage=proof,vector=aliases,controls=rejected)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    partial = json.loads(result["partial-comparison.json"])
    require(len(json.loads(result["linked-comparison.json"])["records"])==15 and
            partial["all_fields"]==dict(relocations=29,placed=27,unresolved=2) and
            [r["unresolved"] for r in partial["records"]]==[[[562,"rejected"]]]*2,
            "preserve both reserve specialization negatives")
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
