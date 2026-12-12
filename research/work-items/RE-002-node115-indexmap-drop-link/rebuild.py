"""Recover raw hash table panic sites for IndexMap and IndexSet drops."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
import re
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
F = runpy.run_path(str(PACKET.parent/"RE-002-node115-fmt-string-link/rebuild.py"))
Z,S,T,digest,fields,require,read = (F[k] for k in ("Z","S","T","digest","fields","require","read"))
CENSUS = "9d547a0cecce39ab862f714ae5c1b4f3a8974c3b7f6fa48206091e9c6fc6540f"
LOCK = "33c2bc1015681071a211ed9739f65194583115291b8e092ccde7d940e3c98bf4"
SUFFIX = b"/hashbrown-0.15.2/src/raw/mod.rs"
LOCATION = b"/z_vendor"+SUFFIX


def sources(p,args):
    registry = args.registry.read_bytes()
    previous = (args.vd/"windows.json").read_bytes()
    lock = (args.vd/"harness/Cargo.lock").read_bytes()
    require(digest(registry)==Z["REGISTRY"] and digest(previous)==CENSUS and digest(lock)==LOCK,
            "previous records")
    reg = {w["start"]:w for w in json.loads(registry)["windows"]}
    p.rows,p.got_options = {},{}
    templates = {}
    for w in json.loads(previous)["records"]:
        if w["crate"]!="indexmap" or "drop_in_place" not in w["source_symbol"]:
            continue
        v = w["start"]
        key = w["source_body_sha256"]
        r = reg[v]
        require(w["id"]==r["id"] and key==r["source"]["body_sha256"]!=r["target_body_sha256"] and
                w["end"]==r["end"]==p.frames[v]==v+w["bytes"] and v not in p.rows,"registered FDE")
        p.rows[v] = dict(r,alternate_id=w["id"],original_equal=w["raw_equal_bytes"])
        require(templates.setdefault(key,w)["relocations"]==w["relocations"],"common layout")
    require(len(p.rows)==312 and len(templates)==23,"all wave 20 drop templates")
    aliases = defaultdict(list)
    p.symbols = {}
    for path in sorted(args.deps.glob("hl_w20_vd_bin*-*.rcgu.o")):
        if not path.name.split(".")[1].startswith(("hl_w20_vd_lib","hl_w20_vd_bin","core-")):
            continue
        if path.read_bytes()[:4]!=b"\x7fELF":
            continue
        syms,_ = T["objects"]([path])
        p.symbols.update(syms)
        for n,(o,t) in syms.items():
            if "drop_in_place" not in n or "indexmap" not in n or t["st_info"]["type"]!="STT_FUNC":
                continue
            raw = o.get_section(t["st_shndx"]).data()
            key = digest(raw)
            if key in templates:
                aliases[key].append((o,t,raw))
    compiled = {}
    identities = []
    for key,w in templates.items():
        require(key in aliases,"compiled template")
        matches = sorted(aliases[key],key=lambda z:(T["report_name"](z[1].name)!=w["source_symbol"],
                                                   z[0].filename,T["report_name"](z[1].name)))
        obj,t,raw = matches[0]
        refs = fields(obj,t)
        expected = [(f["offset"],f["kind"],f["addend"],f["width"]) for f in w["relocations"]]
        require(t["st_value"]==0 and t["st_size"]==len(raw)==w["bytes"] and
                [(j,k,a,4) for j,k,a,s in refs]==expected,"source extent and fields")
        require(all(raw[j:j+4]==bytes(4) and k in (2,4,9) and a==-4 for j,k,a,s in refs),"PC-relative fields")
        locations = [S["R"]["source_location"](*p.resolve(obj,s)) for j,k,a,s in refs if k==2]
        require([(l,c) for path,l,c in locations if path.endswith(SUFFIX)]==[(2489,9),(169,43)],
                "raw table overflow pair")
        require(len(locations)==2,"location fields")
        compiled[key] = obj,t,raw,refs
        identities.append(dict(sha256=key,representative=w["source_symbol"],compiled=T["report_name"](t.name),
                               matches=len(matches)))
    return compiled,identities


def location_options(p,line,col):
    require(p.ro.count(LOCATION+b"\0")==1,"unique vendor path")
    end = p.ro.index(LOCATION+b"\0")+len(LOCATION)
    begin = p.ro.rindex(b"\0",0,end)+1
    data = struct.pack("<QQII",0,end-begin,line,col)
    lo = p.relro["sh_addr"]
    options = [k for k,v in p.slots.items() if v==p.base+begin and lo<=k<=lo+p.relro["sh_size"]-24 and
               read(p.relro,k,24)==data]
    require(len(options)==8,"all descriptor copies")
    return sorted(options)


def panic_sites(p,compiled):
    slots = set()
    for obj,t,raw,refs in compiled.values():
        j1,j2 = [j for j,k,a,s in refs if k==2]
        require(j2==j1+9 and raw[j1-3:j1]==raw[j2-3:j2]==b"\x48\x8d\x3d" and
                raw[j1+4:j2-3]==b"\xeb\x07" and raw[j2+4:j2+6]==b"\xff\x15","compiler sequence")
        (s,) = [s for j,k,a,s in refs if j==j2+6 and k==9 and s.name.endswith("panic_const_add_overflow")]
        slots.add(Z["H"]["G"]["core_slot"](p,*p.resolve(obj,s)))
    slot, = slots
    opts = [location_options(p,l,c) for l,c in ((2489,9),(169,43))]
    # Remove the complete measured set before looking for independently
    # compiled occurrences of LEA / JMP +7 / LEA / indirect CALL.
    code = bytearray(p.text.data())
    base = p.text["sh_addr"]
    for v,r in p.rows.items():
        code[v-base:r["end"]-base] = bytes(r["end"]-v)
    starts = sorted(p.frames)
    sites = []
    pattern = rb"\x48\x8d\x3d....\xeb\x07\x48\x8d\x3d....\xff\x15...."
    for match in re.finditer(pattern,code,re.S):
        q = base+match.start()
        dst = [q+j+4+struct.unpack_from("<i",match[0],j)[0] for j in (3,12,18)]
        if dst[0] not in opts[0] or dst[1] not in opts[1] or dst[2]!=slot:
            continue
        anchor = starts[bisect_right(starts,q)-1]
        if p.frames[anchor]<q+22:
            continue
        require(anchor not in p.rows,"outside FDE")
        sites.append((q,anchor,dst[:2]))
    pairs = {tuple(pair) for q,anchor,pair in sites}
    require(len(pairs)==8 and all(len({pair[i] for pair in pairs})==8 for i in range(2)),"descriptor bijection")
    return sites,dict(options=opts,panic_slot=slot,panic=p.got[slot],outside_count=len(sites),
                      pairs=sorted(pairs))


def compare(args):
    p = S["Placement"](args.deps)
    compiled,identities = sources(p,args)
    sites,stats = panic_sites(p,compiled)
    addresses = [s[0] for s in sites]
    predicted,support = {},{}
    for v,r in sorted(p.rows.items()):
        key = r["source"]["body_sha256"]
        obj,t,raw,refs = compiled[key]
        idx = bisect_left(addresses,v)
        before,after = sites[idx-1:idx+1]
        for q,anchor,pair in (before,after):
            support[q] = (anchor,pair)
        nearest = min((before,after),key=lambda z:abs(z[0]-v))
        proposals,unknown = [],[]
        loc = 0
        for ref in refs:
            j,k,a,s = ref
            if k==2:
                out = F["field"](ref,"location",nearest[2][loc],[before[0],after[0]])
                if before[2]!=after[2]:
                    out["basis"] = "trial"
                loc += 1
            elif s.name in ("_rjem_sdallocx","_Unwind_Resume"):
                require(k==(9 if s.name=="_rjem_sdallocx" else 4),"external transfer")
                out = F["field"](ref,"allocator" if k==9 else "unwind",p.imports[s.name],s.name)
            elif k==9:
                require(s.name.endswith(("panic_const_add_overflow","panic_in_cleanup")),"panic branch")
                dst = Z["H"]["G"]["core_slot"](p,*p.resolve(obj,s))
                out = F["field"](ref,"GOT",dst,p.got[dst])
            else:
                require(k==4,"unplaced helper")
                unknown.append((j,T["report_name"](s.name)))
                continue
            proposals.append(out)
        predicted[v] = proposals,unknown
    negative = []
    for v,(links,unknown) in predicted.items():
        both = [f for f in links if f["role"]=="location"]
        actual = tuple(f["destination"] for f in both)
        require(actual in stats["pairs"],"complete location pair")
        alternative = stats["pairs"][(stats["pairs"].index(actual)+1)%len(stats["pairs"])]
        wrong = []
        for f,dst in zip(both,alternative,strict=True):
            j = f["offset"]
            data = struct.pack("<i",dst+f["addend"]-j-v)
            require(data!=read(p.text,v+j,4),"different valid pair")
            wrong.append(data.hex())
        negative.append(dict(id=p.rows[v]["id"],alternative=alternative,fields=wrong))
    inputs = dict(other_pairs=negative,baseline_sha256=Z["REGISTRY"],census=CENSUS,lock=LOCK,templates=identities,locations=stats,
                  outside=[dict(site=q,function=anchor,pair=pair) for q,(anchor,pair) in sorted(support.items())])
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    direct = json.loads(result["linked-comparison.json"])["records"]
    rest = json.loads(result["partial-comparison.json"])
    require(len(direct)==151 and len(rest["records"])==161 and not rest["rejected"] and
            sum(all(f["basis"]=="direct" for f in row["fields"]) for row in direct)==149,
            "complete, trial and partial split")
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
