"""Place the Wave 4 lookup families and one Wave 20 caller using public indexmap 2.10."""
from bisect import bisect_left
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
N = runpy.run_path(str(PACKET.parent/"RE-002-node115-indexmap-nested-link/rebuild.py"))
R,V,Z,S,T,F,digest,fields,require,read = (N[k] for k in ("R","V","Z","S","T","F","digest","fields","require","read"))
W4 = PACKET.parent/"RE-002-node115-thinlto-wave4-census"
W4_RECORDS = "e10d28380eb8adb98bd7f5b9acea5d0927ba357445c71b61eba431e7995c7ba4"
W4_CODE = "2c1b3154a658b8c0714ff25b8cdcb61c2d884e5d325396919cedf9dbd2924b16"
PROBE = "69a61c069971cd8ef2b922e3e7e2873d1625366fad8d89d96886b5f52bc62ad1"


def sources(p,args):
    V["versions"](p,args)
    raw = (W4/"bodies.bin").read_bytes()
    records = (W4/"census.json").read_bytes()
    require(digest(records)==W4_RECORDS and digest(raw)==W4_CODE and
            digest((PACKET/"probe.rs").read_bytes())==PROBE,"pinned census and probe")
    reg = {r["start"]:r for r in json.loads(args.registry.read_bytes())["windows"]}
    def select(w):
        return w["crate"]=="indexmap" and "12get_index_of" in w["source_symbol"] and w["bytes"]==89
    older,_ = R["sources"](p,args,select)
    wrapper, = p.rows
    wanted = {key:[(j,k,a) for j,k,a,s in refs] for key,(_,_,_,refs) in older.items()}
    originals = {}
    for w in json.loads(records)["records"]:
        if not ((w["crate"]=="indexmap" and "12get_index_of" in w["symbol"]) or
                (w["crate"]=="hashbrown" and "4find17h" in w["symbol"])):
            continue
        v = w["start"]
        r = reg[v]
        size = w["end"]-v
        body = raw[w["source_offset"]:w["source_offset"]+size]
        key = digest(body)
        require(r["id"]==f"node115-w4-thinlto-vendored-crates-{v:x}" and r["end"]==p.frames[v]==w["end"] and
                key==w["source_body_sha256"]==r["source"]["body_sha256"]!=r["target_body_sha256"]==w["target_body_sha256"],
                "original registered section")
        layout = [(x["offset"],x["kind"],x["addend"]) for x in w["relocations"]]
        require(wanted.setdefault(key,layout)==layout and all(x["width"]==4 for x in w["relocations"]),
                "Wave 4 relocation layout")
        p.rows[v] = dict(r,alternate_id=r["id"])
        originals[r["id"]] = dict(versions=w["candidate_versions"],symbol=w["symbol"])
    require(len(p.rows)==8 and len(wanted)==4,"two cohorts")
    syms,_ = T["objects"](sorted(args.probe.glob("indexmap_four.indexmap_four.*.rcgu.o")))
    p.symbols.update(syms)
    compiled,control = {},[]
    for name,(obj,t) in sorted(syms.items()):
        if t["st_info"]["type"]!="STT_FUNC":
            continue
        body = obj.get_section(t["st_shndx"]).data()
        key = digest(body)
        if key not in wanted:
            continue
        refs = fields(obj,t)
        require(t["st_size"]==len(body) and not t["st_value"] and
                [(j,k,a) for j,k,a,s in refs]==wanted[key] and
                all(a==-4 and body[j:j+4]==bytes(4) for j,k,a,s in refs),"compiler extent and raw fields")
        if len(body)==89:
            target = refs[-1][3]
            x,y = p.resolve(obj,target)
            inner = digest(x.get_section(y["st_shndx"]).data())
            if inner not in wanted:
                control.append(inner)
                continue
        compiled.setdefault(key,(obj,t,body,refs))
    require(set(compiled)==set(wanted) and control,"all typed sections and incompatible caller specialization")
    return compiled,wrapper,originals,sorted(set(control))


def delegate(p,source,wrapper,calls):
    obj,t,body,refs = source
    h,f = [p.function(obj,s) for j,k,a,s in refs if k==4]
    hash_addr, = h[2]
    opts = sorted(f[2])
    require(len(opts)==3 and all(v in p.rows for v in opts),"aliases of 24-byte-stride lookup")

    def callers(v):
        return sorted({f for q,f in calls[v]})
    # The caller passes map +0x48 directly and accesses the other two
    # 72-byte maps through inlined hash and core calls.
    fn, = callers(wrapper)
    transfers,ops = N["disassemble"](p,fn)
    site, = transfers[wrapper]
    require(ops[site-12]==("add","r12, 0x48") and ops[site-3]==("mov","rdi, r12"),"map at +72")
    siblings = {}
    for dst,sites in transfers.items():
        for q in sites:
            for offset in (144,216):
                if q-21 in transfers[hash_addr] and ops.get(q-11)==("lea",f"rdi, [r12 + {hex(offset)}]"):
                    require(siblings.setdefault(offset,dst)==dst,"consistent sibling map")
    require(set(siblings)=={144,216} and len(set(siblings.values()))==2,"two separate other layouts")
    witnesses = []
    for dst in opts:
        for parent in callers(dst):
            direct,op = N["disassemble"](p,parent)
            rows = {}
            for offset,callee in {72:dst,**siblings}.items():
                for q in direct[callee]:
                    if op.get(q-6)!=("mov","rdi, r13") or q-16 not in direct[hash_addr]:
                        continue
                    lea = [addr for addr,ins in op.items() if q-48<=addr<q-16 and
                           ins==("lea",f"r13, [rbp + {hex(offset)}]")]
                    if len(lea)==1:
                        rows[offset] = dict(base=lea[0],hash=q-16,site=q,callee=callee)
            if len(rows)==3:
                witnesses.append(dict(function=parent,rows=rows))
    chosen, = {x["rows"][72]["callee"] for x in witnesses}
    require(witnesses and all(x["function"]!=fn for x in witnesses),"outside map triple")
    return (hash_addr,chosen),dict(hash=hash_addr,opts=opts,caller=fn,site=site,other=siblings,witnesses=witnesses)


def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    compiled,wrapper,originals,wrong = sources(p,args)
    excluded = {r["start"]:r for r in json.loads((args.vd/"windows.json").read_bytes())["records"]
                if r["crate"] in ("hashbrown","indexmap")}
    edges,external,calls,sets,components,bridges,enclosed = V["A"]["groups"](p,R["PATHS"],excluded)
    delegated,chain = delegate(p,compiled[p.rows[wrapper]["source"]["body_sha256"]],wrapper,calls)
    anchor = (R["RAW"],1886,29)
    sites = sorted(edges[anchor])
    support,predicted,controls = {},{},[]
    for v,row in sorted(p.rows.items()):
        source = compiled[row["source"]["body_sha256"]]
        obj,t,body,refs = source
        if v==wrapper:
            links = [F["field"](ref,"callee",dst,chain["caller"]) for ref,dst in zip(refs,delegated,strict=True)]
            tests = [(links[1],dst) for dst in chain["opts"] if dst!=delegated[1]]
        else:
            idx = bisect_left(sites,(v,))
            left,right = sites[idx-1:idx+1]
            require(left[1]!=right[1],"separate outside FDEs")
            group = components[left[2]]
            table = sets[group]
            support[v] = dict(before=left,after=right,group=group)
            if left[2]!=right[2]:
                matches = [(q,owner,external[owner]) for q,owner in calls[v] if owner!=left[1] and
                           any(dst==left[2] for _,dst in external[owner])]
                require(len(body)==300 and matches and all(components[d]==group for _,_,seq in matches for _,d in seq),
                        "outside direct callers agree with the previous lookup")
                support[v]["callers"] = matches
            links = []
            for ref in refs:
                j,k,a,s = ref
                if k==2:
                    key = V["key_for"](p,obj,s)
                    links.append(F["field"](ref,"location",table[key],R["display"](key)))
                else:
                    links.append(R["static_link"](p,obj,ref,table))
            chosen, = [f for f in links if f["destination"]==left[2]]
            tests = [(chosen,tab[anchor]) for g,tab in sets.items() if g!=group and anchor in tab]
        predicted[v] = links,[]
        controls.append((v,tests))
    rejected = []
    for v,tests in controls:
        row = p.rows[v]
        body = compiled[row["source"]["body_sha256"]][2]
        if v!=wrapper:
            native = read(p.text,v,len(body))
            row["original_equal"] = sum(a==b for a,b in zip(body,native,strict=True))
        for field,dst in tests:
            j = field["offset"]
            data = struct.pack("<i",dst+field["addend"]-v-j)
            require(read(p.text,v+j,4)!=data,"alternates rejected")
            rejected.append(dict(id=row["id"],offset=j,other=dst,encoded=data.hex()))
    inputs = dict(baseline_sha256=Z["REGISTRY"],census=R["CENSUS"],wave4=W4_RECORDS,source_archive=W4_CODE,
                  lock=V["LOCK"],probe=PROBE,representatives=originals,excluded_hashes=wrong,
                  maps=chain,brackets=support,controls=rejected)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(len(json.loads(result["linked-comparison.json"])["records"])==8 and
            json.loads(result["partial-comparison.json"])["all_fields"]=={"unresolved":0,"relocations":58,"placed":58},
            "complete two-wave cohort")
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("new",type=Path)
    parser.add_argument("archives",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("probe",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
