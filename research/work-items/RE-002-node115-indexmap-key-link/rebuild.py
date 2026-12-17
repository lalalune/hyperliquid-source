"""Use typed key probes and disjoint entry methods to predict IndexMap lookups."""
from bisect import bisect_right
from collections import defaultdict
import argparse
import json
from pathlib import Path
import runpy
import struct
import capstone

PACKET = Path(__file__).resolve().parent
V = runpy.run_path(str(PACKET.parent/"RE-002-node115-indexmap-version-link/rebuild.py"))
R,Z,S,T,F,digest,fields,require,read = (V[k] for k in ("R","Z","S","T","F","digest","fields","require","read"))
PROBE = "db0304eb533ca5cd0e9a8090c56fdf899b6e03f369d44fa5e947fcd1b48ea0e7"


def select(w):
    name = w["source_symbol"]
    return w["crate"]=="indexmap" and ("3get17h" in name and w["bytes"]>147 or
                                      "12get_index_of17h" in name and w["bytes"]==176)


def templates(p,args,baseline):
    require(digest((PACKET/"probe.rs").read_bytes())==PROBE,"typed source")
    syms,_ = T["objects"](sorted(args.probe.glob("indexmap_key.indexmap_key.*.rcgu.o")))
    p.symbols.update(syms)
    roles = defaultdict(dict)
    hashes = {}
    outside = {}
    for name,(obj,t) in sorted(syms.items()):
        if "indexmap3map25IndexMap" not in name or t["st_info"]["type"]!="STT_FUNC":
            continue
        raw = obj.get_section(t["st_shndx"]).data()
        key = digest(raw)
        if "4hash17h" in name and len(raw)==363:
            fn,_,hits = p.function(obj,t)
            require(t["st_size"]==363 and t["st_value"]==0 and len(fields(obj,t))==1,"typed hash")
            width = struct.unpack_from("<I",raw,109)[0]
            require(width in (16,20) and raw[108]==0xba,"byte slice width")
            hashes[width] = dict(unlinked=key,options=sorted(hits))
        if "5entry17h" in name and len(raw)==157:
            for v in p.function(obj,t)[2]:
                if v in p.exclude:
                    continue
                refs = fields(obj,t)
                require(t["st_size"]==len(raw) and not t["st_value"] and
                        [(j,k,a) for j,k,a,s in refs]==[(29,4,-4),(88,4,-4)],"entry relocations")
                dests = [v+j-a+struct.unpack("<i",read(p.text,v+j,4))[0] for j,k,a,s in refs]
                if not all(dst in p.frames for dst in dests):
                    continue
                try:
                    options = [p.function(obj,s)[2] for j,k,a,s in refs]
                except ValueError:
                    continue
                if not all(dst in opts for dst,opts in zip(dests,options,strict=True)):
                    continue
                predicted = bytearray(raw)
                for (j,k,a,s),dst in zip(refs,dests,strict=True):
                    struct.pack_into("<i",predicted,j,dst+a-v-j)
                require(predicted==read(p.text,v,len(raw)),"outside entry bytes")
                outside[v] = dict(function=v,hash=dests[0],find=dests[1],unlinked=key,observed=digest(predicted))
        if key not in baseline:
            continue
        refs = fields(obj,t)
        require(t["st_size"]==len(raw) and not t["st_value"] and
                [(j,k,a) for j,k,a,s in refs]==[(j,k,a) for j,k,a,s in baseline[key][3]],
                "same extent, unlinked bytes and relocations")
        role, = [x for x in ("3get","7get_mut","12get_index_of") if x+"17h" in name]
        roles[key].setdefault(role,(obj,t,raw,refs))
    require(len(hashes[20]["options"])==3 and len(hashes[16]["options"])==1,"hash aliases and width control")
    require(set(roles)==set(baseline) and sum(map(len,roles.values()))==13,"all get and mutable variants")
    require(sorted(r["hash"] for r in outside.values())==hashes[20]["options"],"one outside entry per hash")
    return roles,hashes,outside


def external(p,hashes,finds,locations):
    labels,calls,_ = S["external_refs"](p.text,p.exclude,set(hashes)|set(finds))
    wanted = defaultdict(dict)
    ordered = sorted(p.frames)
    for index,dests,width in ((labels,locations,7),(calls,set(hashes)|set(finds),5)):
        for dst in dests:
            for q in index[dst]:
                fn = ordered[bisect_right(ordered,q)-1]
                if fn not in p.exclude and q+width<=p.frames[fn]:
                    wanted[fn][q] = dst
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    pairs = defaultdict(list)
    sites = defaultdict(list)
    for fn,refs in sorted(wanted.items()):
        if not set(refs.values()).intersection(hashes):
            continue
        active = None
        for ins in md.disasm(read(p.text,fn,p.frames[fn]-fn),fn):
            q = ins.address
            dst = refs.get(q)
            if ins.mnemonic=="call":
                if dst in hashes and ins.size==5 and ins.operands[0].imm==dst:
                    active = q,dst
                elif active and dst in finds and ins.size==5 and ins.operands[0].imm==dst and q-active[0]<96:
                    pairs[active[1],dst].append((fn,active[0],q))
                elif (active and p.frames[fn]-fn==205 and ins.size==5 and q-active[0]==36 and
                      p.frames.get(ins.operands[0].imm,0)-ins.operands[0].imm in (300,316)):
                    # Other stride specializations share the same two-CALL
                    # sequence but need not be in the measured lookup set.
                    pass
                else:
                    active = None
            if active and dst in locations and ins.mnemonic=="lea" and ins.size==7 and q-active[0]<180:
                op = ins.operands[1]
                require(op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP and
                        q+7+op.mem.disp==dst,"outside map descriptor")
                sites[active[1],dst].append((fn,active[0],q))
    return pairs,sites


def resolve(p,roles,hashes,outside,markers):
    gets = markers[0]["addresses"]
    mutable = markers[1]["addresses"]
    find_sets = {}
    for key,variants in roles.items():
        for obj,t,raw,refs in variants.values():
            (h,f) = [s for j,k,a,s in refs if k==4]
            require(sorted(p.function(obj,h)[2])==hashes[20]["options"],"20-byte key helper")
            found = sorted(p.function(obj,f)[2])
            require(find_sets.setdefault(key,found)==found,"common typed find")
    finds = {v for seq in find_sets.values() for v in seq}
    pairs,sites = external(p,hashes[20]["options"],finds,set(gets+mutable))
    groups = {}
    for entry,record in sorted(outside.items()):
        h = record["hash"]
        candidates = [(dst,seq) for dst in gets if dst+24 in mutable and
                      (seq:=[s for s in sites[h,dst] if abs(s[1]-entry)<=4096])]
        if candidates:
            loc,support = candidates[0]
            require(len(candidates)==1,"outside helper with one local descriptor")
        else:
            # No local get with an outside LEA. Connect the entry's find to
            # the adjacent get, get_mut and core descriptors in RELRO.
            fn = record["find"]
            locs = []
            data = read(p.text,fn,p.frames[fn]-fn)
            md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
            md.detail = True
            for ins in md.disasm(data,fn):
                if ins.mnemonic=="lea" and ins.size==7 and ins.operands[1].mem.base==capstone.x86.X86_REG_RIP:
                    x = ins.address+7+ins.operands[1].mem.disp
                    if R["descriptor"](p,x)==(R["CORE"],59,35):
                        locs.append((ins.address,x-48))
            q,loc = next(iter(locs))
            require(len(locs)==1 and loc in gets and loc+24 in mutable,"contiguous map descriptors")
            support = [(fn,q,loc+48)]
        groups[h] = dict(entry=entry,location=loc,proof=support,mutable=sites[h,loc+24])
    return groups,find_sets,pairs


def usage(p,finds):
    twins, = {tuple(opts) for opts in finds.values() if len(opts)==2 and all(p.frames[x]-x==300 for x in opts)}
    tested = {v for v,row in p.rows.items() if tuple(finds[row["source"]["body_sha256"]])==twins or
              row["end"]-v==213}
    _,calls,_ = S["external_refs"](p.text,p.exclude,tested|set(twins))
    frames = sorted(p.frames)
    evidence = defaultdict(dict)
    for dst,seq in calls.items():
        for q in seq:
            fn = frames[bisect_right(frames,q)-1]
            if fn not in p.exclude and q+5<=p.frames[fn]:
                evidence[fn][q] = dst
    # Check instruction boundaries and branch operands. A write to the
    # returned value distinguishes get_mut in the specific layouts below.
    stores,paired = defaultdict(list),defaultdict(list)
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for fn,refs in sorted(evidence.items()):
        if not set(refs.values()) & tested:
            continue
        body = read(p.text,fn,p.frames[fn]-fn)
        ops = {addr:(size,name,arg) for addr,size,name,arg in md.disasm_lite(body,fn)}
        valid = {q:dst for q,dst in refs.items() if ops.get(q)==(5,"call",hex(dst))}
        for q,dst in valid.items():
            if dst not in tested:
                continue
            for other in twins:
                sites = [pos for pos,callee in valid.items() if callee==other]
                if sites:
                    paired[dst,other].append(dict(function=fn,lookup=q,find=sites))
            after = body[q+5-fn:q+42-fn]
            if after.startswith(bytes.fromhex("4885c07410488b48084883f9014883d1ff48894808")):
                store = q+22
                kind = "rax+8"
            elif (after.startswith(bytes.fromhex("66c744244036004885c074264889c3488d7c2440e8")) and
                  after[25:37]==bytes.fromhex("0fb6433d3c02751c4488633d")):
                store = q+38
                kind = "rbx+61"
            else:
                continue
            require(ops[store][1]=="mov" and ops[store][2].split(",")[0].endswith(
                    "[rax + 8]" if kind=="rax+8" else "[rbx + 0x3d]"),"returned reference write")
            stores[dst].append(dict(function=fn,site=q,store=store,base=kind))
    return stores,paired


def compare(args):
    p = S["Placement"](args.deps)
    releases,_ = V["versions"](p,args)
    baseline,aliases = R["sources"](p,args,select)
    require(len(p.rows)==17 and len(baseline)==7,"registered lookup subset")
    p.exclude = {w["start"]:w for w in json.loads((args.vd/"windows.json").read_bytes())["records"]
                 if w["crate"]=="indexmap" and "drop_in_place" not in w["source_symbol"]}
    require(len(p.exclude)==68 and p.rows.keys()<=p.exclude.keys(),"outside witness exclusions")
    # The census harness can match the caller shape with a different Hash
    # implementation. Preserve that negative before loading the typed objects.
    previous = {}
    for key,(obj,t,raw,refs) in baseline.items():
        hash_ref = next(s for j,k,a,s in refs if k==4)
        x,y = p.resolve(obj,hash_ref)
        sec = x.get_section(y["st_shndx"])
        require("4hash17h" in sec.name,"original hash reference")
        try:
            hits = p.function(obj,hash_ref)[2]
        except ValueError as error:
            require(str(error).startswith("no matching callee"),"actual fixed-byte mismatch")
            hits = []
        previous[key] = dict(length=sec["sh_size"],unlinked=digest(sec.data()),compatible=sorted(hits))
    roles,hashes,outside = templates(p,args,baseline)
    groups,finds,pairs = resolve(p,roles,hashes,outside,releases["2.10.0"]["markers"])
    stores,paired = usage(p,finds)
    decisions,compiled,predicted = {},{},{}
    for v,row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        h, = [h for h,group in groups.items() if abs(v-group["entry"])<4096]
        group = groups[h]
        role = "12get_index_of" if "12get_index_of" in roles[key] else "3get" if v<h else "7get_mut"
        obj,t,raw,refs = roles[key][role]
        # Mutable and shared methods can have identical compiler bytes.
        # Store per-row compiler symbols separately below.
        common = compiled.setdefault(key,(obj,t,raw,refs))
        require(common[2]==raw and [(j,k,a) for j,k,a,s in common[3]]==[(j,k,a) for j,k,a,s in refs],
                "identical get and get_mut section bytes and relocation shape")
        opts = finds[key]
        trial = []
        if len(opts)==1:
            find, = opts
        else:
            candidates = [dst for dst in opts if pairs[h,dst]]
            if len(candidates)==1:
                find, = candidates
            else:
                find = max(opts,key=lambda dst:len(pairs[h,dst]))
                trial.append("find alternatives")
        if role=="7get_mut" and not any(abs(s[1]-v)<4096 for s in group["mutable"]):
            trial.append("method order only")
        original = trial.copy()
        extra = {}
        if "method order only" in trial and stores[v]:
            extra["writes"] = stores[v]
            trial.remove("method order only")
        if "find alternatives" in trial:
            confirmed = [dst for dst in opts if len({r["function"] for r in paired[v,dst]})>=2]
            if confirmed and all(not paired[v,x] for x in opts if x!=find):
                require(confirmed==[find],"outside callers agree on the same alias")
                extra["outside_pairs"] = paired[v,find]
                trial.remove("find alternatives")
        support = dict(hash=h,find=find,role=role,options=opts,trial=trial,entry=group["entry"],
                       initial_trial=original,extra=extra,
                       symbol=T["report_name"](t.name),member=obj.filename)
        decisions[row["id"]] = support
        links = []
        call = 0
        for ref in refs:
            j,k,a,s = ref
            if k==4:
                dst = (h,find)[call]
                out = F["field"](ref,("hash","find")[call],dst,group["entry"])
                if call and "find alternatives" in trial:
                    out["basis"] = "trial"
                call += 1
            elif k==2:
                prop = V["key_for"](p,obj,s)
                require(prop==((V["MAP"],820,30) if role=="7get_mut" else (V["MAP"],762,26)),
                        "compiled map location")
                dst = group["location"]+(24 if role=="7get_mut" else 0)
                out = F["field"](ref,"location",dst,R["display"](prop))
                if "method order only" in trial:
                    out["basis"] = "trial"
            else:
                out = R["static_link"](p,obj,ref,{})
            links.append(out)
        predicted[v] = links,[]
    controls = []
    for v,(links,unknown) in predicted.items():
        row = p.rows[v]
        decision = decisions[row["id"]]
        wrong = {}
        for f in links:
            j = f["offset"]
            opts = {"hash":hashes[16]["options"]+hashes[20]["options"],
                    "find":decision["options"]}
            if f["role"]=="location":
                loc = groups[decision["hash"]]["location"]
                opts["location"] = [loc,loc+24]
            for dst in opts.get(f["role"],[]):
                if dst==f["destination"]:
                    continue
                data = struct.pack("<i",dst+f["addend"]-v-j)
                wrong[dst] = dict(offset=j,displacement=data.hex(),mismatches=sum(x!=y for x,y in
                                  zip(data,read(p.text,v+j,4),strict=True)))
        controls.append(dict(id=row["id"],alternates=wrong))
    inputs = dict(baseline_sha256=Z["REGISTRY"],census=R["CENSUS"],lock=V["LOCK"],
                  templates=aliases,original_hashes=previous,probe=PROBE,hashes=hashes,entries=outside,groups=groups,
                  pairs=[dict(hash=h,find=f,witnesses=seq) for (h,f),seq in sorted(pairs.items()) if seq],
                  decisions=decisions,controls=controls)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    report = json.loads(result["linked-comparison.json"])
    for w in report["records"]:
        assignment = decisions[w["id"]]
        w.update(member=assignment["member"],symbol=assignment["symbol"])
    result["linked-comparison.json"] = (json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
    rest = json.loads(result["partial-comparison.json"])
    require(len(report["records"])==15 and len(rest["records"])==len(rest["rejected"])==2 and
            all(f["basis"]=="direct" for r in report["records"] for f in r["fields"]) and
            len([d for d in decisions.values() if d["extra"]])==3,"caller split and independent witnesses")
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
