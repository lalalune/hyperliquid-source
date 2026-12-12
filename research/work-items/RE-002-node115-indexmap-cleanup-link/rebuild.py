"""Bind further IndexMap cleanup calls using independently compiled Vec drops."""
import argparse
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
import json
from pathlib import Path
import re
import runpy
import struct

PACKET = Path(__file__).resolve().parent
PRIOR = PACKET.parent/"RE-002-node115-indexmap-drop-link"
D = runpy.run_path(str(PRIOR/"rebuild.py"))
Z,S,T,F,fields,digest,read,require = (D[k] for k in ("Z","S","T","F","fields","digest","read","require"))
LINKED = "6381eaa31fec20640a6de714aff4a5a739caffd4ddef9cca96f19b40dca9e8a9"
PARTIAL = "4a06abf2aabd80391b7d42009484d5c09ff86ce722e29efda1925f9c792c5a5f"


def previous(p,args):
    compiled,_ = D["sources"](p,args)
    linked,partial = [(PRIOR/(k+"-comparison.json")).read_bytes() for k in ("linked","partial")]
    require(digest(linked)==LINKED and digest(partial)==PARTIAL,"previous comparisons")
    rows = [r for r in json.loads(linked)["records"] if any(f["basis"]=="trial" for f in r["fields"])]
    rows.extend(json.loads(partial)["records"])
    by_id = {r["id"]:v for v,r in p.rows.items()}
    old = {by_id[r["id"]]:r for r in rows}
    require(len(old)==163,"161 partial and two trials")
    return compiled,old


def more_sites(p,compiled):
    sites,stats = D["panic_sites"](p,compiled)
    # Also admit a second outside branch form. After an extra comparison
    # and JBE, both LEAs still supply RDI to the same checked panic slot.
    code = bytearray(p.text.data())
    base = p.text["sh_addr"]
    for v,r in p.rows.items():
        code[v-base:r["end"]-base] = bytes(r["end"]-v)
    pattern = (rb"\x48\x8d\x3d....\xeb\x0d\x49\x83[\xf8-\xff]\xee\x76."
               rb"\x48\x8d\x3d....\xff\x15....")
    extra = []
    starts = sorted(p.frames)
    for match in re.finditer(pattern,code,re.S):
        q = base+match.start()
        anchor = starts[bisect_right(starts,q)-1]
        dest = [q+j+4+struct.unpack_from("<i",match[0],j)[0] for j in (3,18,24)]
        if p.frames[anchor]<q+28 or tuple(dest[:2]) not in stats["pairs"] or dest[2]!=stats["panic_slot"]:
            continue
        require(anchor not in p.rows and match[0][7:9]==b"\xeb\x0d","outside panic site")
        extra.append((q,anchor,dest[:2]))
    return sorted(sites+extra),extra


def template(p,source):
    obj,t,raw,refs = source
    direct = [r for r in refs if r[1]==4 and r[3].name!="_Unwind_Resume"]
    # The direct cleanup edge is the second of two or three branch fields
    # when the normal path also invokes a separate drop implementation.
    j,k,a,s = direct[int(len(direct)>1)]
    owner,fn,opts = p.function(obj,s)
    body = owner.get_section(fn["st_shndx"]).data()
    callee = fields(owner,fn)
    require(fn["st_size"]==len(body) and not fn["st_value"] and len(direct) in (1,2,3),
            "complete cleanup template")
    normal = {off for off,k,a,r in direct if off!=j}
    shared = [p.resolve(obj,r) for off,k,a,r in direct if off!=j]
    require(all(pair==shared[0] for pair in shared),"common source symbol")
    known,repeated = [],[]
    for off,k,a,r in callee:
        require(a==-4 and k in (4,9) and body[off:off+4]==bytes(4),"cleanup field")
        if r.name in ("_Unwind_Resume","_rjem_sdallocx"):
            dest = p.imports[r.name]
        elif k==9 and r.name.endswith("panic_in_cleanup"):
            dest = Z["H"]["G"]["core_slot"](p,*p.resolve(owner,r))
        else:
            require(k==4 and shared and p.resolve(owner,r)==shared[0] and body[off-1]==0xe8,
                    "same symbol in caller and cleanup")
            repeated.append(off)
            continue
        known.append((off,dest))
    require(len(repeated)==len(normal),"one cleanup call per normal drop field")
    if shared:
        try:
            primary = p.function(*shared[0])[2]
        except ValueError:
            primary = []
        require(not primary,"different generic drop implementation")
    matches = []
    for va in sorted(opts):
        if va in p.rows:
            continue
        data = bytearray(body)
        for off,dst in known:
            struct.pack_into("<i",data,off,dst-va-off-4)
        targets = set()
        for off in repeated:
            dest = va+off+4+struct.unpack("<i",read(p.text,va+off,4))[0]
            targets.add(dest)
            struct.pack_into("<i",data,off,dest-va-off-4)
        if any(dst not in p.frames or dst in p.rows for dst in targets) or len(targets)>1:
            continue
        if read(p.text,va,len(body))!=data:
            continue
        matches.append(dict(address=va,drop=next(iter(targets),None),sha256=digest(data)))
    require(matches,"at least one outside cleanup")
    return dict(length=len(body),unlinked_sha256=digest(body),cleanup_offset=j,
                normal_offsets=sorted(normal),known=known,repeated=repeated,helpers=matches,
                symbol=T["report_name"](fn.name),normal_source_unmatched=bool(shared))


def anchors(groups,templates):
    family = {t["length"]:key for key,t in templates.items() if t["length"] in (120,124,191)}
    require(len(family)==3,"cleanup families")
    def helpers(width):
        return [item["address"] for item in templates[family[width]]["helpers"]]
    triples = []
    for middle in helpers(191):
        left = max(v for v in helpers(120) if v<middle)
        right = min(v for v in helpers(124) if v>middle)
        triples.append({120:left,191:middle,124:right})
    require(len(triples)==14 and [t[124] for t in triples]==helpers(124) and
            all(a[124]<b[120] for a,b in zip(triples,triples[1:])),"distinct ordered cleanup triples")
    # Infer the copy count from agreement between two independent complete
    # families. Preserve the separate unpaired 120-byte specialization.
    lookup = {}
    counts = []
    for width in (191,124):
        ranks = []
        for v in groups[family[width]]:
            idx = min(range(len(triples)),key=lambda i:abs(v-triples[i][width]))
            ranks.append(idx)
            lookup[v] = triples[idx][width]
        require(sorted(ranks)==ranks and sorted(Counter(ranks).values())==[1]*13+[2],"paired coverage")
        counts.append(ranks)
    require(counts[0]==counts[1],"same order and duplicate rank")
    ordered = groups[family[120]]
    baseline = groups[family[191]]
    require(len(ordered)==len(baseline)+1,"extra 120-byte caller")
    candidates = []
    for skip in range(len(ordered)):
        other = ordered[:skip]+ordered[skip+1:]
        cost = sum(abs(a-b) for a,b in zip(other,baseline,strict=True))
        candidates.append((cost,skip))
    candidates.sort()
    require(candidates[0][0]<candidates[1][0],"unique ordered assignment")
    skip = candidates[0][1]
    for rank,v in zip(counts[0],ordered[:skip]+ordered[skip+1:],strict=True):
        lookup[v] = triples[rank][120]
    equal, = [key for key,vals in groups.items() if len(vals)==len(templates[key]["helpers"]) and
              len(templates[key]["repeated"])==2]
    helpers = templates[equal]["helpers"]
    require(len(helpers)==5,"five further helpers")
    for v,q in zip(groups[equal],helpers,strict=True):
        require(q==min(helpers,key=lambda h:abs(v-h["address"])),"same ordering and neighborhood")
        lookup[v] = q["address"]
    return lookup,dict(triples=triples,ranks=counts[0],unpaired=ordered[skip],costs=candidates,
                       same_count=equal)


def primary_negative(p,source,helper,t):
    obj,_,_,refs = source
    (x,y) = next(p.resolve(obj,s) for j,k,a,s in refs if j in t["normal_offsets"])
    raw = x.get_section(y["st_shndx"]).data()
    fields0 = fields(x,y)
    masked = {i for j,k,a,s in fields0 for i in range(j,j+4)}
    require(y["st_size"]==len(raw) and not y["st_value"] and
            all(k in (4,9) and a==-4 for j,k,a,s in fields0),"separate generic body")
    v = helper["drop"]
    target = read(p.text,v,p.frames[v]-v)
    diffs = [i for i,(a,b) in enumerate(zip(raw,target)) if a!=b and i not in masked]
    require(diffs or len(raw)!=len(target),"preserve distinct helper")
    return dict(compiler_symbol=T["report_name"](y.name),compiler_length=len(raw),
                compiler_sha256=digest(raw),compiler_fields=[j for j,k,a,s in fields0],
                destination=v,target_length=len(target),target_sha256=digest(target),
                common_prefix_fixed_mismatches=len(diffs),first_fixed_mismatch=diffs[:1])


def validate_helpers(p,compiled,helpers,ordered):
    negatives,controls = {},[]
    for v,(nearest,chosen,t) in helpers.items():
        va = chosen["address"]
        outside = [q for q in (va,chosen["drop"]) if q is not None]
        require(all(p.frames[q]<=start or r["end"]<=q for q in outside for start,r in p.rows.items()),
                "disjoint cleanup and payload FDEs")
        if chosen["drop"] is not None:
            key = p.rows[v]["source"]["body_sha256"]
            negatives[p.rows[v]["id"]] = primary_negative(p,compiled[key],chosen,t)
        if v not in ordered:
            continue
        options = [helper["address"] for helper in t["helpers"] if helper["address"]!=va]
        bad = min(options,key=lambda dst:abs(v-dst))
        j = t["cleanup_offset"]
        raw = struct.pack("<i",bad-v-j-4)
        require(raw!=read(p.text,v+j,4),"alternate complete helper")
        controls.append(dict(id=p.rows[v]["id"],offset=j,alternative=bad,predicted=raw.hex()))
    return negatives,controls


def compare(args):
    p = S["Placement"](args.deps)
    compiled,old = previous(p,args)
    sites,extra = more_sites(p,compiled)
    positions = [q for q,anchor,pair in sites]
    groups = defaultdict(list)
    for v,w in sorted(old.items()):
        if "unresolved" in w:
            groups[w["unlinked_sha256"]].append(v)
    templates = {key:template(p,compiled[key]) for key in groups}
    ordered,proof = anchors(groups,templates)
    predicted,helpers = {},{}
    for v,w in sorted(old.items()):
        key = w["unlinked_sha256"]
        refs = compiled[key][3]
        idx = bisect_left(positions,v)
        before,after = sites[idx-1:idx+1]
        proposals = []
        for f in w["fields"]:
            if f["basis"]=="trial" and before[2]==after[2]:
                require(f["role"]=="location" and f["destination"] in before[2],"extra location witness")
                f = dict(f,basis="direct",support=[before[0],after[0]])
            proposals.append(f)
        if "unresolved" not in w:
            if all(f["basis"]=="direct" for f in proposals):
                predicted[v] = proposals,[]
            continue
        t = templates[key]
        opts = t["helpers"]
        nearest = min(opts,key=lambda q:abs(q["address"]-v))
        dst = ordered.get(v,nearest["address"])
        candidate, = [q for q in opts if q["address"]==dst]
        require(sorted(j for j,_ in w["unresolved"])==sorted([t["cleanup_offset"]]+t["normal_offsets"]),
                "all prior unplaced fields")
        helpers[v] = (nearest,candidate,t)
        for ref in refs:
            j,k,a,s = ref
            if j==t["cleanup_offset"]:
                f = F["field"](ref,"cleanup",dst,t["unlinked_sha256"])
            elif j in t["normal_offsets"]:
                f = F["field"](ref,"shared drop",candidate["drop"],[dst+i for i in t["repeated"]])
            else:
                continue
            if v not in ordered:
                f["basis"] = "trial"
            proposals.append(f)
        predicted[v] = sorted(proposals,key=lambda x:x["offset"]),[]
    # Test original nearest-only proposals after freezing all assignments.
    prior_trials = []
    for v,(nearest,candidate,t) in helpers.items():
        failures = []
        for j in [t["cleanup_offset"]]+t["normal_offsets"]:
            dest = nearest["address"] if j==t["cleanup_offset"] else nearest["drop"]
            raw = struct.pack("<i",dest-v-j-4)
            if raw!=read(p.text,v+j,4):
                failures.append([j,raw.hex()])
        prior_trials.append(dict(id=p.rows[v]["id"],nearest=nearest["address"],failed=failures,
                                 selected=candidate["address"]))
    require(sum(bool(w["failed"]) for w in prior_trials)==18,"nearest negatives")
    negatives,controls = validate_helpers(p,compiled,helpers,ordered)
    caller_only = [p.rows[v]["id"] for v,(fields1,_) in predicted.items()
                   if p.rows[v]["id"] in negatives and all(f["basis"]=="direct" for f in fields1)]
    require(len(caller_only)==19 and len(controls)==50 and len(negatives)==130,"coverage split")
    inputs = dict(caller_only=caller_only,distinct_payloads=negatives,alternate_cleanup=controls,
                  locked=D["LOCK"],census=D["CENSUS"],registry=Z["REGISTRY"],prior=[LINKED,PARTIAL],
                  outside=extra,templates=templates,assignments=proof,nearest_trials=prior_trials)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    linked,partial = [json.loads(result[k+"-comparison.json"]) for k in ("linked","partial")]
    exact = {w["id"] for w in linked["records"] if all(f["basis"]=="direct" for f in w["fields"])}
    require(len(linked["records"])==149 and len(exact)==48 and set(caller_only)<=exact and
            len(partial["records"])==13 and len(partial["rejected"])==29,"complete and trial counts")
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
