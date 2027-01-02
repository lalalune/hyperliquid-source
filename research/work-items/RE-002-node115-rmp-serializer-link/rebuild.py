"""Test serializer placements from writer families observed in other functions."""
import argparse
from bisect import bisect_right
from collections import Counter,defaultdict
import json
from pathlib import Path
import re
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
E = runpy.run_path(str(PACKET.parent/"RE-002-node115-rmp-encode-link/rebuild.py"))
S,T = E["S"],E["T"]
read,digest,require,fields = (S[n] for n in ("read","digest","require","fields"))
JSON = PACKET.parent/"RE-002-node115-rmp-serde-json-monomorph-census"
WRITER = re.compile(r"^_ZN3rmp6encode.*write_(array_len|map_len|str|uint)17h")
ROLES = {"array_len","map_len","str","uint"}


def rows(wave):
    raw = (wave/"windows.json").read_bytes()
    require(digest(raw)=="f2a304f0613ec250fa25763be953104a1f81d6d8d7c037c51cff1438c7116c96","wave 20 cohort")
    result = {}
    for r in json.loads(raw)["windows"]:
        if r["label"].startswith("rmp-serde "):
            result[r["start"]] = dict(r,source_body_sha256=r["source"]["body_sha256"])
    other = (JSON/"census.json").read_bytes()
    require(digest(other)=="07022372d7230b3b163819fb3386bcd938472b14fb7915394865b8b848f5a987","JSON cohort")
    for r in json.loads(other)["windows"]:
        if r["crate"]=="rmp-serde":
            require(r["start"] not in result,"distinct prior rows")
            result[r["start"]] = r
    return result


def source(p,args):
    require(digest((args.wave20/"harness/Cargo.lock").read_bytes())==
            "eb789cf8659174cbd42cf6bccca69e50611be3634cfd0d22c4117ea875bf547c","serializer lock")
    require(digest((JSON/"harness/Cargo.lock").read_bytes())==
            "33242a1efdbc5f1aeb6031f04ef29de7d65bde3d3a08d8165f99703d75639811","JSON lock")
    for folder,pattern in ((args.enc,"hl_w20_rsa_*"),(args.deps,"*hl_node115_rmp_json*")):
        paths = [f for f in sorted(folder.glob(pattern+"*.rcgu.o")) if
                 f.name.split(".")[1].startswith(("hl_","rmp","alloc","core")) and f.read_bytes()[:4]==b"\x7fELF"]
        require(paths,"object input "+pattern)
        syms,_ = T["objects"](paths)
        p.symbols.update(syms)
    sections = {}
    for name,(obj,sym) in p.symbols.items():
        if sym["st_info"]["type"]=="STT_FUNC" and "rmp_serde" in name:
            sec = obj.get_section(sym["st_shndx"])
            sections.setdefault(digest(sec.data()),(obj,sym))
    callers,other = {},{}
    for v,r in sorted(rows(args.wave20).items()):
        key = r["source_body_sha256"]
        if key not in sections:
            continue
        obj,sym = sections[key]
        if "encode" not in sym.name:
            continue
        require(p.frames[v]==r["end"]==v+sym["st_size"] and not sym["st_value"],"complete encoder")
        details = {}
        for off,k,a,s in fields(obj,sym):
            if s.name in p.imports:
                role = s.name
            else:
                owner,t = p.resolve(obj,s)
                section = owner.get_section(t["st_shndx"])
                op = WRITER.match(section.name.removeprefix(".text."))
                role = op[1] if op else None
            details[off] = k,a,role
        if all(role is not None for k,a,role in details.values()):
            callers[v] = r,obj,sym,details
        else:
            other[v] = r,obj,sym,details
    require(len(callers)==122,"restricted writer and import cohort")
    return callers,other


def verified_encoders(p):
    doc = (E["PACKET"]/"linked-comparison.json").read_bytes()
    require(digest(doc)=="3b38eac43e897ec8c3096c84a58072212ca80c09ce98cb1ea32447f920db4897","encoder placement proof")
    result = {}
    for r in json.loads(doc)["records"]:
        role = WRITER.match(r["symbol"])
        if role:
            v = int(r["id"].rsplit("-",1)[1],16)
            require(p.frames[v]==v+r["length"] and digest(read(p.text,v,r["length"]))==r["sha256"],"writer extent")
            result[v] = role[1]
    return result


def checked_branch(p,owner,site,dst):
    if owner not in p.boundaries:
        raw = read(p.text,owner,p.frames[owner]-owner)
        p.boundaries[owner] = {i.address for i in p.decoder.disasm(raw,owner)
                                if i.size==5 and i.bytes[0] in (0xe8,0xe9)}
    return (site in p.boundaries[owner] and site+5+struct.unpack("<i",read(p.text,site+1,4))[0]==dst)


def outside_writers(p,callers,other):
    writers = verified_encoders(p)
    evidence = defaultdict(list)
    for v,(r,obj,sym,details) in other.items():
        if not any(role in ROLES for k,a,role in details.values()):
            continue
        # These other serializer bodies never receive placement credit here.
        # Their independently compiled field layouts identify the operation.
        _,_,hits = p.function(obj,sym)
        require(v in hits and v not in callers,"outside source extent")
        for j,(k,a,role) in details.items():
            if k!=4 or role not in ROLES:
                continue
            require(a==-4,"outside direct field")
            dst = v+j-a+struct.unpack("<i",read(p.text,v+j,4))[0]
            if dst in p.frames and dst not in writers and dst not in callers and checked_branch(p,v,v+j-1,dst):
                evidence[role,dst].append([v,j])
    additional = []
    for (role,dst),sites in sorted(evidence.items()):
        if len({v for v,j in sites})<2:
            continue
        require(dst not in writers,"unambiguous additional role")
        writers[dst] = role
        additional.append(dict(role=role,address=dst,length=p.frames[dst]-dst,sites=sites))
    require(len(additional)==1 and additional[0]["role"]=="uint","one additional unsigned writer")
    return writers,additional


def predictions(p,callers,writers):
    # No measured function contributes a single branch to either inference.
    removed = {v:r for v,(r,*rest) in callers.items()}
    _,calls,_ = S["external_refs"](p.text,removed,set(callers)|set(writers))
    ordered = sorted(p.frames)
    by_owner,parents = defaultdict(list),defaultdict(list)
    for dest,sites in calls.items():
        for u in sites:
            q = ordered[bisect_right(ordered,u)-1]
            if q in callers or u+5>p.frames[q]:
                continue
            if dest in writers:
                by_owner[q].append((u,dest))
            else:
                parents[dest].append((q,u))
    groups = defaultdict(list)
    for q,edges in by_owner.items():
        targets = {t for _,t in edges}
        if len(targets)==4 and {writers[t] for t in targets}==ROLES:
            group = tuple(sorted((writers[t],t)for t in targets))
            groups[group].append(q)
    reliable = []
    for group,owners in sorted(groups.items()):
        proofs = []
        for q in sorted(owners):
            slots = {}
            for site,dst in by_owner[q]:
                if checked_branch(p,q,site,dst):
                    slots[writers[dst]] = site
            if set(slots)==ROLES:
                proofs.append(dict(owner=q,sites=slots))
            if len(proofs)==3:
                break
        if len(proofs)==3:
            reliable.append(dict(writers=dict(group),examples=proofs,observations=len(owners)))
    require(len(reliable)==6,"six observed writer families")
    choices = {}
    for v in callers:
        candidates = []
        for q,u in parents[v]:
            for site,dst in by_owner[q]:
                for i,group in enumerate(reliable):
                    if dst in group["writers"].values():
                        candidates.append((abs(site-u),i,site,u,q,dst))
        for _,i,site,u,q,dst in sorted(candidates):
            if checked_branch(p,q,u,v) and checked_branch(p,q,site,dst):
                choices[v] = dict(family=i,parent=q,writer_site=site,caller_site=u)
                break
    return reliable,choices


def compare(args):
    p = S["Placement"](args.enc)
    p.decoder,p.boundaries = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64),{}
    callers,other = source(p,args)
    writers,additional = outside_writers(p,callers,other)
    groups,choices = predictions(p,callers,writers)
    archives = {"linked":bytearray(),"rejected":bytearray()}
    records = {"linked":[],"rejected":[],"no_reference":[]}
    for v,(r,obj,sym,details) in callers.items():
        if v not in choices:
            records["no_reference"].append(r["id"])
            continue
        proof = choices[v]
        mapping = groups[proof["family"]]["writers"]
        raw = obj.get_section(sym["st_shndx"]).data()
        placed,control,first = bytearray(raw),bytearray(raw),bytearray(raw)
        links = []
        for j,(k,a,role) in details.items():
            require(raw[j:j+4]==bytes(4) and k in (4,9) and a==-4,"writer field")
            if role in p.imports:
                addr = initial = p.imports[role]
            else:
                addr = mapping[role]
                initial = min((t for t,op in writers.items() if op==role),key=lambda t:abs(v-t))
            for buf,dst in ((placed,addr),(control,addr+8),(first,initial)):
                struct.pack_into("<i",buf,j,dst+a-v-j)
            links.append(dict(offset=j,kind=k,addend=a,role=role,destination=addr,initial=initial))
        native = read(p.text,v,len(raw))
        require(digest(raw)==r["source_body_sha256"] and v+len(raw)==r["end"],"record identity")
        require(not r.get("target_body_sha256") or digest(native)==r["target_body_sha256"],"target hash")
        status = "linked" if placed==native else "rejected"
        require(control!=native,"wrong destination")
        offset = len(archives[status])
        records[status].append(dict(id=r["id"],length=len(raw),offset=offset,member=obj.filename,
                                    symbol=T["report_name"](sym.name),sha256=digest(placed),target_sha256=digest(native),
                                    unlinked_sha256=digest(raw),proof=proof,fields=links,
                                    before_raw_equal_bytes=sum(x==y for x,y in zip(raw,native)),
                                    initial_mismatches=sum(x!=y for x,y in zip(first,native)),
                                    control_mismatches=sum(x!=y for x,y in zip(control,native)),
                                    mismatches=sum(x!=y for x,y in zip(placed,native))))
        archives[status].extend(placed)
    report = dict(target_sha256=S["TARGET"],records=records["linked"],rejected=records["rejected"],
                  no_reference=records["no_reference"],additional_writer=additional,groups=groups)
    return {"linked-code.bin":bytes(archives["linked"]),"rejected-code.bin":bytes(archives["rejected"]),
            "linked-comparison.json":(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("enc",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--wave20",type=Path,default=E["WAVE20"])
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
