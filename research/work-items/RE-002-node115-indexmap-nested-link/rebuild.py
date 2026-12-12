"""Place two nested IndexMap lookups and a wide-bucket entry through outside callers."""
from bisect import bisect_right
from collections import defaultdict
import argparse
import json
from pathlib import Path
import runpy
import struct
import capstone

PACKET = Path(__file__).resolve().parent
K = runpy.run_path(str(PACKET.parent/"RE-002-node115-indexmap-key-link/rebuild.py"))
V,R,Z,S,T,F,digest,fields,require,read = (K[k] for k in ("V","R","Z","S","T","F","digest","fields","require","read"))
PROBE = "1e18eb3bde01ca3c75bbda85a46ff16e02f22ffb9dea99183df5519a97583e3f"
PARTIAL = "d9be31d90021c4131990e9765301fe55b24adf038681db966ce380035c11a8bb"
LINKED = "fd4c3d1c7a833d90a2c210da542eb31752650161ae703913ea3b986d93d2dfe4"


def sources(p,args):
    partial = (K["PACKET"]/"partial-comparison.json").read_bytes()
    linked = (K["PACKET"]/"linked-comparison.json").read_bytes()
    require(digest(partial)==PARTIAL and digest(linked)==LINKED and digest((PACKET/"nested.rs").read_bytes())==PROBE,
            "prior comparisons and nested probe")
    previous = {r["id"]:r for r in json.loads(partial)["records"]}
    require(len(previous)==2 and not previous.keys() & {w["id"] for w in json.loads(linked)["records"]},
            "two open lookups")
    def select(w):
        return w["id"] in previous or (w["crate"]=="indexmap" and "5entry17h" in w["source_symbol"])
    baseline,_ = R["sources"](p,args,select)
    require(len(p.rows)==3 and len(baseline)==2,"two sections and three registered callers")
    syms,_ = T["objects"](sorted(args.probe.glob("indexmap_nested.indexmap_nested.*.rcgu.o")))
    p.symbols.update(syms)
    helpers,callers = {},{}
    for name,(o,t) in sorted(syms.items()):
        if "indexmap3map" not in name or t["st_info"]["type"]!="STT_FUNC":
            continue
        body = o.get_section(t["st_shndx"]).data()
        key = digest(body)
        if key in baseline:
            refs = fields(o,t)
            require(t["st_size"]==len(body) and not t["st_value"] and
                    [(j,k,a) for j,k,a,s in refs]==[(j,k,a) for j,k,a,s in baseline[key][3]],"caller template")
            hashref,findref = [s for j,k,a,s in refs if k==4]
            hashes,finds = (sorted(p.function(o,s)[2]) for s in (hashref,findref))
            require(len(hashes)==3 and all(p.frames[v]-v==363 for v in hashes),"20-byte key")
            role, = [r for r in ("3get","7get_mut","5entry") if r+"17h" in name]
            width, = {p.frames[v]-v for v in finds}
            callers.setdefault((role,width),(o,t,body,refs,hashes,finds))
        else:
            for n,label in ((371,"4hash17h"),(244,"12get_index_of17h"),(328,"5entry17h")):
                if len(body)!=n or label not in name:
                    continue
                try:
                    hits = p.function(o,t)[2]
                except ValueError:
                    continue
                if len(hits)==1:
                    require(not t["st_value"] and t["st_size"]==n and hits[0] not in p.rows,"outside nested helper")
                    record = dict(unlinked=key,location=hits[0],symbol=T["report_name"](name))
                    require(helpers.setdefault(n,record)["unlinked"]==key,"one inner helper template")
    require(set(helpers)=={371,244,328} and len(callers)==4,"inner methods and typed layouts")
    return previous,helpers,callers


def disassemble(p,v):
    calls = defaultdict(list)
    ops = {}
    for q,size,op,arg in p.md.disasm_lite(read(p.text,v,p.frames[v]-v),v):
        ops[q] = (op,arg)
        if op=="call" and size==5 and arg.startswith("0x"):
            calls[int(arg,16)].append(q)
    return calls,ops


def evidence(p,helpers,callers):
    p.md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    inner_hash,inner_get,inner_entry = (helpers[n]["location"] for n in (371,244,328))
    hashes,twins = callers["3get",300][-2:]
    wide = callers["5entry",316][-1]
    require(len(twins)==2 and len(wide)==3,"distinct lookup clusters")
    _,calls,_ = S["external_refs"](p.text,p.rows,set(p.rows)|set(twins))
    frames = sorted(p.frames)
    funcs = set()
    for seq in calls.values():
        for q in seq:
            fn = frames[bisect_right(frames,q)-1]
            if fn not in p.rows and q+5<=p.frames[fn]:
                funcs.add(fn)
    test = defaultdict(list)
    pairs,entry_proofs = [],[]
    for fn in sorted(funcs):
        direct,ops = disassemble(p,fn)
        for v,row in p.rows.items():
            for q in direct[v]:
                if row["end"]-v==157:
                    # Caller passes the same stack return area into the
                    # next method, whose own occupied path scales by 256.
                    if ops.get(q+5)!=("mov","rdi, r15") or ops.get(q-14)!=("mov","rdi, r15"):
                        continue
                    nxt, = [dst for dst,seq in direct.items() if q+8 in seq]
                    require(p.frames[nxt]-nxt==220 and nxt not in p.rows,"outside entry consumer")
                    _,consumer = disassemble(p,nxt)
                    scale, = [j for j,ins in consumer.items() if ins==("shl","rax, 8") and
                              consumer.get(j+4)==("add","rax, qword ptr [rcx + 8]")]
                    candidates = [(h,hs,f,fs) for h in hashes for hs in direct[h] for f in wide for fs in direct[f]
                                  if hs<fs<q and q-hs<192]
                    h,hs,f,fs = next(iter(candidates))
                    require(len(candidates)==1,"same caller 256-byte layout")
                    entry_proofs.append(dict(function=fn,caller=v,site=q,consumer=nxt,scale=scale,
                                             hash=h,hash_site=hs,find=f,find_site=fs))
                else:
                    for ih in direct[inner_hash]:
                        for ig in direct[inner_get]:
                            if not (q<ih<ig<q+120):
                                continue
                            for reg in ("rax","rbx"):
                                if reg=="rbx" and ops.get(q+14)!=("mov","rbx, rax"):
                                    continue
                                seq = [t for t,op in ops.items() if q<t<ih and
                                       op==("mov",f"rdi, qword ptr [{reg} + 0x38]") and
                                       ops.get(t+4)==("mov",f"rsi, qword ptr [{reg} + 0x40]")]
                                if seq:
                                    test[v].append(dict(function=fn,site=q,inner_hash=ih,inner_get=ig,
                                                        base=reg,loads=seq))
        for f in twins:
            for fs in direct[f]:
                for ih in direct[inner_hash]:
                    if not fs<ih<fs+512:
                        continue
                    if (ops.get(ih-21)!=("imul","rcx, rdi, 0x70") or
                        ops.get(ih-13)!=("mov","rdi, qword ptr [rax + rcx + 0x38]") or
                        ops.get(ih-8)!=("mov","rsi, qword ptr [rax + rcx + 0x40]")):
                        continue
                    follow = [ig for ig in direct[inner_entry] if ih<ig<ih+32]
                    before = [(h,hs) for h in hashes for hs in direct[h] if fs-96<hs<fs]
                    if len(before)==len(follow)==1:
                        pairs.append(dict(function=fn,hash=before[0][0],hash_site=before[0][1],
                                          find=f,find_site=fs,scale=ih-21,inner_hash=ih,inner_entry=follow[0]))
    lookup, = pairs
    entry, = entry_proofs
    require(len(test)==2 and all(len({r["function"] for r in seq})>=2 for seq in test.values()) and
            entry["hash"]==lookup["hash"],"consistent nested and wide evidence")
    return lookup,entry,test


def compare(args):
    p = S["Placement"](args.deps)
    releases,_ = V["versions"](p,args)
    previous,helpers,callers = sources(p,args)
    lookup,entry,test = evidence(p,helpers,callers)
    predicted,compiled,chosen,controls = {},{},{},[]
    for v,row in sorted(p.rows.items()):
        old = previous.get(row["id"])
        if old:
            require(old["length"]==205 and old["unresolved"]==[[145,"rejected"]],"prior missing field")
            loc, = [f for f in old["fields"] if f["role"]=="location"]
            key = loc["destination"]
            role,marker = ("3get",0) if key in releases["2.10.0"]["markers"][0]["addresses"] else ("7get_mut",1)
            require(key in releases["2.10.0"]["markers"][marker]["addresses"],"independent marker")
            record = lookup
            source = callers[role,300]
        else:
            require(v==entry["caller"],"single entry")
            record = entry
            source = callers["5entry",316]
        o,t,body,refs,hashes,finds = source
        chosen[row["id"]] = dict(member=o.filename,symbol=T["report_name"](t.name))
        compiled[digest(body)] = o,t,body,refs
        require(record["hash"] in hashes and record["find"] in finds,"matching compiler layouts")
        links = []
        alternative = []
        for ref in refs:
            j,k,a,s = ref
            if k==4:
                role = "hash" if not links else "find"
                dst = record[role]
                links.append(F["field"](ref,role,dst,record["function"]))
                for wrong in hashes if role=="hash" else finds:
                    if wrong==dst:
                        continue
                    delta = struct.pack("<i",wrong+a-v-j)
                    require(read(p.text,v+j,4)!=delta,"alternate outside assignment")
                    alternative.append(dict(offset=j,candidate=wrong,encoded=delta.hex()))
            elif k==2:
                file,line,col = V["key_for"](p,o,s)
                require(file==V["MAP"] and line==releases["2.10.0"]["markers"][marker]["line"],
                        "typed map source")
                links.append(F["field"](ref,"location",key,R["display"]((file,line,col))))
            else:
                links.append(R["static_link"](p,o,ref,{}))
        if old:
            require([(f["offset"],f["destination"]) for f in links if f["offset"]!=145]==
                    [(f["offset"],f["destination"]) for f in old["fields"]],"unchanged earlier assignments")
        predicted[v] = links,[]
        controls.append(dict(id=row["id"],rejected=alternative))
    inputs = dict(baseline_sha256=Z["REGISTRY"],lock=V["LOCK"],census=R["CENSUS"],probe=PROBE,
                  previous_partial=PARTIAL,previous_linked=LINKED,nested=lookup,wide=entry,outer=test,
                  inner=helpers,controls=controls)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    report = json.loads(result["linked-comparison.json"])
    for w in report["records"]:
        w.update(chosen[w["id"]])
    result["linked-comparison.json"] = (json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
    require(len(report["records"])==3 and json.loads(result["partial-comparison.json"])["all_fields"]==
            {"placed":10,"relocations":10,"unresolved":0},"three complete callers")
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
