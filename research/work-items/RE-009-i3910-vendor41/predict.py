"""Predict the fifteen held-out vendor sections using independent exterior data."""
import json
import struct
import sys
import re
import bisect
from pathlib import Path
from templates import HERE

from outside import DIGEST, TARGET, SUBJECTS, STARTS, WORK, View, at_target, call_sites
from outside import check, instructions, one, sha, word

PC = {key: pc for pc, key in SUBJECTS.items()}
RUNTIME = {
    "slicer": ("RE-002-node115-std-float-link",7210,200),
    "mallocx": ("RE-002-node115-jemalloc-source-link",58166,12182),
    "free": ("RE-002-node115-jemalloc-source-link", 84307, 165),
    "malloc": ("RE-002-node115-jemalloc-source-link", 50066, 194),
    "cleanup": ("RE-002-node115-sysroot-call-link", 3181, 20),
    "personality": ("RE-002-node115-std-vtable-link", 4788, 1439),
}


def operand(v, pc, off):
    return at_target(v.at(pc+off, 4), pc+off, 0)


def refs(v, pc, obj):
    return {o: (word(v.at(pc+o,4)) if k in (22,23) else operand(v,pc,o)) for o,_,k,_ in obj["fields"]}


def direct(v, pc):
    return [operand(v, pc, i.address+i.size-4-pc) for i in v.code(pc)
            if i.size == 5 and i.bytes[0] in (232, 233) and i.mnemonic in ("jmp", "call")
            and operand(v,pc,i.address+i.size-4-pc) in v.sizes]


def unique_got(v, pc):
    return one(a for a, dest in v.dyn.items() if dest == pc and a in v.got)


def runtime(v):
    out = {}
    text = v.parts[".text"]
    for key, (folder, off, n) in RUNTIME.items():
        data = (WORK/folder/"linked-code.bin").read_bytes()[off:off+n]
        start = text.index(data)
        pc = start+v.base[".text"]
        check(len(data) == n and text.find(data, start+1) < 0 and v.sizes[pc] == n, "runtime shape")
        slot = one(a for a,d in v.dyn.items() if d == pc)
        check((key == "personality") == (slot not in v.got), "runtime cell")
        out[key] = slot
    out["resume"] = one(v.plt)
    return out



def packet(key):
    return json.loads((WORK/("RE-009-i3910-"+key+".json")).read_bytes())


def helper(x):
    return dict(body=x["raw"],fields=[[o,n,k,a] for o,k,a,n in x.get("fields",x.get("refs",[]))])


def compiler_sections():
    tpl=json.loads((HERE/"templates.json").read_bytes())
    fresh=json.loads((HERE/"objects.json").read_bytes())
    family=packet("family-link/compiler")["sections"]
    options=packet("options-link/compiler")
    account=packet("account-link/compiler")["body"]
    grow=packet("restore-drops/objects")["0x5c67050"]["sections"]["13:5"]
    extra={k:helper(options[k]) for k in ["arc","clear","options","collect"]}
    extra["open"]=helper(family["open"])
    extra["save_other"]=helper(packet("home-placement-context/sections")["helpers"]["rejected_debug"])
    extra["account"]=helper(account)
    extra["grow108"]=dict(body=grow["raw"],fields=[
        [f["offset"],f["symbol"],f["kind"],f["addend"]] for f in grow["fields"]])
    for n,role in [(1553,"skip"),(2058,"bytes"),(2236,"any")]:
        extra[role]=helper(one(c for c in account["children"].values() if len(c["raw"])==2*n))
    extra["tree_collect"]=helper(family["handles"])
    roots={}
    for key,t in tpl.items():
        tag=key.split("_")[0] if key.startswith(("debug_","error_")) else key
        obj=fresh.get(tag,extra.get(tag,t))
        check(t["body"]==obj["body"] and
              [(o,k,a) for o,n,k,a in obj["fields"]]==[(o,k,a) for o,n,k,a in t["fields"]],
              "whole original object "+key)
        roots[key]=obj
    for name,role in [("names","strings"),("handles","tree_collect")]:
        check(helper(family[name])["body"]==roots[role]["body"],"family "+role)
    check(helper(options["drop"])["body"]==roots["tree_drop"]["body"],"drop object")
    return roots,{**fresh,**extra}


def match(v,obj):
    return v.matches(bytes.fromhex(obj["body"]),[o for o,*_ in obj["fields"]])


def outside_fde(v,pc):
    n=v.sizes[pc]
    return [(i.address+i.size-4-pc,operand(v,pc,i.address+i.size-4-pc))
            for i in v.code(pc)
            if (i.size==5 and i.bytes[0] in (232,233) and i.mnemonic in ("jmp","call"))
            or "rip" in i.op_str]


def external(v,pc):
    return {o:d for o,d in outside_fde(v,pc) if not pc<=d<pc+v.sizes[pc]}


def merged(rows):
    out={}
    for d in rows:
        for o,x in d.items():
            check(out.setdefault(o,x)==x,"conflicting witness")
    return out


def frame(v,rt,pc,obj):
    layout=v.layout[pc]
    f,cie,span=layout["frame"],layout["cie"],layout["frame_size"]
    base=v.base[".eh_frame_hdr"]
    ans=dict(**layout,search_hex=struct.pack("<ii",pc-base,f-base).hex(),cfi="no fresh object")
    if "fde" not in obj:
        return ans
    cf=bytearray.fromhex(obj["cie"])
    if obj["lsda"]:
        check(cf[19:23]==bytes(4),"personality")
        struct.pack_into("<i",cf,19,rt["personality"]-cie-19)
    check(v.at(cie,len(cf),".eh_frame")==cf,"shared CIE")
    ff=bytearray.fromhex(obj["fde"])
    check(ff[8:12]==bytes(4) and word(ff,12)==len(obj["body"])//2,"compiler extent")
    check(abs(len(ff)-span)<=4 and not any(ff[span:]),"nonzero CFI padding")
    ans["pad_delta"]=span-len(ff)
    ff=(ff+bytes(4))[:span]
    struct.pack_into("<IIi",ff,0,span-4,f+4-cie,pc-f-8)
    lsda=bytes.fromhex(obj["lsda"])
    check(bool(lsda)==bool(layout["tables"]),"LSDA shape")
    sites=call_sites(lsda,instructions(bytes.fromhex(obj["body"]),0))
    trials={}
    if lsda:
        check(ff[16:21]==b"\x04"+bytes(4),"LSDA pointer")
        for pos in range(layout["lsda_start"],layout["lsda_end"]-len(lsda)+1,4):
            trial=ff.copy()
            struct.pack_into("<i",trial,17,pos-f-17)
            trials[hex(pos)]=trial.hex()
        check(trials,"LSDA gap too small")
        if len(trials)==1:
            ff=bytes.fromhex(one(trials.values()))
    ans.update(cfi="unique" if len(trials)<=1 else "multiple LSDA addresses",cie_hex=cf.hex(),
               fde_hex=ff.hex(),fde_candidates=trials,lsda_hex=lsda.hex(),sites=sites)
    return ans


def runtime_more(v,rt):
    raw=(WORK/"RE-001-node115-reserve-growth/linked.bin").read_bytes()[19:38]
    rt["alloc"]=unique_got(v,one(pc for pc in v.by_size[19] if v.at(pc,19)==raw))
    msg=one(v.literal(b" index out of bounds: the len is "))
    panic=one(pc for pc in v.by_size[61] if operand(v,pc,51)==msg)
    check(any(i.mnemonic=="lea" and i.address+i.size-panic==55 for i in v.code(panic)),
          "bounds message")
    rt["bounds"]=unique_got(v,panic)


def base64(v,obj,rt,log):
    locations={}
    for i,rec in obj["data"].items():
        path=b"/home/ubuntu/hl/code_Mainnet/z_vendor/"+rec["path"].encode()
        hits=v.locations(path,rec["line"],rec["col"])
        locations[int(i)]=one(hits)
    check(len(set(locations.values()))==9,"collapsed Location records")
    slot=unique_got(v,PC["base64"])
    log["base64"]=dict(locations=locations,slot=slot)
    return {o:(locations[o] if o in locations else
               rt["slicer" if n.endswith("slice_index_fail") else "bounds"])
            for o,n,k,a in obj["fields"]}


def btree(v,obj,c,inc,rt,log):
    arc=one(c["arc"])
    drop=refs(v,arc,obj["arc"])
    check(drop[38]==drop[231]==PC["tree_drop"] and drop[20]==one(c["clear"]),"Arc")
    clear=refs(v,drop[20],obj["clear"])
    check(clear[120]==clear[178] and clear[120] in c["dying"],"clear iterator")
    death=one(x for x in c["dying"] if not inc[x] and x not in v.dyn.values())
    aliases=c["tree_drop"]
    for pc in aliases:
        peer=refs(v,pc,obj["tree_drop"])
        check(peer[105]==peer[178] and peer[122]==clear[137] and peer[139]==clear[154]==rt["free"],
              "destructor pair")
    destroy=clear[137]
    check(destroy in v.got and v.dyn[destroy] in v.sizes,"family handle destroy")
    log["tree_drop"]=dict(arc=arc,clear=drop[20],neighbor_dying=clear[120],
                          destroy_target=v.dyn[destroy],peers=aliases,dying=c["dying"])
    return {105:death,122:destroy,139:rt["free"],178:death}


def tree_collect(v,obj,c,inc,rt,log):
    vec=one(c["tree_vec"])
    bulk=one(c["tree_bulk"])
    # Require all three cleanup copies to invoke the same handle destructor.
    drops=c["tree_cleanup"]
    d=merged(refs(v,pc,obj["tree_cleanup"]) for pc in drops)
    check(d[30]==operand(v,one(c["clear"]),137) and d[37]==d[117]==rt["free"],"handle destructors")
    sorter=one(pc for pc in c["tree_sort"] if operand(v,pc,280) in drops)
    slot=unique_got(v,sorter)
    cleanup=one(set(drops)-{operand(v,sorter,280),operand(v,vec,303)})
    unused=[p for p in c["tree_insert"] if not inc[p] and p not in v.dyn.values()]
    # Find the same-CGU insertion helper by its common section cluster.
    # Its call to memcmp is in the same key-comparison family as the sort.
    inserts=[p for p in unused if min(bulk,vec)<p<max(bulk,vec)]
    chosen=one(inserts)
    check(not inc[cleanup] and not inc[bulk] and not inc[slot] and not inc[vec],"other handle callers")
    log["tree_collect"]=dict(parent_copy_size=len(obj["tree_direct"]["body"])//2,
        sorters=len(c["tree_sort"]),slot=slot,sorter=sorter,drops=drops,others=unused,
        inner=operand(v,sorter,201),sort_cleanup=operand(v,sorter,280),vec_cleanup=operand(v,vec,303))
    return {75:vec,140:rt["malloc"],250:bulk,311:rt["free"],350:chosen,371:rt["alloc"],
            384:slot,404:cleanup,412:rt["resume"]}


def sorter(v,obj,c,inc,rt,log):
    slot=unique_got(v,PC["sort"])
    parent=one(set(p for p,a in inc[slot]))
    links=external(v,parent)
    drop=one(c["sort_drop"])
    check(v.sizes[parent]==421 and links[326]==slot and links[185]==one(c["sort_bulk"])
          and links[292] in c["sort_insert"] and links[229]==drop and links[344]==links[403],
          "shard collector")
    wrappers=[p for p in c["sort_cleanup"] if operand(v,p,8)==drop]
    cleanup=one(set(wrappers)-{links[344]})
    check(not inc[cleanup] and set(p for p,a in inc[links[344]])=={parent},"cleanup callers")
    near=[p for p in c["median"] if drop>=p>=links[185]]
    pivot=one(near)
    quick=one(set(p for p,a in inc[pivot] if p!=pivot))
    quickslot=unique_got(v,quick)
    chain=external(v,quick)
    check(chain[188]==pivot and chain[1206] in c["scratch"] and chain[714]==quickslot,
          "scratch and recursive pivot")
    drift=chain[1177]
    ref=external(v,drift)
    check(len(ref)==6 and list(ref.values())==[quickslot,chain[454],quickslot,quickslot,chain[454],quickslot]
          and v.imports[chain[454]]=="memcpy","drift recursion")
    log["sort"]=dict(parent=parent,slot=slot,pivot=pivot,quick=quick,wrappers=wrappers,
        outer_cleanup=links[344],scratch=chain[1206],drift_fields=ref,drift_sizes=[
        len(obj["sort_drift"]["body"])//2,v.sizes[drift]],parent_sizes=[
        len(obj["sort_parent"]["body"])//2,v.sizes[parent]])
    return {117:rt["handle"],144:rt["malloc"],201:drift,218:drop,236:rt["free"],
            268:rt["handle"],289:rt["free"],297:rt["resume"],317:cleanup,325:rt["resume"],331:rt["cleanup"]}


def previous(v,p):
    return v.ordered[bisect.bisect_left(v.ordered,p)-1]


def following(v,p):
    return v.ordered[bisect.bisect_right(v.ordered,p)]


def capacity(v,obj,c,inc,rt,log):
    source={pc:refs(v,pc,obj["reserve"]) for pc in c["reserve"]}
    check(len(source)==6,"reserve peers")
    for pc,d in source.items():
        check(previous(v,pc)==d[57] and v.sizes[d[57]] in (108,120),"grow precedes reserve")
    handle=one(set(d[o] for d in source.values() for o in (91,107)))
    check(handle in v.got,"allocation failure slot")
    rt["handle"]=handle
    pc=PC["reserve"]
    user=one(set(p for p,_ in inc[pc]))
    grow=one(q for q in c["grow108"] if not inc[q] and q not in v.dyn.values())
    check(grow==previous(v,pc) and len(inc[pc])==4 and following(v,pc)==user,"reserve context")
    log["reserve"]=dict(peers=source,adjacent=grow,caller=user,grow_template=c["grow108"],
                        fresh_grow_bytes=len(obj["finish"]["body"])//2)
    return {57:grow,91:handle,107:handle}


def collectors(v,obj,c,inc,rt,log):
    root=one(c["open"])
    open_refs=refs(v,root,obj["open"])
    check((open_refs[371],open_refs[1294],open_refs[3486])==
          (PC["pairs"],PC["strings"],PC["tree_collect"]),"DB open")
    # 64-byte descriptors produce either C strings or 32-byte lifetime records.
    # For each destructor family one local copy already has visible users.
    guard=one(set(open_refs.values())&set(c["options"]))
    vectors=[p for p in c["guard_vec"] if operand(v,p,46)==operand(v,p,126)==guard]
    guard_vec=one(pc for pc in vectors if not inc[pc] and pc not in v.dyn.values())
    names_drop=one(pc for pc in c["names_drop"] if not inc[pc] and pc not in v.dyn.values())
    check((set(vectors)-{guard_vec})&set(open_refs.values()) and
          set(c["names_drop"])-{names_drop}<=set(open_refs.values()),"other cleanup roots")
    fold=one(c["names_fold"])
    check(not inc[fold],"shared fold")
    index=one(c["collect"])
    other=refs(v,index,obj["collect"])
    check(other[590]==other[625]!=guard and other[600] not in vectors
          and operand(v,other[600],46)==other[590],"neighboring guard copy")
    flanks=[previous(v,PC["pairs"]),following(v,PC["pairs"]),previous(v,PC["strings"]),
            following(v,PC["strings"])]
    grow={p:one(set(direct(v,p))&set(c["guard_reserve"])) for p in flanks}
    reserve=one(set(grow.values()))
    check(other[541]!=reserve and other[541] in c["guard_reserve"],"distinct growth families")
    log["collectors"]=dict(open=root,options=guard,vectors=vectors,strings=c["names_drop"],
        other=index,other_destructor=other[590],other_vec=other[600],other_reserve=other[541],
        flanks=grow,guard_sizes=[len(obj["guard"]["body"])//2,v.sizes[guard]])
    return dict(pairs={96:rt["handle"],121:rt["malloc"],538:reserve,586:guard,596:guard_vec,
                       604:rt["cleanup"],621:guard,629:rt["resume"],635:rt["cleanup"]},
                strings={54:rt["malloc"],77:rt["mallocx"],144:fold,191:rt["handle"],202:names_drop,
                         210:rt["resume"]})


def once(v,obj,c,inc,rt,log):
    pc=PC["once"]
    slot=one({operand(v,q,60) for q in c["once"]})
    path=obj["once"]["data"]["51"]
    locations=v.locations(path["path"].encode(),path["line"],path["col"])
    neighbors=[previous(v,pc),following(v,pc)]
    location=one({operand(v,q,55) for q in neighbors})
    check(location in locations and all(v.sizes[q]==73 and operand(v,q,64)==slot for q in neighbors),
          "once source location")
    # The contiguous initializer family shares the same source location.
    # Find the unreferenced 8-byte closure table in that run. Verify its
    # FnOnce shim forwards to the second entry, as in each exact peer.
    signatures=set()
    for peer in c["once"]:
        tab=operand(v,peer,44)
        x=v.dyn[tab+24]
        check(v.sizes[x]==18 and operand(v,x,12)==v.dyn[tab+32],"peer once shim")
        signatures.add(v.at(x,12)+v.at(x+16,2))
    signature=one(signatures)
    pair=lambda t: t+24 in v.dyn and t+32 in v.dyn and v.dyn[t+24] in v.sizes and v.dyn[t+32] in v.sizes
    def run(p):
        s={p}
        for step in (-40,40):
            t=p+step
            while pair(t):
                s.add(t)
                t+=step
        return s
    ranges=[run(operand(v,p,48)) for p in neighbors]
    check(ranges[0]==ranges[1],"neighbor table region")
    raw=bytes.fromhex(obj["once"]["data"]["44"]["body"])
    candidates=[t for t in ranges[0] if v.at(t,len(raw),".data.rel.ro")==raw
                and v.sizes[v.dyn[t+24]]==18 and v.at(v.dyn[t+24],12)+v.at(v.dyn[t+24]+16,2)==signature
                and operand(v,v.dyn[t+24],12)==v.dyn[t+32]]
    table=one(candidates)
    check(len(inc[pc])>=2 and v.sizes[v.dyn[table+32]]==547,"initializer callback")
    log["once"]=dict(peers=c["once"],locations=len(locations),neighbors=neighbors,run=sorted(ranges[0]),
                     shim=v.dyn[table+24],callback=v.dyn[table+32],incoming=len(inc[pc]))
    return {44:table,51:location,60:slot}


def uint(v,obj,c,inc,rt,log):
    base=WORK/"RE-002-node115-rmp-encode-link"
    body=(base/"linked-code.bin").read_bytes()
    records=json.loads((base/"linked-comparison.json").read_bytes())["records"]
    def outside_case(offset):
        row=one(r for r in records if r["offset"]==offset)
        b=bytearray(body[offset:offset+row["length"]])
        offsets=[m["offset"] for m in row["fields"]]
        for o in offsets:
            b[o:o+4]=bytes(4)
        check(sha(b)==row["unlinked_sha256"],"RMP compiler shape")
        return v.matches(bytes(b),offsets)
    reference=one(outside_case(11746))
    others=outside_case(12404)
    adjacent=previous(v,PC["uint"])
    check(adjacent in others and v.sizes[adjacent]==901,"adjacent unsigned encoder")
    reserve=one(set(direct(v,adjacent)))
    check(reserve in c["guard_reserve"],"Vec reserve")
    grow=operand(v,reserve,96)
    check(operand(v,reserve,19)==operand(v,reserve,138)==rt["handle"],"reserve failure")
    selected={}
    groups=[]
    for off,old,offset,small in [(107,110,13829,14226),(138,155,14521,14375),(161,192,14916,15320)]:
        # The 658-byte writer uses the fallible versions with *both* growth
        # and reserve. Its near neighbor uses the short reserve-only variants.
        peers=outside_case(offset)
        controls=outside_case(small)
        sample=operand(v,reference,old)
        chosen=one(p for p in peers if set(direct(v,p))=={grow,reserve})
        check(sample in peers and sample!=chosen and len(direct(v,sample))==len(direct(v,chosen))==4
              and sum(set(direct(v,p))=={reserve} for p in controls)==1,"RMP width family")
        groups.append(dict(field=off,large=peers,short=controls,reference=sample))
        selected[off]=chosen
    check(len(inc[PC["uint"]])>100,"encoder callers")
    log["uint"]=dict(encoders=others,reference=reference,adjacent=adjacent,groups=groups,
                     reserve=reserve,grow=grow,caller_count=len(inc[PC["uint"]]))
    return {**selected,257:grow,444:grow,529:reserve,568:reserve,610:reserve}


def string_tables(v,c):
    raw=struct.pack("<QQQ",0,8,8)
    return [s-24 for s,p in v.dyn.items() if p in c["string_fmt"] and s not in v.got
            and s-24 not in v.dyn and v.at(s-24,24,".data.rel.ro")==raw]


def common(v,obj,hits,offsets):
    groups=[refs(v,p,obj) for p in hits]
    check(len(groups)>=2,"no independent peers")
    return {i:one({d[i] for d in groups}) for i in offsets}


def formatting(v,obj,c,inc,rt,log):
    out={}
    tables=string_tables(v,c)
    data=".data.rel.ro"
    raw=bytes.fromhex(obj["debug"]["data"]["84"]["body"])[:24]
    check(raw==struct.pack("<QQQ",0,8,8),"Debug operand table")
    fixed=common(v,obj["debug"],c["debug"],(39,99,175))
    info={}
    for key in ["debug_a","debug_b","debug_c"]:
        pc=PC[key]
        owner=one(set(p for p,_ in inc[pc]))
        calls=external(v,owner)
        o=one(i for i,d in calls.items() if d==pc)
        pair=calls[o+17]
        check(pair in c["save_other"],"paired error fields")
        companion=operand(v,pair,79)
        run={companion}
        for step in (-32,32):
            t=companion+step
            while t+24 in v.dyn and t not in v.dyn and v.at(t,24,data)==raw and v.dyn[t+24] in v.sizes:
                run.add(t)
                t+=step
        target=one(run&set(tables))
        check(v.sizes[v.dyn[companion+24]]==23,"companion formatter")
        out[key]={**fixed,84:target}
        info[key]=dict(owner=owner,offset=o,pair=pair,companion=companion,
                       interval=[min(run),max(run)+32],formatter=v.dyn[target+24],
                       visible_table_uses=inc[target])
    check(len({r[84] for r in out.values()})==3,"three separate string vectors")
    # The two remaining string tables lie immediately before matching source
    # descriptors. Neither the Error nor &String tables are shared by address.
    pending=[p for p in tables if not inc[p] and p not in v.dyn.values() and
             all(row[84]!=p for row in out.values())]
    check(len(pending)==2 and all(p+32 in v.dyn for p in pending) and
          len({(v.dyn[p+32],v.at(p+32,24,data)) for p in pending})==1,
          "ambiguous Debug string tables")
    fixed=common(v,obj["error"],c["error"],(80,136,157))
    err,msg=[bytes.fromhex(obj["error"]["data"][str(o)]["body"]) for o in (23,52)]
    check((err,msg)==(b"Error",b"message"),"Error names")
    joined=[p for p in v.literal(err+msg) if not inc[p] and not inc[p+len(err)]
            and p not in v.dyn.values() and p+len(err) not in v.dyn.values()]
    joined_at=one(joined)
    eofs=v.literal(b"failed to fill whole buffer")
    for key in ("error_a","error_b"):
        pc=PC[key]
        base=one(k-24 for k,x in v.dyn.items() if x==pc)
        user=one(set(p for p,_ in inc[base]))
        drop=v.dyn[base]
        check(v.at(base,32,data)==struct.pack("<4Q",0,24,8,0) and v.sizes[drop]==21
              and operand(v,drop,16)==rt["free"] and 0<pc-drop<0x20000,
              "owning error descriptor")
        # Same module as the debug method, with the drop and &String
        # references kept in the local pair of code and data clusters.
        target=one(t for t in pending if abs(t-base)<0x10000)
        eof=v.dyn.get(target-24)
        if eof in eofs:
            check(v.at(eof,32,".rodata")==b"failed to fill whole bufferError","deduplicated Error")
            text=eof+27
            candidates=[p for p in v.literal(msg) if text<p<text+4096
                        and not inc[p] and p not in v.dyn.values()]
            label=one(candidates)
        else:
            text=joined_at
            label=joined_at+len(err)
        out[key]={**fixed,23:text,52:label,59:target}
        info[key]=dict(owner=user,dynamic=base,drop=drop,formatter=v.dyn[target+24],
                       eof=eof if eof in eofs else None)
    check(out["error_a"][59]!=out["error_b"][59],"same error table")
    log["fmt"]=dict(string_tables=tables,remaining=pending,owners=info,
                    joined=v.literal(err+msg),peers=c["debug"],error_peers=c["error"])
    return out


def relocation_skeleton(v,pc,offsets):
    b=bytearray(v.at(pc,v.sizes[pc]))
    check(list(external(v,pc))==offsets,"peer references")
    for o in offsets:
        b[o:o+4]=bytes(4)
    return bytes(b)


def integer_switch(v,pc,peers,obj):
    # Two disjoint complete bodies agree on the relative destination of
    # each of 225 + 18 switch entries. The second table begins at +900.
    def switch(p):
        base=operand(v,p,136)
        check(operand(v,p,202)==base+900,"two switch bases")
        words=struct.unpack("<243i",v.at(base,972,".rodata"))
        return tuple(base+(900 if i>=225 else 0)+x-p for i,x in enumerate(words))
    delta=one({switch(p) for p in peers})
    starts={i.address for i in instructions(bytes.fromhex(obj["body"]),0)}
    check(set(delta)<=starts,"switch destination")
    # Scan all aligned table starts using the common run after entry zero.
    data=v.parts[".rodata"]
    base=v.base[".rodata"]
    check(len(set(delta[1:9]))==1,"switch prefilter")
    options=[]
    for m in re.finditer(rb"(?=(....)\1\1\1\1\1\1\1)",data,re.S):
        i=m.start()-4
        if i<0 or (base+i)%4 or base+i+word(data,i)!=pc+delta[0]:
            continue
        if all(base+i+(900 if j>=225 else 0)+word(data,i+4*j)==pc+relative
               for j,relative in enumerate(delta)):
            options.append(base+i)
    return one(options),sha(struct.pack("<243i",*delta))


def visitor(v,obj,c,inc,rt,log):
    pc=PC["any"]
    reader=one(c["account"])
    calls=external(v,reader)
    skip,other=calls[503],calls[799]
    check(calls[766]==pc and skip in c["skip"] and other in c["bytes"],"account cohort")
    left,right=refs(v,skip,obj["skip"]),refs(v,other,obj["bytes"])
    # All three corresponding decoders share the EOF record, panic sites
    # and MessagePack cleanup in each independent group.
    peers=c["any"]
    common_refs=common(v,obj["any"],peers,(168,1264,1863,2027,2064,2103,2116,2129,2142,2157,2226,2232))
    check(common_refs[2226]==rt["resume"] and common_refs[2232]==rt["cleanup"],"visitor cleanup")
    check(left[73]==right[918] and left[380]==right[1905] and left[1502]==right[1892]
          and left[1528]==right[1918],"decoder data cohort")
    for peer in peers:
        ext=refs(v,peer,obj["any"])
        sibling=one(q for q in c["bytes"] if operand(v,q,918)==ext[856])
        sib=refs(v,sibling,obj["bytes"])
        check([ext[o] for o in [1857,2097,2123,1662]]==[sib[o] for o in [1905,1892,1918,1804]],
              "cross-checked visitor team")
    cleanup=right[1804]
    table,delta_hash=integer_switch(v,pc,peers,obj["any"])
    # 8-, 16- and 32-byte integer visitor copies. The smaller widths bind
    # the prefix, custom error converter and Display slot independently.
    cohorts=[]
    for n,drop_off,prefix_off,parse_off,display_off,custom_off in (
            (1975,1580,1198,1236,1802,1825),(2038,1631,1233,1271,1860,1885)):
        q=one(p for p in v.by_size[n] if operand(v,p,drop_off)==cleanup
              and operand(v,p,prefix_off) in v.literal(b"0x0"))
        fields=external(v,q)
        check(fields[prefix_off+10]==fields[prefix_off]+2 and fields[custom_off]==calls[5657],
              "sibling prefix and converter")
        cohorts.append(dict(pc=q,prefix=fields[prefix_off],parser=fields[parse_off],
                            display=fields[display_off],custom=fields[custom_off]))
    prefix,display,custom=(one({r[k] for r in cohorts}) for k in ("prefix","display","custom"))
    # Recover the wider parser from both code shape and two fixed-width
    # children. The peers use two different entry shapes.
    lengths=set()
    for p in peers:
        parser=operand(v,p,1348)
        lengths.add(tuple(sorted({v.sizes[q] for q in direct(v,parser)})))
    widths=one(lengths)
    short=cohorts[0]["parser"]
    offsets=list(external(v,short))
    parsers=v.matches(relocation_skeleton(v,short,offsets),offsets)
    check(cohorts[1]["parser"] in parsers,"parser specialization")
    eligible=[p for p in parsers if tuple(sorted({v.sizes[q] for q in direct(v,p)}))==widths]
    parser=one(p for p in eligible if abs(p-short)<4096)
    # Match both independent Expecting formatters and bind their typed
    # visitor helpers. An individual sequence method is byte-identical to
    # its twin. Use only the direction seen in both equal-sized cohorts.
    shapes={}
    for off in (305,452,1142,1497,1762):
        offsets=[40,62,84,96,106] if off==1142 else [30,52,74,86,96]
        shape=one({relocation_skeleton(v,operand(v,p,off),offsets) for p in peers})
        candidates=v.matches(shape,offsets)
        shapes[off]=[p for p in candidates if operand(v,p,offsets[-1])==custom
                     and operand(v,p,offsets[2])==display]
    tabs={operand(v,p,40 if off==1142 else 30) for off,candidates in shapes.items() for p in candidates}
    fmt_label=one(v.literal(b"\x02a \xc0\x10 byte hex string\0"))
    expect=one(t for t in tabs if t+24 in v.dyn and v.sizes.get(v.dyn[t+24])==62
               and operand(v,v.dyn[t+24],42)==fmt_label
               and v.at(v.dyn[t+24]+15,4)==struct.pack("<I",32))
    bound={off:[p for p in candidates if operand(v,p,40 if off==1142 else 30)==expect]
           for off,candidates in shapes.items()}
    check(bound[452]==bound[1762] and len(bound[452])==2,"unresolved sequence alias count")
    order=one({operand(v,p,452)>operand(v,p,1762) for p in peers})
    seq,extension=sorted(bound[452],reverse=order)
    named={i:one(bound[i]) for i in (305,1142,1497)}
    check(all(not inc[p] for p in [seq,extension,*named.values()]),"other visitor uses")
    log["visitor"]=dict(reader=reader,anchors=[skip,other],switch=table,switch_deltas_sha256=delta_hash,
        exterior=peers,siblings=cohorts,parser_extents=widths,parsers=parsers,eligible=eligible,
        candidates=bound,expected_method=v.dyn[expect+24],sequence_order=[
            [operand(v,p,452),operand(v,p,1762)] for p in peers],
        alternate={452:extension,1762:seq},order_conditional=True)
    return {**common_refs,**named,136:table,202:table+900,452:seq,856:left[73],1043:left[73],
            1310:prefix,1320:prefix+2,1348:parser,1594:named[1142],1662:cleanup,1762:extension,
            1857:left[380],2002:expect,2052:display,2074:custom,2097:left[1502],2110:left[380],
            2123:left[1528],2136:left[1502],2151:left[1528],2176:cleanup,2195:cleanup,2218:cleanup}


def predict(fill):
    roots,obj=compiler_sections()
    v=View(fill,roots)
    rt=runtime(v)
    runtime_more(v,rt)
    c={k:match(v,o) for k,o in obj.items()}
    c["tree_drop"]=match(v,roots["tree_drop"])
    tags=["tree_vec","tree_bulk","tree_cleanup","tree_insert","dying","sort_cleanup",
          "median","names_drop","names_fold","guard_vec","grow108"]
    tree_sort=one(pc for pc in c["tree_sort"] if operand(v,pc,280) in c["tree_cleanup"])
    targets=set(STARTS)|{x for k in tags for x in c[k]}
    targets.update([unique_got(v,PC["sort"]),unique_got(v,tree_sort),*string_tables(v,c)])
    for key in ("error_a","error_b"):
        targets.add(one(q-24 for q,d in v.dyn.items() if d==PC[key]))
    targets.update(v.literal(b"Errormessage"))
    targets.update(v.literal(b"message"))
    for off in (305,452,1142,1497):
        p=operand(v,c["any"][0],off)
        targets.update(q for q in v.by_size[v.sizes[p]] if v.at(q,16)==v.at(p,16))
    inc=v.incoming(targets)
    log={}
    bindings={}
    bindings["base64"]=base64(v,roots["base64"],rt,log)
    bindings["reserve"]=capacity(v,obj,c,inc,rt,log)
    bindings["tree_drop"]=btree(v,obj,c,inc,rt,log)
    bindings["tree_collect"]=tree_collect(v,obj,c,inc,rt,log)
    bindings["sort"]=sorter(v,obj,c,inc,rt,log)
    bindings.update(collectors(v,obj,c,inc,rt,log))
    bindings["once"]=once(v,obj,c,inc,rt,log)
    bindings["uint"]=uint(v,obj,c,inc,rt,log)
    bindings.update(formatting(v,obj,c,inc,rt,log))
    bindings["any"]=visitor(v,obj,c,inc,rt,log)
    result=[]
    for pc,key in SUBJECTS.items():
        o=roots[key]
        frame_plan=frame(v,rt,pc,o)
        check(set(bindings[key])=={f[0] for f in o["fields"]},"incomplete prediction "+key)
        b=bytearray.fromhex(o["body"])
        fields=[]
        for off,n,k,a in o["fields"]:
            dst=bindings[key][off]
            symbol=dst-a-4
            value=symbol+a-pc-off
            if k==4:
                check(dst in v.sizes or dst==rt["resume"],"non-code direct destination")
            if k==9:
                check(dst in v.got and dst in v.dyn,"unbound GOT cell")
            if k==2:
                check(any(v.base[s]<=dst<v.base[s]+len(v.parts[s]) for s in [".rodata",".data.rel.ro"])
                      or dst in v.sizes,"unbound PC32")
            fields.append(dict(offset=off,kind=k,addend=a,name=n,to=dst,symbol_base=symbol,word=value))
            struct.pack_into("<i",b,off,value)
        result.append(dict(start=pc,end=pc+len(b),role=key,fields=fields,placed_hex=b.hex(),frame=frame_plan))
    check(set(bindings)==set(roots),"scope")
    return dict(target_sha256=DIGEST,omit=v.omit,runtime=rt,witnesses=log,records=result)


def dump(obj):
    return (json.dumps(obj,sort_keys=True,indent=2)+"\n").encode()


if __name__=="__main__":
    check(sha(TARGET.read_bytes())==DIGEST,"node digest")
    data=dump(predict(int(sys.argv[1],0)))
    print("sealed pre-reveal forecast",sha(data),file=sys.stderr)
    sys.stdout.buffer.write(data)

