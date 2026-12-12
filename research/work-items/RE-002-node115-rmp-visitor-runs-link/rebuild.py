"""Place additional Serde visitor methods from disjoint endpoints and nested calls."""
import argparse
from functools import cache
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
D = runpy.run_path(str(PACKET.parent/"RE-002-node115-rmp-visitor-peer-link/rebuild.py"))
P,S = D["P"],D["S"]
read,digest,require = (D[k] for k in ("read","digest","require"))


def predicted(methods,selected,pending,reference,indirect,groups,valid):
    plans = {}
    forward = {}
    # Use only endpoints from the older visitor census. Discard any run
    # inference that crosses a change in a common formatter or constructor.
    for group in groups:
        sites = [i for i,v in enumerate(group) if v not in selected]
        if not sites:
            continue
        for i,j in zip(sites,sites[1:]):
            if j-i==1 or not pending.intersection(group[i+1:j]):
                continue
            x,y = reference(group[i]),reference(group[j])
            if x[1:]!=y[1:] or y[0]-x[0]!=32*(j-i):
                continue
            for k in range(i+1,j):
                v = group[k]
                if v in pending:
                    dst = x[0]+32*(k-i)
                    require(valid(dst),"table in bounded sequence")
                    proof = dict(kind="bounded",left=group[i],right=group[j],steps=k-i)
                    plans[v] = [dst,*x[1:]],proof
        for k,v in enumerate(group):
            if v not in pending or v in plans:
                continue
            i = min(sites,key=lambda index:abs(index-k))
            src = group[i]
            x = reference(src)
            dst = x[0]+32*(k-i)
            if valid(dst,empty=True):
                forward[v] = [dst,*x[1:]],dict(kind="nearest",neighbor=src,steps=k-i)
    # If the boolean witness is itself a prediction, take the destinations
    # derived from its two endpoints. Never inspect its measured fields.
    protected = {r[4] for r in indirect.values()}-plans.keys()
    for v,(caller,site,slot,child,anchor,nested,edge) in sorted(indirect.items()):
        require(v not in plans and methods[anchor]=="bool" and v not in protected,"disjoint nested dispatch")
        predicted_anchor = anchor in plans
        if predicted_anchor:
            values,source = plans[anchor]
            require(source["kind"]=="bounded","two endpoint support")
        else:
            values = reference(anchor)
        proof = dict(kind="nested",caller=caller,site=site,slot=slot,child=child,anchor=anchor,
                     child_call=nested,target_call=edge,derived=predicted_anchor)
        plans[v] = values,proof
    for v,candidate in forward.items():
        if v not in protected and v not in plans:
            plans[v] = candidate
    return plans,protected


def compare(args):
    prior = (D["PACKET"]/"linked-comparison.json").read_bytes()
    require(digest(prior)=="0c8919bd2b4647150b4b1b7304214cde184f5eda068a5116c0c229ffb0f8e203","sibling results")
    doc = json.loads(prior)
    pending = set(doc["reserved"]+doc["ungrouped"])
    require(len(pending)==278,"open visitor set excluding prior reject")
    parent = args.numbers.parent
    got = runpy.run_path(str(parent/"RE-002-node115-serde-visitor-got-link/rebuild.py"))
    runs = runpy.run_path(str(parent/"RE-002-node115-serde-visitor-runs/rebuild.py"))
    V = got["P"]
    reg = P["registry"](args.registry)
    p = S["Placement"](args.deps)
    selected,names = D["inputs"](p,args,reg)
    source,methods,ctors = V["load_methods"](None)
    require(not methods.keys() & names.keys() and pending<=names.keys(),"disjoint visitor inputs")
    methods.update(names)
    data = (S["ROOT"]/"artifacts/node/115/hl-node").read_bytes()
    require(digest(data)==S["TARGET"],"target digest")
    code = bytearray(p.text.data())
    base = p.text["sh_addr"]
    for v in selected:
        code[v-base:p.frames[v]-base] = bytes(p.frames[v]-v)
    indirect,_ = got["plan"](data,code,base,p.frames,methods,pending,p.slots)
    def native(v):
        return read(p.text,v,p.frames[v]-v)
    _,ro,_,rel_map,_,_ = V["PRIOR"]["load_node115_elf"](data)
    slot,template = V["fixed_targets"](data,ro,rel_map,native)
    for dst,(body,refs) in ctors.items():
        require(V["compare"](body,native(dst),refs)["relocation_qualified"],"constructor")
    lo,dr = p.relro["sh_addr"],p.relro.data()
    def valid(vt,empty=False):
        if not lo<=vt<=lo+len(dr)-32 or p.slots.get(vt+24) not in p.frames:
            return False
        drop,size,align = struct.unpack_from("<QQQ",dr,vt-lo)
        if empty:
            return (drop,size,align)==(0,0,1)
        return not drop and align>0 and not (align & (align-1)) and not size%align
    used = set()
    @cache
    def reference(v):
        used.add(v)
        obj = selected[v][:2] if v in selected else source[v]
        raw = native(v)
        values = [v+j-a+struct.unpack_from("<i",raw,j)[0] for j,k,a in obj[1]]
        vt,got,display,msg,ctor = values
        require(p.slots.get(vt+24) in p.frames and got==slot and msg==template and ctor in ctors and
                native(display)==P["DISPLAY"] and V["place"](obj,v,values)==raw,"reference method")
        return values
    plans,protected = predicted(methods,selected,pending,reference,indirect,
                                runs["runs"](methods,p.frames),valid)
    require(not plans.keys() & used,"measured helper dependency")
    records,bad,archive = [],[],bytearray()
    for v,(bindings,proof) in sorted(plans.items()):
        raw,refs,member,symbol = selected[v]
        predicted_code = V["place"]((raw,refs),v,bindings)
        control = V["place"]((raw,refs),v,[a+8 for a in bindings])
        target = native(v)
        row = reg.get(v)
        if row:
            require(digest(target)==row["target_body_sha256"],"registered body")
        item = dict(id=row["id"] if row else f"node115-rmp-visitor-runs-{v:x}",
                    group="prior" if row else "additional",dependency=row["dependency"] if row else "vendored-crates",
                    symbol=symbol,member=member,unlinked_sha256=digest(raw),target_body_sha256=digest(target),
                    length=len(raw),before_raw_equal_bytes=sum(a==b for a,b in zip(raw,target)),
                    after_raw_equal_bytes=sum(a==b for a,b in zip(predicted_code,target)),proof=proof,
                    fields=[dict(offset=j,kind=k,addend=a,destination=addr)
                            for (j,k,a),addr in zip(refs,bindings,strict=True)])
        if predicted_code!=target:
            bad.append(dict(**item,prediction=predicted_code.hex(),
                            unequal_offsets=[i for i,x in enumerate(predicted_code) if target[i]!=x]))
            continue
        require(all(control[j:j+4]!=target[j:j+4] for j,k,a in refs),"shift controls")
        records.append(dict(**item,sha256=digest(predicted_code),linked_sha256=digest(predicted_code),
                            control_mismatches=sum(x!=y for x,y in zip(control,target)),offset=len(archive)))
        archive.extend(predicted_code)
    result = dict(target_sha256=S["TARGET"],records=records,rejected=bad,reserved=sorted(protected&pending),
                  without_prediction=sorted(pending-plans.keys()-protected))
    return {"linked-code.bin":bytes(archive),"linked-comparison.json":(json.dumps(result,sort_keys=True,
                                                separators=(",",":"))+"\n").encode()}
if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("deps","layouts","registry"):
        parser.add_argument(arg,type=Path)
    parser.add_argument("--numbers",type=Path,default=PACKET.parent/"RE-002-node115-rmp-number-link")
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
