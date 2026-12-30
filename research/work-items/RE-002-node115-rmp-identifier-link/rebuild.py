"""Predict field, variant and unit numeric dispatches outside the any_num census."""
import argparse
from collections import defaultdict
import csv
import json
from pathlib import Path
import re
import runpy
import struct

PACKET = Path(__file__).resolve().parent
G = runpy.run_path(str(PACKET.parent/"RE-002-node115-rmp-inner-shared-link/rebuild.py"))
S,T = G["S"],G["T"]
read,digest,require,fields = (S[k] for k in ("read","digest","require","fields"))
CASES = {
    "defaults":"a363fbeb7180868ce07591363d2cb6403921743da2205dcf7c130cec91844f2d",
    "layouts":"6dd6aa080ae843cbc856e4fc8a501ac372f92a5b8972c91fae34de2638a0ad20"}
METHOD = re.compile(r"Visitor\d+visit_(\w+)17h[0-9a-f]+E")
INDEX = re.compile(rb"variant index 0 <= i < (\d+)")
FMT = "str$u20$as$u20$serde_core..de..Expected$GT$3fmt"


def cohort(args,p,archive):
    data = (args.tables/"placements.tsv").read_text(encoding="utf-8")
    tables = {int(t["start"],16):t for t in csv.DictReader(data.splitlines(),delimiter="\t")
              if t["subtables"]!="225+18" and "rmp-anynum-" not in t["id"] and t["remaining_relocations"]!="1"}
    require(len(tables)==67,"other numeric decoders")
    sources = {}
    for stem in G["INPUTS"]:
        packet = PACKET.parent/("RE-002-node115-rmp-serde-"+stem+"-census")
        for row in json.loads((packet/"census.json").read_bytes())["windows"]:
            v = row["start"]
            if v not in tables:
                continue
            obj,sym,raw,refs = G["source"](p,row)
            tab = tables[v]
            pos,addr,width = int(tab["table_offset"]),int(tab["table"],16),4*int(tab["cells"])
            blob = archive[pos:pos+width]
            require("7any_num" in sym.name and row["id"]==tab["id"] and digest(blob)==tab["table_sha256"]
                    and p.ro[addr-p.base:addr-p.base+width]==blob,"switch identity")
            sources[v] = row,obj,sym,raw,refs,addr
    require(sources.keys()==tables.keys(),"other numeric source cohort")
    return sources


def external_methods(p,N):
    # Every address inspected here belongs to a separate Serde method.
    visitors = N["VISIT"]
    prior = visitors["PRIOR"]
    data = (S["ROOT"]/"artifacts/node/115/hl-node").read_bytes()
    require(digest(data)==S["TARGET"],"input digest")
    text,ro,relro,rel_map,_,ends = prior["load_node115_elf"](data)
    def native(v):
        return read(p.text,v,ends[v]-v)
    source,names,ctors = visitors["load_methods"](None)
    slot,template = visitors["fixed_targets"](data,ro,rel_map,native)
    for v,(raw,refs) in ctors.items():
        require(visitors["compare"](raw,native(v),refs)["relocation_qualified"],"error constructor")
    labels,methods,reverse = {},{},defaultdict(list)
    for stem,sha in CASES.items():
        folder = PACKET.parent/f"RE-002-node115-serde-core-visitor-{stem}-census"
        raw = (folder/"census.json").read_bytes()
        require(digest(raw)==sha,"earlier visitor census")
        for row in json.loads(raw)["records"]:
            v = row["start"]
            body = native(v)
            require(digest(body)==row["target_body_sha256"],"external method digest")
            refs = source[v][1]
            values = [v+j-a+struct.unpack_from("<i",body,j)[0] for j,k,a in refs]
            vt,got,display,msg,ctor = values
            require(vt==row["vtable_proof"]["vtable_va"] and got==slot and msg==template and ctor in ctors and
                    native(display)==bytes.fromhex("488b07488b4f08488b49184889c7ffe1") and
                    visitors["place"](source[v],v,values)==body,"verified external visitor")
            labels[vt] = row["vtable_proof"]["expected"]
            reverse[vt,names[v]].append(v)
            methods[v] = vt,got,display,ctor
    require(len(methods)==28184 and source.keys()==methods.keys(),"visitor population")
    return methods,labels,reverse


def literals(p,N,deps):
    files = [f for f in deps.glob("hl_node115_rmp_*.serde_core-*.rcgu.o")
             if "anynum" not in f.name and f.read_bytes()[:4]==b"\x7fELF"]
    objects,_ = T["objects"](files)
    p.symbols.update(objects)
    helpers = set()
    for name,(obj,sym) in objects.items():
        if FMT in name:
            helpers.update(p.function(obj,sym)[2])
    require(helpers,"compiled Expected for str")
    lo,raw = p.relro["sh_addr"],p.relro.data()
    tables,descriptors = set(),set()
    strings = defaultdict(list)
    for slot,dst in p.slots.items():
        i = slot-lo
        if dst in helpers and 24<=i<=len(raw)-8 and raw[i-24:i+8]==struct.pack("<QQQQ",0,16,8,0):
            tables.add(slot-24)
        if not 0<=i<=len(raw)-24 or not p.base<=dst<p.base+len(p.ro):
            continue
        n, = struct.unpack_from("<Q",raw,i+8)
        if n>=40:
            continue
        s = p.ro[dst-p.base:dst-p.base+n]
        if s==G["EOF"] and raw[i:i+24]==N["DESC"]:
            descriptors.add(slot)
        if s.startswith((b"field index",b"variant index")) and raw[i:i+8]==bytes(8):
            strings[s].append(slot)
    require(len(tables)==59 and len(descriptors)==11,"vtable and descriptor candidates")
    return tables,strings,descriptors


def roles(p,obj,sym,refs):
    result = []
    for j,k,a,s in refs:
        if k==4:
            match = METHOD.search(s.name)
            if match is not None:
                name = "visit_"+match.group(1)
            elif "rmp_serde..decode..Error" in s.name and "6custom" in s.name:
                name = "custom"
            else:
                return []
        elif k==9:
            require("serde_core..de..Unexpected" in s.name,"Unexpected formatter")
            name = "Unexpected"
        else:
            require(k==2,"local reference")
            owner,t = p.resolve(obj,s)
            section = owner.get_section(t["st_shndx"])
            raw = section.data()
            if section.name==".rodata."+sym.name:
                name = "table"
            elif section.name.startswith(".data.rel.ro") and len(raw)==24:
                require(G["descriptor"](p,owner,t)[0]=="EOF","short-read descriptor")
                name = "EOF"
            elif section.name.startswith(".data.rel.ro") and len(raw)==16:
                (off,kind,add,lit), = fields(owner,t)
                n, = struct.unpack_from("<Q",raw,8)
                msg = owner.get_section(lit["st_shndx"]).data()
                begin = lit["st_value"]+add
                match = INDEX.fullmatch(msg[begin:begin+n])
                require((off,kind)==(0,1) and match,"variant limit")
                name = "limit "+match.group(1).decode()
            elif section.name.startswith(".data.rel.ro") and len(raw)==32 and raw[8]==16:
                (off,kind,add,fmt), = fields(owner,t)
                require((off,kind,add)==(24,1,0) and FMT in fmt.name,"Expected string formatter")
                name = "Expected"
            elif section.name.startswith(".text"):
                require("core..fmt..Display" in section.name and raw==bytes.fromhex("488b07488b4f08488b49184889c7ffe1"),
                        "compiled Display thunk")
                name = "Display"
            elif section.name==".rodata.str1.1":
                msg,places = p.literal(owner,t)
                require(msg==b"\x0finvalid value: \xc0\x0b, expected \xc0\x00" and len(places)==1,"invalid-value literal")
                name = "message"
            else:
                return []
        result.append((j,k,a,name))
    return result


def compare(args):
    N = runpy.run_path(str(args.numbers/"rebuild.py"))
    p,_,archive = G["load"](args.deps,args.tables)
    sources = cohort(args,p,archive)
    methods,labels,reverse = external_methods(p,N)
    string_tables,strings,errors = literals(p,N,args.deps)
    require(not sources.keys() & methods.keys(),"distinct methods")
    slots = {slot:v for slot,v in p.got.items() if v in sources}
    parents = defaultdict(list)
    for v,h in N["parent_sites"](p.text.data(),p.text["sh_addr"],p.frames,set(sources),
                                 slots,{v:m[0] for v,m in methods.items()},errors):
        parents[v].append(h)
    plans,unresolved = {},{}
    for v,(row,obj,sym,raw,refs,table) in sorted(sources.items()):
        rules = roles(p,obj,sym,refs)
        names = {name for j,k,a,name in rules}
        limits = {name for name in names if name.startswith("limit ")}
        if not rules or (not limits and "visit_unit" in names):
            unresolved[row["id"]] = "different source shape"
            continue
        possible = []
        for h in parents[v]:
            vt = h[4]
            matches = labels[vt] in ("variant identifier","field identifier") if limits else labels[vt].startswith("unit")
            if matches and all(len(reverse[vt,n[6:]])==1 for n in names if n.startswith("visit_")):
                possible.append(h)
        if len(possible)!=1:
            unresolved[row["id"]] = f"{len(possible)} complete parent bindings"
            continue
        _,caller,site,slot,vt,eof,lea,peers,_,_,_ = possible[0]
        (_,got,display,ctor), = {methods[u] for u,_ in peers}
        bindings = dict(table=table,EOF=eof,Unexpected=got,Display=display,custom=ctor)
        for name in names:
            if name.startswith("visit_"):
                bindings[name], = reverse[vt,name[6:]]
        evidence = dict(caller=caller,reference=site,slot=slot,visitor=vt,label=labels[vt],eof_site=lea,witnesses=peers)
        if limits:
            limit, = limits
            msg = f"{labels[vt].split()[0]} index 0 <= i < {limit.split()[1]}".encode()
            # The derived type fixes field vs variant. The compiled caller
            # fixes the upper bound, even for identically laid out types.
            place = min(addr for addr in strings[msg] if addr>vt)
            candidates = sorted(addr for addr in string_tables if addr>vt)
            bindings[limit] = place
            bindings["Expected"] = min(candidates,key=lambda addr:abs(addr-place))
            bindings["message"] = p.base+p.ro.index(b"\x0finvalid value: \xc0\x0b, expected \xc0\x00")
            evidence.update(index_message=msg.decode(),first_string_vtable=candidates[0])
        plans[v] = rules,bindings,evidence
    records = []
    output = bytearray()
    for v,(rules,bindings,evidence) in plans.items():
        row,obj,sym,raw,refs,table = sources[v]
        placed,prior,control,first = [bytearray(raw) for _ in range(4)]
        links = []
        for j,k,a,name in rules:
            require(raw[j:j+4]==bytes(4),"zero relocation")
            dst = bindings[name]
            disp = dst+a-v-j
            struct.pack_into("<i",placed,j,disp)
            struct.pack_into("<i",control,j,disp+8)
            if name=="table":
                struct.pack_into("<i",prior,j,disp)
            other = evidence["first_string_vtable"] if name=="Expected" else dst
            struct.pack_into("<i",first,j,other+a-v-j)
            links.append(dict(offset=j,kind=k,addend=a,name=name,destination=dst))
        native = read(p.text,v,len(raw))
        before = sum(a==b for a,b in zip(raw,native))
        require(row["raw_equal_bytes"]==before and placed==native and
                all(native[j:j+4]!=control[j:j+4] for j,k,a,name in rules),"independent prediction "+row["id"])
        records.append(dict(id=row["id"],length=len(raw),offset=len(output),dependency=row["dependency"],
                            symbol=sym.name,linked_sha256=digest(placed),sha256=digest(placed),
                            target_body_sha256=digest(native),unlinked_sha256=digest(raw),before_raw_equal_bytes=before,
                            after_prior_placements=sum(a==b for a,b in zip(prior,native)),after_raw_equal_bytes=len(raw),
                            control_mismatches=sum(a!=b for a,b in zip(control,native)),
                            first_vtable_mismatches=sum(a!=b for a,b in zip(first,native)),
                            fields=links,**evidence))
        output.extend(placed)
    require((len(records),len(output),len(unresolved))==(41,37175,26),"output partition")
    doc = dict(target_sha256=S["TARGET"],records=records,unresolved=unresolved)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(doc,indent=2,sort_keys=True)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--numbers",type=Path,default=PACKET.parent/"RE-002-node115-rmp-number-link")
    parser.add_argument("--tables",type=Path,default=G["TABLES"])
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
