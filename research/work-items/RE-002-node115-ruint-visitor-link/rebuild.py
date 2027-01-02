"""Rebuild ruint byte visitors, their expected messages, and conversion errors."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
S = runpy.run_path(str(PACKET.parent/"RE-002-node115-ruint-serde-link/rebuild.py"))
T = S["T"]
TARGET = S["TARGET"]
read,digest,require,fields = (S[n] for n in ("read","digest","require","fields"))
LOCK = "0473bc7aad1878c91c8976584fb30e483fa99d373938c1430c74edd2d34b5fc2"
MANIFEST = "a17e29c23e3c316cd1ab8f7e7208d0afd579453f835ba50558410788e61fc7fa"
DEBUG,CONVERT,VISITOR = 0x143c580,0x29fd240,0x2a1b080


def prior():
    rows = {}
    for packet,prefix,anchor in (("thinlto-wave2","node115-w2-thinlto-",DEBUG),
                                 ("thinlto-wave4","node115-w4-thinlto-vendored-crates-",CONVERT),
                                 ("chrono-uint-wave18","",VISITOR)):
        doc = json.loads((PACKET.parent/f"RE-002-node115-{packet}-census/census.json").read_bytes())
        entries = doc.get("records",doc.get("windows",[]))
        key, = [r["source_body_sha256"] for r in entries if r["start"]==anchor]
        rows[anchor] = {r["start"]:dict(r,id=prefix+f'{r["start"]:x}' if prefix else r["id"])
                        for r in entries if r["source_body_sha256"]==key}
    require(list(map(len,rows.values()))==[1,3,2],"prior census")
    return rows


def inputs(args):
    result = {}
    for name,lock,h1,h2 in (("wave3",args.wave3_lock,T["W3_LOCK"],T["W3_MANIFEST"]),
                             ("w3cs",args.cs_lock,LOCK,MANIFEST)):
        pair = digest(lock.read_bytes()),digest(lock.with_name("Cargo.toml").read_bytes())
        require(pair==(h1,h2),"scratch input "+name)
        result[name] = dict(lock=h1,manifest=h2)
    result["ruint"] = digest((T["D"]["PACKET"]/"ruint-1.20.0.crate").read_bytes())
    require(result["ruint"]==T["D"]["CRATE"],"crate hash")
    return result


def objects(args):
    p = S["Placement"](args.wave3)
    paths = list(sorted(args.wave3.glob("thinlto_w3_revm41-*.alloy_eip7702-*rcgu.o")))
    for kind in (".thinlto_w3cs.*rcgu.o",".serde_core-*rcgu.o",".core-*rcgu.o"):
        paths.extend(sorted(args.cs.glob("thinlto_w3cs-b1a98bfb0d6bd2d8"+kind)))
    syms,secs = T["objects"](paths)
    p.symbols.update(syms)
    p.sections.update(secs)
    return p


def compare(args):
    build = inputs(args)
    p = objects(args)
    groups = prior()
    sources,excluded = {},{}
    for first,group in groups.items():
        key = group[first]["source_body_sha256"]
        options = p.sections[key]
        obj,sym = options[0]
        _,_,hits = p.function(obj,sym)
        if first==VISITOR:
            require(hits==[0x2a1b080,0x43ca520,0x5b66030],"visitor candidates")
        else:
            require(hits==sorted(group),"prior FDEs")
        for va in hits:
            excluded[va] = dict(end=p.frames[va])
        sources[first] = obj,sym,hits
    visitor,func,visits = sources[VISITOR]
    vt,call = fields(visitor,func)
    copies,methods = p.vtables(visitor,vt[3])
    obj,sym,expected = methods[24]
    require(len(copies)==len(expected)==10,"ten Expected::fmt candidates")
    excluded.update({va:dict(end=p.frames[va]) for va in expected})
    _,invalid,targets = p.function(visitor,call[3])
    require("invalid_length" in invalid.name and len(targets)==4,"length checks")
    labels,calls,indirect = S["external_refs"](p.text,excluded,set(targets))
    controls,records,output = [],[],bytearray()

    def emit(kind,va,obj,sym,destinations,strict=True):
        raw = obj.get_section(sym["st_shndx"]).data()
        require(not sym["st_value"] and len(raw)==sym["st_size"] and p.frames[va]==va+len(raw),"extent")
        linked,bad,initial = bytearray(raw),bytearray(raw),bytearray(raw)
        fixes = []
        for (off,k,a,ref),(label,dest,opts,early,evidence) in zip(fields(obj,sym),destinations,strict=True):
            require(dest in opts and k in (2,4,9) and raw[off:off+4]==bytes(4),"source field")
            wrong = opts[(opts.index(dest)+1)%len(opts)] if len(opts)>1 else dest+8
            for buf,target in ((linked,dest),(bad,wrong),(initial,early)):
                struct.pack_into("<i",buf,off,target+a-va-off)
            fixes.append(dict(offset=off,kind=k,addend=a,name=label,destination=dest,
                              candidates=len(opts),initial=early,control_destination=wrong,support=evidence))
        native = read(p.text,va,len(raw))
        if not strict and native!=linked:
            controls.append(dict(candidate=va,wrong_bytes=sum(a!=b for a,b in zip(native,linked))))
            return False
        require(native==linked and native!=bad,f"raw comparison {va:#x}")
        row = groups.get(kind,{}).get(va)
        if row:
            require(digest(raw)==row["source_body_sha256"] and digest(native)==row["target_body_sha256"],"prior hashes")
        records.append(dict(id=row["id"] if row else f"node115-ruint-visitor-{va:x}",
                            member=obj.filename,symbol=T["report_name"](sym.name),length=len(raw),offset=len(output),
                            previously_registered=bool(row),unlinked_sha256=digest(raw),sha256=digest(linked),
                            before_raw_equal_bytes=sum(a==b for a,b in zip(native,raw)),
                            initial_mismatches=sum(a!=b for a,b in zip(native,initial)),
                            control_mismatches=sum(a!=b for a,b in zip(native,bad)),fields=fixes))
        output.extend(linked)
        return True

    def direct(name,addr):
        return name,addr,[addr],addr,None

    def external(obj,ref):
        if ref.name in p.imports:
            return direct(ref.name,p.imports[ref.name])
        _,_,hits = p.function(obj,ref)
        addr, = [k for k,v in p.got.items() if v in hits]
        return direct(ref.name,addr)

    # All ten Expected::fmt hypotheses receive identical source placements.
    fixes = []
    for _,kind,_,ref in fields(obj,sym):
        if kind==2:
            value,opts = p.literal(*p.resolve(obj,ref))
            if value==struct.pack("<Q",256):
                top = max(len(labels[v]) for v in opts)
                selected, = [v for v in opts if len(labels[v])==top]
                fixes.append(("256 bits",selected,opts,selected,sorted(labels[selected])))
            else:
                require(b"bits of binary data in big endian order" in value,"expected message")
                address, = opts
                fixes.append(direct("expected message",address))
        elif "3impj" in ref.name:
            _,_,hits = p.function(obj,ref)
            slots = sorted(k for k,v in p.got.items() if v in hits)
            require(len(slots)==2,"two Display slots")
            selected, = [v for v in slots if not indirect[v]]
            other, = [v for v in slots if v!=selected]
            fixes.append((ref.name,selected,slots,other,sorted(indirect[other])))
        else:
            fixes.append(external(obj,ref))
    qualified = [va for va in expected if emit(None,va,obj,sym,fixes,strict=False)]
    usable = [v for v in copies if p.slots[v+24] in qualified]
    require(len(usable)==len(qualified)==len(visits),"expected vtables")
    for va in visits:
        addr = min(usable,key=lambda v:abs(p.slots[v+24]-va))
        early = min(copies,key=lambda v:abs(p.slots[v+24]-va))
        helper,site = S["closest_reference"](calls,targets,va)
        emit(VISITOR,va,visitor,func,[("Expected vtable",addr,copies,early,p.slots[addr+24]),
             (T["report_name"](invalid.name),helper,targets,min(targets,key=lambda v:abs(v-va)),site)])
    obj,sym,converts = sources[CONVERT]
    for va in converts:
        emit(CONVERT,va,obj,sym,[external(obj,ref) for _,_,_,ref in fields(obj,sym)])
    obj,sym,(va,) = sources[DEBUG]
    refs = fields(obj,sym)
    tables = [p.vtables(obj,refs[i][3])[0] for i in (0,1,3)]
    require(list(map(len,tables))==[24,5,50],"debug vtable candidate counts")
    triple, = [(v+64,v+32,v) for v in tables[2] if v+32 in tables[1] and v+64 in tables[0]]
    value,opts = p.literal(*p.resolve(obj,refs[2][3]))
    require(value==b"Overflow" and len(opts)==50,"variant name")
    literal, = [v for v in opts if v%8==0 and not p.ro[v-p.base-1:v-p.base].isalpha()
                and not p.ro[v-p.base+8:v-p.base+9].isalpha()]
    fixes = [("Debug vtable",v,choices,v,p.slots[v+24]) for v,choices in zip(triple,tables,strict=True)]
    fixes.insert(2,("Overflow",literal,opts,literal,None))
    fixes.append(external(obj,refs[-1][3]))
    emit(DEBUG,va,obj,sym,fixes)
    report = dict(target_sha256=TARGET,inputs=build,rejected_expected=controls,records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("wave3","wave3_lock","cs","cs_lock"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
