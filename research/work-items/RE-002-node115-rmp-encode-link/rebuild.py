"""Place MessagePack encoders in #115 using compiler sections and outside calls."""
import argparse
from collections import defaultdict
from pathlib import Path
import json
import re
import runpy
import struct

PACKET = Path(__file__).resolve().parent
M = runpy.run_path(str(PACKET.parent/"RE-002-node115-ruint-msgpack-link/rebuild.py"))
S,T = M["S"],M["T"]
read,digest,require,fields = (S[k] for k in ("read","digest","require","fields"))
WAVE20 = PACKET.parent/"RE-005-node115-wave20-rmp-serde-a-census"
SV = PACKET.parent/"RE-002-node115-thinlto-std-vendor-census/sv1"
FAMILY = re.compile(r"write_(u16|u32|u64|bin_len)17h")


def prior(wave):
    rows = {}
    for tag in (2,3,4,5,"zforks"):
        if tag=="zforks":
            path = "zforks-wave4-byte-matches/records.json"
            prefix = "node115-zforks-w4-vendored-crates-"
        else:
            path = f"thinlto-wave{tag}-census/census.json"
            prefix = f"node115-w{tag}-thinlto-"+("vendored-crates-" if tag!=2 else "")
        doc = json.loads((PACKET.parent/("RE-002-node115-"+path)).read_bytes())
        for row in doc["records"]:
            if row.get("crate")=="rmp":
                va = row["start"]
                require(va not in rows,"distinct baseline")
                rows[va] = dict(id=prefix+f"{va:x}",end=row["end"],target=row["target_body_sha256"],
                                unlinked=row["source_body_sha256"],group="earlier")
    require(len(rows)==31,"baseline encoder records")
    data = (wave/"windows.json").read_bytes()
    require(digest(data)=="f2a304f0613ec250fa25763be953104a1f81d6d8d7c037c51cff1438c7116c96","wave 20 census")
    for row in json.loads(data)["windows"]:
        if row["label"].startswith("rmp "):
            va = row["start"]
            require(va not in rows,"distinct wave 20 record")
            rows[va] = dict(id=row["id"],end=row["end"],target=row["target_body_sha256"],
                            unlinked=row["source"]["body_sha256"],group="wave20")
    require(len(rows)==68,"all prior encoder records")
    return rows


def objects(p,args):
    for name in M["CASES"]:
        M["load"](p,args.deps,name)
    for folder,prefix in ((args.enc,"hl_w20_rsa_"),(args.sv,"thinlto_sv1-")):
        units = ("hl_w20_rsa_bin","hl_w20_rsa_psbin","hl_w20_rsa_vecbin","hl_w20_rsa_ps2bin",
                 "hl_w20_rsa_lib","rmp","rmp_serde","alloc","thinlto_sv1","core")
        paths = [f for f in sorted(folder.glob(prefix+"*.rcgu.o")) if f.name.split(".")[1].split("-")[0] in units
                 and f.read_bytes()[:4]==b"\x7fELF"]
        require(paths,"compiled units "+prefix)
        syms,_ = T["objects"](paths)
        p.symbols.update(syms)
    sections = {}
    for name,(obj,sym) in p.symbols.items():
        if not name.startswith("_ZN3rmp") or sym["st_info"]["type"]!="STT_FUNC":
            continue
        sec = obj.get_section(sym["st_shndx"])
        require(not sym["st_value"] and len(sec.data())==sym["st_size"],"compiler extent")
        sections.setdefault(digest(sec.data()),(obj,sym))
    return sections


def matching(p,obj,sym):
    try:
        return p.function(obj,sym)[2]
    except ValueError as exc:
        require(str(exc).startswith("no matching callee "),"callee lookup")
        return []


def witnesses(p,sections):
    sources,helpers,families = {},set(),defaultdict(set)
    for obj,sym in sections.values():
        addrs = matching(p,obj,sym)
        if not addrs:
            continue
        kind = FAMILY.search(sym.name)
        if kind:
            families[kind[1]].update(addrs)
        for va in addrs:
            require(va not in sources,"unique source section")
            sources[va] = obj,sym
        for _,_,_,s in fields(obj,sym):
            if s.name not in p.imports:
                helpers.update(matching(p,obj,s))
    require(len(sources)==75,"all encoder FDEs")
    # The set includes the unchanged marker functions. No rmp encoder in this
    # comparison can supply an outside reference for another encoder.
    removed = {v:dict(end=p.frames[v]) for v in sources}
    _,p.calls,_ = S["external_refs"](p.text,removed,helpers)
    p.families = families
    return sources


def resolve(p,v,obj,s,kind):
    if s.name in p.imports:
        addr = p.imports[s.name]
        return s.name,[addr],addr,None,addr
    owner,t = p.resolve(obj,s)
    sec = owner.get_section(t["st_shndx"])
    name = T["report_name"](sec.name.removeprefix(".text."))
    hits = matching(p,owner,t)
    group = FAMILY.search(name)
    site = None
    if group:
        # One operation has distinct small and large writer implementations.
        # Keep the size class of the input helper when choosing a local copy.
        all_hits = sorted(p.families[group[1]])
        lengths = sorted({p.frames[h]-h for h in all_hits})
        cut = max(zip(lengths,lengths[1:]),key=lambda pair:pair[1]-pair[0])[0]
        opts = [h for h in all_hits if (p.frames[h]-h>cut)==(len(sec.data())>cut)]
        addr = min(opts,key=lambda h:abs(h-v))
        initial = min(hits,key=lambda h:abs(h-v)) if hits else None
    else:
        require(hits,"unknown helper "+name)
        opts = hits
        if "Marker" in name or "write_" in name:
            addr = min(opts,key=lambda h:abs(h-v))
        elif kind==9:
            opts = [slot for slot,dst in p.got.items() if dst in hits]
            addr, = opts
        else:
            addr,site = S["closest_reference"](p.calls,hits,v)
        initial = addr
    return name,opts,addr,site,initial


def compare(args):
    inputs = M["build"](args)
    inputs["sv1_lock"] = digest((SV/"Cargo.lock").read_bytes())
    inputs["wave20_lock"] = digest((args.wave20/"harness/Cargo.lock").read_bytes())
    require(inputs["sv1_lock"]=="96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557"
            and inputs["wave20_lock"]=="eb789cf8659174cbd42cf6bccca69e50611be3634cfd0d22c4117ea875bf547c","locked sources")
    p = S["Placement"](args.deps)
    rows = prior(args.wave20)
    sources = witnesses(p,objects(p,args))
    require(set(rows)<=set(sources),"complete earlier coverage")
    output,records,unchanged = bytearray(),[],[]
    for va,(obj,sym) in sorted(sources.items()):
        raw = obj.get_section(sym["st_shndx"]).data()
        require(p.frames[va]==va+len(raw),"FDE extent")
        placed,first,control = bytearray(raw),bytearray(raw),bytearray(raw)
        links = []
        for off,kind,a,s in fields(obj,sym):
            require(kind in (4,9) and a==-4 and raw[off:off+4]==bytes(4),"compiler field")
            name,opts,addr,site,initial = resolve(p,va,obj,s,kind)
            alternate = opts[(opts.index(addr)+1)%len(opts)] if len(opts)>1 else addr+8
            for buf,loc in ((placed,addr),(first,initial),(control,alternate)):
                if loc is not None:
                    struct.pack_into("<i",buf,off,loc+a-va-off)
            links.append(dict(offset=off,kind=kind,addend=a,name=name,destination=addr,candidates=len(opts),
                              outside_reference=site,initial=initial,control_destination=alternate))
        native = read(p.text,va,len(raw))
        if va in rows:
            row = rows[va]
            require(row["end"]==p.frames[va] and digest(raw)==row["unlinked"]
                    and digest(native)==row["target"],"original comparison")
        else:
            row = dict(id=f"node115-rmp-encode-{va:x}",group="additional")
        require(native==placed,f"complete encoder {va:#x}")
        if not links:
            require("Marker5to_u8" in sym.name and raw==native and va in rows,"unchanged marker")
            unchanged.append(dict(id=row["id"],length=len(raw),sha256=digest(raw)))
            continue
        require(native!=control,"negative control")
        records.append(dict(id=row["id"],group=row["group"],length=len(raw),offset=len(output),
                            symbol=T["report_name"](sym.name),member=obj.filename,unlinked_sha256=digest(raw),
                            sha256=digest(placed),before_raw_equal_bytes=sum(x==y for x,y in zip(raw,native)),
                            initial_mismatches=sum(x!=y for x,y in zip(first,native)),
                            control_mismatches=sum(x!=y for x,y in zip(control,native)),fields=links))
        output.extend(placed)
    require(len(records)==71 and len(unchanged)==4,"scope")
    report = dict(target_sha256=S["TARGET"],inputs=inputs,records=records,unchanged=unchanged)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("deps","cs","original","matrix","enc","sv"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--wave20",type=Path,default=WAVE20)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
