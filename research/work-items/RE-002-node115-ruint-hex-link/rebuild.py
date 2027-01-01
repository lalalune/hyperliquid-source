"""Resolve ruint LowerHex prefix placement using references from unrelated functions."""
import argparse
from collections import Counter,defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
T = runpy.run_path(str(PACKET.parent/"RE-002-node115-ruint-text-link/rebuild.py"))
A,K,R = (T[n] for n in ("A","K","R"))
ROOT,TARGET = T["ROOT"],T["TARGET"]
read,digest,require,fields = (T[n] for n in ("read","digest","require","fields"))
GROUPS = (0x1439870,0x29fcce0,0x29fcf00)
ALPHABET = b"0123456789abcdef"


def cohorts():
    rows = {}
    for packet in ("chrono-uint-wave18","revm-alloy-wave18","thinlto-wave4"):
        doc = json.loads((PACKET.parent/f"RE-002-node115-{packet}-census/census.json").read_bytes())
        for row in doc.get("records",doc.get("windows",[])):
            if row.get("crate")=="ruint":
                va = row["start"]
                rows[va] = dict(row,id=row.get("id",f"node115-w4-thinlto-vendored-crates-{va:x}"))
    groups = {}
    for first in GROUPS:
        key = rows[first]["source_body_sha256"]
        groups[first] = {va:r for va,r in sorted(rows.items()) if r["source_body_sha256"]==key}
        require(min(groups[first])==first,"representative")
    require([len(g) for g in groups.values()]==[8,3,3],"prior cohorts")
    return groups


def occurrences(ro,base,literal):
    pos = -1
    while (pos:=ro.find(literal,pos+1))>=0:
        yield base+pos


def references(text,ro,base,groups):
    # Remove every measured byte before scanning RIP-relative LEA patterns.
    code = bytearray(text.data())
    bias = text["sh_addr"]
    for group in groups.values():
        for va,row in group.items():
            code[va-bias:row["end"]-bias] = bytes(row["end"]-va)
    positions = []
    count = Counter()
    for opcode in (b"\x48\x8d",b"\x4c\x8d"):
        pos = -1
        while (pos:=code.find(opcode,pos+1))>=0:
            if pos+7>len(code) or code[pos+2]&0xc7!=5:
                continue
            site = bias+pos
            target = site+7+struct.unpack_from("<i",code,pos+3)[0]
            if base<=target<base+len(ro):
                positions.append((site,target))
                count[target]+=1
    prefix = list(occurrences(ro,base,b"0x"))
    alphabet = list(occurrences(ro,base,ALPHABET))
    require(len(prefix)==113 and len(alphabet)==4,"raw literal counts")
    common = {}
    for name,options in (("prefix",prefix),("alphabet",alphabet)):
        high = max(count[v] for v in options)
        best, = [v for v in options if count[v]==high]
        common[name] = dict(address=best,references=high,counts=[[v,count[v]] for v in options])
    local = [v for v in prefix if count[v]==0]
    nearby = {lo:[(site,target) for site,target in positions if abs(site-lo)<0x8000]
              for lo in groups[GROUPS[0]]}
    return common,local,nearby


def layout(nearby,options,scale):
    # Ordered minimum cost assignment. For each potential site, evaluate
    # its distance from the candidate FDE and the literal's distance from
    # the unrelated referenced data. Ties are ordered by address.
    partial = {0:(0,())}
    for va,neighbors in nearby.items():
        new = {}
        for addr in options:
            choices = [v for end,v in partial.items() if end<addr]
            if not choices:
                continue
            prior,path = min(choices)
            cost,site,target = min((abs(addr-v)*scale+abs(va-k),k,v) for k,v in neighbors)
            new[addr] = prior+cost,path+((addr,site,target),)
        partial = new
    score,steps = min(partial.values())
    return dict(scale=scale,score=score,assignment=[v for v,_,_ in steps],
                support=[dict(site=k,data=t) for _,k,t in steps])


def local_records(obj,ref,ro,base,slots,relro):
    path,line,col = R["source_location"](obj,ref)
    require(path.endswith(b"/ruint-1.20.0/src/fmt.rs") and (line,col)==(170,9),"source record")
    suffix = b"/z_vendor/ruint/src/fmt.rs"
    require(ro.count(suffix+b"\0")==1,"vendor path")
    end = ro.index(suffix+b"\0")+len(suffix)
    start = ro.rindex(b"\0",0,end)+1
    value = struct.pack("<QQII",0,end-start,line,col)
    copies = sorted(k for k,v in slots.items() if v==base+start and
                    relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-24 and read(relro,k,24)==value)
    require(len(copies)==8,"panic records")
    return copies


def literal(obj,ref,symbols):
    origin,sym = (obj,ref) if isinstance(ref["st_shndx"],int) else symbols[ref.name]
    sec = origin.get_section(sym["st_shndx"])
    size = sym["st_size"] or sec["sh_entsize"] or sec["sh_size"]
    value = sec.data()[sym["st_value"]:sym["st_value"]+size]
    require(value in (b"0x",ALPHABET),"source literal")
    if value==ALPHABET:
        return "alphabet"
    return "prefix" if ".core-" in origin.filename else "local"


def compare(args):
    inputs = dict(wave3=digest(args.wave3_lock.read_bytes()),ruint=digest((T["D"]["PACKET"]/"ruint-1.20.0.crate").read_bytes()),
                  manifest=digest(args.wave3_lock.with_name("Cargo.toml").read_bytes()))
    require(inputs["wave3"]==T["W3_LOCK"] and inputs["ruint"]==T["D"]["CRATE"]
            and inputs["manifest"]==T["W3_MANIFEST"],"wave 3 inputs")
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image)==TARGET,"node #115")
    node = ELFFile(BytesIO(image))
    text,rodata,relro,got = [node.get_section_by_name(s) for s in (".text",".rodata",".data.rel.ro",".got")]
    ro,base = rodata.data(),rodata["sh_addr"]
    slots = {r["r_offset"]:r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"]==8}
    def slot_for(va):
        slot, = [k for k,v in slots.items() if v==va and got["sh_addr"]<=k<got["sh_addr"]+got["sh_size"]]
        return slot
    _,unwind = A["eh_frame_records"](image)
    frames = {f["start"]:f["end"] for f in unwind}
    by_length = defaultdict(list)
    for va,end in frames.items():
        by_length[end-va].append(va)
    std = json.loads((PACKET.parent/"RE-002-node115-std-census/census.json").read_bytes())
    pad, = [r for r in std["records"] if r["symbol"].endswith("12pad_integral")]
    require(frames[pad["start"]]==pad["end"] and
            digest(read(text,pad["start"],pad["end"]-pad["start"]))==pad["target_body_sha256"],"pad_integral")
    external = json.loads((K["P256"]/"linked-comparison.json").read_bytes())
    require(external["target_sha256"]==TARGET,"panic import")
    imports = {k:v for k,v in external["imports"].items() if k.endswith("panic_const_add_overflow")}
    imports[pad["symbol"]] = slot_for(pad["start"])
    groups = cohorts()
    patterns = (".thinlto_w3_revm41.*rcgu.o",".core-*rcgu.o",".alloy_trie-*rcgu.o")
    symbols,sections = T["objects"]([p for pat in patterns for p in args.wave3.glob("thinlto_w3_revm41-*"+pat)])
    shared,options,nearby = references(text,ro,base,groups)
    trials = [layout(nearby,options,2**k) for k in range(3,11)]
    results = Counter(tuple(t["assignment"]) for t in trials)
    (selected,count),(_,runner) = results.most_common(2)
    require(count>runner,"unique modal layout")
    for trial in trials:
        trial["wrong_bytes"] = 0
    output,records = bytearray(),[]
    for first,group in groups.items():
        candidates = sections[group[first]["source_body_sha256"]]
        require(candidates,f"source {first:#x}")
        obj,sym = candidates[0]
        require("LowerHex" in sym.name,"formatter")
        _,hits = A["function_va"](obj,sym,0,text,by_length)
        require(hits==list(group),"complete FDE set")
        raw = obj.get_section(sym["st_shndx"]).data()
        for rank,(va,row) in enumerate(group.items()):
            require(va+len(raw)==row["end"]==frames[va],"FDE extent")
            native = read(text,va,len(raw))
            if "target_body_sha256" in row:
                require(digest(native)==row["target_body_sha256"],"target hash")
            before = sum(a==b for a,b in zip(raw,native))
            require(row.get("raw_equal_bytes",before)==before,"prior raw bytes")
            linked,control,pooled = bytearray(raw),bytearray(raw),bytearray(raw)
            variants = [bytearray(raw) for t in trials]
            fixes = []
            for off,kind,addend,ref in fields(obj,sym):
                require(raw[off:off+4]==bytes(4),"source field")
                if kind==9:
                    name = ref.name
                    dest = imports[name]
                    alternate = dest+8
                else:
                    require(kind==2,"PC32")
                    if isinstance(ref["st_shndx"],int) and obj.get_section(ref["st_shndx"]).name.startswith(".data.rel.ro"):
                        name = "fmt.rs:170:9"
                        copies = local_records(obj,ref,ro,base,slots,relro)
                        dest,alternate = copies[rank],copies[(rank+1)%len(copies)]
                    else:
                        name = literal(obj,ref,symbols)
                        if name=="local":
                            require(first==GROUPS[0],"local prefix owner")
                            dest,alternate = selected[rank],selected[(rank+1)%len(selected)]
                        else:
                            dest = shared[name]["address"]
                            alternate = max((n,v) for v,n in shared[name]["counts"] if v!=dest)[1]
                common = shared["prefix"]["address"] if name=="local" else dest
                for buf,addr in ((linked,dest),(control,alternate),(pooled,common)):
                    struct.pack_into("<i",buf,off,addr+addend-va-off)
                for buf,trial in zip(variants,trials,strict=True):
                    addr = trial["assignment"][rank] if name=="local" else dest
                    struct.pack_into("<i",buf,off,addr+addend-va-off)
                fixes.append(dict(offset=off,kind=kind,addend=addend,name=name,destination=dest,
                                  control_destination=alternate))
            require(linked==native and control!=native,f"unmasked {va:#x}")
            for buf,trial in zip(variants,trials,strict=True):
                trial["wrong_bytes"] += sum(a!=b for a,b in zip(buf,native))
            records.append(dict(id=row["id"],length=len(raw),offset=len(output),member=obj.filename,
                                symbol=T["report_name"](sym.name),unlinked_sha256=digest(raw),sha256=digest(linked),
                                before_raw_equal_bytes=before,control_mismatches=sum(a!=b for a,b in zip(control,native)),
                                pooled_prefix_mismatches=sum(a!=b for a,b in zip(pooled,native)),fields=fixes))
            output.extend(linked)
    report = dict(target_sha256=TARGET,inputs=inputs,literals=shared,layouts=trials,selected=selected,records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2, sort_keys=True)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("wave3","wave3_lock"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
