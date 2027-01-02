"""Predict global fields of the non-numeric MessagePack dispatchers in node #115."""
from bisect import bisect_right
from collections import Counter
import argparse
import csv
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct

import capstone
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
S = runpy.run_path(str(PACKET.parent/"RE-002-node115-ruint-serde-link/rebuild.py"))
T = S["T"]
read,digest,require,fields = (S[k] for k in ("read","digest","require","fields"))
TABLES = PACKET.parent/"RE-002-node115-rmp-tables-link"
INPUTS = {
    "any-inner":"1765019be2fbf3b7915eb52bdf9bd51219e0b3e15ae6256d013c54ee7622e8b7",
    "std-visitors":"70ecaf6fe0f3c338f5ef759a23df4051cd88a0c8239c1fb956001dc39bb93e3f",
    "json-monomorph":"33242a1efdbc5f1aeb6031f04ef29de7d65bde3d3a08d8165f99703d75639811"}
EOF = b"failed to fill whole buffer"


def load(deps,folder):
    table_data = (folder/"linked-tables.bin").read_bytes()
    table_rows = (folder/"placements.tsv").read_bytes()
    require(digest(table_data)=="2ccb278b1eceaa87c4daf01adf1197a9bd597d015f45e2d1c84f64f48a5e8930"
            and digest(table_rows)=="f6f8019b8481004633e8e0c3649f71e4a59ef34fad56f6c215261e60a998fac0","earlier switch proof")
    tables = {int(r["start"],16):r for r in csv.DictReader(table_rows.decode().splitlines(),delimiter="\t")
              if r["subtables"]=="225+18"}
    rows = {}
    for stem,lock in INPUTS.items():
        packet = PACKET.parent/("RE-002-node115-rmp-serde-"+stem+"-census")
        require(digest((packet/"harness/Cargo.lock").read_bytes())==lock,"source lock "+stem)
        doc = json.loads((packet/"census.json").read_bytes())
        require(doc["target_sha256"]==S["TARGET"],"census digest")
        for record in doc["windows"]:
            if "9any_inner17h" in record["source_symbol"]:
                va = record["start"]
                require(va not in rows and tables[va]["id"]==record["id"],"caller identity")
                rows[va] = record
    require(len(rows)==867 and rows.keys()==tables.keys(),"dispatcher cohort")
    paths = [f for f in sorted(deps.glob("*.rcgu.o")) if any(tag in f.name for tag in
             (".hl_node115_rmp_",".rmp_serde-",".core-",".alloc-")) and f.read_bytes()[:4]==b"\x7fELF"]
    p = S["Placement"](deps)
    p.symbols,_ = T["objects"](paths)
    p.labels,_,_ = S["external_refs"](p.text,rows,set())
    p.ordered = sorted(p.frames)
    p.decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    p.checked = {}
    p.rows = rows
    p.data_options = {}
    p.got_options = {}
    node = ELFFile(BytesIO((S["ROOT"]/"artifacts/node/115/hl-node").read_bytes()))
    dyn = node.get_section_by_name(".dynsym")
    p.imports["bcmp"], = [r["r_offset"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
                           if r["r_info_type"]==6 and dyn.get_symbol(r["r_info_sym"]).name=="bcmp"]
    return p,tables,table_data


def check_lea(p,site,dest):
    if site not in p.checked:
        owner = p.ordered[bisect_right(p.ordered,site)-1]
        require(owner not in p.rows and site+7<=p.frames[owner],"external reference extent")
        code = read(p.text,owner,site+7-owner)
        ins = next((i for i in p.decoder.disasm(code,owner) if i.address==site),None)
        require(ins is not None and ins.mnemonic=="lea" and ins.size==7,"LEA boundary")
        p.checked[site] = site+7+struct.unpack("<i",ins.bytes[-4:])[0]
    require(p.checked[site]==dest,"external LEA destination")


def descriptor(p,obj,t):
    path,line,col = S["R"]["source_location"](obj,t)
    if path==EOF:
        require((line,col)==(37,0),"short-read descriptor")
        key = "EOF"
    else:
        require(path.endswith(b"/rmp-serde-1.3.0/src/decode.rs"),"decoder path")
        key = f"decode.rs:{line}:{col}"
    if key not in p.data_options:
        lo = p.relro["sh_addr"]
        raw = p.relro.data()
        candidates = []
        for slot,ptr in p.slots.items():
            if not lo<=slot<=lo+len(raw)-24:
                continue
            zero,n,l,c = struct.unpack_from("<QQII",raw,slot-lo)
            if (zero,l,c)!=(0,line,col) or not p.base<=ptr<=p.base+len(p.ro)-n:
                continue
            literal = p.ro[ptr-p.base:ptr-p.base+n]
            if (literal==EOF if key=="EOF" else literal.endswith(b"/z_vendor/rmp-serde/src/decode.rs")):
                candidates.append(slot)
        require(candidates,"external descriptor "+key)
        p.data_options[key] = sorted(candidates)
    return key,p.data_options[key]


def core_slot(p,owner,t):
    if t.name not in p.got_options:
        _,fn,hits = p.function(owner,t)
        if len(hits)>1:
            require("panic_const_sub_overflow" in fn.name,"unexpected core alias")
            j,k,a,s = next(f for f in fields(owner,fn) if f[1]==2)
            msg,opts = p.literal(*p.resolve(owner,s))
            require(msg==b"attempt to subtract with overflow" and len(opts)==1,"overflow message")
            hits = [v for v in hits if v not in p.rows and
                    v+j-a+struct.unpack("<i",read(p.text,v+j,4))[0] in opts]
        addr, = hits
        require(addr not in p.rows,"core helper")
        p.got_options[t.name] = p.slot_for(addr)
    return p.got_options[t.name]


def source(p,row):
    obj,sym = p.symbols[row["source_symbol"]]
    body = obj.get_section(sym["st_shndx"]).data()
    refs = fields(obj,sym)
    require(digest(body)==row["source_body_sha256"] and not sym["st_value"] and
            sym["st_size"]==len(body)==row["end"]-row["start"] and
            p.frames[row["start"]]==row["end"],"source, FDE and earlier extent")
    expected = [(f["offset"],f["type"],f["addend"]) for f in row["relocations"]]
    require([(j,k,a) for j,k,a,s in refs]==expected,"original compiler field list")
    return obj,sym,body,refs


def classify(p,obj,sym,k,s):
    if s.name in p.imports:
        return s.name,p.imports[s.name]
    owner,t = p.resolve(obj,s)
    sec = owner.get_section(t["st_shndx"])
    if k==2:
        if sec.name==".rodata."+sym.name:
            return "switch",None
        if sec.name.startswith(".data.rel.ro") and sec["sh_size"]==24:
            return descriptor(p,owner,t)
    if k==9 and "CsgEmfK2I1SDS_4core" in t.name:
        return t.name,core_slot(p,owner,t)
    if k==4 and owner is obj and t["st_shndx"]==sym["st_shndx"] and t["st_value"]==0:
        return "recursive",None
    return "unresolved",None


def compare(args):
    p,tables,archive = load(args.deps,args.tables)
    output,records = bytearray(),[]
    roles,tally = Counter(),Counter()
    templates = {}
    by_symbol = {}
    for va,row in sorted(p.rows.items()):
        name = row["source_symbol"]
        if name not in by_symbol:
            obj,sym,body,refs = source(p,row)
            rules = [(j,k,a,*classify(p,obj,sym,k,s)) for j,k,a,s in refs]
            by_symbol[name] = body,rules
            templates[name] = [(j,k,a,role) for j,k,a,role,_ in rules]
        body,rules = by_symbol[name]
        require(len(body)==row["end"]-va and p.frames[va]==row["end"]
                and digest(body)==row["source_body_sha256"],"repeated source extent")
        table = tables[va]
        pos = int(table["table_offset"])
        data = archive[pos:pos+972]
        base = int(table["table"],16)
        require(len(data)==972 and digest(data)==table["table_sha256"] and
                p.ro[base-p.base:base-p.base+972]==data,"compiled table bytes")
        prior = bytearray(body)
        linked,control = bytearray(body),bytearray(body)
        selected,open_fields = {},[]
        for j,k,a,role,value in rules:
            require(k in (2,4,9) and body[j:j+4]==bytes(4),"relocation")
            if role=="unresolved":
                open_fields.append(j)
                continue
            if role=="switch":
                addr = base
                struct.pack_into("<i",prior,j,addr+a-va-j)
            elif role=="recursive":
                addr = va
            elif isinstance(value,list):
                addr,site = S["closest_reference"](p.labels,value,va)
                check_lea(p,site,addr)
                selected[role] = [addr,site]
            else:
                addr = value
            struct.pack_into("<i",linked,j,addr+a-va-j)
            struct.pack_into("<i",control,j,addr+8+a-va-j)
            roles[role] += 1
        native = read(p.text,va,len(body))
        gaps = {i for off in open_fields for i in range(off,off+4)}
        require(all(x==y or i in gaps for i,(x,y) in enumerate(zip(linked,native))),f"shared fields {va:#x}")
        require(all(control[j:j+4]!=native[j:j+4] for j,k,a,role,val in rules if role!="unresolved"),"shift control")
        before,with_tables,after = [sum(x==y for x,y in zip(data,native)) for data in (body,prior,linked)]
        require(before==row["raw_equal_bytes"] and open_fields and after<len(body),"partial scope")
        tally.update(length=len(body),before=before,with_tables=with_tables,after=after,unresolved=len(open_fields))
        records.append(dict(id=row["id"],length=len(body),offset=len(output),sha256=digest(linked),
                            target_sha256=digest(native),unlinked_sha256=digest(body),symbol=name,
                            before=before,with_tables=with_tables,after=after,locations=selected,
                            unresolved_offsets=open_fields))
        output.extend(linked)
    tally.update(rows=len(records),templates=len(templates),outside_references=len(p.checked))
    report = dict(target_sha256=S["TARGET"],inputs=INPUTS,templates=templates,records=records,summary=tally,
                  fields=roles,core_slots=p.got_options,imports={name:p.imports[name] for name in roles if name in p.imports})
    return {"partial-code.bin":bytes(output),"partial-comparison.json":(json.dumps(report,sort_keys=True,separators=(",",":"))+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--tables",type=Path,default=TABLES)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
