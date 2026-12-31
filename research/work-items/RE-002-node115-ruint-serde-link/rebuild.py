"""Link ruint decimal formatting, serialization and vtable-selected writer adapters."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
T = runpy.run_path(str(PACKET.parent/"RE-002-node115-ruint-text-link/rebuild.py"))
A,R = T["A"],T["R"]
ROOT,TARGET = T["ROOT"],T["TARGET"]
read,digest,require,fields = (T[n] for n in ("read","digest","require","fields"))
DISPLAY,SMALL,LARGE,MEDIUM = 0x29fc8c0,0x29fe590,0x29fed00,0x43c3f90
SUB,PARSE = 0x43be000,0x5c42160


def cohorts():
    rows = {}
    for packet,prefix in (("thinlto-wave4","node115-w4-thinlto-vendored-crates-"),
                          ("thinlto-wave3","node115-w3-thinlto-vendored-crates-"),
                          ("thinlto-wave2","node115-w2-thinlto-"),
                          ("thinlto-std-vendor","node115-thinlto-")):
        doc = json.loads((PACKET.parent/f"RE-002-node115-{packet}-census/census.json").read_bytes())
        for row in doc["records"]:
            if row.get("crate")=="ruint":
                va = row["start"]
                rows[va] = dict(row,id=prefix+f"{va:x}")
    groups = {}
    for first in (DISPLAY,SMALL,LARGE,MEDIUM,SUB,PARSE):
        key = rows[first]["source_body_sha256"]
        groups[first] = {va:r for va,r in sorted(rows.items()) if r["source_body_sha256"]==key}
    require([len(g) for g in groups.values()]==[4,4,4,1,1,1],"prior cohorts")
    return groups


def external_refs(text,rows,callers):
    # Exclude all measured bytes, including the short adapters, before looking
    # for a nearby reference to the same helper or constant.
    code = bytearray(text.data())
    bias = text["sh_addr"]
    for va,row in rows.items():
        code[va-bias:row["end"]-bias] = bytes(row["end"]-va)
    labels,calls = defaultdict(list),defaultdict(list)
    for op in (b"\x48\x8d",b"\x4c\x8d"):
        i = -1
        while (i:=code.find(op,i+1))>=0 and i+7<=len(code):
            if code[i+2]&0xc7==5:
                site = bias+i
                labels[site+7+struct.unpack_from("<i",code,i+3)[0]].append(site)
    for op in (b"\xe8",b"\xe9"):
        i = -1
        while (i:=code.find(op,i+1))>=0 and i+5<=len(code):
            site = bias+i
            dest = site+5+struct.unpack_from("<i",code,i+1)[0]
            if dest in callers:
                calls[dest].append(site)
    indirect = defaultdict(list)
    i = -1
    while (i:=code.find(b"\xff\x15",i+1))>=0 and i+6<=len(code):
        site = bias+i
        indirect[site+6+struct.unpack_from("<i",code,i+2)[0]].append(site)
    return labels,calls,indirect


def closest_reference(index,opts,va):
    _,v,site = min((abs(site-va),v,site) for v in opts for site in index[v])
    return v,site


class Placement:
    def __init__(self,wave3):
        image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
        require(digest(image)==TARGET,"node #115")
        node = ELFFile(BytesIO(image))
        self.text,ro,self.relro,got = [node.get_section_by_name(s)
                                      for s in (".text",".rodata",".data.rel.ro",".got")]
        self.ro,self.base = ro.data(),ro["sh_addr"]
        self.slots = {r["r_offset"]:r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
                      if r["r_info_type"]==8}
        self.got = {k:v for k,v in self.slots.items() if got["sh_addr"]<=k<got["sh_addr"]+got["sh_size"]}
        _,unwind = A["eh_frame_records"](image)
        self.frames = {f["start"]:f["end"] for f in unwind}
        self.by_length = defaultdict(list)
        for va,end in self.frames.items():
            self.by_length[end-va].append(va)
        self.imports = R["J"]["imports"](node,self.text,self.frames,self.slot_for)
        patterns = (".thinlto_w3_revm41.*rcgu.o",".core-*rcgu.o",".ruint-*rcgu.o")
        self.symbols,self.sections = T["objects"]([p for pat in patterns
                            for p in wave3.glob("thinlto_w3_revm41-*"+pat)])
        self.functions,self.tables,self.sites = {},{},{}
        self.anchors = list(T["cohorts"]()[0x2a01760])

    def slot_for(self,va):
        addr, = [k for k,v in self.got.items() if va==v]
        return addr

    def resolve(self,obj,ref):
        return (obj,ref) if isinstance(ref["st_shndx"],int) else self.symbols[ref.name]

    def function(self,obj,ref):
        obj,sym = self.resolve(obj,ref)
        sec = obj.get_section(sym["st_shndx"])
        key = obj.filename,sym["st_shndx"]
        if key not in self.functions:
            if not sym.name:
                name = sec.name.removeprefix(".text.").removeprefix("unlikely.")
                sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols() if s.name==name]
            _,hits = A["function_va"](obj,sym,0,self.text,self.by_length)
            self.functions[key] = obj,sym,hits
        return self.functions[key]

    def vtables(self,obj,ref):
        obj,sym = self.resolve(obj,ref)
        key = obj.filename,sym["st_shndx"]
        if key in self.tables:
            return self.tables[key]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        methods = {}
        for off,k,a,ref in fields(obj,sym):
            require(k==1 and a==0,"vtable relocation")
            methods[off] = self.function(obj,ref)
        require(list(methods)==([24,32,40] if len(raw)==48 else [24]),"vtable layout")
        copies = []
        for k,v in self.slots.items():
            if v not in methods[24][2]:
                continue
            pos = k-24
            if self.relro["sh_addr"]<=pos<=self.relro["sh_addr"]+self.relro["sh_size"]-len(raw):
                if read(self.relro,pos,len(raw))==raw and all(self.slots.get(pos+off) in m[2] for off,m in methods.items()):
                    copies.append(pos)
        self.tables[key] = sorted(copies),methods
        return self.tables[key]

    def writer_table(self,obj,sym):
        for _,kind,_,s in fields(obj,sym):
            if kind==2:
                owner,t = self.resolve(obj,s)
                sec = owner.get_section(t["st_shndx"])
                if sec.name.startswith(".data.rel.ro") and sec["sh_size"]==48:
                    return self.vtables(owner,t)
        raise ValueError("writer vtable")

    def location(self,obj,sym):
        path,line,col = R["source_location"](obj,sym)
        tail = path[path.rindex(b"/src/"):]
        require(path.endswith(b"/ruint-1.20.0"+tail),"ruint location")
        suffix = b"/z_vendor/ruint"+tail
        name = f"{suffix.decode()}:{line}:{col}"
        if name in self.sites:
            return name,self.sites[name]
        require(self.ro.count(suffix+b"\0")==1,"vendor path")
        end = self.ro.index(suffix+b"\0")+len(suffix)
        start = self.ro.rindex(b"\0",0,end)+1
        value = struct.pack("<QQII",0,end-start,line,col)
        lo = self.relro["sh_addr"]
        self.sites[name] = sorted(k for k,v in self.slots.items() if v==self.base+start and
                               lo<=k<=lo+self.relro["sh_size"]-24 and read(self.relro,k,24)==value)
        return name,self.sites[name]

    def literal(self,obj,t):
        sec = obj.get_section(t["st_shndx"])
        size = t["st_size"] or sec["sh_entsize"] or sec["sh_size"]
        value = sec.data()[t["st_value"]:t["st_value"]+size]
        opts = []
        pos = -1
        while (pos:=self.ro.find(value,pos+1))>=0:
            opts.append(self.base+pos)
        require(opts,"literal "+repr(value[:24]))
        return value,opts

    def private_unwrap(self,error,opts):
        # When no other function uses this error vtable, check the compiled
        # Debug helper for an Error string directly preceding the message.
        method = self.slots[error+24]
        obj,sym,_ = self.debug
        raw = obj.get_section(sym["st_shndx"]).data()
        (off,k,a,s), = fields(obj,sym)
        require(k==2,"debug literal")
        literal,_ = self.literal(*self.resolve(obj,s))
        require(literal==b"Error","error name")
        matches = []
        for addr in opts:
            pos = addr-self.base
            if self.ro[pos-len(literal):pos]!=literal:
                continue
            body = bytearray(raw)
            struct.pack_into("<i",body,off,addr-len(literal)+a-method-off)
            if read(self.text,method,len(raw))==body:
                matches.append(addr)
        match, = matches
        return match,method+off

    def inventory(self):
        rows,bindings,representatives = {},{},{}
        for first,group in cohorts().items():
            candidates = self.sections[group[first]["source_body_sha256"]]
            require(candidates,f"source {first:#x}")
            obj,sym = candidates[0]
            _,hits = A["function_va"](obj,sym,0,self.text,self.by_length)
            require(hits==list(group),f"FDE set {first:#x}")
            representatives[first] = obj,sym
            for va,row in group.items():
                bindings[va] = first,obj,sym
                rows[va] = row
        self.small = self.writer_table(*representatives[SMALL])[0]
        for first in (SMALL,MEDIUM,LARGE):
            tables,methods = self.writer_table(*representatives[first])
            for offset in ([24,40] if first==MEDIUM else [40]):
                obj,sym,hits = methods[offset]
                targets = sorted({self.slots[v+offset] for v in tables})
                if offset==24:
                    require(hits==targets==[0x2b414c0,0x41c9040,0x5101000],"128-bit text writers")
                else:
                    require(len(hits)==83 and set(targets)<=set(hits),"write_fmt adapters")
                for va in targets:
                    require(va not in rows,"distinct FDE")
                    rows[va] = dict(id=f"node115-ruint-writer-{va:x}",end=self.frames[va])
                    bindings[va] = ("writer" if offset==24 else "adapter"),obj,sym
        require(len(rows)==29,"15 prior and 14 new functions")
        labels = set()
        for _,obj,sym in bindings.values():
            for _,kind,_,s in fields(obj,sym):
                if kind==4:
                    labels.update(self.function(obj,s)[2])
        self.labels,self.calls,self.indirect = external_refs(self.text,rows,labels)
        return rows,bindings

    def context(self,first,obj,sym,va):
        if first not in (DISPLAY,SMALL,LARGE,MEDIUM):
            return None,None,None,None
        opts,_ = self.writer_table(obj,sym)
        nearest = min(opts,key=lambda v:abs(self.slots[v+24]-va))
        writer = nearest
        if first==LARGE:
            sibling = min(self.small,key=lambda v:abs(self.slots[v+24]-va))
            writer = min(opts,key=lambda v:abs(v-sibling))
        for _,kind,_,s in fields(obj,sym):
            if kind!=2:
                continue
            owner,t = self.resolve(obj,s)
            sec = owner.get_section(t["st_shndx"])
            if not sec.name.startswith(".data.rel.ro"):
                continue
            if sec["sh_size"]==24:
                _,sites = self.location(owner,t)
            elif sec["sh_size"]==32:
                errors,methods = self.vtables(owner,t)
                self.debug = methods[24]
        coord = min(sites,key=lambda v:abs(v-writer))
        error = min(errors,key=lambda v:abs(v-coord))
        return writer,coord,error,nearest

    def place(self,va,first,obj,sym):
        writer,coord,error,nearest = self.context(first,obj,sym,va)
        for off,kind,addend,ref in fields(obj,sym):
            support = None
            initial = None
            if kind==9:
                name = ref.name
                if name in self.imports:
                    addr = self.imports[name]
                    opts = [addr]
                else:
                    _,_,hits = self.function(obj,ref)
                    opts = sorted(k for k,v in self.got.items() if v in hits)
                    if len(opts)>1:
                        require(name.endswith("3impyNtB9_7Display3fmt") and len(opts)==2,"ambiguous GOT")
                        addr, = [v for v in opts if self.indirect[v]]
                        support = sorted(self.indirect[addr])
                        initial = opts[0]
                    else:
                        addr, = opts
            else:
                require(kind in (2,4),"PC32 or PLT32")
                owner,t = self.resolve(obj,ref)
                sec = owner.get_section(t["st_shndx"])
                if sec.name.startswith(".text"):
                    _,fn,opts = self.function(owner,t)
                    name = T["report_name"](fn.name)
                    addr = min(opts,key=lambda v:abs(va-v))
                    if kind==4 and len(opts)>1:
                        addr,support = closest_reference(self.calls,opts,va)
                elif sec.name.startswith(".data.rel.ro"):
                    if sec["sh_size"]==24:
                        name,opts = self.location(owner,t)
                        if first=="writer":
                            require(len(opts)==len(self.anchors),"write_str records")
                            addr = opts[min(range(len(opts)),key=lambda i:abs(self.anchors[i]-va))]
                        elif first==SUB:
                            addr, = opts
                        else:
                            addr = coord
                    else:
                        opts,_ = self.vtables(owner,t)
                        if sec["sh_size"]==32:
                            name,addr = "fmt::Error Debug vtable",error
                        elif first=="adapter":
                            name = "fmt::Write self vtable"
                            targets = [v for v in opts if self.slots[v+40]==va]
                            addr = min(targets,key=lambda v:abs(self.slots[v+24]-self.slots[v+32]))
                        else:
                            name,addr,initial = "fmt::Write vtable",writer,nearest
                else:
                    require(sec.name.startswith(".rodata"),"data section")
                    raw,opts = self.literal(owner,t)
                    name = "literal "+raw.hex()
                    if len(opts)==1:
                        addr, = opts
                    elif len(raw)==200:
                        addr = max(opts,key=lambda v:len(self.labels[v]))
                        support = len(self.labels[addr])
                    elif len(raw) in (6,43):
                        addr,support = closest_reference(self.labels,opts,va)
                        if len(raw)==43 and not self.labels[error]:
                            initial = addr
                            addr,support = self.private_unwrap(error,opts)
                    else:
                        raise ValueError((name,opts))
            require(addr in opts,"candidate selection")
            wrong = opts[(opts.index(addr)+1)%len(opts)] if len(opts)>1 else addr+8
            yield dict(offset=off,kind=kind,name=name,addend=addend,destination=addr,
                       candidates=len(opts),support=support,initial=initial or addr,control_destination=wrong)


def compare(args):
    inputs = dict(wave3=digest(args.wave3_lock.read_bytes()),ruint=digest((T["D"]["PACKET"]/"ruint-1.20.0.crate").read_bytes()),
                  manifest=digest(args.wave3_lock.with_name("Cargo.toml").read_bytes()))
    require(inputs["wave3"]==T["W3_LOCK"] and inputs["ruint"]==T["D"]["CRATE"]
            and inputs["manifest"]==T["W3_MANIFEST"],"wave 3 inputs")
    p = Placement(args.wave3)
    rows,bindings = p.inventory()
    records,output = [],bytearray()
    for va,row in sorted(rows.items()):
        first,obj,sym = bindings[va]
        raw = obj.get_section(sym["st_shndx"]).data()
        require(len(raw)==sym["st_size"] and not sym["st_value"] and va+len(raw)==p.frames[va]==row["end"],"extent")
        refs = list(p.place(va,first,obj,sym))
        linked,bad,initial = bytearray(raw),bytearray(raw),bytearray(raw)
        for ref in refs:
            off = ref["offset"]
            require(raw[off:off+4]==bytes(4),"source field")
            for buf,key in ((linked,"destination"),(bad,"control_destination"),(initial,"initial")):
                struct.pack_into("<i",buf,off,ref[key]+ref["addend"]-va-off)
        native = read(p.text,va,len(raw))
        if "source_body_sha256" in row:
            require(digest(raw)==row["source_body_sha256"] and digest(native)==row["target_body_sha256"],"prior hash")
        require(linked==native and bad!=native,f"unmasked {va:#x}")
        records.append(dict(id=row["id"],member=obj.filename,symbol=T["report_name"](sym.name),
                            length=len(raw),offset=len(output),unlinked_sha256=digest(raw),sha256=digest(linked),
                            previously_registered="source_body_sha256" in row,
                            before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(bad,native)),
                            initial_mismatches=sum(a!=b for a,b in zip(initial,native)),fields=refs))
        output.extend(linked)
    report = dict(target_sha256=TARGET,inputs=inputs,records=records)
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
