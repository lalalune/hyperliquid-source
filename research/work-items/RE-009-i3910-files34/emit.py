"""Collect compiler and companion PIE evidence. This script never opens node #115."""
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

WI = Path("research/work-items")
sys.path.insert(0, str(WI / "RE-009-i3910-archive-dir32"))
from compiler import Symbols, capture, digest, only, own_fields, refs, require

TARGETS = {
    "checkpoint-listing": {"directories": "11directories17h", "non_dirs": "15non_directories17h"},
    "publish-checkpoint": {"write_error": "18publish_checkpoint5write28_",
                           "move": "18publish_checkpoint2mv17h"},
    "app": {"remove": "4base2fu21remove_file_if_exists17h"},
    "joined": {"write_error": "4base2fu19write_bytes_to_file0B5_", "move": "4base2fu2mv",
               "parent": "4base2fu11ensure_dirs"},
}


class Link:
    """A PIE is checked only at its own layout, independently of target placement."""
    def __init__(self, binary):
        self.functions = {}
        self.symbols = {}
        self.pointers = {}
        self.plt = {}
        with binary.open("rb") as handle:
            elf = ELFFile(handle)
            require(elf["e_type"] == "ET_DYN" and elf["e_machine"] == "EM_X86_64", "PIE")
            self.segs = [(p["p_vaddr"],p.data()) for p in elf.iter_segments() if p["p_type"] == "PT_LOAD"]
            for item in elf.get_section_by_name(".symtab").iter_symbols():
                if item["st_shndx"] != "SHN_UNDEF":
                    a = item["st_value"]
                    self.symbols.setdefault(a,set()).add((refs.plain(item.name), item["st_size"]))
                    if item["st_info"]["type"] == "STT_FUNC":
                        self.functions.setdefault(item.name,set()).add((a,item["st_size"]))
            dyn = elf.get_section_by_name(".dynsym")
            for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
                k, i, a = r["r_info_type"], r["r_info_sym"], r["r_offset"]
                if (k,i) == (8,0):
                    self.pointers[a] = r["r_addend"]
                elif k == 6 and i:
                    self.pointers[a] = dyn.get_symbol(i).name
            base = elf.get_section_by_name(".plt")["sh_addr"]
            for i,r in enumerate(elf.get_section_by_name(".rela.plt").iter_relocations()):
                require(r["r_info_type"] == 7, "JUMP_SLOT")
                self.plt[base+16*(i+1)] = dyn.get_symbol(r["r_info_sym"]).name

    def read(self, at, n):
        return only((b[at-lo:at-lo+n] for lo,b in self.segs if lo<=at and at+n<=lo+len(b)), "linked bytes")

    def inspect(self, names, row):
        start, size = only({x for name in names for x in self.functions.get(name,())}, "live root")
        body = self.read(start,size)
        fields = [(off,4) for off,_,_ in row["fields"]]
        require(size == row["size"] and refs.raw_equal.closure.masked(body,fields).hex() == row["body"],
                "linked root")
        results = []
        for op in row["references"]:
            off = op["offset"]
            addr = start + off + 4 + struct.unpack_from("<i",body,off)[0] - op["delta"]
            out = self.pointers[addr] if op["kind"] == 9 else self.plt.get(addr,addr)
            c = op["compiled"]
            if "function" in c:
                require((c["function"],c["size"]) in self.symbols[out], (off,c["function"],out))
                data = self.read(out,c["size"])
                linked = refs.raw_equal.closure.masked(data,[(i,4) for i in c["fields"]])
                require(digest(linked)==c["sha256"], "linked callee")
            elif "undefined" in c:
                name = c["undefined"]
                require(out==name or isinstance(out,int) and
                        any(sym==refs.plain(name) for sym,n in self.symbols[out]), (off,name,out))
            elif "cell" in c:
                require((c["cell"],32) in self.symbols[out] and self.read(out,32).hex()==op["initial"]
                        and self.pointers[out] in self.symbols, "cell")
            elif "location" in c:
                p,l,col = c["location"]
                require(self.read(self.pointers[out],len(p))==p.encode() and
                        self.read(out+8,16)==struct.pack("<QII",len(p),l,col), "location")
            else:
                data = bytes.fromhex(c["data"])
                require(self.read(out,len(data))==data and all(out+i in self.pointers for i in c["pointers"]),
                        "linked literal/table")
                if "pointed" in op:
                    raw = bytes.fromhex(op["pointed"])
                    require(self.read(self.pointers[out],len(raw)) == raw,"linked indirect string")
            results.append([off,hex(addr),hex(out) if isinstance(out,int) else out])
        return dict(start=hex(start),size=size,sha256=digest(body),resolved=results)


def describe(engine, obj, sec, start, size, names):
    b, masks = obj.body(sec,start,size)
    rr = own_fields(obj,sec,start,size)
    fields = [[i,k,a] for i,k,_,a in rr]
    require([(i,4) for i,_,_ in fields] == list(masks) and
            all(k in (2,4,9) and b[i:i+4]==bytes(4) for i,k,a in fields), "unexpected operand shape")
    result = capture.compiler_record(obj,names,sec,start,b,fields,obj.frame(sec,start))
    result["references"] = []
    for i,k,index,add in rr:
        delta,c = refs.compiled(engine,obj,index,add,(obj,sec,start,None))
        name, owner, part, value, n, tag = engine.symbol(obj,index)
        entry = dict(offset=i,kind=k,addend=add,delta=delta,compiled=c)
        if "cell" in c:
            require(n==32 and len(own_fields(owner,part,value,n))==1, "cell layout")
            entry["initial"] = owner.section(part)[value:value+n].hex()
            pos,ty,ix,plus = only(own_fields(owner,part,value,n), "callback pointer")
            require((pos,ty,plus)==(0,1,0), "initializer")
            cb,where,area,at,sz,_ = engine.symbol(owner,ix)
            if not sz:
                _,_,_,sz = only((f for f in where.functions() if f[1:3]==(area,at)), "initializer function")
            entry["initializer_size"]=sz
        if "data" in c:
            data = bytes.fromhex(c["data"])
            at = value + add + 4 if tag==refs.placer.SECTION else value
            if c["pointers"]==[0] and len(data)==24:
                ty,ix,plus = owner.relocations(part)[at]
                _,where,area,text,_,_ = engine.symbol(owner,ix)
                length = int.from_bytes(data[8:16],"little")
                require(ty==1 and length <= 256,"string pointer")
                entry["pointed"]=where.section(area)[text+plus:text+plus+length].hex()
            if not c["pointers"]:
                raw = owner.section(part)
                require(data==raw[at:at+len(data)], "literal bytes")
                if data.endswith(b"\0"):
                    require((at==0 or raw[at-1]==0) and raw.index(0,at)==at+len(data)-1, "literal boundary")
                else:
                    require(at==0 and data==raw,"unmerged literal")
        result["references"].append(entry)
    return result


def next_function(engine, root, spot):
    obj, sec, at = root
    kind, ix, add = obj.relocations(sec)[at+spot]
    _, owner, part, value, _, tag = engine.symbol(obj,ix)
    offset = value + add + 4 if tag==refs.placer.SECTION else value
    require(kind==4 and owner is not None, "direct Rust call")
    names, _, _, size = only((f for f in owner.functions() if f[1:3]==(part,offset)), "collector edge")
    return (owner,part,offset,size,names)


def descent(engine,obj,sec,pos):
    owner,part,at,n,labels = next_function(engine,(obj,sec,pos),169)
    first = min(i for i,(k,_,_) in owner.relocations(part).items() if at<=i<at+n and k==4)
    vector,p,a,sz,ns = next_function(engine,(owner,part,at),first-at)
    body, masks = vector.body(p,a,sz)
    return dict(field=first-at, vector=refs.plain(sorted(ns)[0]), body=body.hex(),fields=[k for k,_ in masks])


def emit(root, profile):
    if profile=="joined":
        binary = root/"app"
        blobs = list(capture.objects(root/"objects"))
    elif profile=="shared":
        binary = root/"shared/checkpoint_listing"
        blobs = [b for b in capture.objects(root/"shared") if b.startswith(b"\x7fELF")]
    else:
        binary = root/"release"/profile
        deps = binary.parent/"deps"
        stem = only((f.name for f in sorted(deps.glob(profile.replace("-","_")+"-????????????????"))
                     if f.samefile(binary)), "linked program name")
        blobs = []
        for file in sorted(deps.glob(stem+".*.o")):
            raw = file.read_bytes()
            if raw[:4]==b"\x7fELF" and "no-opt" not in file.name:
                blobs.append(raw)
    engine = Symbols(blobs)
    pie = Link(binary)
    records = {}
    links = {}
    for role, part in TARGETS["checkpoint-listing" if profile=="shared" else profile].items():
        entries = ((obj,sec,pos,n,names) for obj in engine.build.objects
                   for names,sec,pos,n in obj.functions()
                   if any(part in name and name in pie.functions and (role!="parent" or name.endswith(part))
                          for name in names))
        obj, sec, pos, n, names = only(entries,role)
        row = describe(engine,obj,sec,pos,n,names)
        if role in ("directories","non_dirs"):
            row["projection"] = descent(engine,obj,sec,pos)
        records[role] = row
        links[role] = pie.inspect(names,row)
    return dict(profile=profile,records=records,linked=links,pie_sha256=digest(binary.read_bytes()))


if __name__ == "__main__":
    print(json.dumps(emit(Path(sys.argv[1]),sys.argv[2]),indent=2,sort_keys=True))
