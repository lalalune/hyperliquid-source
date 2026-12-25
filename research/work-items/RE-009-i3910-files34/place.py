"""Six independent placements from compiler exports and disjoint node #115 evidence."""
from bisect import bisect_left
from collections import Counter
from copy import copy
from pathlib import Path
import json
import struct
import sys

import capstone
from emit import WI, digest, only, require
import layout
from layout import edges, frames, disjoint, placement, uc

HERE = Path(__file__).resolve().parent
ROOTS = {
    "directories": (0x1501290, 203), "parent": (0x15020f0, 210), "non_dirs": (0x15021d0, 203),
    "write_error": (0x15026e0, 132), "remove": (0x1502b80, 530), "move": (0x1502da0, 482),
}
H, F, L = ".eh_frame_hdr", ".eh_frame", ".gcc_except_table"
META = [(H,0xba218c,8), (F,0xcb1374,40), (H,0xba21bc,8), (F,0xcb139c,56),
        (H,0xba21c4,8), (F,0xcb13d4,40), (H,0xba21ec,8), (F,0x104b168,40), (L,0x175ca0,25),
        (H,0xba220c,8), (F,0x104b1e4,76), (L,0x175ce0,45),
        (H,0xba2214,8), (F,0x104b230,68), (L,0x175d10,21)]
LITERALS = [(0x43caba,31),(0x446b0f,6),(0x465a0c,2)]
ERASE = [(".text",a,n) for a,n in ROOTS.values()] + [(".rodata",a,n) for a,n in LITERALS] + META

# Aliases are chosen only by decoded outside instructions. Each tuple gives the
# caller's entry, the offset of its displacement and its instruction prefix.
WITNESSES = {
    "io": [(0x15027d0,0xc2,"e8"),(0x15027d0,0xd0,"e8")],
    "parent_error": [(0x1502f90,0x187,"e8"),(0x1505a50,0x113,"e8")],
    "string": [(0x15016f0,0xa0,"488d05"),(0x1501b80,0x4f,"488d05")],
    "display": [(0x1500b90,0x12,"488d05"),(0x15022a0,0x12,"488d05")],
    "format_err": [(0x1500b90,0x3e,"e8"),(0x15022a0,0x3e,"e8")],
    "drop": [(0x1500a60,0x74,"e8"),(0x1500d20,0x74,"e8"),(0x1500b90,0x61,"e8")],
    "limited": [(0x1503330,0x84,"488d05"),(0x1503670,0x8b,"488d05")],
    "message": [(0x1503330,0xb0,"e8"),(0x1503670,0xb7,"e8")],
    "quote": [(0x1501f40,0x186,"e8"),(0x154a8a0,0x133,"e8")],
    "placeholder": [(0x1503330,0x90,"488d35"),(0x1503670,0x97,"488d35")],
    "nul": [(0x15b6b70,0x6c,"488d05"),(0x15b6d10,0xb4,"488d05")],
}
ALIASES = {
    "directories": {188:"io"}, "non_dirs": {188:"io"}, "parent": {198:"parent_error"},
    "write_error": {18:"string",35:"display",79:"format_err",92:"drop",114:"drop"},
    "remove": {242:"display",308:"limited",346:"message",363:"drop",375:"drop",512:"drop"},
    "move": {321:"drop",341:"display",391:"limited",433:"message",443:"quote"},
}


def read(name):
    return json.loads((HERE/(name+".json")).read_bytes())


def compiler_rows():
    result = {}
    for name in ("checkpoint-listing","app","joined"):
        export = read(name)
        for key,r in export["records"].items():
            require(key not in result and r["size"] == ROOTS[key][1], "duplicate or shortened input")
            result[key] = r
    require(set(result)==set(ROOTS),"compiler coverage")
    return result


def blind(elf, registry, fill):
    view = layout.blinded(elf, ERASE, fill)
    reg = copy(registry)
    reg.elf = view
    reg.code = {k:w for k,w in reg.code.items() if k in view.file.fdes}
    reg.objects = {k:w for k,w in reg.objects.items()
                   if all(k+w["size"]<=a or k>=a+n for s,a,n in ERASE if s!=".text")}
    reg.starts = sorted(reg.objects)
    return view, reg


def predicate(code):
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    ins = list(md.disasm_lite(code,0))
    require(sum(i[1] for i in ins)==len(code), "incomplete projection")
    rules = {("test","jne"):1, ("test","je"):0, ("cmp","jne"):0, ("cmp","je"):1}
    checks = [(pc,op,ins[i+1][2]) for i,(pc,_,op,args) in enumerate(ins)
              if args=="byte ptr [rax + 0x18], 1"]
    require(len(checks)==2 and all((op,b) in rules for _,op,b in checks),"projection predicate")
    polarity = only({rules[op,b] for _,op,b in checks},"first and later predicates")
    return polarity,checks


def vector_forms():
    # Only the two independent, unplaced compiler exports are read. Neither
    # target addresses nor linked branch destinations enter this selection.
    data = (WI/"RE-012-node115-node-time-lock-directory/projections/bodies.bin").read_bytes()
    offsets = [31,55,164,199,264,407,530,615,711,735,759,774,782,795,803,814,822,828]
    forms = {}
    for off in (1196,2028):
        raw = data[off:off+832]
        require(all(raw[j:j+4]==bytes(4) for j in offsets),"projection placeholders")
        polarity,checks = predicate(raw)
        forms[polarity] = dict(size=len(raw),sha256=digest(raw),fields=offsets)
    require(set(forms)=={0,1},"two distinct projections")
    return forms


def frame_layout(image, compiled):
    # Derive both common CIEs, positions of runs of frames and exception tables
    # using only the bracketing unmeasured records.
    common,_ = placement.common(image,compiled,Counter())
    result = {}
    neighbors = []
    all_pcs = sorted(set(image.fdes)|set(compiled))
    base = image.secs[H]["address"]
    for personality,cie in common.items():
        group = {a for a,r in compiled.items() if r["personality"]==personality}
        order = sorted(group | {a for a,f in image.fdes.items() if f["cie"]==cie})
        i = 0
        while i<len(order):
            if order[i] not in group:
                i+=1
                continue
            j=i+1
            while j<len(order) and order[j] in group:
                j+=1
            first,last = order[i-1],order[j]
            pos,n,lo = disjoint.outside(image,first)
            end,_,hi = disjoint.outside(image,last)
            pos += n
            run = order[i:j]
            if lo:
                lo += placement.align4(len(image.frame(first)["lsda"]))
            notes = dict(left=hex(first),right=hex(last),cie=hex(cie),members=list(map(hex,run)))
            for a in run:
                r = compiled[a]
                require(bool(lo)==bool(r["lsda"]), "LSDA presence")
                encoded = placement.encode_fde(a,pos,cie,lo,r)
                rank = bisect_left(all_pcs,a)
                result[a,H] = base+12+8*rank, struct.pack("<ii",a-base,pos-base)
                result[a,F] = pos,encoded
                pos += len(encoded)
                if lo:
                    result[a,L] = lo,r["lsda"]
                    lo += placement.align4(len(r["lsda"]))
            require(pos==end,"packed frames")
            if lo!=hi:
                # One outside table intervenes. Derive its extent from the
                # compiler sections and verify the complete residual interval.
                require(hi>lo and hi-lo==12,"unexpected extra table")
                start = image._offset(L,lo)
                outside = image.data[start:start+hi-lo]
                decoded = uc.parse_lsda(outside,0,len(outside),lambda *_: None)
                require(decoded["raw"]==outside and tuple(decoded["sites"])==((25,9,65,0),(34,61,0,0)),
                        "intervening LSDA")
                notes["intervening"] = [hex(lo),len(outside),digest(outside)]
            neighbors.append(notes)
            i=j
    require(sorted((s,a,len(raw)) for (_,s),(a,raw) in result.items())==sorted(META),"unwind allocation")
    return result,neighbors


class Solve(layout.Layout):
    def __init__(self, view, registry):
        super().__init__(view,registry)
        self.memo = {}
        self.aliases = {}
        self.twins = {}
        self.constants = {}
        self.matches = {}

    def candidates(self,c):
        key = (c["sha256"],c["size"],tuple(c["fields"]))
        if key not in self.memo:
            self.memo[key] = super().candidates(c)
        return self.memo[key]

    def agree(self,key):
        if key not in self.aliases:
            self.aliases[key] = only({self.field(*w) for w in WITNESSES[key]},key)
        return self.aliases[key]

    def incoming(self):
        result = {}
        sites = {
            "directories": [(0x4468e30,0x80),(0x595b520,0x35)],
            "non_dirs": [(0x38c40f0,0x117),(0x595b520,0x187)],
            "parent": [(0x38b3ad0,0xa2),(0x4e33ef0,0xee)],
            "remove": [(0x1505f90,0x9d),(0x15354f0,0x195)],
            "move": [(0x15024a0,0x1ad),(0x1534810,0x287)],
        }
        for role,pairs in sites.items():
            slot = only({self.field(a,i,"ff15") for a,i in pairs},role+" callers")
            root,kind = self.view.got(slot)
            require(kind==8 and layout.got(self.view,root)==slot,"incoming GOT")
            result[role] = root
        result["write_error"] = self.field(0x15024a0,0xd6,"e8")
        require(result=={k:a for k,(a,_) in ROOTS.items()},"callee identities")
        return result

    def literal(self,raw):
        addr = only((a for a,w in self.registry.objects.items() if w["size"]==len(raw) and
                     w.get("target_body_sha256")==digest(raw)),"registered literal")
        require(not self.object(addr,len(raw)) and self.view.read(addr,len(raw))==raw,"literal data")
        return addr

    def strings(self,rows):
        def source(role,i):
            c = only((r["compiled"] for r in rows[role]["references"] if r["offset"]==i),"literal")
            require(not c["pointers"],"literal relocation")
            return bytes.fromhex(c["data"])
        v = self.view
        # Each interval is bounded from both sides before observing its contents.
        path = b"base/src/fu.rs\0"
        error = self.literal(path) + len(path)
        invalid = self.field(0x1535fd0,0x4a6,"488d3d")
        err = source("write_error",69)
        require(invalid==error+len(err) and v.read(invalid,14)==b"\rinvalid cmd: ", "file format gap")
        text = b"z_vendor/tokio/src/sync/mpsc/list.rs"
        places = []
        for slot in (0x63fae10,0x640baf0,0x644ee80,0x645f760,0x64b0d50):
            kind,previous = v.dyn[slot]
            n = int.from_bytes(v.read(slot+8,8),"little")
            require(kind==8 and 0<n<256 and v.read(previous,n+1).endswith(text+b"\0"),"adjacent path")
            places.append(previous+n+1)
        fmt = only(set(places),"format follows path")
        following = self.field(0x1503330,0x5b,"488d05")
        diagnostic = source("move",356)
        require(fmt+len(diagnostic)==following and following==self.literal(b"\x0emissing file: \xc0\0"),
                "move format gap")
        # Do not follow copy's own command pointer to locate the move word.
        lower = self.field(0x4d98f80,0x40,"488d15")
        sequence = b"zip_inner_retry-R-alcp"
        require(v.read(lower,len(sequence))==sequence,"preceding commands")
        word = lower+len(sequence)
        upper = self.field(0x1502f90,0x27,"488d05")
        command = source("move",106)
        require(word+len(command)==upper and v.read(upper,3)==b"tmp","command gap")
        data = [(error,err),(fmt,diagnostic),(word,command)]
        require([(a,len(b)) for a,b in data]==LITERALS,"literal layout")
        self.constants = {raw:a for a,raw in data}
        return data

    def table(self,op):
        c = op["compiled"]
        v = self.view
        if "cell" in c:
            at = self.field(0x1560a40,0x20,"488d05")
            require(self.field(0x1560a40,2,"8b05")==at+24==self.field(0x1560a40,0x36,"488d3d")
                    and self.object(at,32)==[at] and v.read(at,32).hex()==op["initial"]
                    and "ARGUMENTS" in c["cell"] and v.dyn[at]==(8,0x1568de0),"argument cache")
            return at
        if "location" in c:
            path,line,col = c["location"]
            at = self.field(0x1560a40,0x44,"4c8d05")
            k,ptr = v.dyn[at]
            require(self.object(at,24)==[at] and k==8 and v.read(ptr,len(path))==path.encode()
                    and v.read(at+8,16)==struct.pack("<QII",len(path),line,col),"Once location")
            return at
        raw = bytes.fromhex(c["data"])
        if c["pointers"]==[24,32]:
            at = self.field(0x1560a40,0x3d,"488d0d")
            require(self.object(at,40)==[at+24,at+32] and v.read(at,40)==raw and
                    v.dyn[at+24]==(8,0x1568980) and v.dyn[at+32]==(8,0x155fd80),"Once table")
            return at
        if c["pointers"]:
            at = self.agree("nul")
            k,ptr = v.dyn[at]
            text = bytes.fromhex(op["pointed"])
            require(c["pointers"]==[0] and self.object(at,24)==[at] and v.read(at,24)==raw and k==8
                    and len(text)==int.from_bytes(raw[8:16],"little") and v.read(ptr,len(text))==text,
                    "C string NUL diagnostic")
            return at
        if raw in self.constants:
            return self.constants[raw]
        if raw==b"\xc0\0":
            require(self.agree("placeholder")==self.literal(raw),"shared placeholder")
        return self.literal(raw)

    def collector(self,role,compiled,options):
        polarity,checks = predicate(bytes.fromhex(compiled["body"]))
        require(polarity==int(role=="directories") and compiled["field"]==67,"source filter")
        vectors = self.candidates(vector_forms()[polarity])
        success = []
        trials = {}
        for a in options:
            i = compiled["field"]
            require(self.view.read(a+i-1,1)==b"\xe8","collector edge")
            child = a+i+4+struct.unpack("<i",self.view.read(a+i,4))[0]
            trials[hex(a)]=hex(child)
            if child in vectors:
                require(self.field(a,i,"e8")==child and self.outside(child)==832,"projected vector")
                bit,other = predicate(self.view.read(child,832))
                require(bit==polarity and [off for off,_,_ in other]==[0x68,0x1d0],"target filter")
                success.append(a)
        self.twins[role]=dict(source=checks,polarity=polarity,vectors=list(map(hex,vectors)),links=trials)
        return only(success, "unique projected collector")

    def code(self,role,op,projection):
        c = op["compiled"]
        i = op["offset"]
        options = self.candidates(c)
        key = ALIASES[role].get(i)
        if role in ("directories","non_dirs") and i==169:
            a = self.collector(role,projection,options)
            reason = "collector predicate"
        elif key:
            a = self.agree(key)
            reason = key
        else:
            a = only(options,(role,i,c["function"]))
            reason = "unique compiler match"
        require(a in options and self.outside(a)==c["size"],"callee extent and shape")
        if len(options)>1:
            self.matches[f"{role}+{i}"] = list(map(hex,options))
        return a,reason

    def bind(self,role,op,projection):
        v,c,k = self.view,op["compiled"],op["kind"]
        if "function" in c:
            dest,reason = self.code(role,op,projection)
        elif "undefined" in c:
            name = c["undefined"]
            if name=="_Unwind_Resume":
                ordinal = only((r[3] for r in v.jumps.values() if r[2]==name),"resume")
                dest = v.file.secs[".plt"]["address"]+16*(ordinal+1)
                require(v.plt(dest)[0]==name and k==4,"resume stub")
                return dest,dest,"PLT"
            if name!="_rjem_sdallocx":
                addr = only((a for a,r in v.dyn.items() if r==(6,0,name) and v.section(a)==".got"),name)
                require(k==9 and v.got(addr)==(name,6),"import")
                return name,addr,"GLOB_DAT"
            dest = layout.refs.placer.JEMALLOC["sdallocx"]
            require(self.outside(dest)==165,"allocator symbol")
            reason = "native symbol"
        else:
            dest,reason = self.table(op),"data"
        return dest,layout.got(v,dest) if k==9 else dest,reason

    def solve(self,rows,shared):
        entries = self.incoming()
        literals = self.strings(rows)
        function_bytes = {}
        unwind = {}
        evidence = {}
        for role,(addr,size) in ROOTS.items():
            row = rows[role]
            body = bytearray.fromhex(row["body"])
            fields = row["fields"]
            require(len(body)==size and [[r["offset"],r["kind"],r["addend"]]
                    for r in row["references"]]==fields,"compiler fields")
            projection = None
            if role in shared:
                partner = shared[role]
                require(all(row[k]==partner[k] for k in ("symbol","body","fields","cfa","cie","section")),
                        "same whole wrapper and codegen fields")
                projection = partner["projection"]
                require(predicate(bytes.fromhex(row["projection"]["body"]))[0] ==
                        predicate(bytes.fromhex(projection["body"]))[0],"same polarity")
            operands = []
            for ix,r in enumerate(row["references"]):
                i,k,d = fields[ix]
                source = "primary"
                if role in shared and i in (71,169):
                    replacement = shared[role]["references"][ix]
                    require(r["compiled"]["function"]==replacement["compiled"]["function"] and
                            all(r[key]==replacement[key] for key in ("offset","kind","addend","delta")),
                            "same compiler symbol")
                    r = replacement
                    source = "shared"
                dest,slot,reason = self.bind(role,r,projection)
                require(k in (2,4,9) and r["delta"]==d+4 and body[i:i+4]==bytes(4),"relocation semantics")
                struct.pack_into("<i",body,i,slot+d-entries[role]-i)
                operands.append(dict(offset=i,kind=k,addend=d,slot=hex(slot),source=source,reason=reason,
                                      destination=dest if isinstance(dest,str) else hex(dest)))
            function_bytes[addr] = bytes(body)
            frame = unwind[addr] = frames.compile_frame(row)
            counts = Counter()
            advances,sites = frames.route(bytes(body),frame,counts)
            evidence[role] = dict(start=hex(addr),size=size,operands=operands,counts=dict(counts),sites=sites)
        metadata,neighbors = frame_layout(self.view.file,unwind)
        notes = dict(witnesses=self.traces,twins=self.twins,aliases=self.matches,functions=evidence,
                     outside={hex(a):r for a,r in self.external.items()},segments=neighbors)
        return function_bytes,literals,metadata,notes


def predict(elf,reg,rows,shared):
    results=[]
    for fill in (0,0xcc):
        view, masked = blind(elf,reg,fill)
        results.append(Solve(view,masked).solve(rows,shared))
    require(results[0]==results[1],"prediction depends on erased bytes")
    return results[0]
