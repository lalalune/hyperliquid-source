"""Reconstruct the subject without consulting its body or proposed metadata."""
from bisect import bisect_left
from collections import Counter
from copy import copy
import struct
import sys

import capstone
from compiler import WI, digest, frames, only, refs, require
sys.path.insert(0, str(WI / "RE-009-i3910-storage-integration"))
import edges
import disjoint
import placement
import unwind_compare_115 as uc


def blinded(active, erased, fill):
    """Also discard the parsed subject frame and any lazy frame cache."""
    view = copy(active)
    image = view.file = copy(active.file)
    image.fdes = dict(active.file.fdes)
    image._frames = {}
    image.data = bytearray(active.file.data)
    occupied = set()
    for sec, start, size in erased:
        if sec == ".text":
            del image.fdes[start]
        offset = image._offset(sec, start)
        require(image._offset(sec, start+size-1) == offset+size-1, "mask bounds")
        span = range(offset, offset+size)
        require(occupied.isdisjoint(span), "overlapping exclusions")
        occupied.update(span)
        image.data[offset:offset+size] = bytes([fill])*size
    image.data = bytes(image.data)
    return view


def header(image, start, obj, counts):
    """The two outside neighbors bound both a single frame and a single LSDA."""
    frame = frames.compile_frame(obj)
    require(frame["personality"] == "rust_eh_personality" and frame["lsda"], "personality")
    slot = placement.personality(image)
    cie = only({f["cie"] for f in image.fdes.values()
                if image.cies[f["cie"]]["personality_slot"] == slot and
                   image.cies[f["cie"]]["augmentation"] == "zPLR"}, "unique CIE")
    raw, field = uc.blank_personality(frame["cie"], "zPLR")
    require(raw == frame["cie"] and field is not None, "compiler CIE")
    linked = bytearray(raw)
    struct.pack_into("<i", linked, field, slot-cie-field)
    require(linked == image._record_bytes(cie), "CIE contents")
    peers = sorted(a for a, f in image.fdes.items() if f["cie"] == cie)
    k = bisect_left(peers, start)
    before, after = peers[k-1], peers[k]
    left, length, lower = disjoint.outside(image, before)
    upper, _, finish = disjoint.outside(image, after)
    pos = left+length
    table = lower+placement.align4(len(image.frame(before)["lsda"]))
    require(table+len(frame["lsda"]) == finish, "unique packed table")
    encoding = placement.encode_fde(start, pos, cie, table, frame)
    require(pos+len(encoding) == upper, "unique packed frame")
    hdr = image.secs[".eh_frame_hdr"]["address"]
    rank = bisect_left(sorted(image.fdes), start)
    base = hdr+12+8*rank
    data = struct.pack("<ii", start-hdr, pos-hdr)
    steps, sites = frames.route(bytes.fromhex(obj["body"]), frame, counts)
    records = [(".eh_frame_hdr", base, data), (".eh_frame", pos, encoding),
               (".gcc_except_table", table, frame["lsda"])]
    return records, dict(rank=rank, neighbors=[hex(before),hex(after)], cie=hex(cie),
                         personality=hex(slot), cfa_advances=steps, sites=sites, counts=dict(counts))


def got(view, value):
    address = only((addr for addr, r in view.dyn.items() if r==(8,value) and view.section(addr)==".got"),
                   f"unique GOT for {value:#x}")
    require(view.got(address)==(value,8), "GOT initialization")
    return address


class Layout:
    def __init__(self, view, registry):
        self.view = view
        self.registry = registry
        self.external = {}
        self.traces = []
        self.matches = {}
        self.instructions = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.instructions.detail = True

    def outside(self, root):
        if root not in self.external:
            require(root in self.view.file.fdes, "missing disjoint FDE")
            state, size, owner, _, _ = self.registry.function(root)
            require(state in ("equal", "normalized") and self.view.file.fdes[root]["end"] == root+size,
                    "unverified disjoint function")
            code = self.view.read(root, size)
            require(digest(code)==self.registry.code[root]["target_body_sha256"], "witness bytes")
            self.external[root] = dict(id=self.registry.code[root]["id"], size=size, owner=owner,
                                       target_sha256=digest(code))
        return self.external[root]["size"]

    def field(self, source, offset, prefix):
        n = self.outside(source)
        prefix = bytes.fromhex(prefix)
        instructions = self.instructions.disasm(self.view.read(source, n), source)
        ins = next((i for i in instructions if i.address == source+offset-len(prefix)), None)
        require(ins and ins.bytes[:-4] == prefix and
                ((ins.disp_size, ins.disp_offset)==(4,len(prefix)) or
                 (ins.imm_size, ins.imm_offset)==(4,len(prefix))), (hex(source),offset,"witness"))
        dest = ins.address+ins.size+struct.unpack("<i",ins.bytes[-4:])[0]
        self.traces.append([hex(source), hex(offset), ins.bytes.hex(), hex(dest)])
        return dest

    def object(self, addr, size):
        status, count, _, slots = self.registry.object(addr)
        require((status,count)==("equal",size) and self.view.read(addr,size)==self.registry.elf.read(addr,size),
                f"data anchor {addr:#x}")
        return slots

    def candidates(self, compiled):
        size = compiled["size"]
        masks = [(a,4) for a in compiled["fields"]]
        entries = []
        for a, fde in self.view.file.fdes.items():
            if fde["end"]-a == size:
                code = self.view.read(a,size)
                if digest(refs.raw_equal.closure.masked(code,masks))==compiled["sha256"]:
                    entries.append(a)
        return sorted(entries)

    def function(self, ref):
        c = ref["compiled"]
        require(digest(bytes.fromhex(ref["child"])) == c["sha256"], "child template")
        options = self.candidates(c)
        self.matches[str(ref["offset"])] = [hex(v) for v in options]
        name = c["function"]
        if "6Quoter4join" in name:
            require("6filter6Filter" in name, "unfiltered Quoter")
            addr = self.field(0x15028f0,0x162,"e8")
            require(options == [addr], "join identity")
        elif "5Shell6output" in name:
            addr = only(options, "one output")
        elif "7Display3fmt" in name:
            addr = self.field(0x1500b90,0x12,"488d05")
            require(addr == self.field(0x1502da0,0x155,"488d05"), "path display grouping")
        elif "10format_err" in name:
            addr = self.field(0x1500b90,0x3e,"e8")
            require(addr == self.field(0x15022a0,0x3e,"e8"), "file diagnostic group")
        elif "10QuoteErrorE4from" in name:
            addr = self.field(0x15028f0,0x1e6,"e8")
            require(addr == self.field(0x1502da0,0x1bb,"e8"), "quoting conversion")
        elif "13ParseIntErrorE4from" in name:
            addr = self.field(0x150d330,0x1be,"e8")
        else:
            require("4Once4call" in name, "unexpected helper")
            addr = only(options, "one Once")
            require(got(self.view,addr) == self.field(0x1560a40,0x54,"ff15"), "Once linkage")
        require(addr in options and self.outside(addr)==c["size"], "helper membership")
        return addr

    def anchors(self, by):
        v = self.view
        cell = self.field(0x1560a40,0x20,"488d05")
        require(self.field(0x1560a40,2,"8b05") == cell+24 ==
                self.field(0x1560a40,0x36,"488d3d"), "lazy state")
        static = by[45]["static"]
        require(by[977]["static"]==by[999]["static"]==static and self.object(cell,32)==[cell]
                and v.read(cell,32).hex()==static["initial"] and
                v.dyn[cell]==(8,0x1568de0), "argument initializer")
        table = self.field(0x1560a40,0x3d,"488d0d")
        vt = by[1006]["compiled"]
        require(self.object(table,40)==[table+24,table+32] and vt["pointers"]==[24,32]
                and v.read(table,40).hex()==vt["data"] and v.dyn[table+24]==(8,0x1568980)
                and v.dyn[table+32]==(8,0x155fd80), "Once vtable")
        loc = self.field(0x1560a40,0x44,"4c8d05")
        path,line,col = by[1013]["compiled"]["location"]
        kind, text = v.dyn[loc]
        require(kind==8 and self.object(loc,24)==[loc] and v.read(text,len(path))==path.encode()
                and v.read(loc+8,16)==struct.pack("<QII",len(path),line,col), "Once location")
        whitespace = bytes.fromhex(by[242]["compiled"]["data"])
        white = only((k for k,row in self.registry.objects.items() if row["size"]==len(whitespace)
                      and row.get("target_body_sha256")==digest(whitespace)), "whitespace map")
        require(not self.object(white,256) and v.read(white,256)==whitespace, "whitespace data")
        # Bound both new literal groups using only objects and operands outside them.
        remove = only((k for k,row in self.registry.objects.items() if row["size"]==10 and
                       row.get("target_body_sha256")==digest(b"remove_dir")), "remove_dir")
        require(not self.object(remove,10) and v.read(remove,10)==b"remove_dir", "earlier literal")
        command = remove+10
        right = self.field(0x4d98f80,0x40,"488d15")
        first, second, message = [bytes.fromhex(by[k]["compiled"]["data"]) for k in (60,81,830)]
        require(v.read(right,15)==b"zip_inner_retry" and command+len(first)+len(second)==right,
                "command interval")
        root = 0x63fb870
        kind, previous = v.dyn[root]
        n = int.from_bytes(v.read(root+8,8),"little")
        require(kind==8 and v.dyn[root+24]==(kind,previous) and
                v.read(previous,n+1)==b"z_forks/hyper-fork/src/proto/h1/io.rs\x00", "earlier path")
        fmt = previous+n+1
        next_fmt = self.field(0x1536720,0x148,"488d35")
        require(fmt+len(message)==next_fmt and v.read(next_fmt+1,13)==b"Shell::output",
                "diagnostic interval")
        data = [(".rodata",command,first), (".rodata",command+len(first),second), (".rodata",fmt,message)]
        direct = {45:cell, 60:command, 81:command+len(first), 242:white, 830:fmt,
                  977:cell, 999:cell, 1006:table, 1013:loc}
        return data,direct

    def plan(self, obj):
        view = self.view
        incoming = self.field(0x1563bc0,0x32,"ff15")
        start, kind = view.got(incoming)
        require(kind == 8 and got(view,start)==incoming and start not in view.file.fdes, "entry pointer")
        code = bytearray.fromhex(obj["body"])
        rr = obj["references"]
        require([[r["offset"],r["kind"],r["addend"]] for r in rr]==obj["fields"] and
                len(rr)==20 and len(code)==obj["size"], "compiler manifest")
        first, second = obj["literal_order"]
        require((first[0],second[0])==(60,81) and first[1]+1==second[1],
                "compiler order of command and switch")
        data,direct = self.anchors({r["offset"]:r for r in rr})
        allocated = []
        for row in rr:
            c, i, k = row["compiled"], row["offset"], row["kind"]
            if "function" in c:
                dest = self.function(row)
            elif c.get("undefined") == "_rjem_sdallocx":
                dest = refs.placer.JEMALLOC["sdallocx"]
                require(self.outside(dest)==165, "native allocator symbol")
            elif c.get("undefined") == "_Unwind_Resume":
                order = only((j[3] for j in view.jumps.values() if j[2]=="_Unwind_Resume"), "unwind")
                dest = view.file.secs[".plt"]["address"]+16*(order+1)
                require(view.plt(dest)[0]=="_Unwind_Resume", "PLT binding")
            else:
                dest = direct[i]
            slot = got(view,dest) if k==9 else dest
            add = row["addend"]
            require(k in (2,4,9) and row["delta"]==add+4 and code[i:i+4]==bytes(4), "field shape")
            struct.pack_into("<i",code,i,slot+add-start-i)
            allocated.append(dict(offset=i, kind=k, delta=add+4, to=hex(dest), slot=hex(slot)))
        records, audit = header(view.file,start,obj,Counter())
        report = dict(start=hex(start), got=hex(incoming), operands=allocated, candidates=self.matches,
                      outside={hex(k):v for k,v in sorted(self.external.items())}, witnesses=self.traces,
                      unwind=audit)
        return [(".text",start,bytes(code)),*data,*records],report

