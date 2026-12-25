"""Static comparison of the caller and cleanup chain. MIT."""
import json
import struct
import sys
from pathlib import Path

base = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(base/"linked-fold"))
from scan import images, window, refs, worker, registry, panic, free, resume, require, v
from scan import checked, decode


def stack(code):
    block = list(decode(code,0).values())
    regs = {}
    pushed = []
    for i in block:
        if 85 <= i.address < 95:
            reg = i.reg_name(i.operands[0].reg)
            mem = i.operands[1].mem
            require(i.mnemonic=="lea" and i.reg_name(mem.base)=="rsp" and not mem.index,"address")
            regs[reg] = mem.disp
        if 95 <= i.address < 147:
            require(not any(r in i.op_str for r in ("r10","r11")),"clobber")
        if 147 <= i.address < 153:
            require(i.mnemonic=="push","argument")
            pushed.append(regs.get(i.op_str,i.op_str))
    return pushed


def caller(ctx,bindings):
    s,t,names,imports = ctx
    a,b = 0x44b70,0x3d9bdf0
    from elftools.elf.elffile import ELFFile
    with (v.ROOT/v.NODE).open("rb") as stream:
        elf = ELFFile(stream)
        imports_checked = []
        for section,addr,kind,name in ((".rela.dyn",0x64df508,6,"memcpy"),
                                       (".rela.plt",0x64ee178,7,"_Unwind_Resume")):
            rel = elf.get_section_by_name(section)
            entry, = [r for r in rel.iter_relocations() if r["r_offset"]==addr]
            sym = elf.get_section(rel["sh_link"]).get_symbol(entry["r_info_sym"])
            require(sym.name==name and entry["r_info_type"]==kind and not entry["r_addend"],name)
            imports_checked.append([section,hex(addr),kind,name])
    stub_target = t.read(".plt",0x63f0a50,6)
    require(stub_target[:2]==b"\xff\x25" and
            0x63f0a56+struct.unpack_from("<i",stub_target,2)[0]==0x64ee178,"resume slot")
    f,g = s.frames[a],t.frames[b]
    require(f["end"]-a==g["end"]-b==862,"extent")
    raw,target = s.read(".text",a,862),t.read(".text",b,862)
    placed = bytearray(raw)
    edges = []
    for off,kind,slot,label,expected in bindings:
        p = a+off+4+struct.unpack_from("<i",raw,off)[0]
        if label=="memcpy":
            require(imports[p]==(6,label),"import")
        elif kind==2:
            require(p==expected,"location")
        elif label=="_Unwind_Resume":
            stub = s.read(".plt",p,6)
            require(stub[:2]==b"\xff\x25" and imports[p+6+struct.unpack_from("<i",stub,2)[0]]==(7,label),"plt")
        else:
            if kind==9:
                require(t.dynamic[slot]==expected,"relative")
                p=s.dynamic[p]
            require(any(x==p and label in n for n,x in names.items()),label)
        struct.pack_into("<i",placed,off,slot-b-off-4)
        edges.append([off,hex(p),hex(slot),label,expected])
    diff = [i for i,(x,y) in enumerate(zip(placed,target)) if x!=y]
    require(diff==[89,94,148,150],"instruction differences")
    require([raw[i] for i in diff]==[16,48,82,83] and [target[i] for i in diff]==[48,16,83,82],"swap")
    require(v.digest(target)==next(r["target_body_sha256"] for r in json.loads(
        (base.parent/"RE-007-node115-risk-deficit-rows/records.json").read_text())["records"]
        if r["start"]==b),"target body")
    require(stack(raw)==stack(target)==[16,48,"r15"],"stack order")
    for i in diff:
        require(stack(v.flip(raw,i))!=stack(target),"accepted changed stack")
    for off,_,slot,_,_ in edges:
        require(struct.unpack_from("<i",target,off)[0]+b+off+4==int(slot,16),"target edge")
        shifted = placed.copy()
        struct.pack_into("<i",shifted,off,int(slot,16)+1-b-off-4)
        require([i for i in range(862) if shifted[i]!=target[i]]!=diff,"redirect accepted")
    def frame(r):
        p=r["fde"]
        return (p+4-r["cie"],r["start"]-p-8,r["lsda"]-p-17)
    fde = checked(s.entry(f["fde"]),t.entry(g["fde"]),list(zip((4,8,17),frame(f),frame(g))))
    def table(im,r):
        p=r["lsda"]
        h=im.read(".gcc_except_table",p,5)
        require(h[:2]==b"\xff\x9b" and h[2]<128 and h[3]==1,"LSDA")
        return im.read(".gcc_except_table",p,3+h[2])
    lsda=checked(table(s,f),table(t,g),[])
    return dict(source=f,target=g,edges=edges,imports=imports_checked,
                target_stub=stub_target.hex(),rejected_shifts=len(edges),fde=fde,lsda=lsda,
                symbol=next(n for n,x in names.items() if x==a and "ParallelExtend" in n),
                code=dict(source=raw.hex(),target=target.hex(),placed=placed.hex(),diff=diff,
                          before=sum(x==y for x,y in zip(raw,target)),after=862-len(diff),
                          pushes=stack(raw),rejected_stack_flips=4))


def run():
    ctx = images()
    s,t,_,_ = ctx
    prior = json.loads((base/"linked-fold/result.json").read_text())
    require(v.digest(s.img)==prior["elf"],"same linked build")
    reserve = ("do_reserve_and_handle",None)
    drop = ("LinkedList",None)
    bindings = refs(base.parent/"RE-007-node115-risk-deficit-rows",0x3d9bdf0,[
        worker,registry,("helper",None),("location",0xd0380),("panic_const_add_overflow",0x1681da0),
        free,("memcpy",None),free,reserve,free,reserve,("drop_in_place",None),drop,drop,resume,panic])
    err = ("handle_error",0x141e264)
    rows = dict(extend=caller(ctx,bindings),
        vec=window(ctx,0x44ae0,0x3d85e60,"drop_in_place",[(o,9,0x64df4a0,*free) for o in (32,118)]),
        list=window(ctx,0x43d90,0x45921c0,"LinkedList",[(30,9,0x64df4a0,*free)]))
    rows["reserve"] = window(ctx,0x43320,0x43bd910,"do_reserve_and_handle",[
        (19,9,0x64df498,*err),(96,4,0x43bd550,"finish_grow",None),(138,9,0x64df498,*err)])
    edges = rows["extend"]["edges"]
    for i,r in [(2,prior["rows"]["bridge"]),(8,rows["reserve"]),(10,rows["reserve"]),
                (11,rows["vec"]),(12,rows["list"]),(13,rows["list"])]:
        require([int(x,16) for x in edges[i][1:3]]==[r[k]["start"] for k in ("source","target")],"link")
    loc = []
    for im,p in [(s,0xd0380),(t,0x647a740)]:
        raw = im.read(".data.rel.ro",p+8,16)
        size,line,col = struct.unpack("<QII",raw)
        name = im.read(".rodata",im.dynamic[p],size)
        require(name.endswith(b"/iter/traits/accum.rs") and (line,col)==(204,1),"overflow location")
        loc.append([raw.hex(),v.digest(name)])
    require(loc[0]==loc[1],"overflow path")
    return dict(elf=prior["elf"],target=v.SHA,rows=rows,location=loc)


if __name__=="__main__":
    print(json.dumps(run(),indent=2,sort_keys=True))
