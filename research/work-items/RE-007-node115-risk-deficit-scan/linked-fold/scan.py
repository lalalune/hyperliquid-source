"""Static linked deficit scan and unwind comparison. MIT."""
import json
import struct
import sys
from pathlib import Path

base = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(base.parent/"RE-007-node115-risk-deficit-consume/linked-consumers"))
from linked import Image, checked, decode, require, symbols, v


def images():
    a,b = map(Path,sys.argv[1:])
    src,dst = Image(a),Image(v.ROOT/v.NODE)
    require(not a.samefile(b) and src.img == b.read_bytes(), "two links")
    require(v.digest(dst.img) == v.SHA, "node")
    return src,dst,*symbols(a)


def window(ctx,a,b,key,bindings):
    src,dst,names,imports = ctx
    symbol, = [n for n,p in names.items() if p==a and key in n]
    f,g = src.frames[a],dst.frames[b]
    size = f["end"]-a
    require(size==g["end"]-b,"extent")
    raw,target = src.read(".text",a,size),dst.read(".text",b,size)
    fields,edges = [],[]
    for off,kind,slot,label,expected in bindings:
        old = struct.unpack_from("<i",raw,off)[0]
        p = a+off+4+old
        if kind==9:
            if label=="memcpy":
                require(imports[p]==(6,label),"copy")
            else:
                require(dst.dynamic[slot]==expected,"relative")
                p = src.dynamic[p]
        if label=="_Unwind_Resume":
            stub = src.read(".plt",p,6)
            require(stub[:2]==b"\xff\x25" and imports[p+6+struct.unpack_from("<i",stub,2)[0]]==(7,label),"resume")
        elif kind==2:
            require(p==expected,"data pointer")
        elif label!="memcpy":
            matches = [n for n,x in names.items() if p==x and label in n]
            require(matches, label+hex(p))
            label = sorted(matches)[0]
        edges.append([off,hex(p),hex(slot),label,expected])
        fields.append((off,old,slot-b-off-4))
    code = checked(raw,target,fields)
    x,y = src.entry(f["fde"]),dst.entry(g["fde"])
    rel = [(4,f["fde"]+4-f["cie"],g["fde"]+4-g["cie"]),(8,a-f["fde"]-8,b-g["fde"]-8)]
    lsda = None
    if f["lsda"]:
        rel.append((17,f["lsda"]-f["fde"]-17,g["lsda"]-g["fde"]-17))
        def read_table(im,r):
            h = im.read(".gcc_except_table",r["lsda"],5)
            require(h[:2]==b"\xff\x9b" and h[2]<128 and h[3]==1, "type base")
            return im.read(".gcc_except_table",r["lsda"],3+h[2])
        lsda = checked(read_table(src,f),read_table(dst,g),[])
    else:
        require(not g["lsda"],"unexpected LSDA")
    fde = checked(x,y,rel) if len(x)==len(y) else None
    if fde is None:
        require(len(x)==len(y)+4 and x[-4:]==bytes(4),"FDE trailing nops")
        fde = dict(full_source=x.hex(),full_target=y.hex(),status="extent mismatch",
                   payload=checked(x[4:-4],y[4:],[(k-4,u,w) for k,u,w in rel]))
    return dict(symbol=symbol,source=f,target=g,edges=edges,code=code,fde=fde,lsda=lsda)


def refs(folder,start,labels):
    records = json.loads((folder/"records.json").read_text())["records"]
    row, = [r for r in records if r["start"]==start]
    return [(r["offset"],r["kind"],int(r["resolved"],16),name,addr)
            for r,(name,addr) in zip(row["relocations"],labels,strict=True)]


free = ("_rjem_sdallocx",0x635de30)
panic = ("panic_in_cleanup",0x1680cab)
resume = ("_Unwind_Resume",None)
worker = ("WORKER_THREAD",None)
registry = ("global_registry",0x5bbc210)


def run():
    ctx = images()
    s,t,names,_ = ctx
    fold = refs(base,0x3914420,[("scan8deficits",None),("grow_one",0x43bc3d0),free,free,
        ("ListVecFolder",None),panic,("ListVecFolder",None),resume])
    bridge = refs(base,0x3ebf2d0,[("fold_with",None),("complete",None),worker,registry,
        ("in_worker",None),free,("message",0x112c3),("location",0xd02a8),("panic_fmt",0x1680e80)])
    rows = dict(fold=window(ctx,0x43f70,0x3914420,"fold_with",fold),
                bridge=window(ctx,0x438b0,0x3ebf2d0,"helper",bridge))
    for a,b in [(0x43b80,0x36d2c20),(0x43ee0,0x38eeba0)]:
        rows[hex(b)] = window(ctx,a,b,"ListVecFolder",[(o,9,0x64df4a0,*free) for o in (32,118)])
    for i,b in [(4,0x36d2c20),(6,0x38eeba0)]:
        require(int(rows["fold"]["edges"][i][1],16)==rows[hex(b)]["source"]["start"],"drop link")
    require(rows["bridge"]["edges"][0][1]=="0x43f70","fold link")
    path = []
    for im,m,p in [(s,0x112c3,0xd02a8),(t,0x7a160f,0x646f030)]:
        require(im.read(".rodata",m,9)==b"mid > len","message")
        length,line,col = struct.unpack("<QII",im.read(".data.rel.ro",p+8,16))
        name = im.read(".rodata",im.dynamic[p],length)
        require((line,col)==(843,40) and name.endswith(b"/src/slice/mod.rs"),"split location")
        path.append([length,v.digest(name),line,col])
    return dict(target=v.SHA,elf=v.digest(s.img),rows=rows,split_paths=path)


if __name__=="__main__":
    print(json.dumps(run(),indent=2,sort_keys=True))
