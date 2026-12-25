"""Static linked RawVec path from the deficit consumer. MIT."""
import json
import struct
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root/"linked-consumers"))
from linked import Image, checked, decode, require, symbols, v

previous = json.loads((root/"linked-consumers/result.json").read_text())


def images():
    a,b = map(Path,sys.argv[1:])
    src,dst = Image(a),Image(v.ROOT/v.NODE)
    require(not a.samefile(b) and src.img == b.read_bytes(), "two builds")
    require(v.digest(src.img) == previous["elf"] and v.digest(dst.img) == v.SHA, "digest")
    return src,dst,symbols(a)[0]


def relative(im):
    sec = im.sections[".rela.dyn"]
    raw = v.section(im.img,sec)
    return {slot:(sec["address"]+24*i,raw[24*i:24*i+24])
            for i,(slot,kind,value) in enumerate(struct.iter_unpack("<QQq",raw)) if kind == 8}


def body(src,dst,names,start,end,symbol,calls,records,data=()):
    name, = [n for n,a in names.items() if a == start and symbol in n]
    frames = [im.frames[x] for im,x in ((src,start),(dst,end))]
    f,g = frames
    size = f["end"]-start
    require(size == g["end"]-end and not f["lsda"] and not g["lsda"], "FDE")
    code,target = src.read(".text",start,size),dst.read(".text",end,size)
    fields,edges = [],[]
    ins = [i for i in decode(code,start).values() if i.mnemonic == "call"]
    for i,(key,slot,callee) in zip(ins,calls,strict=True):
        off = i.address+i.size-4-start
        old = struct.unpack_from("<i",code,off)[0]
        addr = start+off+4+old
        indirect = i.bytes[:-4] == b"\xff\x15"
        require(indirect or i.bytes[:-4] == b"\xe8","opcode")
        actual = src.dynamic[addr] if indirect else addr
        n, = [n for n,a in names.items() if a == actual and key in n]
        if indirect:
            require(dst.dynamic[slot] == callee,"GOT")
            (u,x),(w,y) = records[0][addr],records[1][slot]
            rela = checked(x,y,[(0,addr,slot),(16,actual,callee)])
            records[2][hex(slot)] = dict(source_va=hex(u),target_va=hex(w),record=rela)
        else:
            require(slot == callee,"direct")
        fields.append((off,old,slot-end-off-4))
        edges.append([hex(i.address),hex(end+i.address-start),n,hex(addr),hex(slot),hex(callee)])
    for off,old,new in data:
        fields.append((off,old-start-off-4,new-end-off-4))
    cfi = checked(src.entry(f["fde"]),dst.entry(g["fde"]),
                  [(4,f["fde"]+4-f["cie"],g["fde"]+4-g["cie"]),
                   (8,start-f["fde"]-8,end-g["fde"]-8)])
    return dict(symbol=name,frames=frames,code=checked(code,target,fields),edges=edges,fde=cfi)


def run():
    src,dst,names = images()
    records = relative(src),relative(dst),{}
    rows = {}
    for im,pc,dest in ((src,0x47ee2,0x44280),(dst,0x35c32b2,0x43bd910)):
        raw = im.read(".text",pc-20,25)
        require(raw[:21].hex()=="b90800000041b8300000004889df4c89ee4c89e2e8"
                and pc+5+struct.unpack_from("<i",raw,21)[0]==dest,"48-byte deficit caller")
        rows[hex(pc)] = raw.hex()
    err = ("raw_vec12handle_error",0x64df498,0x141e264)
    rows["reserve"] = body(src,dst,names,0x44280,0x43bd910,"do_reserve_and_handle",
        [err,("finish_grow",0x43bd550,0x43bd550),err],records)
    rows["grow"] = body(src,dst,names,0x443f0,0x43bd550,"finish_grow",[
        ("_rjem_rallocx",0x64df580,0x635a790),("_rjem_realloc",0x64df588,0x635a7a0),
        ("_rjem_mallocx",0x64df590,0x63577f0),("_rjem_malloc",0x64df480,0x6355830)],records)
    rows["error"] = body(src,dst,names,0x2ed64,0x141e264,"raw_vec12handle_error",[
        ("capacity_overflow",0x64df6b0,0x141e280),("handle_alloc_error",0x64df490,0x141e251)],records)
    return dict(target=v.SHA,elf=previous["elf"],rows=rows,relative=records[2])


if __name__ == "__main__":
    print(json.dumps(run(),sort_keys=True,indent=2))
