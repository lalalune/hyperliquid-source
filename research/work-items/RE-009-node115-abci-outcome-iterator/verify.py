"""RE-009 #3923. Cleanup for the enumerated round-outcome iterator."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items").resolve()
spec = importlib.util.spec_from_file_location("writer", ITEMS / "RE-009-node115-abci-writer-replacement/verify.py")
writer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(writer)
p, d, require = writer.pending, writer.d, writer.require
PROBE = ITEMS / "RE-009-node115-abci-outcome-map-conversions/probe"
DROP, TREE, RING, ITEM = 0x2308440, 0x244c950, 0x24feb30, 0x230f410
FREE = ("sdallocx",9,0x64df4a0)
RELEASE = ("release_item",4,ITEM)
NEXT = ("10dying_next",4,TREE)
p.EXTENTS[DROP] = 263
p.FIELDS[DROP] = [("vec_deque..VecDeque",4,RING),FREE,NEXT,NEXT,RELEASE,FREE,FREE,p.RESUME]
FLAGS = ["--edition=2024","-Awarnings","-O","-Clto=thin","-Coverflow-checks=yes",
         "--emit=obj","-Ccodegen-units=4","--crate-name=collect17"]


def source():
    base = (PROBE/"first.rs").read_text()
    before,after = base.split("fn main() {")
    return (before.replace('include!("alloc.rs");',(PROBE/"alloc.rs").read_text())
            .replace("../../../../src",str(Path("src").resolve())) +
            (HERE/"rows.rs").read_text() +
            "fn main() { std::hint::black_box(consume as fn(_,_) -> _);" + after)


def build(src):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        (Path(tmp)/"collect17.rs").write_text(src)
        subprocess.run(["rustc","+1.95.0",*FLAGS,"collect17.rs"],cwd=tmp,check=True)
        units = [d.Object(f.read_bytes()) for f in sorted(Path(tmp).glob("collect17.collect17.*.rcgu.o"))]
        funcs = {f[0]:(obj,*f) for obj in units for f in obj.functions}
        name, = [n for n in funcs if "drop_in_place" in n and "Enumerate$LT$collect17..Rows" in n]
        rec = p.extract(*funcs[name])
        helpers = {}
        for i,va in [(0,RING),(2,TREE)]:
            symbol = rec["relocations"][i]["symbol"]
            obj,_,idx,off,size = funcs[symbol]
            section = obj.sections[idx]["name"]
            code = obj.data[section]
            require(off==0 and section==".text."+symbol and size==len(code),"helper extent")
            refs = [dict(offset=at,width=4,kind=k,symbol=s,addend=a)
                    for at,k,s,a in obj.relocations(section)]
            locs = {}
            for r in refs:
                if r["kind"] != 2:
                    continue
                s = r["symbol"]
                raw = obj.data[s]
                at,info,a = struct.unpack("<QQq",obj.data[".rela"+s])
                require((at,info & 0xffffffff)==(0,1),"absolute path")
                _,index,start,_ = obj.symbols[info>>32]
                length,line,col = struct.unpack_from("<QII",raw,8)
                path = obj.data[obj.sections[index]["name"]][start+a:start+a+length]
                locs[s] = [path.decode(),line,col]
            helpers[va] = dict(symbol=symbol,body=code.hex(),relocations=refs,locations=locs)
        consumers = [(n,l) for n,(_,_,_,_,l) in funcs.items() if "7consume17h" in n]
        return rec, helpers, consumers


def verify(args):
    node = d.read_target(args.target.read_bytes())
    print("RE-009 #3923 Linux node #115",d.SHA)
    print("rustc +1.95.0",*FLAGS,"collect17.rs")
    src = source()
    rec, helpers, parent = build(src)
    require((rec,helpers,parent)==build(src),"repeat build")
    p.stream.SLOTS = {0x64df4a0:0x635de30,0x64df830:0x1680c10}
    row = p.verify_body(node,DROP,rec,4)
    row["source_offset"] = 0
    census = writer.census(node,row)
    require(sum(v==[hex(x) for x in row["destinations"]] for v in census["hits"].values())==1,
            "ambiguous bindings")
    wrong = src.replace("Item([u64; 8])","Item([u64; 7])").replace("size_of::<Item>() == 64","size_of::<Item>() == 56")
    bad,_,_ = build(wrong)
    badcode = bytes.fromhex(bad["body"])
    require(badcode!=bytes.fromhex(rec["body"]),"stride negative")
    neg = {"length":len(badcode),"sha256":d.digest(badcode)}
    if len(badcode)==263:
        neg["comparison"] = d.compare(badcode,p.native(node,DROP),bad["relocations"])
        require(not neg["comparison"]["relocation_qualified"],"bad stride accepted")
    print("56-byte outcome control rejected",neg)
    for va,entry in helpers.items():
        code = bytes.fromhex(entry["body"])
        start,end = node.exact_fde(va)
        require(start==va and end==va+len(code),"FDE")
        pos = node.offset(va)
        actual = node.blob[pos:pos+len(code)]
        placed = bytearray(code)
        unwrap = ("13unwrap_failed",9,0x64df830)
        fields = [FREE,RELEASE,RELEASE,FREE] if va==RING else [
            FREE,FREE,FREE,FREE,("",2,0x642fba8),unwrap,("",2,0x642fc20),unwrap]
        for r,(label,kind,dest) in zip(entry["relocations"],fields,strict=True):
            at = r["offset"]
            require(label in r["symbol"] and r["kind"]==kind and r["addend"]==-4
                    and code[at:at+4]==bytes(4),"operand")
            if kind==2:
                n,line,col = struct.unpack_from("<QII",node.blob,node.offset(dest)+8)
                ptr = node.offset(node.relative()[dest])
                require(entry["locations"][r["symbol"]]==[node.blob[ptr:ptr+n].decode(),line,col],"navigate")
            struct.pack_into("<i",placed,at,dest-va-at-4)
        require(placed==actual,"helper placement")
        metric = d.compare(code,actual,entry["relocations"])
        require(metric["relocation_qualified"],"helper")
        entry.update(start=va,end=end,comparison=metric,destinations=[f[2] for f in fields],
                     source_body_sha256=d.digest(code),target_body_sha256=d.digest(actual))
        print(hex(va),len(code),"B",metric["raw_equal_bytes"],"raw",
              metric["equal_non_relocation_bytes"],"outside RELA, placed equal")
    calls = {}
    for va,pc,end,dest in [(0x2d23610,0x2d242de,0x2d2561c,0x236eaa0),
                           (0x236eaa0,0x236f2f4,0x236f453,DROP),
                           (0x236eaa0,0x236f2fe,0x236f453,0x2303a90)]:
        require(node.exact_fde(va)==(va,end),"caller extent")
        at = node.offset(pc)
        raw = node.blob[at:at+5]
        require(raw[0]==0xe8 and pc+5+struct.unpack_from("<i",raw,1)[0]==dest,"caller")
        calls[hex(pc)] = raw.hex()
    print("Collector probe",parent,"vs 2483 B. No collector credit.")
    print("Repeat builds agree. Opcode and eight displacement mutations rejected.")
    doc = dict(target_sha256=d.SHA,records=[row],helpers=list(helpers.values()),census=census,
               calls=calls,wrong_stride=neg,collector=parent,sources={f.name:d.digest(f.read_bytes()) for f in
               [PROBE/"first.rs",PROBE/"alloc.rs",HERE/"rows.rs",Path("src/node115-base/src/l1_map.rs")]})
    for filename,data in [("compiled.json",(json.dumps(doc,indent=2, sort_keys=True)+"\n").encode()),
                          ("body.bin",bytes.fromhex(row["body"]))]:
        path = HERE/filename
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes()==data,"drift "+filename)


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target",type=Path,default=d.NODE)
    parser.add_argument("--write",action="store_true")
    verify(parser.parse_args())
