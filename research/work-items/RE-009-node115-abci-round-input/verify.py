"""RE-009 #3923. Remaining rows in the ABCI round producer."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items").resolve()
spec = importlib.util.spec_from_file_location("returned", ITEMS / "RE-009-node115-abci-round-return/verify.py")
ret = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ret)
p, d, require, free = ret.p, ret.d, ret.require, ret.FREE
ROOT, RING, TREE = 0x2c8c7e0, 0x2500da0, 0x2481490
GUARD, MAP, INNER, OUTER = 0x24b10d0, 0x2476150, 0x2444c50, 0x24432e0
p.EXTENTS.update({ROOT:113, RING:632, TREE:821, GUARD:276, MAP:139, INNER:834, OUTER:938})
p.stream.SLOTS[0x64df830] = 0x1680c10
step = ("10dying_next",4,INNER)
drop = ("map..BTreeMap",4,MAP)
unwrap = ("13unwrap_failed",9,0x64df830)
location = (".data.rel.ro.",2,0x642fba8)
p.FIELDS[ROOT] = [("vec_deque..VecDeque",4,RING),free,("map..IntoIter",4,TREE),free,p.RESUME]
p.FIELDS[RING] = [step,step,drop,p.CLEAN,drop,("drop_in_place",4,GUARD),p.RESUME,p.CLEAN,p.CLEAN]
p.FIELDS[GUARD] = [step,drop,p.RESUME,p.CLEAN]
p.FIELDS[MAP] = [step]
p.FIELDS[TREE] = [("10dying_next",4,OUTER),free,("10dying_next",4,OUTER),free,location,unwrap]
p.FIELDS[INNER] = p.FIELDS[OUTER] = [free]*4+[location,unwrap,(".data.rel.ro.",2,0x642fc20),unwrap]
FLAGS = ["--edition=2024","-Awarnings","-O","-Coverflow-checks=yes","--emit=obj","-Clto=thin"]
PROFILES = {5:["-Ccodegen-units=5","-Cllvm-args=-import-instr-limit=40"],2:["-Ccodegen-units=2"]}


def locations(obj, rec):
    result = {}
    for ref in rec["relocations"]:
        if ref["kind"]!=2:
            continue
        s = ref["symbol"]
        at,info,a = struct.unpack("<QQq",obj.data[".rela"+s])
        require((at,info & 0xffffffff)==(0,1),"path")
        _,idx,start,_ = obj.symbols[info>>32]
        n,line,col = struct.unpack_from("<QII",obj.data[s],8)
        path = obj.data[obj.sections[idx]["name"]][start+a:start+a+n]
        result[s] = [path.decode(),line,col]
    return result


def build(src, count, control=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        (Path(tmp)/"probe.rs").write_text(src, encoding="utf-8")
        subprocess.run(["rustc","+1.95.0",*FLAGS,*PROFILES[count],"probe.rs"],cwd=tmp,check=True)
        units = [d.Object(f.read_bytes()) for f in sorted(Path(tmp).glob("probe.probe.*.o"))]
    funcs = {f[0]:(obj,*f) for obj in units for f in obj.functions}
    root, = [n for n in funcs if "drop_in_place$LT$probe..Rows" in n]
    records = {}
    if count==5:
        records[ROOT] = p.extract(*funcs[root])
        if control:
            return records
        missing = {}
        for va,parent,i in [(RING,ROOT,0),(TREE,ROOT,2),(GUARD,RING,5),(MAP,RING,2),(INNER,RING,0)]:
            symbol = records[parent]["relocations"][i]["symbol"].removeprefix(".text.")
            obj,name,idx,off,size = funcs[symbol]
            if va in (TREE,INNER):
                missing[hex(va)] = [name,size]
            elif va==MAP:
                section = obj.sections[idx]["name"]
                body = obj.data[section]
                require(off==0 and section==".text."+name and len(body)==size,"map drop extent")
                refs = [dict(offset=a,width=4,kind=k,symbol=s,addend=b)
                        for a,k,s,b in obj.relocations(section)]
                records[va] = dict(symbol=name,body=body.hex(),relocations=refs)
            else:
                records[va] = p.extract(*funcs[name])
    else:
        missing = {hex(ROOT):[root,funcs[root][-1]]}
        for va,token in [(TREE,"drop_in_place$LT$alloc..collections..btree..map..IntoIter"),
                         (OUTER,"10dying_next"),(INNER,"10dying_next")]:
            name, = [n for n,f in funcs.items() if token in n and f[-1]==p.EXTENTS[va]]
            rec = p.extract(*funcs[name])
            rec["locations"] = locations(funcs[name][0],rec)
            records[va] = rec
    return records,missing


def anchors(node):
    ins = d.decode(p.native(node,0x2c71eb0),0x2c71eb0)
    anchors = {}
    for pc,end in [(0x2c729fd,0x2c72a2e),(0x2c72a44,0x2c72a4a),(0x2c72a50,0x2c72ab9),
                   (0x2c72ac0,0x2c72b36),(0x2c72c00,0x2c72c29),(0x2c749e0,0x2c74a0d)]:
        while pc<end:
            x = ins[pc]
            anchors[hex(pc)] = [x.bytes.hex(),x.mnemonic+" "+x.op_str]
            pc += x.size
        require(pc==end,"anchor range")
    for pc,expected in [(0x2c72a44,"cmp rax, 2"),(0x2c72a58,"call 0x24432e0"),
                        (0x2c72b08,"shl rax, 4"),(0x2c72c06,"call 0x2444c50"),
                        (0x2c749e6,"call 0x2444c50"),(0x2c749f6,"lea rdi, [rsp + 0x30]"),
                        (0x2c749fb,"call 0x2c8c7e0"),(0x2c74a08,"call 0x2c8fa40")]:
        require(anchors[hex(pc)][1]==expected,hex(pc))
    return anchors


def verify(args):
    node = d.read_target(args.target.read_bytes())
    print("RE-009 #3923 Linux node #115",d.SHA)
    paths = [ret.PROBE/"alloc.rs", HERE/"rows.rs"]
    src = "\n".join(path.read_text(encoding="utf-8") for path in paths)
    rows, misses = [], {}
    for count,flags in PROFILES.items():
        print("rustc +1.95.0",*FLAGS,*flags,"probe.rs")
        records,miss = build(src,count)
        require((records,miss)==build(src,count),"repeat build")
        misses[str(count)] = miss
        print("Other extents",{k:v[1] for k,v in miss.items()})
        for va,rec in records.items():
            for ref,(_,_,dest) in zip(rec["relocations"],p.FIELDS[va],strict=True):
                if dest in records:
                    require(ref["symbol"].removeprefix(".text.")==records[dest]["symbol"],"local edge")
                if ref["kind"]==2:
                    n,line,col = struct.unpack_from("<QII",node.blob,node.offset(dest)+8)
                    pos = node.offset(node.relative()[dest])
                    require(rec["locations"][ref["symbol"]]==[node.blob[pos:pos+n].decode(),line,col],
                            "compiler Location")
            if va==MAP:
                p.stream.START,p.stream.END,p.stream.FIELDS = MAP,MAP+139,p.FIELDS[MAP]
                metric = p.stream.compare(bytes.fromhex(rec["body"]),rec,p.native(node,MAP))
                print(hex(va),metric["raw_equal_bytes"],"raw, 135 outside RELA, placed")
                rows.append(dict(start=va,comparison=metric,destinations=[INNER],**rec))
            else:
                rows.append(p.verify_body(node,va,rec,count))
    rows[0]["source_offset"] = 0
    census = ret.writer.census(node,rows[0])
    require(len(census["hits"])==6 and sum(x==[hex(v) for v in rows[0]["destinations"]]
            for x in census["hits"].values())==1,"ambiguous")
    mutated = src.replace("[u8; 20]","[u8; 32]").replace("V)>() == 48","V)>() == 56")
    bad = build(mutated,5,True)[ROOT]
    code = bytes.fromhex(bad["body"])
    require(code!=bytes.fromhex(rows[0]["body"]),"wrong stride")
    if len(code)==113:
        bad["comparison"] = d.compare(code,p.native(node,ROOT),bad["relocations"])
        require(not bad["comparison"]["relocation_qualified"],"stride qualified")
    print("56-byte row rejected",len(code),"bytes")
    sites = anchors(node)
    print(len(sites),"producer anchors. Two builds per profile. Six opcode and 40 field mutations rejected.")
    doc = dict(target_sha256=d.SHA,records=rows,misses=misses,census=census,anchors=sites,control=bad,
               sources={f.name:d.digest(f.read_bytes()) for f in paths})
    for filename,data in [("compiled.json",(json.dumps(doc,indent=2)+"\n").encode()),
                          ("body.bin",bytes.fromhex(rows[0]["body"]))]:
        path = HERE/filename
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes()==data,"drift "+filename)


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target",type=Path,default=d.NODE)
    parser.add_argument("--write",action="store_true")
    verify(parser.parse_args())
