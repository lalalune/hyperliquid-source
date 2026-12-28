"""RE-009. Join the #115 validator stream visitor and its group in one ThinLTO build."""
from pathlib import Path
import json
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ARRAY = Path("research/work-items/RE-009-node115-abci-root-array2048").resolve()
sys.path.insert(0, str(ARRAY))
import check_array as a
from check_array import require, sha, uw, refs, compare, Target


STREAM, THREE, PARENT = 0x364d040, 0x41adc70, 0x3b84a10
TABLES = {
    0x6467a90: ("fixed..Rows", 32, 0x36d1230, 0x3c5d130, 0x3c4d910),
    0x6467ab8: ("Option$LT$f64", 16, 0, 0x4514cf0, 0x45127d0),
    0x6465430: ("fixed..Guard", 16, 0, 0x46f4560, 0x46f4510),
}
DEST = {STREAM: [*TABLES, THREE], THREE: [a.DROP]*3+[a.RESUME]}


def source():
    return (HERE/"stream.rs").read_text(encoding="utf-8").replace("../RE-002-node115-elf-root-groups/groups.rs", str(a.GROUPS))


def build(text, tests=False):
    functions = {}
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp)
        (path/"fixed.rs").write_text(text, encoding="utf-8")
        if tests:
            for opt in ["0","3"]:
                subprocess.run(["rustc","+1.95.0","--edition=2024","--test","-Coverflow-checks=true",
                                "-Copt-level="+opt,"fixed.rs"],cwd=tmp,check=True)
                subprocess.run(["./fixed","--test-threads=1"],cwd=tmp,check=True,stdout=subprocess.PIPE)
                print("Rust tests passed at opt-level",opt)
        subprocess.run(["rustc","+1.95.0",*a.FLAGS,"fixed.rs"],cwd=tmp,check=True)
        for file in sorted(path.glob("fixed.fixed.*.rcgu.o")):
            elf = uw.Object(file.read_bytes())
            for names,sec,pos,size in elf.functions():
                for name in names:
                    functions[name] = elf,sec,pos,size

    def take(name):
        elf,sec,pos,size = functions[name]
        fields = [(k-pos,kind,sym,add) for k,(kind,sym,add) in sorted(elf.relocations(sec).items())
                  if pos<=k<pos+size]
        return elf.body(sec,pos,size)[0], fields, elf.frame(sec,pos), elf

    def group(name):
        _,fields,_,elf=take(name)
        symbol, = [elf.symbol(sym) for k,kind,sym,add in fields if kind==4]
        require("5group17" in symbol, symbol)
        return symbol

    names = {STREAM:"stream", THREE:group("stream")}
    return names, {va:take(name) for va,name in names.items()}


def table(t, elf, sym, dest):
    _,_,sec,pos,_ = elf.syms[sym]
    token, size, drop, visit, ctor = TABLES[dest]
    layout = struct.pack("<QQQ",0,size,8)
    require(t.read(dest,24) == layout and elf.section(sec)[pos:pos+40] == layout + bytes(16), "header")
    native = {24:visit,32:ctor}
    roles = {24:"5visit",32:"8children"}
    if drop:
        native[0] = drop
        roles[0] = "drop_in_place"
    require({k-dest:v for k,v in t.relative.items() if dest<=k<dest+40} == native,"table slots")
    slots = {k-pos:v for k,v in elf.relocations(sec).items() if pos<=k<pos+40}
    require(set(slots)==set(native), "object slots")
    result = []
    for k,(kind,s,add) in sorted(slots.items()):
        name = elf.symbol(s)
        require(kind==1 and add==0 and token in name and roles[k] in name, name)
        fn = native[k]
        result.append(dict(offset=k,name=name,destination=hex(fn),sha256=sha(t.body(fn))))
    return dict(size=size,alignment=8,methods=result)


def verify(t, build_result):
    names,models = build_result
    image = uw.Image(t.data)
    raw = bytearray()
    parent = t.body(PARENT)
    edges = {i.address:d for i,d in refs(t,PARENT,parent).values()}
    require(len(parent)==131 and edges[0x3b84a4b]==0x364cef0 and edges[0x3b84a6e]==STREAM, "parent")
    require(t.relative[0x64a8718]==PARENT and t.read(0x64a8708,16)==struct.pack("<QQ",64,8),"slot 48")
    require(a.imports(t)[a.RESUME]=="_Unwind_Resume","PLT")
    doc = dict(target_sha256=a.SHA,records=[],parent=dict(start=hex(PARENT),sha256=sha(parent),
               context=parent[0x30:0x64].hex()),inputs={p.name:sha(p.read_bytes())
               for p in (a.GROUPS,HERE/"stream.rs")})
    for va,dests in DEST.items():
        code,fields,frame,elf=models[va]
        native=t.body(va)
        rows=[dict(offset=k,width=4,kind=kind,addend=add) for k,kind,sym,add in fields]
        cmp=compare(code,native,rows)
        require(cmp["relocation_qualified"],(hex(va),cmp))
        edges=refs(t,va,native)
        require(set(edges)=={r["offset"] for r in rows},"operands")
        placed=bytearray(code)
        links=[]
        for (k,kind,sym,add),dest in zip(fields,dests,strict=True):
            symbol=elf.symbol(sym)
            require(edges[k][1]==dest and add==-4 and not any(code[k:k+4]),symbol)
            link=dict(symbol=symbol,destination=hex(dest))
            if dest in TABLES:
                require(kind==2,"PC32")
                link["descriptor"]=table(t,elf,sym,dest)
            else:
                token={THREE:names[THREE],a.DROP:"drop_in_place$LT$core..option..Option$LT$fixed..model..Node",
                       a.RESUME:"_Unwind_Resume"}[dest]
                require(kind==4 and (token in symbol if dest==a.DROP else token==symbol),symbol)
            links.append(link)
            struct.pack_into("<i",placed,k,dest-va-k+add)
            bad=bytearray(native)
            bad[k]^=1
            require(compare(code,bad,rows)["relocation_qualified"] and refs(t,va,bad)[k][1]!=dest,"edge control")
        if va == STREAM:
            # Same layout, different method pair. Reject a scalar/guard table mixup.
            scalar = fields[1][2]
            try:
                table(t, elf, scalar, 0x6465430)
            except (AssertionError, ValueError):
                pass
            else:
                raise AssertionError("accepted wrong 16-byte child")
        require(placed==native,"placement")
        require(not compare(bytes([code[0]^1])+code[1:],native,rows)["relocation_qualified"],"opcode")
        target=image.frame(va)
        gaps=uw.differences(frame,target)
        n=uw.program_end(frame["cfa"])
        require(set(gaps)<={"personality","cfa"} and target["lsda"]==frame["lsda"]
                and n==uw.program_end(target["cfa"]) and frame["cfa"][:n]==target["cfa"][:n],gaps)
        require("range" in uw.differences(dict(frame,range=len(code)-1),target),"extent")
        peers=[v for v,f in t.fdes.items() if f["end"]-v==len(code)]
        hits=[v for v in peers if compare(code,t.body(v),rows)["relocation_qualified"]]
        require(hits == [va], (hex(va),hits))
        print(hex(va),len(code),"raw",cmp["raw_equal_bytes"],"outside",cmp["non_relocation_bytes"],
              "fields",len(fields),"placed",len(placed),"peers",len(peers),"hits",len(hits),"unwind",gaps)
        doc["records"].append(dict(start=va,end=va+len(code),source_offset=len(raw),source_body_sha256=sha(code),
                                   target_body_sha256=sha(native),relocations=rows,bindings=links,comparison=cmp,
                                   unwind=target,model_unwind=frame,fde=hex(t.fdes[va]["fde"]),peers=len(peers),matches=list(map(hex,hits))))
        raw.extend(code)
    return raw,json.dumps(doc,indent=2,default=bytes.hex).encode()+b"\n"


if __name__=="__main__":
    target=Target()
    require(sha(target.data)==a.SHA,"digest")
    print("node #115",a.SHA,*a.FLAGS)
    text=source()
    first=verify(target,build(text,True))
    require(first==verify(target,build(text)),"two builds")
    swapped = text.replace("&[&s.rows], &[&s.scalar]", "&[&s.scalar], &[&s.rows]")
    control = build(swapped)[1][STREAM][0]
    require(len(control) == 141 and control != first[0][:141], "swapped fields")
    print("swapped fields",len(control),sha(control))
    for name,data in zip(["bodies.bin","census.json"],first):
        p=HERE/name
        if "--write" in sys.argv:
            p.write_bytes(data)
        require(data==p.read_bytes() if name=="bodies.bin" else
                a.stable_symbols(data)==a.stable_symbols(p.read_bytes()),name)
