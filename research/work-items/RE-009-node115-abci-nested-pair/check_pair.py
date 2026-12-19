"""RE-009. Join the #115 nested pair visitor and both groups in one ThinLTO build."""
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


PAIR, INIT, BASE, THREE, NINE = 0x24578e0, 0x2607560, 0x26075e0, 0x26304c0, 0x262f860
ALLOC, FAIL = 0x64df480, 0x64df498
PARENT = 0x2457d10
# Field type ID, size, alignment, drop, visit and constructor.
TABLES = {
    0x6430458: (5, 1, 1, 0, 0x1419d40, 0x14193f0),
    0x64302f0: (6, 8, 8, 0, 0x26e6c90, 0x26e6c40),
    0x6430480: (7, 1, 1, 0, 0x43d1450, 0x43d1400),
    0x6433a58: (12, 8, 8, 0, 0x14199b0, 0x14196d0),
    0x6433a80: (8, 16, 8, 0, 0x22a12f0, 0x22a0b60),
    0x6433940: (5, 1, 1, 0, 0x1419d40, 0x14193f0),
    0x6433aa8: (9, 56, 8, 0x25f9e60, 0x44e9d30, 0x43d2990),
    0x6433ad0: (10, 16, 8, 0, 0x44ea980, 0x43d1610),
    0x6433af8: (13, 17, 1, 0, 0x22a1850, 0x22a0c50),
    0x6433b20: (11, 56, 8, 0x25fa540, 0x22a1520, 0x22a0d90),
    0x6433b48: (14, 1, 1, 0, 0x150d5b0, 0x150d560),
    0x6433b70: (6, 8, 8, 0, 0x26e6c90, 0x26e6c40),
}
DEST = {
    PAIR: [INIT, BASE, ALLOC, *list(TABLES)[:3], THREE, FAIL],
    INIT: [ALLOC, FAIL], BASE: [*list(TABLES)[3:], NINE], THREE: [], NINE: [],
}
FLAGS = ["--edition=2024", "--cfg", "small_payload", "--emit=obj", "-O",
         "-Coverflow-checks=true", "-Ccodegen-units=4", "-Clto=thin", "-Cllvm-args=-threads=2"]


def build(text, tests=False):
    functions = {}
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp)
        (path/"groups.rs").write_text(a.GROUPS.read_text().replace("#[inline(never)]", ""))
        (path/"entry.rs").write_text(text)
        if tests:
            for opt in ["0","3"]:
                subprocess.run(["rustc","+1.95.0","--edition=2024","--test","--cfg","small_payload","-Coverflow-checks=true",
                                "-Copt-level="+opt,"entry.rs"],cwd=tmp,check=True)
                subprocess.run(["./entry","--test-threads=1"],cwd=tmp,check=True,stdout=subprocess.PIPE)
                print("Rust tests passed at opt-level",opt)
        subprocess.run(["rustc","+1.95.0",*FLAGS,"entry.rs"],cwd=tmp,check=True)
        for file in sorted(path.glob("entry.entry.*.rcgu.o")):
            elf = uw.Object(file.read_bytes())
            for names,sec,pos,size in elf.functions():
                for name in names:
                    functions[name] = elf,sec,pos,size

    def take(name):
        elf,sec,pos,size = functions[name]
        fields = [(k-pos,kind,sym,add) for k,(kind,sym,add) in sorted(elf.relocations(sec).items())
                  if pos<=k<pos+size]
        return elf.body(sec,pos,size)[0], fields, elf.frame(sec,pos), elf

    def callee(name, token):
        _,fields,_,elf=take(name)
        symbol, = [elf.symbol(sym) for k,kind,sym,add in fields if kind==4 and token in elf.symbol(sym)]
        return symbol

    names = {PAIR:"pair", INIT:callee("pair","Base$u20$as$u20$entry..model..Visit$GT$8children"),
             BASE:callee("pair","Base$u20$as$u20$entry..model..Visit$GT$5visit"),
             THREE:callee("pair","5group17")}
    names[NINE] = callee(names[BASE],"5group17")
    return names, {va:take(name) for va,name in names.items()}, take


def table(t, elf, sym, dest, take):
    _,_,sec,pos,_ = elf.syms[sym]
    field, size, align, drop, visit, ctor = TABLES[dest]
    layout = struct.pack("<QQQ",0,size,align)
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
        require(kind==1 and add==0 and "entry..Field" in name and roles[k] in name, name)
        if k:
            body, fields, _, obj = take(name)
            # The opaque leaf wrappers pass their type ID to init or apply.
            insns = list(t.disassemble(0, body))
            ids = [i.operands[1].imm for i in insns if i.mnemonic=="mov" and i.op_str.startswith("edi, " if k==24 else "esi, ")]
            require(ids==[field], (ids,field))
            require([obj.symbol(idx) for _,_,idx,_ in fields]==["apply" if k==24 else "init"],"leaf role")
        fn = native[k]
        result.append(dict(offset=k,name=name,destination=hex(fn),sha256=sha(t.body(fn))))
    return dict(size=size,alignment=align,field=field,methods=result)


def verify(t, build_result):
    names,models,take = build_result
    image = uw.Image(t.data)
    raw = bytearray()
    parent = t.body(PARENT)
    edges = {i.address:d for i,d in refs(t,PARENT,parent).values()}
    require(len(parent)==436 and edges[0x2457db7]==PAIR, "parent")
    require(t.relative[0x6451950]==PARENT and t.read(0x6451940,16)==struct.pack("<QQ",216,8),"parent descriptor")
    require(t.relative[ALLOC]==0x6355830 and t.relative[FAIL]==0x141e264, "allocator")
    require(t.relative[0x6433a20]==BASE and t.relative[0x6433a28]==INIT, "first child")
    doc = dict(target_sha256=a.SHA,records=[],parent=dict(start=hex(PARENT),sha256=sha(parent),
               context=parent[0x90:0xb4].hex()),inputs={p.name:sha(p.read_bytes())
               for p in (a.GROUPS,HERE/"pair.rs")})
    twin = 0x5aad4c0
    other = t.body(twin)
    targets = [edge[1] for _,edge in sorted(refs(t,twin,other).items())]
    require(targets == [0x5207140,0x52071c0,ALLOC,0x64bab58,0x64bab80,0x64baba8,0x4e1bea0,FAIL], "twin")
    doc["excluded_twin"] = dict(start=hex(twin),sha256=sha(other),destinations=list(map(hex,targets)))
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
                link["descriptor"]=table(t,elf,sym,dest,take)
            elif dest in (ALLOC, FAIL):
                require(kind==9 and (symbol=="malloc" if dest==ALLOC else "raw_vec12handle_error" in symbol), symbol)
            else:
                require(kind==4 and symbol==names[dest],symbol)
            links.append(link)
            struct.pack_into("<i",placed,k,dest-va-k+add)
            bad=bytearray(native)
            bad[k]^=1
            require(compare(code,bad,rows)["relocation_qualified"] and refs(t,va,bad)[k][1]!=dest,"edge control")
        if va == PAIR:
            # Both tail byte fields are 1/1 with no drop. Their dispatch IDs differ.
            try:
                table(t, elf, fields[3][2], 0x6430480, take)
            except ValueError as e:
                require(e.args == (([5], 7),), "wrong rejection")
            else:
                raise AssertionError("accepted the other byte field")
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
        require(va in hits and (va != PAIR or hits == [va, 0x5aad4c0]), (hex(va),hits))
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
    print("node #115",a.SHA,*FLAGS)
    text=(HERE/"pair.rs").read_text()
    first=verify(target,build(text,True))
    require(first==verify(target,build(text)),"two builds")
    swapped = text.replace("&[&self.1], &[&self.0]", "&[&self.0], &[&self.1]")
    require(swapped!=text,"control source")
    control = build(swapped)[1][PAIR][0]
    require(len(control)==357 and control != first[0][:357], "swapped tail")
    print("swapped tail",len(control),sha(control))
    for name,data in zip(["bodies.bin","census.json"],first):
        p=HERE/name
        if "--write" in sys.argv:
            p.write_bytes(data)
        require(data==p.read_bytes() if name=="bodies.bin" else
                a.stable_symbols(data)==a.stable_symbols(p.read_bytes()),name)
