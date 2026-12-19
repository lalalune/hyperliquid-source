"""RE-009. Join the #115 record projection and option visitor in one ThinLTO build."""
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


PROJECT, OPTION, INIT, NEW = 0x282bd80, 0x22a0e80, 0x2d4fbc0, 0x22a0cf0
ALLOC, FAIL, COPY = 0x64df480, 0x64df498, 0x64df508
MARK_INIT, MARK, MAP = 0x64df560, 0x64df538, 0x2d4fc80
TRIPLE_INIT, TRIPLE = 0x64e4d48, 0x64e4d50
YES, NO = 0x459280, 0x459348
PARENT = 0x2a1ac50
DEST = {
    PROJECT:[COPY,NEW,OPTION,INIT,MAP],
    OPTION:[TRIPLE_INIT,TRIPLE,YES,MARK_INIT,YES,NO,MARK_INIT,NO,MARK],
    INIT:[ALLOC,FAIL], NEW:[ALLOC,FAIL],
}
GOT = {ALLOC:("malloc",0x6355830),FAIL:("raw_vec12handle_error",0x141e264),
       MARK_INIT:("marker_init",0x14196d0),MARK:("marker",0x14199b0),
       TRIPLE_INIT:("triple_init",0x3916870),TRIPLE:("triple",0x39168d0)}
FLAGS = ["--edition=2024", "--cfg", "small_payload", "--emit=obj", "-O",
         "-Coverflow-checks=true", "-Ccodegen-units=8", "-Clto=thin", "-Cllvm-args=-threads=2"]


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

    names = {PROJECT:"project"}
    _,fields,_,elf = take("project")
    for role,va in [("8children",INIT),("5visit",MAP),("8children",NEW),("5visit",OPTION)]:
        token = "inner..Rows" if va in (INIT,MAP) else "option..Option"
        names[va], = [elf.symbol(sym) for _,kind,sym,_ in fields
                      if kind==4 and role in elf.symbol(sym) and token in elf.symbol(sym)]
    body,fields,_,elf = take(names[MAP])
    require(len(fields)==1 and elf.symbol(fields[0][2])=="visit_rows","opaque leaf")
    return names, {va:take(names[va]) for va in DEST}


def prior_map(t):
    folder = a.BASE/"RE-009-i3923-abci-root-maps-wave2-115"
    data = json.loads((folder/"records.json").read_text())
    row, = [r for r in data["records"] if r["start"]==MAP]
    require(data["target_sha256"]==a.SHA and row["sites"]==[0x282bec4],"map xrefs")
    model = data["models"][row["model"]]
    native = t.body(MAP)
    code = bytes.fromhex(model["body"])
    fields = [dict(offset=f["offset"],width=4,kind=f["kind"],addend=f["addend"]) for f in model["fields"]]
    require(sha(native)==row["sha256"] and len(code)==951 and
            (folder/"bodies.bin").read_bytes()[:951]==code,"compiled map")
    cmp = compare(code,native,fields)
    require(cmp["relocation_qualified"] and cmp["raw_equal_bytes"]==887,"map comparison")
    calls = refs(t,MAP,native)
    edges = []
    for field in fields:
        dest = calls[field["offset"]][1]
        edges.append(t.relative[dest] if field["kind"]==9 else dest)
    require(edges==row["edges"], "map bindings")
    return dict(record=row,source_sha256=sha(code),comparison=cmp)


def verify(t, build_result):
    names,models = build_result
    image = uw.Image(t.data)
    raw = bytearray()
    parent = t.body(PARENT)
    edges = {i.address:d for i,d in refs(t,PARENT,parent).values()}
    require(len(parent)==1057 and edges[0x2a1ac66]==0x64452b8,"parent")
    require(t.read(0x64452c0,16)==struct.pack("<QQ",6976,8),"layout")
    require({k:v for k,v in t.relative.items() if 0x64452b8<=k<0x64452e0}==
            {0x64452b8:0x29ed6a0,0x64452d0:PROJECT,0x64452d8:0x282bd30},"table")
    a.tables(t)  # validates the memcpy GLOB_DAT slot and underlying array
    for slot,(_,dest) in GOT.items():
        require(t.relative[slot]==dest,hex(slot))
    doc = dict(target_sha256=a.SHA,records=[],parent=dict(start=hex(PARENT),sha256=sha(parent),
               context=parent[:34].hex()),inputs={p.name:sha(p.read_bytes())
               for p in (a.GROUPS,HERE/"record.rs")},map=prior_map(t))
    triple = a.BASE/"RE-009-node115-abci-root-triple"
    previous = json.loads((triple/"census.json").read_text())
    record = previous["records"][0]
    require(previous["target_sha256"] == a.SHA and record["start"]==t.relative[TRIPLE],"triple")
    native = t.body(record["start"])
    raw_triple = (triple/"bodies.bin").read_bytes()[:133]
    require(sha(native)==record["target_body_sha256"] and sha(raw_triple)==record["source_body_sha256"]
            and compare(raw_triple,native,record["relocations"])["relocation_qualified"], "prior triple")
    doc["triple_sha256"] = sha(native)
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
            if dest in (YES,NO):
                _,_,sec,pos,_ = elf.syms[sym]
                value = elf.section(sec)[pos:pos+8]
                require(kind==2 and value==t.read(dest,8)==struct.pack("<Q",int(dest==YES)), "marker")
                link["value"]=int(dest==YES)
            elif dest == COPY:
                require(kind==9 and symbol=="memcpy",symbol)
            elif dest in GOT:
                token, addr = GOT[dest]
                require(kind==9 and symbol.endswith(token),symbol)
                link["slot_target"] = hex(addr)
            else:
                require(kind==4 and symbol==names[dest],symbol)
            links.append(link)
            struct.pack_into("<i",placed,k,dest-va-k+add)
            bad=bytearray(native)
            bad[k]^=1
            require(compare(code,bad,rows)["relocation_qualified"] and refs(t,va,bad)[k][1]!=dest,"edge control")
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
        require(va in hits,(hex(va),hits))
        if va == PROJECT:
            require(hits==[PROJECT,0x5209100],"projection census")
            other = t.body(0x5209100)
            targets = [d for _,(_,d) in sorted(refs(t,0x5209100,other).items())]
            require(targets==[COPY,0x4d3e4a0,0x4d3e890,0x4d9db00,0x4da08e0],"other projection")
            doc["excluded_twin"] = dict(start=hex(0x5209100),sha256=sha(other),targets=list(map(hex,targets)))
        print(hex(va),len(code),"raw",cmp["raw_equal_bytes"],"outside",cmp["non_relocation_bytes"],
              "fields",len(fields),"placed",len(placed),"peers",len(peers),"hits",len(hits),"unwind",gaps)
        doc["records"].append(dict(start=va,end=va+len(code),source_offset=len(raw),source_body_sha256=sha(code),
                                   target_body_sha256=sha(native),relocations=rows,bindings=links,comparison=cmp,
                                   unwind=target,model_unwind=frame,fde=hex(t.fdes[va]["fde"]),peers=len(peers),matches=len(hits),first_hits=list(map(hex,hits[:12]))))
        raw.extend(code)
    return raw,json.dumps(doc,indent=2,default=bytes.hex).encode()+b"\n"


if __name__=="__main__":
    target=Target()
    require(sha(target.data)==a.SHA,"digest")
    print("node #115",a.SHA,*FLAGS)
    text=(HERE/"record.rs").read_text()
    first=verify(target,build(text,True))
    require(first==verify(target,build(text)),"two builds")
    control = text.replace("s.0[0].1, s.0[1].1", "s.0[1].1, s.0[0].1")
    require(control!=text,"control source")
    wrong = build(control)[1][PROJECT][0]
    require(len(wrong)==346 and wrong != first[0][:346], "record order")
    print("swapped records",len(wrong),sha(wrong))
    for name,data in zip(["bodies.bin","census.json"],first):
        p=HERE/name
        if "--write" in sys.argv:
            p.write_bytes(data)
        require(data==p.read_bytes() if name=="bodies.bin" else
                a.stable_symbols(data)==a.stable_symbols(p.read_bytes()),name)
