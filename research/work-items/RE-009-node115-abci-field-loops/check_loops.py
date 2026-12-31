"""RE-009. Join the #115 ten, fifteen and twenty-two slot root visitors and their object tables."""
from pathlib import Path
import capstone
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


FLAGS = ["--edition=2024", "-Coverflow-checks=true", "-Ccodegen-units=1"]
TYPES = {True:["--cfg=small_payload"],False:["-Cllvm-args=-inline-threshold=50"]}
MODELS = {(True,"ten"):0x2607240, (True,"wide"):0x2a1ac50,
          (False,"ten"):0x3715cd0, (False,"wide"):0x37146b0}
# Object tag, byte size, alignment, destructor (zero if absent), visit, constructor.
TABLES = {
    0x6433918: (1, 16, 8, 0x0, 0x22a1400, 0x22a0b60),
    0x6433940: (7, 1, 1, 0x0, 0x1419d40, 0x14193f0),
    0x6433968: (4, 8, 8, 0x0, 0x26e6d40, 0x26e6c40),
    0x6433990: (3, 8, 4, 0x0, 0x22a1a90, 0x22a0d40),
    0x64339b8: (6, 20, 1, 0x0, 0x41f8050, 0x43025f0),
    0x64339e0: (8, 1, 1, 0x0, 0x22a1bb0, 0x22a0e30),
    0x6433a08: (2, 184, 8, 0x25fa500, 0x26075e0, 0x2607560),
    0x6433a30: (5, 8, 8, 0x0, 0x3916030, 0x3916020),
    0x64452b8: (11, 6976, 8, 0x29ed6a0, 0x282bd80, 0x282bd30),
    0x64452e0: (12, 888, 8, 0x29ed650, 0x4305850, 0x4305840),
    0x6445308: (14, 944, 8, 0x29eedf0, 0x43ca260, 0x43ca200),
    0x6445330: (7, 1, 1, 0x0, 0x1419d40, 0x14193f0),
    0x6445358: (15, 24, 8, 0x29f5550, 0x22a0500, 0x229ecc0),
    0x6445380: (16, 24, 8, 0x29f4960, 0x22a02e0, 0x229ecc0),
    0x64453a8: (19, 24, 8, 0x29f2ed0, 0x229ed10, 0x229ecc0),
    0x64453d0: (18, 32, 8, 0x29f4da0, 0x2d54f10, 0x2d4fbc0),
    0x64453f8: (20, 32, 8, 0x0, 0x141b7c0, 0x141b7b0),
    0x6445420: (17, 32, 8, 0x29e21c0, 0x2485400, 0x24853b0),
    0x6445448: (13, 16, 8, 0x0, 0x22a0fa0, 0x22a0b60),
    0x6465390: (22, 1, 1, 0x0, 0x1419d40, 0x14193f0),
    0x64652c8: (4, 8, 8, 0x0, 0x14199b0, 0x14196d0),
    0x6468f98: (17, 8, 8, 0x0, 0x459ca80, 0x459c7f0),
    0x6468fc0: (18, 8, 8, 0x0, 0x47126a0, 0x46f53f0),
    0x6468fe8: (9, 48, 8, 0x36dbf90, 0x37162e0, 0x3716280),
    0x64679d8: (19, 8, 8, 0x0, 0x1419900, 0x14196d0),
    0x6469010: (12, 88, 8, 0x36de260, 0x37bb420, 0x3714510),
    0x6465430: (13, 16, 8, 0x0, 0x46f4560, 0x46f4510),
    0x6469038: (14, 16, 8, 0x0, 0x4306170, 0x41d6130),
    0x6469060: (16, 24, 8, 0x0, 0x4306a30, 0x41f7be0),
    0x6465368: (20, 8, 8, 0x0, 0x46f5490, 0x46f53f0),
    0x6469088: (21, 32, 8, 0x36cddd0, 0x3c5bab0, 0x3c4d910),
    0x64679b0: (1, 12, 4, 0x0, 0x3d5e950, 0x3d5e820),
    0x64653b8: (2, 8, 8, 0x0, 0x43c6a50, 0x43c6a00),
    0x64653e0: (5, 8, 8, 0x0, 0x4514270, 0x4512910),
    0x6469fa8: (7, 64, 8, 0x0, 0x4305ba0, 0x4305b50),
    0x6469fd0: (8, 32, 8, 0x0, 0x44e9e90, 0x44e9e30),
    0x6469ff8: (23, 8, 8, 0x0, 0x3f7a8b0, 0x3f7a7f0),
    0x646a020: (10, 16, 8, 0x0, 0x45148f0, 0x45127d0),
}
DEST = {
    0x2607240: [0x6433918, 0x6433940, 0x6433968, 0x6433990, 0x64339b8, 0x64339e0, 0x6433a08, 0x6433a30],
    0x2a1ac50: [0x64452b8, 0x64452e0, 0x6445308, 0x6445330, 0x6445358, 0x6445380, 0x64453a8, 0x64453d0, 0x64453f8, 0x6445420, 0x6445448],
    0x37146b0: [0x6465390, 0x64652c8, 0x6468f98, 0x6468fc0, 0x6468fe8, 0x64679d8, 0x6469010, 0x6465430, 0x6469038, 0x6469060, 0x6465368, 0x6469088, 0x41c70d0, 0x63f0a50],
    0x3715cd0: [0x64679b0, 0x64653b8, 0x64653e0, 0x6469fa8, 0x6469fd0, 0x6469ff8, 0x646a020, 0x41c70d0, 0x63f0a50],
}

def build(tests=False, swap=False):
    src = a.GROUPS.read_text()
    groups = src[:src.index("#[inline(never)]")] + (HERE/"group.rs").read_text() + src[src.index("#[cfg(not(test))]\nfn main()"):]
    text = (HERE/"fixed.rs").read_text()
    if swap:
        text = text.replace("&[&s.a[0]],", "TEMP", 1).replace("&[&s.a[1]],", "&[&s.a[0]],", 1)
        text = text.replace("TEMP", "&[&s.a[1]],", 1)
    result = {}
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp)
        (path/"fixed.rs").write_text(text)
        (path/"groups.rs").write_text(groups)
        for small,extra in TYPES.items():
            cmd = ["rustc","+1.95.0",*FLAGS,*extra,"fixed.rs"]
            if tests:
                for opt in ["0","3"]:
                    subprocess.run(cmd+["--test","-Copt-level="+opt],cwd=tmp,check=True)
                    subprocess.run(["./fixed","--test-threads=1"],cwd=tmp,check=True,stdout=subprocess.PIPE)
                    print("Rust controls passed",extra,"O"+opt)
            subprocess.run(cmd+["--crate-type=lib","--emit=obj","-O"],cwd=tmp,check=True)
            elf = uw.Object((path/"fixed.o").read_bytes())
            for names,sec,pos,size in elf.functions():
                for name in names:
                    if (small,name) not in MODELS:
                        continue
                    va = MODELS[small,name]
                    fields = [(k-pos,kind,sym,add) for k,(kind,sym,add) in sorted(elf.relocations(sec).items())
                              if pos<=k<pos+size]
                    result[va] = elf.body(sec,pos,size)[0],fields,elf.frame(sec,pos),elf
    require(set(result)==set(DEST),"missing function")
    return result


def table(t, elf, sym, dest):
    _,_,sec,pos,_ = elf.syms[sym]
    tag,size,align,drop,visit,ctor = TABLES[dest]
    layout = struct.pack("<QQQ",0,size,align)
    require(t.read(dest,24)==layout and elf.section(sec)[pos:pos+40]==layout+bytes(16),"header")
    native = {24:visit,32:ctor}
    roles = {24:"5visit",32:"8children"}
    if drop:
        native[0] = drop
        roles[0] = "drop_in_place"
    require({k-dest:v for k,v in t.relative.items() if dest<=k<dest+40}==native,"table slots")
    slots = {k-pos:v for k,v in elf.relocations(sec).items() if pos<=k<pos+40}
    require(set(slots)==set(native), "object slots")
    result = []
    decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for k,(kind,s,add) in sorted(slots.items()):
        name = elf.symbol(s)
        require(kind==1 and add==0 and roles[k] in name,name)
        if k:
            _,_,sc,off,_ = elf.syms[s]
            moves = [i.op_str for i in decoder.disasm(elf.section(sc)[off:],0) if i.mnemonic=="mov"]
            reg = "edi" if k==24 else "esi"
            require(any(m.startswith(reg+", ") and int(m.split(", ")[1],0)==tag for m in moves),
                    (hex(dest),k,moves,tag))
        fn=native[k]
        result.append(dict(offset=k,name=name,destination=hex(fn),sha256=sha(t.body(fn))))
    return dict(field_tag=tag,size=size,alignment=align,methods=result)


CTORS={"ten":[0x26071c0,0x3715c50],"fifteen":[0x2a1abb0],"twenty_two":[0x37145d0]}
def constructors(t,image,source):
    result={}
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path=Path(tmp)
        (path/"fixed.rs").write_text(source)
        (path/"groups.rs").write_text(a.GROUPS.read_text())
        subprocess.run(["rustc","+1.95.0",*a.FLAGS,"fixed.rs"],cwd=tmp,check=True)
        for file in sorted(path.glob("fixed.fixed.*.rcgu.o")):
            elf=uw.Object(file.read_bytes())
            for names,sec,pos,size in elf.functions():
                for name in names:
                    if name not in CTORS:
                        continue
                    code=elf.body(sec,pos,size)[0]
                    fields=[(k-pos,kind,sym,add) for k,(kind,sym,add) in sorted(elf.relocations(sec).items())
                            if pos<=k<pos+size]
                    rows=[dict(offset=k,width=4,kind=kind,addend=add) for k,kind,sym,add in fields]
                    for va in CTORS[name]:
                        b=t.body(va)
                        require(len(code)==len(b) and compare(code,b,rows)["relocation_qualified"],name)
                        targets = [0x64df480,0x64df498]
                        links = refs(t,va,b)
                        require(set(links)=={r["offset"] for r in rows},name)
                        placed = bytearray(code)
                        for (k,kind,sym,add),got,fn,token in zip(fields,targets,[0x6355830,0x141e264],
                                                               ["malloc","raw_vec12handle_error"],strict=True):
                            require(kind==9 and add==-4 and token in elf.symbol(sym) and
                                    links[k][1]==got and t.relative[got]==fn,name)
                            struct.pack_into("<i",placed,k,got-va-k+add)
                        require(placed==b and va not in result,"constructor placement")
                        frame=elf.frame(sec,pos)
                        gaps=uw.differences(frame,image.frame(va))
                        require(not gaps,"constructor unwind")
                        result[va]=dict(start=hex(va),end=hex(va+size),role=name,object_hex=code.hex(),
                                        target_body_sha256=sha(b),relocations=rows,got=list(map(hex,targets)),
                                        comparison=compare(code,b,rows),unwind_gaps=gaps)
                        print(hex(va),name,"constructor placed",len(code),"unwind",gaps)
    require(set(result)=={va for vas in CTORS.values() for va in vas},"constructors")
    return [result[k] for k in sorted(result)]


def verify(t,models):
    image=uw.Image(t.data)
    raw=bytearray()
    doc=dict(target_sha256=a.SHA,records=[],parents=[],inputs={p.name:sha(p.read_bytes())
             for p in (a.GROUPS,HERE/"fixed.rs",HERE/"group.rs",HERE/"constructors.rs")})
    doc["constructors"]=constructors(t,image,(HERE/"constructors.rs").read_text())
    require({i.address:d for i,d in refs(t,0x2456a50,t.body(0x2456a50)).values()}[0x2456b5c]==0x26071c0,
            "ten child initializer")
    for base,ctor in [(0x6479498,0x37145d0),(0x6476e68,0x3715c50),(0x644b690,0x2a1abb0)]:
        require(t.relative[base+32]==ctor,"constructor role")
    for va,insn,dest in [(0x2456a50,0x2456b78,0x2607240),(0x3d2a000,0x3d2a0c0,0x6479498),
                         (0x3c50680,0x3c50832,0x6476e68)]:
        body=t.body(va)
        require({i.address:d for i,d in refs(t,va,body).values()}[insn]==dest,"parent")
        doc["parents"].append(dict(start=hex(va),instruction=hex(insn),destination=hex(dest),sha256=sha(body)))
    for va,size,fn in [(0x6479498,336,0x37146b0),(0x6476e68,176,0x3715cd0),(0x644b690,9944,0x2a1ac50)]:
        require(t.read(va+8,16)==struct.pack("<QQ",size,8) and t.relative[va+24]==fn,"entry")
    require(a.imports(t)[a.RESUME]=="_Unwind_Resume","PLT")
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
                token={a.DROP:"drop_in_place$LT$core..option..Option$LT$fixed..model..Node",
                       a.RESUME:"_Unwind_Resume"}[dest]
                require(kind==4 and (token in symbol if dest==a.DROP else token==symbol),symbol)
            links.append(link)
            struct.pack_into("<i",placed,k,dest-va-k+add)
            bad=bytearray(native)
            bad[k]^=1
            require(compare(code,bad,rows)["relocation_qualified"] and refs(t,va,bad)[k][1]!=dest,"edge control")
        if va==0x2a1ac50:
            try:
                table(t,elf,fields[4][2],0x6445380)
            except (AssertionError, ValueError):
                pass
            else:
                raise AssertionError("accepted wrong 24-byte table")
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
        print("qualified", list(map(hex,hits)))
        expected = {0x2607240:[0x5206e20],0x2a1ac50:[0x566ff20]}
        require(hits==[va,*expected.get(va,[])],"unexpected twin")
        for other in hits[1:]:
            targets = refs(t,other,t.body(other))
            require(any(targets[row["offset"]][1]!=dest for row,dest in zip(rows,dests,strict=True)),
                    "ambiguous descriptor bindings")
        require(not any(target["cfa"][n:]) and not any(frame["cfa"][n:]),"nonzero CFA suffix")
        if va in expected:
            require(not gaps,"unexpected unwind gap")
        else:
            require(target["personality"]=="0x5cad7b0" and frame["personality"]=="rust_eh_personality",
                    "unwind personality")

        print(hex(va),len(code),"raw",cmp["raw_equal_bytes"],"outside",cmp["non_relocation_bytes"],
              "fields",len(fields),"placed",len(placed),"peers",len(peers),"hits",len(hits),"unwind",gaps)
        doc["records"].append(dict(start=va,end=va+len(code),source_offset=len(raw),source_body_sha256=sha(code),
                                   target_body_sha256=sha(native),relocations=rows,bindings=links,comparison=cmp,
                                   unwind=target,model_unwind=frame,fde=hex(t.fdes[va]["fde"]),peers=len(peers),matches=list(map(hex,hits))))
        raw.extend(code)
    return raw,json.dumps(doc,indent=2,default=bytes.hex, sort_keys=True).encode()+b"\n"


if __name__=="__main__":
    target=Target()
    require(sha(target.data)==a.SHA,"digest")
    print("node #115",a.SHA,FLAGS,TYPES,"constructors",a.FLAGS)
    models=build(True)
    first=verify(target,models)
    require(first==verify(target,build()),"two builds")
    control=build(swap=True)[0x3715cd0][0]
    rows=json.loads(first[1])["records"][-1]["relocations"]
    require(len(control)==795 and not compare(control,target.body(0x3715cd0),rows)["relocation_qualified"],
            "swapped field control")
    print("swapped repeated fields",len(control),sha(control))
    for name,data in zip(["bodies.bin","census.json"],first):
        p=HERE/name
        if "--write" in sys.argv:
            p.write_bytes(data)
        require(data==p.read_bytes() if name=="bodies.bin" else
                a.stable_symbols(data)==a.stable_symbols(p.read_bytes()),name)
