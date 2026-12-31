"""RE-009. Join the #115 triple, record and array visitors in one ThinLTO build."""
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

TRIPLE, UNIT, THREE = 0x39168d0, 0x3714d60, 0x41adc70
ALLOC, FAIL = 0x64df480, 0x64df498
DEST = {
    TRIPLE: [0x646ecb0, THREE], UNIT: [0x64652c8, 0x6469120, THREE],
    0x3714d00: [ALLOC, FAIL], 0x3715ff0: [ALLOC, FAIL],
    THREE: [a.DROP]*3+[a.RESUME],
}
VT = {0x646ecb0:(2064,8,UNIT,0x3714d00), 0x64652c8:(8,8,0x14199b0,0x14196d0),
      0x6469120:(2048,1,a.VA,0x3715ff0)}


def source():
    base = (ARRAY/"fixed.rs").read_text()
    base = base.replace("../RE-002-node115-elf-root-groups/groups.rs", str(a.GROUPS))
    base = base.replace('include!("tests.rs")', 'include!("'+str(ARRAY/"tests.rs")+'")')
    return base.replace("bytes as *const (),", "bytes as *const (), triple as *const (),") + (HERE/"triple.rs").read_text()


def build(text, tests=False):
    functions = {}
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp)
        (path/"fixed.rs").write_text(text)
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

    names = {TRIPLE:"triple", THREE:group("triple"),a.VA:"bytes", a.GROUP:group("bytes")}
    for va,token,method in [(UNIT,"..Unit$","5visit"),(0x3714d00,"..Unit$","8children"),
                            (0x3715ff0,"2048$u5d","8children")]:
        names[va], = [s for s in functions if token in s and method in s]
    names[a.VA], = [s for s in functions if "2048$u5d" in s and "5visit" in s]
    require(group(names[a.VA])==names[a.GROUP], "array helper")
    require(group(names[UNIT])==names[THREE], "shared group")
    return names, {va:take(name) for va,name in names.items()}, take


def table(t,elf,sym,dest,names,take):
    _,_,sec,pos,_=elf.syms[sym]
    size,alignment,visit,ctor=VT[dest]
    header=struct.pack("<QQQ",0,size,alignment)
    require(elf.section(sec)[pos:pos+40]==header+bytes(16) and t.read(dest,24)==header,"layout")
    slots={k-pos:v for k,v in elf.relocations(sec).items() if pos<=k<pos+40}
    require(set(slots)=={24,32} and {k-dest:v for k,v in t.relative.items() if dest<=k<dest+40}
            == {24:visit,32:ctor}, "vtable")
    methods=[]
    for k,fn in [(24,visit),(32,ctor)]:
        kind,s,add=slots[k]
        name=elf.symbol(s)
        require(kind==1 and not add, "absolute pointer")
        if fn in names:
            require(name==names[fn],name)
        else:
            require("u64$GT$"+("5visit" if k==24 else "8children") in name,name)
        methods.append(dict(name=name,destination=hex(fn),sha256=sha(t.body(fn))))
    return methods


def verify(t,build_result):
    names,models,take=build_result
    array,record=a.measure(t,{v:models[v] for v in (a.VA,a.GROUP)})
    require(array==(ARRAY/"bodies.bin").read_bytes(),"array build")
    image=uw.Image(t.data)
    raw=bytearray()
    doc=dict(target_sha256=a.SHA,records=[],joined=json.loads(record),
             inputs={str(p.name):sha(p.read_bytes()) for p in [a.GROUPS,ARRAY/"fixed.rs",HERE/"triple.rs"]})
    require(t.relative[ALLOC]==0x6355830 and t.relative[FAIL]==0x141e264,"allocation")
    require(t.relative[0x64e4d48]==0x3916870 and t.relative[0x64e4d50]==TRIPLE,"GOT")
    doc["callers"]=[]
    for caller in [0x22a0e80,0x4d3e890]:
        native=t.body(caller)
        edges={i.address-caller:d for i,d in refs(t,caller,native).values()}
        require(edges[0x53]==0x64e4d48 and edges[0x70]==0x64e4d50 and len(native)==274,"caller")
        doc["callers"].append(dict(start=hex(caller),sha256=sha(native),context=native[0x38:0x78].hex()))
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
            if dest in VT:
                require(kind==2,"PC32")
                link["methods"]=table(t,elf,sym,dest,names,take)
            elif dest in (ALLOC,FAIL):
                require(kind==9 and ("malloc" if dest==ALLOC else "handle_alloc_error") in symbol,symbol)
            else:
                token={THREE:names[THREE],a.DROP:"drop_in_place$LT$core..option..Option$LT$fixed..model..Node",
                       a.RESUME:"_Unwind_Resume"}[dest]
                require(kind==4 and token in symbol,symbol)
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
        require(va in hits and (va not in (TRIPLE, UNIT, THREE) or hits==[va]),"census")
        print(hex(va),len(code),"raw",cmp["raw_equal_bytes"],"outside",cmp["non_relocation_bytes"],
              "fields",len(fields),"placed",len(placed),"peers",len(peers),"hits",len(hits),"unwind",gaps)
        doc["records"].append(dict(start=va,end=va+len(code),source_offset=len(raw),source_body_sha256=sha(code),
                                   target_body_sha256=sha(native),relocations=rows,bindings=links,comparison=cmp,
                                   unwind=target,model_unwind=frame,matches=list(map(hex,hits))))
        raw.extend(code)
    return raw,json.dumps(doc,indent=2,default=bytes.hex, sort_keys=True).encode()+b"\n"


if __name__=="__main__":
    target=Target()
    print("node #115",a.SHA,*a.FLAGS)
    text=source()
    first=verify(target,build(text,True))
    require(first==verify(target,build(text)),"two builds")
    control=build(text.replace("&[&s[0]], &[&s[1]]","&[&s[1]], &[&s[0]]"))[1][TRIPLE][0]
    require(control!=first[0][:133],"swapped records")
    print("swapped records",len(control),sha(control))
    for name,data in zip(["bodies.bin","census.json"],first):
        p=HERE/name
        if "--write" in sys.argv:
            p.write_bytes(data)
        require(data==p.read_bytes() if name=="bodies.bin" else
                a.stable_symbols(data)==a.stable_symbols(p.read_bytes()),name)
