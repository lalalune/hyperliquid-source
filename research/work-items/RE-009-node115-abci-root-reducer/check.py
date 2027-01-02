"""Rebuild the sparse tree reduction and compare its entire #115 FDE."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items").resolve()
sys.path.insert(0, str(BASE / "RE-009-node115-abci-action-envelope"))
sys.path.insert(0, "tools")
import byte_progress

# bad2042874 made require() accept only an exact bool and str; keep the values used here.
_require = byte_progress.require
byte_progress.require = lambda ok, message: _require(bool(ok), str(message))
from measure import Target, compare, imports, refs, require, sha, stable_symbols, uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, LITERAL, LOC = 0x141a250, 0x450102, 0x63f3c38
COPY, RESUME = 0x64df508, 0x63f0a50
GOT = {0x64df480:(0x6355830,"_rjem_malloc"),0x64df498:(0x141e264,"handle_error"),
       0x64df4a0:(0x635de30,"_rjem_sdallocx"),0x64df4b8:(0x5c9b900,"__eprint"),
       0x64df4c0:(0x1680cab,"panic_in_cleanup"),0x64df500:(VA,"reduce"),
       0x64df510:(0x160b3a0,"Hasher6update"),0x64df518:(0x160bcd0,"Hasher8finalize"),
       0x64df520:(0x1681da0,"panic_const_add_overflow")}
DIRECT = {0x141b050:"do_reserve_and_handle",0x141c180:"8IntoIter",0x141aa00:"3Vec",
          0x141bf00:"11ControlFlow",RESUME:"_Unwind_Resume"}
DEST = [COPY,LITERAL,0x64df4b8,0x64df510,0x64df518,0x64df4a0,0x64df4a0,0x64df500,
        0x64df480,0x64df500,0x141b050,0x141c180,0x141c180,LOC,0x64df520,0x64df498,
        0x141aa00,0x141aa00,0x64df4a0,0x64df4a0,RESUME,0x141bf00,0x141c180,
        0x141aa00,0x64df4c0,0x64df4c0,0x141c180,RESUME,0x64df4c0]
LOCKS = {"sv1":"RE-002-node115-thinlto-std-vendor-census/sv1",
         "deps":"RE-010-node115-l1-shared-hash-byte-matches/harness",
         "build1":"RE-002-node115-vendor-census/build1"}
FLAGS = "-O -Coverflow-checks=true -Cllvm-args=-threads=2 -Csymbol-mangling-version=v0 -Csave-temps".split()


def build(out, variant="sv1", test=False):
    lib, deps = [out/n/"release/deps" for n in (variant,"deps")]
    blake, = sorted(lib.glob("libblake3-*.rlib"))
    jem, = sorted(deps.glob("libtikv_jemallocator-*.rlib"))
    cmd = ["rustc","+1.95.0","--edition=2024",*FLAGS,"-L",f"dependency={lib}",
           "-L",f"dependency={deps}","--extern",f"blake3={blake}","--extern",f"tikv_jemallocator={jem}"]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        d = Path(tmp)
        for name in ("producer.rs","main.rs"):
            (d/name).write_bytes((HERE/name).read_bytes())
        if test:
            for level in ("0","3"):
                subprocess.run(cmd+["--test","producer.rs","-Copt-level="+level,"-o","probe"],cwd=d,check=True)
                subprocess.run(["./probe","--test-threads=1","--quiet"],cwd=d,check=True,stdout=subprocess.PIPE)
                print("test opt",level,"PASS")
            return
        subprocess.run(cmd+["--crate-type=rlib","-Cembed-bitcode=yes","-Ccodegen-units=2","producer.rs"],
                       cwd=d,check=True)
        subprocess.run(cmd+["-Clinker=true","-Clto=thin","-Ccodegen-units=16","--extern",
                            "producer=libproducer.rlib","main.rs"],cwd=d,check=True)
        objs = [uw.Object(p.read_bytes()) for p in sorted(d.glob("main.producer*.rcgu.o"))]
        funcs = {n:(o,s,k,z) for o in objs for names,s,k,z in o.functions() for n in names}
        obj,sec,pos,n = funcs["reduce"]
        code = obj.body(sec,pos,n)[0]
        fields = [(k-pos,kind,obj.symbol(sym),add)
                  for k,(kind,sym,add) in sorted(obj.relocations(sec).items()) if pos<=k<pos+n]
        if variant!="sv1":
            return code,fields
        _,loc = [sym for _,kind,sym,_ in fields if kind==2]
        _,_,s,k,_ = obj.syms[obj.relocations(sec)[pos+fields[1][0]][1]]
        line = obj.section(s)[k:k+11]
        (other,s,k), = [(o,s,k) for o in objs for i,(_,_,s,k,_) in enumerate(o.syms)
                        if s and o.symbol(i)==loc]
        meta = other.section(s)[k+8:k+24]
        kind,i,add = other.relocations(s)[k]
        _,_,s,k,_ = other.syms[i]
        require(kind==1 and s,"file location")
        path = other.section(s)[k+add:k+add+91]
        helpers = {}
        for (_,kind,sym,_),dest in zip(fields,DEST,strict=True):
            if kind==4 and dest!=RESUME:
                o,s,k,z = funcs[sym]
                data,_ = o.body(s,k,z)
                helpers[dest] = data,[dict(offset=a-k,width=4,kind=kind,addend=add,symbol=o.symbol(i))
                                     for a,(kind,i,add) in sorted(o.relocations(s).items()) if k<=a<k+z]
        return code,fields,obj.frame(sec,pos),(line,meta,path),helpers


def evidence(t):
    for v,sites in [(0x4e34320,[0x4e34999]),(0x4e34ce0,[0x4e35359]),(VA,[0x141a3f1,0x141a595])]:
        require([i.address for i,d in refs(t,v,t.body(v)).values() if d==0x64df500]==sites,"caller")
    def section(name):
        s, = [s for s in t.sections if s["name"]==name]
        return t.read(s["address"],s["size"])
    info, = [i for v,i,a in struct.iter_unpack("<QQq",section(".rela.dyn")) if v==COPY and a==0]
    off, = struct.unpack_from("<I",section(".dynsym"),24*(info>>32))
    require(info & 0xffffffff == 6 and section(".dynstr")[off:].split(b"\0",1)[0]==b"memcpy","import")
    require(imports(t)[RESUME]=="_Unwind_Resume","resume PLT")
    require(all(t.relative[k]==v for k,(v,_) in GOT.items()),"dynamic bindings")

    return {hex(v):dict(size=len(t.body(v)),sha256=sha(t.body(v))) for v in sorted(
        {0x4e34320,0x4e34ce0,*DIRECT}-{RESUME})}


def analyze(t, model):
    code, fields, frame, (line,meta,path), helpers = model
    require(line==t.read(LITERAL,11)==b"hash error\n","literal")
    # The TLS NOBITS range overlaps the address. Use file-backed data.
    sec, = [s for s in t.sections if s["name"]==".data.rel.ro" and
            s["address"]<=LOC<=s["address"]+s["size"]-24]
    off = sec["offset"]+LOC-sec["address"]
    require(meta==t.data[off+8:off+24]==struct.pack("<QII",91,120,17),"metadata")
    require(t.relative[LOC]==0x4354fc and path==t.read(0x4354fc,91) and
            path.endswith(b"/iter/adapters/enumerate.rs"),"source file")
    print(line,path,struct.unpack("<QII",meta))
    free,panic = 0x64df4a0,0x64df4c0
    helper_links = {0x141aa00:[0x141aa00,free,free,RESUME,0x141aa00,panic],
                    0x141bf00:[0x141aa00,free,free,RESUME,0x141aa00,panic],
                    0x141c180:[0x141c010,free,0x141c010,free,RESUME,panic],
                    0x141b050:[0x64df498,0x141af60,0x64df498]}
    tokens = {**DIRECT,0x141af60:"finish_grow",0x141c010:"4Node"}
    require(helpers.keys()==helper_links.keys(),"helpers")
    for v,(data,masks) in sorted(helpers.items()):
        target = t.body(v)
        result = compare(data,target,masks) if len(data)==len(target) else None
        require(result and result["relocation_qualified"],hex(v))
        placed = bytearray(data)
        for r,dest in zip(masks,helper_links[v],strict=True):
            k = r["offset"]
            require(data[k:k+4]==bytes(4) and r["addend"]==-4,"helper field")
            if dest in GOT:
                require(r["kind"]==9 and r["symbol"].endswith(GOT[dest][1]),r)
            else:
                require(r["kind"]==4 and tokens[dest] in r["symbol"],r)
            struct.pack_into("<i",placed,k,dest-4-v-k)
        require(placed==target,"helper placement")
        print("excluded helper",hex(v),len(data),sha(data),result)
    native = t.body(VA)
    rows = [dict(offset=k,width=4,kind=kind,addend=a) for k,kind,s,a in fields]
    cmp = compare(code,native,rows)
    require(len(native)==1647 and cmp["relocation_qualified"], (len(code),cmp))
    edges = refs(t,VA,native)
    require(set(edges)=={r["offset"] for r in rows},"RELA coverage")
    placed = bytearray(code)
    links = []
    masked = set()
    for (k,kind,sym,add),dest in zip(fields,DEST,strict=True):
        ins,va = edges[k]
        require(va==dest and code[k:k+4]==bytes(4),"destination")
        require(add==(-4),"addend")
        if dest in DIRECT:
            require(kind==4 and DIRECT[dest] in sym and ins.mnemonic=="call",sym)
        elif dest in (LITERAL,LOC):
            require(kind==2 and ins.mnemonic=="lea","static reference")
        else:
            require(kind==9 and ins.mnemonic=="call" and
                    sym.endswith("memcpy" if dest==COPY else GOT[dest][1]),sym)
        base = dest
        struct.pack_into("<i",placed,k,base+add-VA-k)
        links.append(dict(offset=k,site=hex(ins.address),symbol=sym,dest=hex(dest),
                          target=hex(t.relative[dest]) if dest in GOT else None))
        masked.update(range(k,k+4))
        bad = bytearray(native)
        bad[k] ^= 1
        require(compare(code,bad,rows)["relocation_qualified"] and refs(t,VA,bad)[k][1]!=dest,"redirect")
    require(placed==native and len(masked)==116,"placement")
    for i in set(range(len(code)))-masked:
        bad = bytearray(native)
        bad[i] ^= 1
        require(not compare(code,bad,rows)["relocation_qualified"],"unmasked corruption")
    target = uw.Image(t.data).frame(VA)
    gaps = uw.differences(frame,target)
    n = uw.program_end(frame["cfa"])
    require(n==uw.program_end(target["cfa"]) and frame["cfa"][:n]==target["cfa"][:n] and
            not any(frame["cfa"][n:]) and not any(target["cfa"][n:]),"CFI")
    require(set(gaps)<={"cfa","personality"} and frame["lsda"]==target["lsda"],gaps)
    require(target["personality"]=="0x5cad7b0" and frame["personality"]=="rust_eh_personality",
            "personality gap")
    require("range" in uw.differences(dict(frame,range=len(code)-1),target),"short frame")
    peers = [v for v,f in t.fdes.items() if f["end"]-v==len(code)]
    hits = [v for v in peers if compare(code,t.body(v),rows)["relocation_qualified"]]
    require(hits==[VA],hits)
    print(hex(VA),len(code),"raw",cmp["raw_equal_bytes"],"outside",cmp["non_relocation_bytes"],
          "fields",len(fields),"placed",len(placed),"peers",len(peers),"hits",len(hits),"unwind",gaps)
    return dict(start=VA,end=VA+len(code),fde=hex(t.fdes[VA]["fde"]),source_offset=0,
                source_body_sha256=sha(code),target_body_sha256=sha(native),comparison=cmp,
                bindings=links,relocations=rows,path=path.decode(),unwind=target,model_unwind=frame,
                peers=len(peers),matches=list(map(hex,hits)))
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("deps",type=Path)
    parser.add_argument("--write",action="store_true")
    args = parser.parse_args()
    t = Target()
    require(sha(t.data)==SHA,"target")
    print("node #115",SHA,*FLAGS,flush=True)
    helpers = evidence(t)
    build(args.deps,test=True)
    first = build(args.deps)
    record = analyze(t,first)
    require(first==build(args.deps),"build drift")
    for name,size in [("build1",1647),("deps",1620)]:
        code,fields = build(args.deps,name)
        require(len(code)==size,"control size")
        masked = {i for k,_,_,_ in fields for i in range(k,k+4)}
        diffs = [i for i,(a,b) in enumerate(zip(code,t.body(VA))) if i not in masked and a!=b]
        if name=="build1":
            require(diffs==[1518,1519,1528,1529],"counter offset")
        print("control",name,len(code),sha(code),len(diffs),diffs[:6])
    print("1531 byte mutations and 29 redirected fields rejected")
    for link in record["bindings"]:
        print(link["site"],link["dest"],link["target"] or ("memcpy" if link["dest"]==hex(COPY) else "direct/data"))
    doc = dict(target_sha256=SHA,helpers=helpers,records=[record],
               sources={s:sha((HERE/s).read_bytes()) for s in ("producer.rs","main.rs")},
               locks={h:sha((BASE/h/"Cargo.lock").read_bytes()) for h in LOCKS.values()})
    for name,content in [("bodies.bin",first[0]),("census.json",json.dumps(doc,indent=2,default=bytes.hex).encode()+b"\n")]:
        p = HERE/name
        if args.write:
            p.write_bytes(content)
        require(p.read_bytes()==content if name=="bodies.bin" else
                stable_symbols(p.read_bytes())==stable_symbols(content),name)
    print("PASS two builds, controls, data, bindings, census and full placement")


if __name__=="__main__":
    main()
