"""Extract complete #3910 Rust compiler functions from ET_REL, without a node image."""
import json
from pathlib import Path
import sys

P=Path(__file__).resolve().parent
LIB=Path("research/work-items/RE-009-i3910-rayon40")
sys.path.insert(0,str(LIB))
from objects import ELFFile,BytesIO,get,data,clean,require
from check_build import normalized

SIZES={"join":1272,"cold_job":609,"cross_job":738,"right":562,"result":137,"stack":160,
       "cold":428,"cross":427,"bridge":1248,"folder":438}


def verify(nodes):
    require(set(nodes)==set(SIZES),"function inventory")
    for key,size in SIZES.items():
        binding=["STB_GLOBAL","STV_HIDDEN"] if key in ("bridge","folder") else ["STB_LOCAL","STV_DEFAULT"]
        require(nodes[key]["binding"]==binding,"unexpected symbol binding")
        obj=nodes[key]
        require(len(bytes.fromhex(obj["body"]))==size and "15rayon_user_rows" in obj["symbol"],
                "compiler size or crate")
        require(("6launch0E" in obj["symbol"]) if key!="result" else
                ("9JobResult" in obj["symbol"] and "10VisitError" in obj["symbol"]),"wrong receiver")
    def lookup(key,off):
        (name,)=[n for o,n,k,a in nodes[key]["fields"] if o==off]
        return name.removeprefix(".text.").removeprefix("unlikely.")
    for a,off,b in (("bridge",202,"folder"),("bridge",796,"join"),("bridge",1069,"cold"),
                    ("bridge",1239,"cross"),("cold",87,"cold_job"),("cross",116,"cross_job"),
                    ("cold_job",227,"join"),("cross_job",221,"join"),("join",268,"right"),
                    ("join",440,"bridge"),("join",826,"bridge"),("right",133,"bridge"),
                    ("join",1230,"stack"),("join",1254,"result")):
        require(lookup(a,off)==nodes[b]["symbol"],f"compiler edge {a}+{off} -> {b}")
    for key,off,token in (("bridge",385,"WORKER_THREAD_STATE"),("bridge",239,"FnOnce9call_once"),
             ("bridge",275,"global_registry"),("join",677,"memcpy"),("cold",18,"LOCK_LATCH"),
             ("cross_job",62,"WORKER_THREAD_STATE"),("cold_job",68,"WORKER_THREAD_STATE")):
        require(token in lookup(key,off),"compiler role "+token)


def private(elf,sym,defs):
    """Recover panic literals and coordinates directly from compiler RELA records."""
    def resolve(e,r):
        s=e.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        if s["st_shndx"]=="SHN_UNDEF":
            (e,s),=defs[s.name]
        return e,e.get_section(s["st_shndx"]),s["st_value"]
    from struct import unpack
    out={}
    rel=elf.get_section_by_name(".rela"+elf.get_section(sym["st_shndx"]).name)
    for r in rel.iter_relocations():
        if r["r_info_type"]!=2:
            continue
        p=str(r["r_offset"])
        e,s,i=resolve(elf,r)
        require(r["r_addend"]==-4,"PC32 addend")
        if s.name.startswith(".text."):
            continue
        if s.name.startswith(".rodata."):
            require(i==0,"literal offset")
            out[p]=dict(literal=s.data().decode())
            continue
        require(s.name.startswith(".data.rel.ro.") and i==0 and len(s.data())==24,"location record")
        ptr,size,line,col=unpack("<QQII",s.data())
        (r2,)=e.get_section_by_name(".rela"+s.name).iter_relocations()
        require(ptr==0 and r2["r_info_type"]==1 and r2["r_offset"]==0,"path RELA")
        _,strings,k=resolve(e,r2)
        offset=k+r2["r_addend"]
        path=strings.data()[offset:offset+size].decode()
        require(len(path.encode())==size and "/src/" in path,"Rust path")
        crate,file=path.rsplit("/src/",1)
        crate=crate.rsplit("/",1)[-1]
        require(crate in ("rayon-1.10.0","rayon-core-1.12.1","crossbeam-deque-0.8.5","std","core","alloc"),"source package "+crate+" "+file)
        out[p]=dict(file=crate.rsplit("-",1)[0]+"/src/"+file,line=line,column=col)
    return out


def select(path):
    out={}
    by_size={n:k for k,n in SIZES.items()}
    elfs=[ELFFile(BytesIO(raw)) for _,raw in data(path)]
    defs={}
    for e in elfs:
        for s in e.get_section_by_name(".symtab").iter_symbols():
            if s.name and type(s["st_shndx"])==int:
                defs.setdefault(s.name,[]).append((e,s))
    for elf in elfs:
        require(elf["e_type"]=="ET_REL" and elf["e_machine"]=="EM_X86_64","wrong object")
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            key=by_size.get(sym["st_size"])
            s=sym.name
            if not key or sym["st_info"]["type"]!="STT_FUNC" or "15rayon_user_rows" not in s:
                continue
            if "6launch0E" not in s and "10VisitError" not in s:
                continue
            require(key not in out,"duplicate "+key)
            obj=get(elf,sym)
            obj["binding"]=[sym["st_info"]["bind"],sym["st_other"]["visibility"]]
            obj["symbol"]=clean(obj["symbol"])
            obj["fields"]=[[o,clean(n),k,a] for o,n,k,a in obj["fields"]]
            out[key]=dict(group="root",private=private(elf,sym,defs) if key not in ("cold","cross") else {},**obj)
    for key in ("stack","result","right"):
        # Same-CGU targets in the linker's inputs. Count every compiler text
        # reference, independent of which ten functions we kept.
        uses=[]
        for elf in elfs:
            for rel in elf.iter_sections():
                if not rel.name.startswith(".rela.text."):
                    continue
                for r in rel.iter_relocations():
                    s=elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
                    if type(s["st_shndx"])!=int:
                        continue
                    name=elf.get_section(s["st_shndx"]).name.removeprefix(".text.")
                    if clean(name)==out[key]["symbol"]:
                        uses.append([clean(rel.name.removeprefix(".rela.text.")),r["r_offset"]])
        off={"stack":1230,"result":1254,"right":268}[key]
        require([out["join"]["symbol"],off] in uses,"local join edge")
        others=[b for a,b in uses if a!=out["join"]["symbol"] and "4bulk0E" in a]
        require(others==([1253] if key=="result" else []) and len(uses)==1+len(others),
                "local references in both probes")
    verify(out)
    return dict(sorted(out.items()))


if __name__=="__main__":
    out=select(Path(sys.argv[1]))
    filename=P/"objects.json"
    if sys.argv[2:]==["--record"]:
        filename.write_text(json.dumps(out,indent=2, sort_keys=True)+"\n")
    frozen=json.loads(filename.read_bytes())
    verify(frozen)
    require(normalized(out)==normalized(frozen),"changed compiled function, data, frame or edge")
    print("rust probe",len(out),"whole sections",sum(SIZES.values()),"bytes",
          sum(len(o["fields"]) for o in out.values()),"relocations")
    for k,o in out.items():
        print(k,len(o["body"])//2,len(o["fields"]),len(o["fde"])//2,len(o["lsda"])//2)
