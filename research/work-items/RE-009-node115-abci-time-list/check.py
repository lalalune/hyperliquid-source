"""Static replay of the 40-byte receiver and its two slots on Linux #115."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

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
VA, IV, TABLE = 0x262f520, 0x457ae0, 0x6430680
GOT = {0x64df480: (0x6355830, "_rjem_malloc"), 0x64df488: (0x160bee0, "Platform6detect"),
       0x64df490: (0x141e251, "handle_alloc_error"), 0x64df498: (0x141e264, "handle_error"),
       0x64df4a0: (0x635de30, "_rjem_sdallocx"), 0x64df5a0: (0x141b1e0, "visit_time")}
COPY, RESUME = 0x64df508, 0x63f0a50
DIRECT = {0x141ad30:"6buffer", 0x3d66de0:"4init", 0x41c70d0:"13drop_in_place",
          0x3d6b420:"5visit", RESUME:"_Unwind_Resume"}
DEST = [0x64df480,0x64df488,IV,IV+16,0x141ad30,COPY,0x64df5a0,0x64df480,
        0x3d66de0,0x41c70d0,0x3d6b420,0x64df490,0x64df498,RESUME,0x64df4a0,RESUME]
FLAGS = ("-O -Coverflow-checks=true -Clto=thin -Cllvm-args=-threads=2 --crate-name=fixed "
         "-Clinker=true -Ccodegen-units=16 -Csymbol-mangling-version=v0 -Csave-temps "
         "-Cllvm-args=-inline-threshold=225").split()


def build(deps, source, test=False):
    cmd = ["rustc", "+1.95.0", "--edition=2024", "fixed.rs", "-L", f"dependency={deps}"]
    for name in ("blake3", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        cmd.extend(["--extern",f"{name}={lib}"])
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        d = Path(tmp)
        (d/"fixed.rs").write_text(source, encoding="utf-8")
        if test:
            for level in ("0","3"):
                subprocess.run(cmd+["--test", "-Copt-level="+level], cwd=d, check=True)
                subprocess.run(["./fixed","--test-threads=1","--quiet"], cwd=d, check=True,
                               stdout=subprocess.PIPE)
                print("test opt",level,"PASS")
            return
        subprocess.run(cmd+FLAGS, cwd=d, check=True)
        objs = [uw.Object(p.read_bytes()) for p in d.glob("fixed.fixed.*.rcgu.o")]
        (obj,sec,pos,n), = [(o,s,k,z) for o in objs for names,s,k,z in o.functions() if "pair" in names]
        code = obj.body(sec,pos,n)[0]
        fields = [(k-pos,kind,obj.symbol(sym),add)
                  for k,(kind,sym,add) in sorted(obj.relocations(sec).items()) if pos<=k<pos+n]
        iv = []
        for p in d.glob("fixed.blake3-*.rcgu.o"):
            with p.open("rb") as f:
                elf = ELFFile(f)
                for sym in elf.get_section_by_name(".symtab").get_symbol_by_name(fields[2][2]) or []:
                    if isinstance(sym["st_shndx"],int):
                        off = sym["st_value"]
                        iv.append(elf.get_section(sym["st_shndx"]).data()[off:off+32])
        return code, fields, obj.frame(sec,pos), iv


def evidence(t):
    require(t.read(TABLE+8,16)==struct.pack("<QQ",40,8), "receiver")
    slots = {k-TABLE:v for k,v in t.relative.items() if TABLE<=k<TABLE+40}
    require(slots=={0:0x24b6b90,24:VA,32:0x262f4d0}, "descriptor")
    require([k for k,v in t.relative.items() if v==VA]==[TABLE+24], "visitor xref")
    def operands(v):
        return {i.address:i.mnemonic+" "+i.op_str for i in t.disassemble(v,t.body(v))}
    parent = 0x2485bd0
    loads = [i.address for i, dest in refs(t,parent,t.body(parent)).values() if dest==TABLE]
    require(loads==[0x2485ccd] and operands(parent)[0x2485cc9]=="add r12, 0x28", "parent xref")
    drop = operands(slots[0])
    require(drop[0x24b6b90]=="mov rax, qword ptr [rdi + 0x10]" and
            drop[0x24b6b9d]=="shl rax, 5" and drop[0x24b6ba1]=="lea rsi, [rax + rax*2]", "drop stride")
    require(operands(0x3d6b420)[0x3d6b4b6]=="add r13, 0x60", "list stride")
    table = 0x647a600
    require([i.address for i,d in refs(t,0x3d6b420,t.body(0x3d6b420)).values() if d==table]
            == [0x3d6b495] and t.read(table,24)==struct.pack("<QQQ",0,96,8)
            and [t.relative[table+k] for k in (24,32)]==[0x3d3eaf0,0x3d3ea50],"row descriptor")
    for addr in (slots[32],0x3d66de0):
        require(operands(addr)[addr+4]=="mov edi, 0x30", "two-slot allocation")
    def section(name):
        s, = [s for s in t.sections if s["name"]==name]
        return t.read(s["address"],s["size"])
    info, = [i for v,i,a in struct.iter_unpack("<QQq",section(".rela.dyn")) if v==COPY and a==0]
    off, = struct.unpack_from("<I",section(".dynsym"),24*(info>>32))
    require(info & 0xffffffff == 6 and section(".dynstr")[off:].split(b"\0",1)[0]==b"memcpy","import")
    require(imports(t)[RESUME]=="_Unwind_Resume","resume PLT")
    require(all(t.relative[k]==v for k,(v,_) in GOT.items()),"dynamic bindings")
    return {hex(v):dict(size=len(t.body(v)),sha256=sha(t.body(v))) for v in sorted(
        {parent,slots[0],slots[32],0x141b1e0,*DIRECT}-{RESUME})}


def analyze(t, model):
    code, fields, frame, iv = model
    native = t.body(VA)
    rows = [dict(offset=k,width=4,kind=kind,addend=a) for k,kind,s,a in fields]
    cmp = compare(code,native,rows)
    require(len(native)==579 and cmp["relocation_qualified"], (len(code),cmp))
    edges = refs(t,VA,native)
    require(set(edges)=={r["offset"] for r in rows},"RELA coverage")
    require(iv==[t.read(IV,32)] and fields[2][2]==fields[3][2],"two IV halves")
    placed = bytearray(code)
    links = []
    masked = set()
    for (k,kind,sym,add),dest in zip(fields,DEST,strict=True):
        ins,va = edges[k]
        require(va==dest and code[k:k+4]==bytes(4),"destination")
        require(add==(12 if dest==IV+16 else -4),"addend")
        if dest in DIRECT:
            require(kind==4 and DIRECT[dest] in sym and ins.mnemonic=="call",sym)
            if dest==0x41c70d0:
                require("6option6Option" in sym and "4Node" in sym,sym)
        elif dest in (IV,IV+16):
            require(kind==2 and ins.mnemonic=="movups","IV")
        else:
            require(kind==9 and ins.mnemonic=="call" and
                    sym.endswith("memcpy" if dest==COPY else GOT[dest][1]),sym)
        base = IV if dest==IV+16 else dest
        struct.pack_into("<i",placed,k,base+add-VA-k)
        links.append(dict(offset=k,site=hex(ins.address),symbol=sym,dest=hex(dest),
                          target=hex(t.relative[dest]) if dest in GOT else None))
        masked.update(range(k,k+4))
        bad = bytearray(native)
        bad[k] ^= 1
        require(compare(code,bad,rows)["relocation_qualified"] and refs(t,VA,bad)[k][1]!=dest,"redirect")
    require(placed==native and len(masked)==64,"placement")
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
                bindings=links,relocations=rows,iv_hex=iv[0].hex(),unwind=target,model_unwind=frame,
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
    src = (HERE/"fixed.rs").read_text(encoding="utf-8")
    build(args.deps,src,True)
    first = build(args.deps,src)
    record = analyze(t,first)
    require(first==build(args.deps,src),"build drift")
    require("buffer(32768," in src,"capacity literal")
    control = build(args.deps,src.replace("buffer(32768,","buffer(16384,"))[0]
    require(len(control)!=579 or not compare(control,t.body(VA),record["relocations"])["relocation_qualified"],
            "capacity control")
    print("capacity 16384",len(control),sha(control))
    print("515 byte mutations and 16 redirected fields rejected")
    for link in record["bindings"]:
        print(link["site"],link["dest"],link["target"] or ("memcpy" if link["dest"]==hex(COPY) else "direct/data"))
    lock = BASE/"RE-010-node115-l1-shared-hash-byte-matches/harness/Cargo.lock"
    doc = dict(target_sha256=SHA,source_sha256=sha(src.encode()),lock_sha256=sha(lock.read_bytes()),
               table=hex(TABLE),helpers=helpers,records=[record])
    for name,content in [("bodies.bin",first[0]),("census.json",json.dumps(doc,indent=2,default=bytes.hex).encode()+b"\n")]:
        p = HERE/name
        if args.write:
            p.write_bytes(content)
        require(p.read_bytes()==content if name=="bodies.bin" else
                stable_symbols(p.read_bytes())==stable_symbols(content),name)
    print("PASS two builds, controls, IV, bindings, census and full placement")


if __name__=="__main__":
    main()
