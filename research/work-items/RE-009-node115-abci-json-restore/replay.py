"""Static ABCI JSON restore comparison for Linux #115."""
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
VA, VIS, FREE = 0x1d74270, 0x1f3d760, 0x64df4a0
DEST = [VIS,FREE,0x1d75420,0x1d990c0,FREE,FREE,0x1daea40,0x64df4c0,FREE,0x63f0a50]
TOKENS = {VIS:"11AbciStateDe",FREE:"_rjem_sdallocx",0x1d75420:"10peek_error",
          0x1d990c0:"8Exchange",0x1daea40:"11AbciStateDe",
          0x64df4c0:"16panic_in_cleanup",0x63f0a50:"_Unwind_Resume"}
HELPERS = {0x1d936c0:"6Result",0x1daea40:"11AbciStateDe",0x1daeb80:"9ErrorCode",
           0x1dbe700:"16has_next_element",0x1db9350:"12has_next_key",0x1d75560:"IgnoredAny",
           0x1d76fd0:"17peek_invalid_type",0x1d77b70:"7end_map",0x1d77cf0:"7end_seq"}
FLAGS = ("--edition=2021 --crate-name=readprobe --crate-type=bin --emit=obj -O "
         "-Ccodegen-units=16 -Clto=thin -Csave-temps -Coverflow-checks=yes "
         "-Csymbol-mangling-version=v0 -Cllvm-args=-threads=2").split()


def build(src,test=False):
    cmd = ["rustc","+1.95.0","restore.rs"]
    for d,names in zip(map(Path,sys.argv[1:3]),(("serde","serde_json"),("tikv_jemallocator",))):
        cmd += ["-L",f"dependency={d}"]
        for name in names:
            lib, = d.glob(f"lib{name}-*.rlib")
            cmd += ["--extern",f"{name}={lib}"]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        d = Path(tmp)
        (d/"restore.rs").write_text(src, encoding="utf-8")
        if test:
            for level in ("0","3"):
                subprocess.run(cmd+["--edition=2021","--test","-Copt-level="+level],cwd=d,check=True)
                subprocess.run(["./restore","--test-threads=1"],cwd=d,check=True,stdout=subprocess.PIPE)
                print("map, sequence and trailing ASCII tests PASS opt",level)
            return
        subprocess.run(cmd+FLAGS,cwd=d,check=True)
        out = {}
        for f in d.glob("readprobe.readprobe.*.rcgu.o"):
            obj = uw.Object(f.read_bytes())
            for names,s,k,n in obj.functions():
                for name in names:
                    if not any(t in name for t in [*HELPERS.values(),"10peek_error"]):
                        continue
                    code = obj.body(s,k,n)[0]
                    fields = [(i-k,kind,obj.symbol(sym),add)
                              for i,(kind,sym,add) in sorted(obj.relocations(s).items()) if k<=i<k+n]
                    frame = obj.frame(s,k) if "11AbciStateDe" in name and n>300 else None
                    out[name] = (code, fields, frame)
        return out


def relocs(fields):
    return [dict(offset=k,width=4,kind=kind,addend=a) for k,kind,s,a in fields]


def visitor(t, code, fields, frame):
    # Pair the moved map allocation failure with its target block. No rewriting.
    require(len(code)==2112 and len(t.body(VIS))==2115,"visitor sizes")
    ins = list(t.disassemble(VIS,code))
    target = list(t.disassemble(VIS,t.body(VIS)))
    def key(i):
        k = i.address-VIS
        return (0 if k<0x63e else 2 if k<0x6ab else 1 if k<0x6bd else 3,k)
    pairs = list(zip(sorted(ins,key=key),target,strict=True))
    mapping = {a.address:b.address for a,b in pairs}
    edges = refs(t,VIS,t.body(VIS))
    symbols = {VIS+k:(kind,sym,add) for k,kind,sym,add in fields}
    links, jumps, widths = [], 0, []
    for a,b in pairs:
        require(a.mnemonic==b.mnemonic,hex(a.address))
        if a.mnemonic.startswith("j"):
            require(mapping[a.operands[0].imm]==b.operands[0].imm,hex(a.address))
            jumps += 1
            if a.size!=b.size:
                widths.append((hex(a.address-VIS),a.size,b.size))
        else:
            raw = bytearray(a.bytes)
            for i in range(a.address,a.address+a.size):
                if i not in symbols:
                    continue
                kind,sym,add = symbols[i]
                off = b.address+i-a.address-VIS
                op,dest = edges[off]
                require(op.address==b.address and add==-4 and kind in (2,4,9) and
                        raw[i-a.address:i-a.address+4]==bytes(4),"operand")
                struct.pack_into("<i",raw,i-a.address,dest+add-(VIS+off))
                links.append(dict(source=hex(i-VIS),target=hex(off),kind=kind,symbol=sym,dest=hex(dest)))
            require(raw==b.bytes,hex(a.address))
        if a.mnemonic not in ("jmp","ret","ud2") and a.address+a.size in mapping:
            require(mapping[a.address+a.size]==b.address+b.size,"fallthrough")
    require(len(edges)==len(fields)==len(links)==75 and widths==[("0x6bb",2,5)],widths)
    require(t.read(0x458fc8,8)==b"exchange","key")
    for v,token in {**HELPERS,0x1f2bd40:"8Exchange",0x1d990c0:"8Exchange"}.items():
        if v==0x1daea40:  # outer cleanup only
            continue
        uses = [x for x in links if x["dest"]==hex(v)]
        require(uses and all(token in x["symbol"] for x in uses),hex(v))
    unwind = uw.Image(t.data).frame(VIS)
    for k in ("cfa","cie","types","filters"):
        require(frame[k]==unwind[k],k)
    def offset(pc):
        return mapping[VIS+pc]-VIS
    sites = sorted((offset(pc),length,offset(pad),action)
                   for pc,length,pad,action in frame["sites"])
    require(sites==list(unwind["sites"]) and len(sites)==34,"LSDA sites")
    for pc,length,_,_ in frame["sites"]:
        for i in ins:
            pos = i.address-VIS
            if pc<=pos<pc+length:
                require(offset(pos)==offset(pc)+pos-pc,"noncontiguous LSDA range")
    print("visitor CFI and",len(sites),"mapped LSDA sites PASS")
    print("visitor",len(ins),"instructions",jumps,"jumps",len(links),"fields",widths)
    return dict(start=VIS,instructions=len(ins),branches=jumps,links=links,changed_widths=widths,
                target_unwind=unwind,source_length=len(code),target_length=len(t.body(VIS)),model_unwind=frame,
                source_sha256=sha(code),target_sha256=sha(t.body(VIS)))


def analyze(t,code,fields,frame):
    native = t.body(VA)
    rows = relocs(fields)
    cmp = compare(code,native,rows)
    require(len(native)==368 and cmp["relocation_qualified"],cmp)
    edges = refs(t,VA,native)
    require(set(edges)=={k for k,_,_,_ in fields},"edge coverage")
    require(refs(t,0x26a3610,t.body(0x26a3610))[0x26a382f-0x26a3610][1]==VA,"caller")
    require(t.relative[FREE]==0x635de30 and t.relative[0x64df4c0]==0x1680cab,"slots")
    require(imports(t)[0x63f0a50]=="_Unwind_Resume","PLT")
    placed = bytearray(code)
    links,mask = [],set()
    for (k,kind,sym,add),dest in zip(fields,DEST,strict=True):
        ins,va = edges[k]
        require(va==dest and TOKENS[dest] in sym and add==-4 and ins.mnemonic=="call",sym)
        require(kind==(9 if dest in (FREE,0x64df4c0) else 4) and code[k:k+4]==bytes(4),"field")
        struct.pack_into("<i",placed,k,dest+add-VA-k)
        links.append(dict(site=hex(ins.address),symbol=sym,dest=hex(dest)))
        mask.update(range(k,k+4))
        bad = bytearray(native)
        bad[k] ^= 1
        require(compare(code,bad,rows)["relocation_qualified"] and refs(t,VA,bad)[k][1]!=dest,"redirect")
    require(placed==native and len(mask)==40,"placement")
    for i in set(range(len(code)))-mask:
        bad = bytearray(native)
        bad[i] ^= 1
        require(not compare(code,bad,rows)["relocation_qualified"],"unmasked corruption")
    target = uw.Image(t.data).frame(VA)
    gaps = uw.differences(frame,target)
    n = uw.program_end(frame["cfa"])
    require(n==uw.program_end(target["cfa"]) and frame["cfa"][:n]==target["cfa"][:n] and
            not any(frame["cfa"][n:]) and not any(target["cfa"][n:]),"CFI")
    require(set(gaps)<={"cfa","personality"} and frame["lsda"]==target["lsda"],gaps)
    peers = [v for v,f in t.fdes.items() if f["end"]-v==len(code)]
    hits = [v for v in peers if compare(code,t.body(v),rows)["relocation_qualified"]]
    require(hits==[VA,0x3ef18b0],hits)
    twin = 0x3ef18b0
    require(refs(t,twin,t.body(twin))[fields[0][0]][1]==0x404c260,"other parser")
    print(hex(VA),len(code),"raw",cmp["raw_equal_bytes"],"outside",cmp["non_relocation_bytes"],
          "fields",len(fields),"placed",len(placed),"peers",len(peers),"hits",len(hits),"unwind",gaps)
    return dict(start=VA,end=VA+len(code),fde=hex(t.fdes[VA]["fde"]),source_offset=0,
                source_body_sha256=sha(code),target_body_sha256=sha(native),comparison=cmp,
                bindings=links,relocations=rows,unwind=target,model_unwind=frame,
                peers=len(peers),matches=list(map(hex,hits)))


def main():
    t = Target()
    require(sha(t.data)==SHA,"target")
    print("node #115",SHA,*FLAGS)
    src = (HERE/"restore.rs").read_text(encoding="utf-8")
    first = build(src)
    def one(model,token):
        value, = [v for name,v in model.items() if token in name and "11AbciStateDe" in name]
        return value
    outer = one(first,"10from_trait")
    inner = one(first,"18deserialize_struct")
    record = analyze(t,*outer)
    graph = visitor(t,*inner)
    # Redirect the map allocation failure to the sequence failure block.
    bad = bytearray(inner[0])
    require(bad[0x2b4:0x2b6]==bytes.fromhex("0f84"),"allocation branch")
    struct.pack_into("<i",bad,0x2b6,0x629-0x2ba)
    try:
        visitor(t,bytes(bad),*inner[1:])
    except ValueError as e:
        require(str(e)==hex(VIS+0x2b4),"unexpected mutation failure")
    else:
        raise ValueError("changed allocation edge passed")
    helpers = []
    for v,token in HELPERS.items():
        native = t.body(v)
        (name,(code,fields,_)), = [(name,val) for name,val in first.items() if token in name
                                   and len(val[0])==len(native) and
                                   compare(val[0],native,relocs(val[1]))["relocation_qualified"]]
        rows = relocs(fields)
        c = compare(code,native,rows)
        print("existing",hex(v),len(code),c["raw_equal_bytes"],c["non_relocation_bytes"])
        helpers.append(dict(start=hex(v),symbol=name,source_sha256=sha(code),
                            target_sha256=sha(native),comparison=c,relocations=rows))
    build(src,True)
    require(first==build(src),"build drift")
    alt = one(build(src.replace("tail: [u64; 15]","tail: [u64; 16]")),"10from_trait")[0]
    require(len(alt)!=368 or not compare(alt,t.body(VA),record["relocations"])["relocation_qualified"],"size")
    print("larger size rejected",len(alt),sha(alt))
    print("328 byte mutations and 10 redirects rejected")
    def lock(p):
        return sha((BASE/p/"harness/Cargo.lock").read_bytes())
    doc = dict(target_sha256=SHA,source_sha256=sha(src.encode()),
               json_lock=lock("RE-001-node115-state-json-readers"),
               jem_lock=lock("RE-010-node115-l1-shared-hash-byte-matches"),
               records=[record,graph],helpers=helpers)
    for name,content in [("bodies.bin",outer[0]+inner[0]),
                         ("census.json",json.dumps(doc,indent=2,default=bytes.hex).encode()+b"\n")]:
        p = HERE/name
        if "--write" in sys.argv:
            p.write_bytes(content)
        require(p.read_bytes()==content if name.endswith(".bin") else
                stable_symbols(p.read_bytes())==stable_symbols(content),name)
    print("PASS two builds, controls, outer placement and visitor edges")


if __name__=="__main__":
    main()
