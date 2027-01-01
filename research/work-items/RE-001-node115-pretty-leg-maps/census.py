"""#3929, static node 115 LegMap pretty JSON serialization."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/" + HERE.name
ITEMS = ROOT / "research/work-items"
WINDOW_PREFIX = "node115-pretty-leg-maps-"
spec = importlib.util.spec_from_file_location(
    "reader", ITEMS / "RE-002-node115-json-l1map-pair-seq/compare.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
sha, require = reader.digest, reader.require
from byte_progress import compare
import unwind_compare_115 as unwind



def build(path, test=False):
    import os
    import shutil
    import tempfile
    require(not path.exists(), "use a fresh target directory")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        tmp = Path(tmp)
        shutil.copyfile(HERE/"Cargo.toml.in", tmp/"Cargo.toml")
        shutil.copyfile(HERE/"Cargo.lock", tmp/"Cargo.lock")
        shutil.copytree(HERE/"src", tmp/"src")
        env = dict(os.environ, CARGO_TARGET_DIR=str(path.resolve()), RUSTFLAGS="-Csave-temps")
        cmd = ["cargo","+1.95.0"]
        opts = ["--offline","--locked","-j2","--manifest-path",str(tmp/"Cargo.toml")]
        if test:
            subprocess.run(cmd+["test"]+opts,env=env,check=True)
        subprocess.run(cmd+["build"]+opts+["--release"],env=env,check=True)


def objects(path):
    for obj in sorted((path / "release/deps").glob("pretty_tag_probe-*.pretty_tag_probe.*.rcgu.o")):
        data = obj.read_bytes()
        for sym, code, rels in reader.Object(data).functions():
            yield sym, code, rels, data


def frame(data, name, target):
    obj = unwind.Object(data)
    f, = [obj.frame(sc, off) for names,sc,off,_ in obj.functions() if name in names]
    require(unwind.cause(f, target) == "equal" and target["lsda"] is None, "unwind")
    require(unwind.cause(dict(f, range=f["range"]-1), target) == "range", "range control")
    return dict(cfa=f["cfa"].hex(), cie=f["cie"].hex())


def fields(rels):
    return [dict(offset=q, width=4, kind=k, addend=a) for q,k,a,_ in rels]



RESERVE, MEMCPY = 0x43bd910, 0x64df508
ADD, SUB = 0x64df520, 0x64df848
LEGS = {0x46dff30: (0x369f3d0, "ReserveLegState", 32),
        0x46e0280: (0x3692b40, "UserTokenLegState", 16)}
ROLES = {child:name+"$GT$9serialize" for child,name,_ in LEGS.values()}
ROLES.update({RESERVE:"do_reserve_and_handle",MEMCPY:"memcpy",
              ADD:"panic_const_add_overflow",SUB:"panic_const_sub_overflow"})
DESTS = {va:[MEMCPY,RESERVE,child,RESERVE,MEMCPY,child,MEMCPY,*([RESERVE]*6),
             0x6493860,ADD,0x6493890,SUB] for va,(child,_,_) in LEGS.items()}


def incoming(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def instructions(start,end):
        require(t.fde[start]==end,"caller or element FDE")
        return {a:(n,m,o) for a,n,m,o in md.disasm_lite(t.read(start,end-start),start)}

    refs = {}
    for va,start,end,site in [(0x46dff30,0x369dc80,0x369e0c6,0x369df35),
                              (0x46e0280,0x461e710,0x461ee9e,0x461eb0d)]:
        ins = instructions(start,end)
        require(ins[site]==(5,"call",hex(va)),"caller")
        refs[va] = [dict(start=hex(start),call=hex(site),bytes=t.read(site,5).hex())]

    for va,start,end,keys in [
        (0x46dff30,0x369f3d0,0x369f6ad,[
            (0x369f42a,0x369f43c,0x4656c90,"t"),(0x369f47f,0x369f48e,0x46505b0,"m"),
            (0x369f4b2,0x369f4c1,0x46505b0,"u"),(0x369f4df,0x369f4f1,0x46418d0,"i")]),
        (0x46e0280,0x3692b40,0x3692e10,[
            (0x3692bae,0x3692bc0,0x46505b0,"b"),(0x3692ceb,0x3692cfd,0x4656c90,"s")])]:
        ins = instructions(start,end)
        rows = []
        for load,call,writer,key in keys:
            require(ins[load][:2]==(7,"lea") and ins[call]==(5,"call",hex(writer)),"key writer")
            addr = load+7+struct.unpack("<i",t.read(load+3,4))[0]
            require(t.read(addr,1)==key.encode() and writer in t.fde,"key")
            rows.append(dict(load=hex(load),addr=hex(addr),key=key,call=hex(call),writer=hex(writer)))
        refs[va][0]["element_keys"] = rows
    return refs


def data_binding(t,obj,symbol,dest):
    typ,idx,va = t.rela[dest]
    n,line,col = struct.unpack("<QII",t.read(dest+8,16))
    require((typ,idx,n,col)==(8,0,59,9) and t.read(va,n).endswith(b"z_vendor/serde_json/src/ser.rs"),"location")
    require(line=={0x6493860:1979,0x6493890:1989}[dest],"panic line")
    path,row,column = obj.location(symbol)
    require(path.endswith("serde_json-1.0.154/src/ser.rs") and (row,column)==(line,col),"source location")
    return dict(target_line_column=[line,col],probe_line_column=[row,column])


def check(path):
    t = reader.Target()
    image = unwind.Image(t.b,unwind.TARGET_NAMES)
    with (ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r[0],16): r for r in csv.reader(f,delimiter="\t") if r[0].startswith("0x")}
    callers = incoming(t)
    funcs = list(objects(path))
    bodies, records, helpers = b"", [], {}
    bindings = {}

    def inspect(start, fn):
        name, code, ops, data = fn
        end = t.fde[start]
        require(end-start==len(code),"extent")
        target = t.read(start,len(code))
        masks = fields(ops)
        stats = compare(code,target,masks)
        require(stats["relocation_qualified"],"body")
        obj = reader.Object(data)
        links = []
        for (q,k,a,sym),dest in zip(ops,DESTS[start],strict=True):
            def resolve(b):
                return start+q+4+struct.unpack_from("<i",b,q)[0]
            require(resolve(target)==dest,"destination")
            bad = bytearray(target)
            bad[q] ^= 1
            require(compare(code,bad,masks)["relocation_qualified"] and resolve(bad)!=dest,"field control")
            item = dict(dest=hex(dest),operand=target[q:q+4].hex())
            require(code[q:q+4]==bytes(4) and a==-4,"object field")
            if k==2:
                item.update(data_binding(t,obj,sym,dest))
            else:
                require(a==-4 and ROLES[dest] in sym,"role")
                item.update(symbol=sym.split("17h")[0])
                if dest in (MEMCPY,ADD,SUB):
                    require(k==9,"GOTPCREL")
                    if dest in (ADD,SUB):
                        panic = {ADD:0x1681da0,SUB:0x1681e40}[dest]
                        require(t.rela[dest]==(8,0,panic) and panic in t.fde,"panic")
                        item["resolved"] = hex(panic)
                    else:
                        require(t.rela[dest]==(6,7,0) and t.dyn(7)=="memcpy","memcpy")
                else:
                    require(k==4 and target[q-1]==232 and dest in t.fde,"PLT32")
                    require(bindings.setdefault(sym,dest)==dest,"inconsistent symbol")
                    if hex(dest) not in helpers:
                        child, = [f for f in funcs if f[0]==sym]
                        buf = child[1]
                        raw = t.read(dest,t.fde[dest]-dest)
                        detail = dict(source_hex=buf.hex(),target_sha256=sha(raw),
                                      target_length=len(raw),source_length=len(buf),
                                      relocations=fields(child[2]))
                        if len(buf)==len(raw):
                            detail["comparison"] = compare(buf,raw,detail["relocations"])
                        helpers[hex(dest)] = detail
            links.append(item)
        masked = {q+i for q,_,_,_ in ops for i in range(4)}
        for q in range(len(code)):
            if q in masked:
                continue
            bad = bytearray(target)
            bad[q] ^= 1
            require(not compare(code,bad,masks)["relocation_qualified"],"stable byte control")
        return dict(start=start,end=end,symbol=name.split("17h")[0],source_body_sha256=sha(code),
                    target_body_sha256=sha(target),target_hex=target.hex(),relocations=masks,
                    comparison=stats,bindings=links,frame=frame(data,name,image.frame(start)))

    for start,(child,element,stride) in LEGS.items():
        row = ledger[start]
        require(row[1:4]==[hex(start+839),"839",""] and not row[-1] and t.fde[start]==start+839,"ledger")
        fn, = [f for f in funcs if "LegMap" in f[0] and sum(ROLES[child] in op[-1] for op in f[2])==2]
        record = inspect(start,fn)
        record.update(source_offset=len(bodies),callers=callers[start],element=element,stride=stride)
        records.append(record)
        bodies += fn[1]
    x,y = records
    diff = [i for i,(a,b) in enumerate(zip(bodies[:839],bodies[839:])) if a!=b]
    require(len(diff)==1 and bodies[diff[0]]==32 and bodies[839+diff[0]]==16,"stride")
    for src,tgt in [(x,y),(y,x)]:
        off = src["source_offset"]
        require(not compare(bodies[off:off+839],bytes.fromhex(tgt["target_hex"]),
                            src["relocations"])["relocation_qualified"],"swapped layouts")
    return bodies, dict(work_item="RE-001",target_sha256=reader.SHA,records=records,helpers=helpers)


def build_delta(records,bodies_sha,census_sha):
    if not bodies_sha or not census_sha: raise ValueError("empty evidence sha")
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",component="foundation",
            start=va,end=end,label=f"LegMap<{r['element']}> pretty JSON serialization ({hex(va)})",
            source_kind="Rust 1.95.0 ThinLTO, serde 1.0.229 and serde_json 1.0.154",
            boundary_basis="Complete .text FDE with caller, both leg calls and reviewed unwind",
            target_body_sha256=r["target_body_sha256"],evidence=ev,
            source=dict(path=src,encoding="binary",offset=r["source_offset"],length=end-va,
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=ev,pointer=["records",i,"relocations"])))
    return dict(windows=windows,evidence_sha256={ev:census_sha,src:bodies_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build_root", type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    root = args.build_root
    if args.build:
        for label in ("a","b"):
            build(root/label, label=="a")
    code, doc = check(root/"a")
    require((code, doc) == check(root/"b"), "repeat comparison")
    for name, data in [("bodies.bin",code),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(sha(data), name)
    for r in doc["records"]: print(hex(r["start"]), r["comparison"]["raw_equal_bytes"],r["comparison"]["equal_non_relocation_bytes"])
