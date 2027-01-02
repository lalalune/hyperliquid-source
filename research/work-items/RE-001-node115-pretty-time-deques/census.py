"""#3929, static node 115 pretty JSON time deque serialization."""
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
WINDOW_PREFIX = "node115-pretty-time-deques-"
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
        env = dict(os.environ, CARGO_TARGET_DIR=str(path.resolve()), RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0")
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
    require(len({q for q, *_ in rels}) == len(rels), 'duplicate relocation offset')
    return [dict(offset=q, width=4, kind=k, addend=a) for q,k,a,_ in rels]



RESERVE, MEMCPY = 0x43bd910, 0x64df508
ADD, SUB = 0x64df520, 0x64df848
PANIC, TEXT, TIME = 0x64df730, 0x7bd562, 0x4592eb0
PAIRS = {0x3d52ea0: (0x4662170,0x38b8990,"OraclePxs",40),
         0x3d53b20: (0x4668a60,0x44d3100,"EthEventId",80)}
ROLES = {RESERVE:"do_reserve_and_handle", MEMCPY:"memcpy", TIME:"collect_str::<&&pretty_tag_probe::Time>",
         PANIC:"core::panicking::panic", ADD:"panic_const_add_overflow", SUB:"panic_const_sub_overflow",
         0x4713ba0:"serialize_key"}
DESTS = {}
for va,(parent,child,label,_) in PAIRS.items():
    ROLES[child] = f"<pretty_tag_probe::{label} as serde_core::ser::Serialize>"
    ROLES[va] = f"FnMut<((), &(pretty_tag_probe::Time, pretty_tag_probe::{label}))>>::call_mut"
    DESTS[va] = [MEMCPY,RESERVE,MEMCPY,RESERVE,TIME,RESERVE,child,RESERVE,TEXT,
                 0x6479d90,PANIC,*([RESERVE]*7),0x6479d48,ADD,0x6479d60,SUB]
    DESTS[parent] = [0x4713ba0,va,va,MEMCPY,RESERVE,RESERVE,0x7db8e6,0x6493ad0,PANIC,
                     RESERVE,RESERVE,RESERVE,0x7db8e6,0x6493b18,PANIC,RESERVE,0x6493860,ADD,0x6493890,SUB]


def incoming(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def instructions(start):
        end = t.fde[start]
        ins = {a:(n,m,o) for a,n,m,o in md.disasm_lite(t.read(start,end-start),start)}
        require(max(ins)+ins[max(ins)][0]==end,"disassembly")
        return ins

    def literal(ins,site,key):
        require(ins[site][:2]==(7,"lea") and "rip" in ins[site][2],"key load")
        addr = site+7+struct.unpack("<i",t.read(site+3,4))[0]
        require(t.read(addr,len(key))==key.encode(),"key bytes")
        return dict(load=hex(site),address=hex(addr),key=key)

    refs = {}
    for va,outer,load,site,key,loads in [
        (0x3d52ea0,0x3d2db20,0x3d2db28,0x3d2db34,"oh",[(0x38b89e4,"pxs2")]),
        (0x3d53b20,0x44d27a0,0x44d2889,0x44d2898,"dvp",
         [(0x44d3151,"b"),(0x44d317f,"t"),(0x44d31a6,"e"),(0x44d320c,"i"),(0x44d322f,"h")])]:
        parent,child,_,stride = PAIRS[va]
        ins = instructions(outer)
        require(ins[site][0]==5 and ins[site][1] in ("call","jmp") and ins[site][2]==hex(parent),"outer")
        outer_key = literal(ins,load,key)
        ins = instructions(parent)
        sites = [a for a,v in ins.items() if v==(5,"call",hex(va))]
        require(sites==[parent+348,parent+415],"two slices")
        require(any(m=="lea" and o==f"rbp, [rsi + {hex(stride)}]" for n,m,o in ins.values()),"stride")
        ins = instructions(child)
        refs[va] = dict(outer=hex(outer),site=hex(site),field=outer_key,
                        calls=[hex(x) for x in sites],element_keys=[literal(ins,*x) for x in loads])
    return refs


def data_binding(t,obj,symbol,dest):
    if dest in (TEXT,0x7db8e6):
        (_,_,sec,off,_), = [x for x in obj.syms if x[0]==symbol and x[2]]
        p = obj.sh[sec][4]+off
        value = b"internal error: entered unreachable code"
        require(obj.b[p:p+40]==t.read(dest,40)==value,"literal")
        return dict(literal=value.decode())
    path,row,col = obj.location(symbol)
    target,line,column = t.location(dest)
    require(path.endswith("serde_json-1.0.154/src/ser.rs") and
            target.endswith("z_vendor/serde_json/src/ser.rs") and (row,col)==(line,column),"Location")
    return dict(target_line_column=[line,column],probe_line_column=[row,col])


def check(path):
    t = reader.Target()
    image = unwind.Image(t.b,unwind.TARGET_NAMES)
    with (ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r[0],16): r for r in csv.reader(f,delimiter="\t") if r[0].startswith("0x")}
    callers = incoming(t)
    funcs = list(objects(path))
    dem = reader.demangle({f[0] for f in funcs} | {v for f in funcs for *_,v in f[2]})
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
                require(a==-4 and ROLES[dest] in dem[sym],"role")
                item.update(symbol=dem[sym])
                if dest in (MEMCPY,PANIC,ADD,SUB):
                    require(k==9,"GOTPCREL")
                    if dest in (PANIC,ADD,SUB):
                        panic = {PANIC:0x1680e60,ADD:0x1681da0,SUB:0x1681e40}[dest]
                        require(t.rela[dest]==(8,0,panic) and panic in t.fde,"panic")
                        item["resolved"] = hex(panic)
                    else:
                        require(t.rela[dest]==(6,7,0) and t.dyn(7)=="memcpy","memcpy")
                else:
                    require(k==4 and target[q-1]==232 and dest in t.fde,"PLT32")
                    require(bindings.setdefault(sym,dest)==dest,"inconsistent symbol")
                    if dest not in PAIRS and hex(dest) not in helpers:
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
        return dict(start=start,end=end,symbol=dem[name],source_body_sha256=sha(code),
                    target_body_sha256=sha(target),target_hex=target.hex(),relocations=masks,
                    comparison=stats,bindings=links,frame=frame(data,name,image.frame(start)))

    for start,(parent,child,element,stride) in PAIRS.items():
        row = ledger[start]
        require(row[1:4]==[hex(start+1182),"1182",""] and not row[-1] and t.fde[start]==start+1182,"ledger")
        fn, = [f for f in funcs if ROLES[start] in dem[f[0]] and "collect_seq" in dem[f[0]]]
        caller, = [f for f in funcs if "serialize_entry" in dem[f[0]] and
                   sum(v == fn[0] for *_,v in f[2])==2]
        require(len(caller[1])==962 and ledger[parent][-1]=="dependency:vendored-crates","parent scope")
        record = inspect(start,fn)
        outer = inspect(parent,caller)
        outer["source_hex"] = caller[1].hex()
        record.update(source_offset=len(bodies),refs=callers[start],element=element,stride=stride,
                      caller_comparison=outer)
        records.append(record)
        bodies += fn[1]
    x,y = records
    require(bodies[:1182]==bodies[1182:] and x["symbol"]!=y["symbol"],"same bytes, distinct instances")
    require([i for i,(a,b) in enumerate(zip(x["bindings"],y["bindings"])) if a!=b and
             (a["dest"]!=b["dest"] or a.get("symbol")!=b.get("symbol"))]==[6],"value call")
    for src,tgt in [(x,y),(y,x)]:
        require(src["element"] not in tgt["bindings"][6]["symbol"] and
                src["bindings"][6]["dest"]!=tgt["bindings"][6]["dest"],"wrong element")
        require(not compare(bytes.fromhex(src["caller_comparison"]["source_hex"]),
                            bytes.fromhex(tgt["caller_comparison"]["target_hex"]),
                            src["caller_comparison"]["relocations"])["relocation_qualified"],"swapped stride")
    return bodies, dict(work_item="RE-001",target_sha256=reader.SHA,records=records,helpers=helpers)


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",component="foundation",
            dependency="rust-core",start=va,end=end,label=f"core FnMut for pretty JSON VecDeque pair with <{r['element']}> ({hex(va)})",
            source_kind="Rust 1.95.0 ThinLTO, serde 1.0.229 and serde_json 1.0.154",
            boundary_basis="Complete .text FDE with caller, both tuple element calls and reviewed unwind",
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
