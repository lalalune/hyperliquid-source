"""#3929, static node 115 Counter pretty JSON serialization."""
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
WINDOW_PREFIX = "node115-pretty-counter-"
spec = importlib.util.spec_from_file_location(
    "reader", ITEMS / "RE-002-node115-json-l1map-pair-seq/compare.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
sha, require = reader.digest, reader.require
from byte_progress import compare
import unwind_compare_115 as unwind



def build(path, test=False, generic=False):
    import os
    import shutil
    import tempfile
    require(not path.exists(), "use a fresh target directory")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        tmp = Path(tmp)
        shutil.copyfile(HERE/"Cargo.toml.in", tmp/"Cargo.toml")
        shutil.copyfile(HERE/"Cargo.lock", tmp/"Cargo.lock")
        shutil.copytree(HERE/"src", tmp/"src")
        shutil.copytree(ROOT/"src/node-runtime/vendor/serde_json-1.0.154", tmp/"json")
        if generic:
            main = tmp/"src/main.rs"
            code = main.read_text(encoding="utf-8").replace("use serde_json::ser::number;","")
            for key in ("i","a"):
                old = f'number(&mut fields, "{key}", *{key})'
                require(code.count(old)==1,"generic control")
                code = code.replace(old,f'fields.serialize_field("{key}", {key})')
            main.write_text(code, encoding="utf-8")
        src = tmp/"json/src/ser.rs"
        require(sha(src.read_bytes())=="f2b8cc0b97e30c49dbc58698fa22c14a7d56ea616cdb57b067835a59af49a75f","serde_json")
        lines = src.read_text(encoding="utf-8").splitlines(True)
        for line in [189,382,619,751,1654]:
            attr = "always" if line in (189,1654) else "never"
            require("#[inline]" in lines[line-1], "attribute")
            lines[line-1] = lines[line-1].replace("inline", f"inline({attr})")
        require(lines[2068].startswith("fn format_escaped_str<"), "escaping")
        lines.insert(2068, "#[inline(always)]\n")
        src.write_text("".join(lines)+(HERE/"add.rs").read_text(encoding="utf-8"), encoding="utf-8")
        env = dict(os.environ, CARGO_TARGET_DIR=str(path.resolve()), RUSTFLAGS="-Csave-temps")
        cmd = ["cargo","+1.95.0"]
        opts = ["--offline","--locked","-j2","--manifest-path",str(tmp/"Cargo.toml")]
        if test:
            subprocess.run(cmd+["test"]+opts,env=env,check=True)
        subprocess.run(cmd+["rustc"]+opts+["--release","--","-Ccodegen-units=1"],env=env,check=True)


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



START = 0x46b7e70
RESERVE = 0x43bd910
MEMCPY, PANIC = 0x64df508, 0x64df730
ROLES = {0x4593400:"24serialize_struct_variant",0x46708b0:"27format_escaped_str_contents",
         0x4713ba0:"13serialize_key",0x46ef580:"u64$GT$5write",0x4734790:"SerializeStructVariant$GT$3end",
         RESERVE:"do_reserve_and_handle",MEMCPY:"memcpy",PANIC:"panicking5panic"}
DESTS = {START:[
    0x7d9f97,0x4593400,0x7d9f8b,0x46708b0,0x7da0d4,0x4713ba0,0x46ef580,MEMCPY,
    0x7d9f99,0x4713ba0,0x46ef580,MEMCPY,0x4734790,RESERVE,RESERVE,
    0x7db8e6,0x6493ad0,PANIC,0x7db8e6,0x6494348,PANIC,*([RESERVE]*4)]}
KEYS = {0x7d9f97:"c",0x7d9f8b:"b",0x7da0d4:"i",0x7d9f99:"a",
        0x7db8e6:"internal error: entered unreachable code"}


def incoming(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    refs = []
    require(t.read(0x7da341,3)==b"fff","outer tag")
    for start,end,load,call in [(0x45972b0,0x4597616,0x45973ad,0x4597405),
                                (0x47299f0,0x4729d62,0x4729af5,0x4729b47)]:
        require(t.fde[start]==end,"writer FDE")
        ins = {a:(n,m,o) for a,n,m,o in md.disasm_lite(t.read(start,end-start),start)}
        require(ins[call]==(5,"call",hex(START)),"payload call")
        require(ins[load][:2]==(7,"lea") and load+7+struct.unpack("<i",t.read(load+3,4))[0]==0x7da341,"tag load")
        refs.append(dict(start=hex(start),load=hex(load),call=hex(call),bytes=t.read(call,5).hex()))
    require(t.fde[0x46b9320]==0x46bae39,"dispatcher")
    jumps = {a:o for a,n,m,o in md.disasm_lite(t.read(0x46b9320,0x1b19),0x46b9320) if m=="jmp"}
    require(jumps[0x46badde]=="0x45972b0","dispatch")
    return {START:refs}


def data_binding(t,obj,symbol,dest):
    if dest in (0x6493ad0,0x6494348):
        typ,idx,va = t.rela[dest]
        n,line,col = struct.unpack("<QII",t.read(dest+8,16))
        require((typ,idx,n,col)==(8,0,59,42) and t.read(va,n).endswith(b"z_vendor/serde_json/src/ser.rs"),"location")
        require(line=={0x6493ad0:664,0x6494348:747}[dest],"panic line")
        path,row,column = obj.location(symbol)
        require(path.endswith("json/src/ser.rs"),"source location")
        return dict(target_line_column=[line,col],probe_line_column=[row,column])
    (_,_,sec,pos,size), = [s for s in obj.syms if s[0]==symbol and s[2]]
    label = KEYS[dest].encode()
    off = obj.sh[sec][4]+pos
    require((size or obj.sh[sec][5])==len(label),"literal size")
    require(obj.b[off:off+len(label)]==t.read(dest,len(label))==label,"literal")
    return dict(literal=label.decode())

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
                if dest in (MEMCPY,PANIC):
                    require(k==9,"GOTPCREL")
                    if dest==PANIC:
                        require(t.rela[dest]==(8,0,0x1680e60) and 0x1680e60 in t.fde,"panic")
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

    fn, = [f for f in funcs if "7Counter4emit17h" in f[0]]
    row = ledger[START]
    require(row[1:4]==["0x46b818d","797",""] and not row[-1] and t.fde[START]==0x46b818d,"ledger")
    record = inspect(START,fn)
    record.update(source_offset=0,callers=callers[START])
    records.append(record)
    bodies = fn[1]
    return bodies, dict(work_item="RE-001",target_sha256=reader.SHA,records=records,helpers=helpers)


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",component="action-wire",
            start=va,end=end,label="VoteGlobalAction fff payload Counter pretty JSON serialization",
            source_kind="Rust 1.95.0 ThinLTO, serde 1.0.229 and serde_json 1.0.154",
            boundary_basis="Complete .text FDE with two fff callers, b and c paths and reviewed unwind",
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
        build(root/"generic", generic=True)
    control, = [f for f in objects(root/"generic") if "7Counter4emit17h" in f[0]]
    require(len(control[1])==364 and sum("serialize_field" in s for *_,s in control[2])==2,
            "generic field control")
    print("generic field method",len(control[1]),sha(control[1]))
    code, doc = check(root/"a")
    require((code, doc) == check(root/"b"), "repeat comparison")
    for name, data in [("bodies.bin",code),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(sha(data), name)
    for r in doc["records"]: print(hex(r["start"]), r["comparison"]["raw_equal_bytes"],r["comparison"]["equal_non_relocation_bytes"])
