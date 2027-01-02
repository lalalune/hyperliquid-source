"""#3929, static node 115 pretty JSON struct variant fields."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import struct
import shutil
import subprocess
import sys

import capstone

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/" + HERE.name
ITEMS = ROOT / "research/work-items"
WINDOW_PREFIX = "node115-pretty-oracle-fields-"
spec = importlib.util.spec_from_file_location(
    "reader", ITEMS / "RE-002-node115-json-l1map-pair-seq/compare.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
sha, require = reader.digest, reader.require
from byte_progress import compare
import unwind_compare_115 as unwind



def build(path, test=False):
    import os
    import tempfile
    require(not path.exists(), "use a fresh target directory")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        tmp = Path(tmp)
        shutil.copyfile(HERE/"Cargo.toml.in", tmp/"Cargo.toml")
        shutil.copyfile(HERE/"Cargo.lock", tmp/"Cargo.lock")
        shutil.copytree(HERE/"src", tmp/"src")
        specialize(ROOT,tmp)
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



def specialize(root, tmp):
    # Preserve the panic line numbers and edit only compiler attributes in work/.
    sources = [
        ("serde_core-1.0.229", "src/ser/mod.rs", {1296: "never", 1855: "always"}),
        ("serde_json-1.0.154", "src/ser.rs", {
            135: "always", 142: "always", 620: "never", 646: "always",
            738: "always", 1644: "always", 1655: "always", 2079: "never",
        }),
    ]
    for name, rel, attrs in sources:
        dest = tmp / name
        shutil.copytree(root / "src/node-runtime/vendor" / name, dest)
        path = dest / rel
        lines = path.read_text().splitlines(True)
        for number, attr in attrs.items():
            i = number - 1
            require("fn " in lines[i], "vendor version")
            hint = f"#[inline({attr})]"
            if "#[inline]" in lines[i-1]:
                lines[i-1] = lines[i-1].replace("#[inline]", hint)
            else:
                lines[i] = hint + " " + lines[i]
        path.write_text("".join(lines))


RESERVE, PANIC, KEY = 0x43bd910, 0x64df730, 0x4713ba0
RATES, ORACLE, INDEX = 0x44942a0, 0x45ef2b0, 0x4618510
ROLES = {RESERVE:"do_reserve_and_handle", PANIC:"core::panicking::panic", KEY:"serialize_key",
         RATES:"pretty_tag_probe::Rates", ORACLE:"collect_seq", INDEX:"collect_seq"}
ROWS = {
    0x4732950: ("rates",0x7d9f8a,RATES,0x46b6e89),
    0x4733130: ("oracle",0x7da15c,ORACLE,0x46bad65),
    0x4733480: ("indexed",0x7d9f8c,INDEX,0x46bad7b),
}
KEYS = {0x7d9f8a:b"y",0x7da15c:b"o",0x7d9f8c:b"s",0x7db8e6:b"internal error: entered unreachable code"}
DESTS = {va:[key,KEY,callee,0x7db8e6,0x6494348,PANIC,0x7db8e6,0x6493ad0,PANIC]
         + [RESERVE]*(2 if callee==RATES else 1) for va,(_,key,callee,_) in ROWS.items()}


def incoming(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def decode(start):
        end = t.fde[start]
        ins = {a:(n,m,o) for a,n,m,o in md.disasm_lite(t.read(start,end-start),start)}
        require(sum(i[0] for i in ins.values())==end-start,"decode")
        return ins

    def key(ins,load,label):
        require(ins[load][:2]==(7,"lea") and "rip" in ins[load][2],"literal load")
        addr = load+7+struct.unpack("<i",t.read(load+3,4))[0]
        require(t.read(addr,len(label))==label.encode(),"literal")
        return dict(load=hex(load),address=hex(addr),key=label)

    def call(ins,site,callee):
        require(ins[site]==(5,"call",hex(callee)),"call")
        return dict(site=hex(site),callee=hex(callee),bytes=t.read(site,5).hex())

    refs = {}
    for va,(name,_,callee,site) in ROWS.items():
        if name=="rates":
            outer,end,load,label = 0x46b68e0,0x46b735b,0x46b6d72,"r"
        else:
            outer,end,load,label = 0x46b9320,0x46bae39,0x46bad05,"TT"
        ins = decode(outer)
        require(t.fde[outer]==end and ins[load+10][2]=="ecx, "+str(len(label)),"caller")
        ref = dict(outer=hex(outer),tag=key(ins,load,label),begin=call(ins,load+21,0x4593400),
                   field=call(ins,site,va),context_hex=t.read(site-16,21).hex())
        nested = decode(callee)
        if name=="rates":
            ref["fields"] = [key(nested,addr,label) for addr,label in [
                (0x44942f0,"min_rate"),(0x449431d,"max_rate"),(0x4494343,"kink_rate"),
                (0x4494369,"kink_utilization")]]
            ref["entries"] = [call(nested,a,0x4647370) for a in (0x4494304,0x449432e,0x4494354,0x449437d)]
        else:
            tree,writer,value,stride = ((0x37cc510,0x46708b0,0x3fd,72) if name=="oracle"
                                        else (0x37c96c0,0x4207950,0x3cd,56))
            ref.update(tree=call(nested,callee+0x155,tree),
                       key_writer=call(nested,callee+(0x335 if stride==72 else 0x30d),writer),
                       value_writer=call(nested,callee+value,0x46b4230),stride=stride)
            check = decode(va)
            if stride==72:
                require(check[va+0xc9][2]=="rcx, [rcx + rcx*8]" and check[va+0xcd][2]=="rdi, [rdx + rcx*8]","72")
            else:
                require(check[va+0xc9][2]=="rdi, rcx, 0x38","56")
            change = decode(0x46b4230)
            ref["change_keys"] = [key(change,a,k) for a,k in [
                (0x46b4284,"m"),(0x46b4325,"n"),(0x46b4346,"r"),(0x46b4419,"k"),(0x46b443a,"c")]]
        refs[va] = ref
    return refs


def data_binding(t,obj,symbol,dest):
    if dest in KEYS:
        (_,_,sec,off,_), = [x for x in obj.syms if x[0]==symbol and x[2]]
        p = obj.sh[sec][4]+off
        value = KEYS[dest]
        require(obj.b[p:p+len(value)]==t.read(dest,len(value))==value,"literal")
        return dict(literal=value.decode())
    path,row,col = obj.location(symbol)
    target,line,column = t.location(dest)
    require(path.endswith("serde_json-1.0.154/src/ser.rs") and target.endswith("z_vendor/serde_json/src/ser.rs")
            and (row,col)==(line,column),"Location")
    return dict(line=line,column=column)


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
                if dest==PANIC:
                    require(k==9 and t.rela[dest]==(8,0,0x1680e60) and 0x1680e60 in t.fde,"panic")
                    item["resolved"] = "0x1680e60"
                else:
                    require(k==4 and target[q-1]==232 and dest in t.fde,"PLT32")
                    role = dest
                    require(bindings.setdefault(sym,role)==role,"inconsistent symbol")
                    if dest not in DESTS and hex(dest) not in helpers:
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

    for va,(name,key,helper,site) in ROWS.items():
        row = ledger[va]
        end = t.fde[va]
        require(row[1:4]==[hex(end),str(end-va),""] and not row[-1],"ledger")
        fn, = [f for f in funcs if dem[f[0]].startswith("pretty_tag_probe::"+name+"::")]
        record = inspect(va,fn)
        record.update(source_offset=len(bodies),refs=callers[va],probe=name)
        bodies += fn[1]
        records.append(record)
    try:
        inspect(0x4733480,next(f for f in funcs if dem[f[0]].startswith("pretty_tag_probe::oracle::")))
    except ValueError as e:
        require(str(e)=="extent","wrong rejection")
    else:
        raise ValueError("swapped maps accepted")
    return bodies, dict(work_item="RE-001",target_sha256=reader.SHA,records=records,helpers=helpers)


def build_delta(records,bodies_sha,census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    seen = set()
    for i,r in enumerate(records):
        va,end = r["start"],r["end"]
        require(va not in seen, "duplicate window")
        seen.add(va)
        windows.append(dict(id=WINDOW_PREFIX+format(va,"x"),target="node115",component="foundation",
            dependency="vendored-crates",start=va,end=end,label=f"serde_json pretty SerializeStructVariant field {r['probe']} ({hex(va)})",
            source_kind="Rust 1.95.0 ThinLTO, serde 1.0.229 and serde_json 1.0.154",
            boundary_basis="Complete .text FDE with dispatch calls, key and value operands and reviewed unwind",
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
